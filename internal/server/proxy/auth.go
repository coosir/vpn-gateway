package proxy

import (
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/transport/trojan"
)

// AuthResult represents the authenticated tunnel and user identity for a Trojan connection.
type AuthResult struct {
	TunnelName string
	Username   string
	Token      string
}

// Authenticator validates Trojan handshake keys and tracks active connections.
type Authenticator interface {
	ValidateTrojanKey(key [56]byte) (AuthResult, bool)
	TrackConnection(username, token, tunnel string, conn net.Conn) func()
}

// SessionValidator checks whether a session token is currently valid.
type SessionValidator interface {
	Validate(token string) (username string, isAdmin bool, valid bool)
}

// AccessChecker is what a SessionValidator also is when users can be limited
// to some tunnels.
type AccessChecker interface {
	CanUse(username, tunnel string) bool
}

// TrojanSession holds metadata for a registered Trojan authentication key.
type TrojanSession struct {
	Username   string
	Token      string
	TunnelName string
}

// DynamicAuthenticator manages dynamic Trojan credentials bound to active user sessions.
type DynamicAuthenticator struct {
	mu         sync.RWMutex
	validator  SessionValidator
	log        *slog.Logger
	keys       map[[56]byte]TrojanSession
	tokenKeys  map[string][][56]byte
	userTokens map[string][]string

	connsMu sync.Mutex
	conns   map[string]map[uint64]trackedConn
	nextID  uint64
}

// trackedConn is a client's connection and the tunnel it uses, so access
// taken away from one tunnel closes only what went through it.
type trackedConn struct {
	conn   net.Conn
	tunnel string
}

// NewDynamicAuthenticator builds a dynamic Trojan authenticator.
func NewDynamicAuthenticator(validator SessionValidator, log *slog.Logger) *DynamicAuthenticator {
	return &DynamicAuthenticator{
		validator:  validator,
		log:        log,
		keys:       make(map[[56]byte]TrojanSession),
		tokenKeys:  make(map[string][][56]byte),
		userTokens: make(map[string][]string),
		conns:      make(map[string]map[uint64]trackedConn),
	}
}

// GetOrCreatePassword returns the dynamic Trojan password for the specified session and tunnel.
func (d *DynamicAuthenticator) GetOrCreatePassword(token, username, tunnelName string) string {
	if token == "" || tunnelName == "" {
		return ""
	}
	pass := fmt.Sprintf("vpngw_%s_%s", token, tunnelName)
	key := trojan.Key(pass)

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, exists := d.keys[key]; !exists {
		d.keys[key] = TrojanSession{
			Username:   username,
			Token:      token,
			TunnelName: tunnelName,
		}
		d.tokenKeys[token] = append(d.tokenKeys[token], key)
		if !slices.Contains(d.userTokens[username], token) {
			d.userTokens[username] = append(d.userTokens[username], token)
		}
	}
	return pass
}

// ValidateTrojanKey verifies that a Trojan key matches a valid, active user session.
func (d *DynamicAuthenticator) ValidateTrojanKey(key [56]byte) (AuthResult, bool) {
	d.mu.RLock()
	sess, ok := d.keys[key]
	d.mu.RUnlock()
	if !ok {
		return AuthResult{}, false
	}

	if d.validator != nil {
		uname, _, valid := d.validator.Validate(sess.Token)
		if !valid || uname != sess.Username {
			// Session was revoked or deleted. Clean up asynchronously.
			go d.RevokeSession(sess.Token)
			return AuthResult{}, false
		}
		// Asked every time rather than when the password was handed out:
		// access taken away has to stop a client that kept its password.
		if ac, ok := d.validator.(AccessChecker); ok && !ac.CanUse(sess.Username, sess.TunnelName) {
			return AuthResult{}, false
		}
	}
	return AuthResult{
		TunnelName: sess.TunnelName,
		Username:   sess.Username,
		Token:      sess.Token,
	}, true
}

// TrackConnection records an active connection under a session token for immediate severance upon revocation.
func (d *DynamicAuthenticator) TrackConnection(username, token, tunnel string, conn net.Conn) func() {
	d.connsMu.Lock()
	id := d.nextID
	d.nextID++
	if d.conns[token] == nil {
		d.conns[token] = make(map[uint64]trackedConn)
	}
	d.conns[token][id] = trackedConn{conn: conn, tunnel: tunnel}
	d.connsMu.Unlock()

	// Revocation may have happened after the handshake was checked but before
	// this connection was registered. Recheck after registration so it cannot
	// escape a concurrent revocation's connection snapshot.
	if d.validator != nil {
		uname, _, valid := d.validator.Validate(token)
		allowed := true
		if ac, ok := d.validator.(AccessChecker); ok {
			allowed = ac.CanUse(username, tunnel)
		}
		if !valid || uname != username || !allowed {
			_ = conn.Close()
		}
	}

	return func() {
		d.connsMu.Lock()
		if m, ok := d.conns[token]; ok {
			delete(m, id)
			if len(m) == 0 {
				delete(d.conns, token)
			}
		}
		d.connsMu.Unlock()
	}
}

// RevokeSession invalidates all Trojan credentials for a session and forcibly closes active connections.
func (d *DynamicAuthenticator) RevokeSession(token string) {
	if token == "" {
		return
	}
	d.connsMu.Lock()
	conns := make([]net.Conn, 0, len(d.conns[token]))
	for _, c := range d.conns[token] {
		conns = append(conns, c.conn)
	}
	delete(d.conns, token)
	d.connsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	for _, k := range d.tokenKeys[token] {
		delete(d.keys, k)
	}
	delete(d.tokenKeys, token)

	for u, toks := range d.userTokens {
		filtered := toks[:0]
		for _, t := range toks {
			if t != token {
				filtered = append(filtered, t)
			}
		}
		if len(filtered) == 0 {
			delete(d.userTokens, u)
		} else {
			d.userTokens[u] = filtered
		}
	}

	if len(conns) > 0 && d.log != nil {
		d.log.Info("revoked session and closed active trojan connections", "closed_connections", len(conns))
	}
}

// CloseDisallowed closes a user's connections to tunnels they may no longer
// use. Their sessions stay: what they may still use keeps working.
func (d *DynamicAuthenticator) CloseDisallowed(username string) {
	ac, ok := d.validator.(AccessChecker)
	if !ok || username == "" {
		return
	}
	d.mu.RLock()
	toks := append([]string(nil), d.userTokens[username]...)
	d.mu.RUnlock()

	var closing []net.Conn
	d.connsMu.Lock()
	for _, tok := range toks {
		for id, c := range d.conns[tok] {
			if !ac.CanUse(username, c.tunnel) {
				closing = append(closing, c.conn)
				delete(d.conns[tok], id)
			}
		}
	}
	d.connsMu.Unlock()
	for _, c := range closing {
		_ = c.Close()
	}
	if len(closing) > 0 && d.log != nil {
		d.log.Info("closed connections to tunnels the user may no longer use", "username", username, "closed_connections", len(closing))
	}
}

// RevokeUser invalidates all sessions and closes active connections for a user.
func (d *DynamicAuthenticator) RevokeUser(username string) {
	if username == "" {
		return
	}
	d.mu.Lock()
	toks := append([]string(nil), d.userTokens[username]...)
	d.mu.Unlock()

	for _, tok := range toks {
		d.RevokeSession(tok)
	}
}

// StaticAuthenticator provides backward-compatible authentication against static passwords.
type StaticAuthenticator struct {
	mu   sync.RWMutex
	keys map[[56]byte]AuthResult
}

// NewStaticAuthenticator builds an authenticator based on static route passwords.
func NewStaticAuthenticator(routes []Route) *StaticAuthenticator {
	m := make(map[[56]byte]AuthResult)
	for _, r := range routes {
		if r.Name != "" && r.TrojanPassword != "" {
			m[trojan.Key(r.TrojanPassword)] = AuthResult{
				TunnelName: r.Name,
				Username:   r.Name,
			}
		}
	}
	return &StaticAuthenticator{keys: m}
}

// ValidateTrojanKey looks up the static key.
func (s *StaticAuthenticator) ValidateTrojanKey(key [56]byte) (AuthResult, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	res, ok := s.keys[key]
	return res, ok
}

func (s *StaticAuthenticator) set(r Route) {
	s.remove(r.Name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Name != "" && r.TrojanPassword != "" {
		s.keys[trojan.Key(r.TrojanPassword)] = AuthResult{TunnelName: r.Name, Username: r.Name}
	}
}

func (s *StaticAuthenticator) remove(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.keys {
		if v.TunnelName == name {
			delete(s.keys, k)
		}
	}
}

// TrackConnection is a no-op for static authenticator.
func (s *StaticAuthenticator) TrackConnection(username, token, tunnel string, conn net.Conn) func() {
	return func() {}
}
