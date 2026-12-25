package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
)

// Signing in to the gateway.
//
// What is kept is the session token the server issued, never the password.
// The token opens the tunnels its user may use and nothing else, it can be
// taken back from the server, and signing out ends it; a password in a file is
// good for everything the account is, for as long as the account keeps it.

// tokenFileName is where the token is kept, beside the configuration rather
// than in it: a client from before there was one refuses a configuration file
// with a field it does not know.
const tokenFileName = "gateway-session.json"

// defaultAPIPort is the port a server's control API listens on unless told
// otherwise, assumed for an address typed without one.
const defaultAPIPort = "8642"

// savedLogin is a session on a gateway's server. It is only ever presented to
// the server that issued it.
type savedLogin struct {
	APIURL string `json:"api_url"`
	Token  string `json:"token"`
}

func (s *Session) tokenPath() string {
	return filepath.Join(filepath.Dir(s.configPath), tokenFileName)
}

// loadLogin reads the saved token. The caller holds s.mu, or has s to itself.
func (s *Session) loadLogin() {
	s.login, s.user = savedLogin{}, ""
	raw, err := os.ReadFile(s.tokenPath())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("could not read the saved gateway session", "error", err)
		}
		return
	}
	var l savedLogin
	if err := json.Unmarshal(raw, &l); err != nil || l.Token == "" {
		s.log.Warn("the saved gateway session is not readable; signing in again will replace it")
		return
	}
	s.login = l
}

// tokenFor is the token for a bundle's server, empty when there is none. The
// caller holds s.mu.
func (s *Session) tokenFor(b *clientcfg.Bundle) string {
	if b == nil || s.login.Token == "" || !sameURL(s.login.APIURL, b.Server.APIURL) {
		return ""
	}
	return s.login.Token
}

func sameURL(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

// keepLogin remembers a session, on disk as well. One that could not be
// written down still works until this process ends.
func (s *Session) keepLogin(api *API) {
	s.mu.Lock()
	s.login = savedLogin{APIURL: api.BaseURL, Token: api.Token}
	s.user = api.Username
	s.rev++
	raw, err := json.MarshalIndent(s.login, "", "  ")
	path := s.tokenPath()
	s.mu.Unlock()
	if err == nil {
		err = writeAtomically(path, append(raw, '\n'))
	}
	if err != nil {
		s.log.Error("could not save the gateway session; signing in will be needed again after a restart", "error", err)
	}
}

// forgetLogin drops the saved session if token is still the one in use, and
// reports whether it was. Anything else has been replaced since, and what
// replaced it is not to be lost to news about the old one.
func (s *Session) forgetLogin(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if token == "" || s.login.Token != token {
		return false
	}
	s.login, s.user = savedLogin{}, ""
	s.rev++
	if err := os.Remove(s.tokenPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("could not remove the saved gateway session", "error", err)
	}
	return true
}

// forgetPassword takes the username and password an earlier version kept out
// of the configuration.
func (s *Session) forgetPassword() {
	s.mu.Lock()
	if s.cfg.Auth == (AuthConfig{}) {
		s.mu.Unlock()
		return
	}
	next := s.cfg.Clone()
	next.Auth = AuthConfig{}
	s.cfg, s.usedAuth = next, AuthConfig{}
	s.rev++
	s.mu.Unlock()
	if err := s.save(); err != nil {
		s.log.Error("could not take the password out of the configuration", "error", err)
	}
}

// gatewayToken is the token to connect with, empty when nobody
// is signed in.
//
// A configuration written by an earlier version, or by hand, names a username
// and password instead. They are traded for a token here, and then taken out
// of the file -- once the server says the token will outlive its next restart.
// A server too old to say so forgets every session it issued when it restarts,
// and a machine nobody is sitting at would be left without its gateway.
func (s *Session) gatewayToken(ctx context.Context, bundle *clientcfg.Bundle) (string, error) {
	s.exchangeMu.Lock()
	defer s.exchangeMu.Unlock()

	s.mu.RLock()
	token, auth, used := s.tokenFor(bundle), s.cfg.Auth, s.usedAuth
	s.mu.RUnlock()
	if auth.Username == "" || auth.Password == "" || (token != "" && auth == used) {
		return token, nil
	}

	api := NewAPI(bundle.Server.APIURL, "")
	if err := api.Login(ctx, auth.Username, auth.Password); err != nil {
		if errors.Is(err, ErrBadCredentials) {
			s.forgetPassword()
		}
		return "", err
	}
	s.keepLogin(api)
	if api.Remembered {
		s.log.Info("the saved password was traded for a session; it is no longer kept")
		s.forgetPassword()
	} else {
		s.mu.Lock()
		s.usedAuth = auth
		s.mu.Unlock()
	}
	return api.Token, nil
}

// whoami learns whose saved session this is, which the file does not say, and
// whether the server still takes it.
func (s *Session) whoami(ctx context.Context) {
	s.mu.RLock()
	token, known := s.tokenFor(s.bundle), s.user != ""
	var base string
	if s.bundle != nil {
		base = s.bundle.Server.APIURL
	}
	s.mu.RUnlock()
	if token == "" || known {
		return
	}
	api := NewAPI(base, token)
	err := api.Me(ctx)
	switch {
	case errors.Is(err, ErrUnauthorized):
		if s.forgetLogin(token) {
			s.log.Info("the gateway server no longer knows this session")
		}
	case err == nil:
		s.learnUser(token, api.Username)
	}
}

// learnUser records whose session token is.
func (s *Session) learnUser(token, user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if user != "" && s.login.Token == token && s.user != user {
		s.user = user
		s.rev++
	}
}

// gatewayURL turns an address somebody typed into a control API's URL. An
// address with no scheme is a host, and the port is the one the bundle in use
// has or the usual one.
func gatewayURL(address string, current *clientcfg.Bundle) (string, error) {
	address = strings.TrimSpace(address)
	if current != nil {
		// The listener's address is what a client used to show, so it is
		// what somebody may have at hand. It is not where to sign in.
		if address == "" || address == current.Server.Address {
			address = current.Server.APIURL
		}
	}
	if address == "" {
		return "", errors.New("enter the gateway's address")
	}
	bare := !strings.Contains(address, "://")
	if bare {
		address = "http://" + address
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("%q is not a gateway address; use a host, host:port or http(s) URL", address)
	}
	if bare && u.Port() == "" {
		port := defaultAPIPort
		if current != nil {
			if cu, err := url.Parse(current.Server.APIURL); err == nil && cu.Port() != "" {
				port = cu.Port()
			}
		}
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

// bundleFrom gets what it takes to reach the listener of the server api is
// signed in to.
func bundleFrom(ctx context.Context, api *API, current *clientcfg.Bundle) (*clientcfg.Bundle, error) {
	u, err := url.Parse(api.BaseURL)
	if err != nil {
		return nil, err
	}
	b, err := api.ClientConfig(ctx)
	switch {
	case isStatus(err, http.StatusNotFound) && current != nil:
		// A server from before it could be asked. The bundle in hand is for
		// it if it is the same server under another address; if it is not,
		// the certificate will not match and nothing is sent.
		copied := *current
		b = &copied
		if _, port, err := net.SplitHostPort(b.Server.Address); err == nil {
			b.Server.Address = ":" + port
		}
	case isStatus(err, http.StatusNotFound):
		return nil, errors.New("this server is too old to be set up by its address alone; import the client.json it issues first")
	case err != nil:
		return nil, fmt.Errorf("ask the server how to reach it: %w", err)
	}
	host, port, err := net.SplitHostPort(b.Server.Address)
	if err != nil {
		return nil, fmt.Errorf("the server described itself with an address that has no port: %q", b.Server.Address)
	}
	if host == "" {
		b.Server.Address = net.JoinHostPort(u.Hostname(), port)
	}
	b.Server.APIURL = api.BaseURL
	return b, nil
}

// SignIn signs in to the gateway at address -- the one already configured
// when that is empty -- and keeps the session. An address that is new is
// asked how it is reached, so nothing has to be imported first.
//
// Nothing changes until the server has accepted the username and password, so
// a mistyped one leaves whoever was signed in signed in.
func (s *Session) SignIn(ctx context.Context, address, username, password string) error {
	s.signMu.Lock()
	defer s.signMu.Unlock()

	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return errors.New("enter a username and password")
	}
	s.mu.RLock()
	current, previous := s.bundle, s.login
	s.mu.RUnlock()
	base, err := gatewayURL(address, current)
	if err != nil {
		return err
	}
	api := NewAPI(base, "")
	if err := api.Login(ctx, username, password); err != nil {
		if errors.Is(err, ErrBadCredentials) {
			return ErrBadCredentials
		}
		return fmt.Errorf("could not sign in: %w", err)
	}
	if current == nil || !sameURL(current.Server.APIURL, base) {
		b, err := bundleFrom(ctx, api, current)
		if err != nil {
			revoke(savedLogin{APIURL: api.BaseURL, Token: api.Token})
			return err
		}
		raw, err := b.JSON()
		if err != nil {
			return err
		}
		if err := s.installBundle(raw, b); err != nil {
			revoke(savedLogin{APIURL: api.BaseURL, Token: api.Token})
			return err
		}
	}
	s.exchangeMu.Lock()
	s.keepLogin(api)
	s.forgetPassword()
	s.exchangeMu.Unlock()
	s.log.Info("signed in to the gateway", "server", base)
	s.reconnect(previous)
	return nil
}

// SignOut disconnects, ends the session on the server and forgets it here.
func (s *Session) SignOut(ctx context.Context) error {
	s.signMu.Lock()
	defer s.signMu.Unlock()

	// Ended first: an attempt under way must not trade a saved password for a
	// session after this one is gone.
	err := s.Disconnect()
	s.exchangeMu.Lock()
	s.mu.RLock()
	previous := s.login
	s.mu.RUnlock()
	s.forgetLogin(previous.Token)
	s.forgetPassword()
	s.exchangeMu.Unlock()

	s.mu.Lock()
	if s.phase == PhaseFailed {
		// Whatever connecting last failed on is not news to nobody.
		s.setPhase(s.restPhase(), nil)
	}
	s.mu.Unlock()
	revoke(previous)
	s.log.Info("signed out of the gateway")
	return err
}

// ChangePassword changes the signed-in user's password on the server. The
// server ends every session the old one opened, this one among them, so the
// session goes on under a new token.
func (s *Session) ChangePassword(ctx context.Context, current, next string) error {
	s.signMu.Lock()
	defer s.signMu.Unlock()

	s.mu.RLock()
	bundle := s.bundle
	s.mu.RUnlock()
	if bundle == nil {
		return errors.New("sign in to the gateway first")
	}
	token, err := s.gatewayToken(ctx, bundle)
	if err != nil {
		return err
	}
	if token == "" {
		return errors.New("sign in to the gateway first")
	}
	s.mu.RLock()
	user := s.user
	s.mu.RUnlock()
	api := NewAPI(bundle.Server.APIURL, token)
	api.Username = user
	renewed, err := api.ChangePassword(ctx, current, next)
	switch {
	case errors.Is(err, ErrUnauthorized):
		s.signedOut(token)
		return errors.New("this session has expired; sign in again")
	case isStatus(err, http.StatusNotFound), isStatus(err, http.StatusForbidden):
		return errors.New("this server does not let users change their own password; update the server, or ask an administrator")
	case err != nil:
		return err
	}
	if !renewed && user != "" {
		// A server from before it could renew one. The old session is gone
		// whatever happens next, so a failure here is being signed out.
		if err := api.Login(ctx, user, next); err == nil {
			renewed = true
		}
	}
	s.exchangeMu.Lock()
	s.forgetPassword()
	s.exchangeMu.Unlock()
	if !renewed {
		s.signedOut(token)
		return errors.New("the password was changed; sign in again with the new one")
	}
	s.exchangeMu.Lock()
	s.keepLogin(api)
	s.exchangeMu.Unlock()
	s.reconnect(savedLogin{})
	return nil
}

// signedOut records that the server no longer takes token, and takes down the
// connection made with it.
func (s *Session) signedOut(token string) {
	if !s.forgetLogin(token) {
		return
	}
	s.mu.Lock()
	s.endRetry()
	c := s.client
	s.mu.Unlock()
	s.drop(c, PhaseFailed, ErrUnauthorized)
}

// reconnect moves the connection onto the session and server there are now,
// when there is one or somebody is waiting for one, and then ends the session
// it replaces: ended first, the server would cut the tunnels in use.
//
// It returns at once. Rebuilding the engine takes a while, and what somebody
// is waiting to hear is whether they are signed in.
func (s *Session) reconnect(previous savedLogin) {
	s.mu.Lock()
	s.endRetry()
	stops, building := s.stops, s.connecting
	// A connection that failed is one somebody asked for: signing in is what
	// it was waiting for. One nobody asked for is not made.
	wanted := s.client != nil || building != nil || s.phase == PhaseConnecting || s.phase == PhaseFailed
	s.mu.Unlock()
	go func() {
		if wanted {
			if building != nil {
				<-building
			}
			if err := s.rebuild(stops); err != nil && !errors.Is(err, errStopped) && !hopeless(err) {
				s.retry(err, stops)
			}
		}
		s.mu.RLock()
		replaced := s.login.Token != previous.Token
		s.mu.RUnlock()
		if replaced {
			revoke(previous)
		}
	}()
}

// rebuild replaces a connection made with another session, or to another
// server, than there is now.
func (s *Session) rebuild(stops uint64) error {
	s.mu.RLock()
	c := s.client
	current := c != nil && s.clientBundle == s.bundle && s.clientToken == s.tokenFor(s.bundle)
	s.mu.RUnlock()
	if current {
		return nil
	}
	s.drop(c, PhaseConnecting, nil)
	return s.connect(context.Background(), stops)
}

// revoke ends a session on the server that issued it. Failing is no reason to
// stop: the server drops one that goes unused.
func revoke(l savedLogin) {
	if l.Token == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = NewAPI(l.APIURL, l.Token).Logout(ctx)
}
