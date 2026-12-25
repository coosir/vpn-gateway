package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
)

// Phase is where the connection to the gateway is in its lifecycle.
type Phase string

const (
	// PhaseSetup means there is no gateway to connect to yet: nobody has
	// signed in to one and no bundle has been imported.
	PhaseSetup Phase = "setup"
	// PhaseIdle means there is one, and nothing is running.
	PhaseIdle Phase = "idle"
	// PhaseConnecting is a connection being made, or one that was lost being
	// brought back. LastError then says what it was lost to.
	PhaseConnecting Phase = "connecting"
	PhaseConnected  Phase = "connected"
	// PhaseFailed means connecting was attempted and did not work. LastError
	// says why.
	PhaseFailed Phase = "failed"
)

// Session owns a client's configuration and its routing engine.
//
// It exists so an application can be opened before anything is configured.
// The command line can require a complete configuration file and refuse to
// start without one; something opened from a launcher cannot, because there
// is nowhere for it to say so and nobody to type an answer.
type Session struct {
	configPath string
	bundlePath string
	log        *slog.Logger

	mu        sync.RWMutex
	cfg       *Config
	bundle    *clientcfg.Bundle
	client    *Client
	phase     Phase
	lastError string
	since     time.Time

	// login is the saved session on the gateway's server and user whose it is,
	// empty until the server has said. usedAuth is the username and password
	// login came from, when they are still in the configuration.
	login    savedLogin
	user     string
	usedAuth AuthConfig

	// signMu lets one change of who is signed in happen at a time, and
	// exchangeMu one write of login -- a saved password being traded for a
	// token must not land on top of somebody signing in, or out. They are
	// taken in that order, and neither while s.mu is held.
	signMu, exchangeMu sync.Mutex

	// cancel stops everything belonging to the current connection.
	cancel context.CancelFunc
	// clientToken and clientBundle are what the running client was built with.
	clientToken  string
	clientBundle *clientcfg.Bundle
	// replaced is closed, and replaced with a fresh channel, every time the
	// running client changes. It is how a watcher bound to one connection
	// learns that it is no longer the current one.
	replaced chan struct{}
	// rev counts how many times the configuration has changed. Comparing two
	// configurations field by field to notice is work; counting is not, and
	// what reads this only needs to know that they differ.
	rev uint64
	// stopRetry ends the loop bringing a lost connection back.
	stopRetry context.CancelFunc
	// connecting is open while an engine is being built and nil otherwise.
	// The engine is built outside the lock, so this is what keeps two callers
	// from building two.
	connecting chan struct{}
	// connectingStops is what stops was when that attempt began, and abort
	// gives it up.
	connectingStops uint64
	abort           context.CancelFunc
	// stops counts the times somebody asked for the connection to end. An
	// attempt begun before the last of them is not wanted when it finishes.
	stops uint64
	// stopBackground ends what runs for as long as the session does.
	stopBackground context.CancelFunc

	// newEngine builds and starts the routing engine. It is a field only so a
	// test can stand in for the steps that need a real server and a real
	// routing engine; nothing in the product replaces it.
	newEngine func(ctx context.Context, cfg *Config, bundle *clientcfg.Bundle, token string, log *slog.Logger) (*Client, error)
}

// startWith is what newEngine is unless a test says otherwise.
func startWith(build BuildEngine) func(context.Context, *Config, *clientcfg.Bundle, string, *slog.Logger) (*Client, error) {
	return func(ctx context.Context, cfg *Config, bundle *clientcfg.Bundle, token string, log *slog.Logger) (*Client, error) {
		c, err := New(ctx, cfg, bundle, token, build, log)
		if err != nil {
			return nil, err
		}
		if err := c.Start(ctx); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}
}

// Reconnect backoff. A server coming back from a restart is back in seconds;
// one that is off for the evening should not be knocked on every two.
const (
	reconnectMin = 2 * time.Second
	reconnectMax = time.Minute
)

// SessionStatus is a session's state, as the interface shows it.
type SessionStatus struct {
	Phase     Phase     `json:"phase"`
	Since     time.Time `json:"since"`
	LastError string    `json:"last_error,omitempty"`

	// Server describes what the bundle points at, empty without one.
	Server     string `json:"server,omitempty"`
	ServerName string `json:"server_name,omitempty"`
	// TunnelCount is how many tunnels the gateway has.
	TunnelCount int `json:"tunnel_count"`

	Gateway GatewayStatus `json:"gateway"`

	ConfigPath string `json:"config_path"`

	// Rev changes whenever the configuration does. It is for watchers that
	// have to notice a change they did not make, and means nothing to the
	// page, which is why it stays off the wire.
	Rev uint64 `json:"-"`
}

// GatewayStatus is which gateway this is and who is signed in to it.
type GatewayStatus struct {
	// Configured is whether there is a gateway to sign in to.
	Configured bool `json:"configured"`
	// APIURL is where the gateway is signed in to, SignedIn whether somebody
	// is, and Username who, once the server has said.
	APIURL   string `json:"api_url,omitempty"`
	SignedIn bool   `json:"signed_in"`
	Username string `json:"username,omitempty"`
}

// NewSession loads whatever configuration exists. A missing or incomplete one
// is not an error: the session starts with defaults and the interface asks
// for what is missing. build makes the routing engine of each connection.
func NewSession(configPath string, build BuildEngine, log *slog.Logger) *Session {
	s := &Session{
		configPath: configPath,
		bundlePath: filepath.Join(filepath.Dir(configPath), "client.json"),
		log:        log,
		since:      time.Now(),
		replaced:   make(chan struct{}),
		newEngine:  startWith(build),
	}
	s.load()
	s.phase = s.restPhase()
	ctx, cancel := context.WithCancel(context.Background())
	s.stopBackground = cancel
	go s.whoami(ctx)
	return s
}

// load reads the configuration and bundle. Either may be missing.
func (s *Session) load() {
	s.rev++
	s.bundle = nil
	s.usedAuth = AuthConfig{}
	s.loadLogin()
	cfg, err := LoadConfig(s.configPath)
	if err != nil {
		cfg = defaultConfig(s.bundlePath)
	}
	s.cfg = cfg
	if cfg.Bundle != "" {
		s.bundlePath = cfg.Bundle
	}

	bundle, err := LoadBundle(s.bundlePath)
	if err != nil {
		s.log.Debug("no server bundle yet", "path", s.bundlePath, "error", err)
		return
	}
	s.bundle = bundle
	// A client.json left beside the configuration is one to use, whether or
	// not the configuration has heard of it.
	if cfg.Bundle == "" {
		cfg.Bundle = s.bundlePath
	}
}

// defaultConfig is what a session starts with before anything is configured:
// a TUN interface and the system resolver.
func defaultConfig(bundlePath string) *Config {
	cfg := &Config{
		Bundle:      bundlePath,
		TUN:         TUNConfig{Enabled: true, AutoRoute: true},
		Proxy:       ProxyConfig{Enabled: true, Listen: "127.0.0.1:1080"},
		AutoRoutes:  true,
		AutoDomains: true,
	}
	cfg.applyDefaults()
	return cfg
}

// restPhase is the phase of a session with nothing running. The caller holds
// s.mu, or has s to itself.
func (s *Session) restPhase() Phase {
	if s.bundle == nil {
		return PhaseSetup
	}
	return PhaseIdle
}

// Status reports where the session is.
func (s *Session) Status() SessionStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()

	st := SessionStatus{
		Phase:      s.phase,
		Since:      s.since,
		LastError:  s.lastError,
		ConfigPath: s.configPath,
		Rev:        s.rev,
		Gateway:    GatewayStatus{Configured: s.bundle != nil},
	}
	if s.client != nil {
		st.TunnelCount = len(s.client.Tunnels())
	} else if s.bundle != nil {
		st.TunnelCount = len(s.bundle.Tunnels)
	}
	if s.bundle != nil {
		st.Server = s.bundle.Server.Address
		st.ServerName = s.bundle.Server.ServerName
		st.Gateway.APIURL = s.bundle.Server.APIURL
		if s.tokenFor(s.bundle) != "" {
			st.Gateway.SignedIn, st.Gateway.Username = true, s.user
		}
		if a := s.cfg.Auth; !st.Gateway.SignedIn && a.Username != "" && a.Password != "" {
			// Not traded for a session yet; it will be when it is needed.
			st.Gateway.SignedIn, st.Gateway.Username = true, a.Username
		}
	}
	return st
}

// Settings returns the configuration in effect.
func (s *Session) Settings() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Client returns the running client, or nil when nothing is connected.
func (s *Session) Client() *Client {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.client
}

// CurrentAPI returns the control API of the running connection, or nil when
// nothing is connected, together with a channel closed when that connection is
// replaced.
//
// Both come from the same read because a watcher that took them separately
// could bind to one API and then wait on another one's signal, which is
// exactly the change it would never be told about.
func (s *Session) CurrentAPI() (*API, <-chan struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.client == nil {
		return nil, s.replaced
	}
	return s.client.API(), s.replaced
}

// setClient installs the running client, or none, and announces the change.
// The caller holds s.mu.
//
// Signing in again replaces the session token, so anything holding the old API
// may be holding a dead credential. Announcing the change is what lets those
// callers rebind instead of retrying against a session the server has already
// forgotten.
func (s *Session) setClient(c *Client, cancel context.CancelFunc) {
	s.cancel = cancel
	if s.client == c {
		return
	}
	s.client = c
	if c == nil {
		s.clientToken, s.clientBundle = "", nil
	}
	close(s.replaced)
	s.replaced = make(chan struct{})
}

// ImportBundle accepts a server bundle, writes it beside the configuration,
// and moves a running connection onto it.
//
// It is validated before anything is written: a bundle that cannot be parsed
// would otherwise replace a working one and leave nothing to connect with.
func (s *Session) ImportBundle(raw []byte) error {
	var bundle clientcfg.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return fmt.Errorf("this does not look like a bundle: %w", err)
	}
	if bundle.Server.Address == "" {
		return errors.New("the bundle names no server address")
	}

	s.signMu.Lock()
	defer s.signMu.Unlock()
	s.mu.RLock()
	previous, login := s.bundle, s.login
	s.mu.RUnlock()
	if err := s.installBundle(raw, &bundle); err != nil {
		return err
	}
	moved := previous != nil && !sameURL(previous.Server.APIURL, bundle.Server.APIURL)
	if moved {
		// Who was signed in was signed in to another server. Neither the
		// token nor the password is this one's to be sent.
		s.exchangeMu.Lock()
		s.forgetLogin(login.Token)
		s.forgetPassword()
		s.exchangeMu.Unlock()
	}
	if previous != nil && !reflect.DeepEqual(*previous, bundle) {
		if !moved {
			login = savedLogin{}
		}
		s.reconnect(login)
	}
	return nil
}

// installBundle writes a bundle beside the configuration and makes it the one
// in use.
func (s *Session) installBundle(raw []byte, bundle *clientcfg.Bundle) error {
	s.mu.Lock()
	path := s.bundlePath
	s.mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("prepare %s: %w", filepath.Dir(path), err)
	}
	// It carries one password per tunnel.
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("save the bundle: %w", err)
	}

	s.mu.Lock()
	s.bundle = bundle
	next := s.cfg.Clone()
	next.Bundle = path
	s.cfg = next
	s.rev++
	if s.phase == PhaseSetup {
		s.setPhase(PhaseIdle, nil)
	}
	s.mu.Unlock()
	return s.save()
}

// Connect signs in to the gateway with the saved session and starts the
// routing engine.
func (s *Session) Connect(ctx context.Context) error {
	for {
		s.mu.Lock()
		stops, building := s.stops, s.connecting
		if building == nil {
			s.endRetry()
			s.mu.Unlock()
			return s.connect(ctx, stops)
		}
		overtaken := s.connectingStops != stops
		s.mu.Unlock()
		if !overtaken {
			return errors.New("already connecting")
		}
		// An attempt somebody disconnected from, on its way out.
		select {
		case <-building:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// errStopped ends an attempt that somebody disconnecting has overtaken.
var errStopped = errors.New("disconnected before the connection was made")

// connect makes one attempt, unless the connection was asked to end since
// stops was read.
func (s *Session) connect(ctx context.Context, stops uint64) error {
	s.mu.Lock()
	var err error
	switch {
	case s.stops != stops:
		err = errStopped
	case s.client != nil:
		err = errors.New("already connected")
	case s.connecting != nil:
		// Two engines fight over the same interface and the same routing
		// table, and only one can win.
		err = errors.New("already connecting")
	case s.bundle == nil:
		err = errors.New("no gateway has been set up yet: sign in to one, or import the client.json it issues")
	}
	if err != nil {
		s.mu.Unlock()
		return err
	}
	cfg, bundle := s.cfg, s.bundle
	// The engine outlives this call, so it gets a context of its own rather
	// than the request's.
	runCtx, cancel := context.WithCancel(context.Background())
	ctx, abort := context.WithCancel(ctx)
	defer abort()
	done := make(chan struct{})
	s.connecting, s.connectingStops = done, stops
	s.abort = func() { abort(); cancel() }
	if s.phase != PhaseConnecting {
		s.setPhase(PhaseConnecting, nil)
	}
	s.mu.Unlock()

	var c *Client
	token, err := s.gatewayToken(ctx, bundle)
	if err == nil {
		c, err = s.newEngine(runCtx, cfg, bundle, token, s.log)
	}
	if errors.Is(err, ErrUnauthorized) {
		err = s.refused(token, err)
	}

	s.mu.Lock()
	s.connecting, s.abort = nil, nil
	close(done)
	if s.stops != stops {
		s.mu.Unlock()
		cancel()
		c.Close()
		return errStopped
	}
	if err != nil {
		s.setPhase(PhaseFailed, err)
		s.mu.Unlock()
		cancel()
		s.log.Error("could not connect", "error", err)
		return err
	}
	s.setClient(c, cancel)
	s.clientToken, s.clientBundle = token, bundle
	s.setPhase(PhaseConnected, nil)
	s.mu.Unlock()

	if api := c.API(); api != nil {
		s.learnUser(token, api.Username)
	}
	c.SetOnAuthFailed(func(err error) { s.lost(c, token, err) })
	c.StartWatch()
	s.log.Info("connected", "tunnels", len(c.Tunnels()))
	return nil
}

// refused deals with a token the server does not take: whoever had it is no
// longer signed in. What it returns is worth retrying only when there is still
// something to sign in with.
func (s *Session) refused(token string, err error) error {
	s.forgetLogin(token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.canSignIn() {
		return errors.New("the server no longer knows this session; signing in again")
	}
	// Without the request it answered: this is shown to people.
	return ErrUnauthorized
}

// canSignIn reports whether there is a session or a password to connect with.
// The caller holds s.mu.
func (s *Session) canSignIn() bool {
	return s.tokenFor(s.bundle) != "" || s.cfg.Auth != (AuthConfig{})
}

// lost ends the connection c is, whose session the server has dropped: it was
// revoked, its user's password changed, or the server is one that forgets its
// sessions when it restarts. With something else to sign in with that is not
// a failure to sit in; without, only a person can put it right.
func (s *Session) lost(c *Client, token string, err error) {
	err = s.refused(token, err)
	s.mu.RLock()
	stops := s.stops
	s.mu.RUnlock()
	phase := PhaseConnecting
	if hopeless(err) {
		phase = PhaseFailed
	}
	if !s.drop(c, phase, err) {
		return
	}
	if phase == PhaseFailed {
		s.log.Warn("the gateway server ended this session; sign in again", "error", err)
		return
	}
	s.log.Info("the gateway server dropped this session; reconnecting")
	s.retry(err, stops)
}

// drop takes c down if it is still the running client, leaving the session in
// phase, and reports whether it was.
func (s *Session) drop(c *Client, phase Phase, reason error) bool {
	s.mu.Lock()
	if c == nil || s.client != c {
		s.mu.Unlock()
		return false
	}
	cancel := s.cancel
	s.setClient(nil, nil)
	s.setPhase(phase, reason)
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	// Closing tears down the interface and the routes pointing at it;
	// leaving them behind would take the machine offline.
	if err := c.Close(); err != nil {
		s.log.Warn("could not close the routing engine cleanly", "error", err)
	}
	return true
}

// KeepTrying goes on trying to connect after an attempt that failed with err,
// and reports whether that is worth doing. It is for a client nobody is
// sitting at, started before the network was.
func (s *Session) KeepTrying(err error) bool {
	s.mu.RLock()
	stops, setUp := s.stops, s.bundle != nil
	s.mu.RUnlock()
	if err == nil || !setUp || hopeless(err) {
		return false
	}
	s.retry(err, stops)
	return true
}

// retry brings a connection that was lost back -- until it is back, the
// person asks for something else, or the credentials themselves are refused.
//
// It exists because losing the connection is usually nobody's decision: the
// server was upgraded, the network went away. Leaving it down until somebody
// notices makes a restart that takes seconds into an outage that lasts until
// the next time a person looks.
func (s *Session) retry(reason error, stops uint64) {
	ctx, cancel := context.WithCancel(context.Background())

	s.mu.Lock()
	if s.stops != stops || s.client != nil {
		s.mu.Unlock()
		cancel()
		return
	}
	s.endRetry() // only one of these at a time
	s.stopRetry = cancel
	s.setPhase(PhaseConnecting, reason)
	s.mu.Unlock()

	go func() {
		defer cancel()
		backoff := reconnectMin
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if ctx.Err() != nil {
				return
			}
			err := s.connect(ctx, stops)
			if err == nil {
				s.log.Info("reconnected")
				return
			}
			// A password the server does not accept will not start working
			// however many times it is sent, and every attempt is one more
			// against an account that may lock.
			if hopeless(err) {
				return
			}
			s.mu.Lock()
			if ctx.Err() != nil || s.stops != stops || s.client != nil {
				s.mu.Unlock()
				return
			}
			s.setPhase(PhaseConnecting, err)
			s.mu.Unlock()
			s.log.Warn("could not reconnect; trying again", "error", err, "in", backoff)
			backoff = min(backoff*2, reconnectMax)
		}
	}()
}

// endRetry stops any loop bringing the connection back. The caller holds s.mu.
func (s *Session) endRetry() {
	if s.stopRetry != nil {
		s.stopRetry()
		s.stopRetry = nil
	}
}

// Disconnect stops the routing engine and puts the system back as it was.
func (s *Session) Disconnect() error {
	s.mu.Lock()
	s.endRetry()
	s.stops++
	if s.abort != nil {
		s.abort()
	}
	c := s.client
	if c == nil && s.phase != PhaseFailed {
		s.setPhase(s.restPhase(), nil)
	}
	rest := s.restPhase()
	s.mu.Unlock()
	if s.drop(c, rest, nil) {
		s.log.Info("disconnected")
	}
	return nil
}

// Apply changes the configuration. A connected session is reconfigured in
// place; an idle one just records it.
func (s *Session) Apply(ctx context.Context, next *Config) error {
	// The interface sends only what someone changed, so turning TUN on
	// arrives as an interface with no address, MTU or stack. Those are the
	// same defaults a configuration file gets when it omits them, so fill
	// them in here rather than making the interface repeat them.
	next.applyDefaults()
	if err := next.Validate(); err != nil {
		return err
	}

	s.mu.RLock()
	c := s.client
	s.mu.RUnlock()

	if c != nil {
		if err := c.Reload(ctx, next); err != nil {
			return err
		}
	}

	s.mu.Lock()
	s.cfg = next
	s.rev++
	s.mu.Unlock()
	return s.save()
}

// save writes the configuration back, creating it on first use.
func (s *Session) save() error {
	s.mu.RLock()
	cfg, path := s.cfg, s.configPath
	s.mu.RUnlock()

	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if err := writeInitialConfig(path, cfg); err != nil {
			return err
		}
		return nil
	}
	// An existing file keeps its comments: only the parts the interface owns
	// are replaced.
	return SaveSettings(path, cfg)
}

func (s *Session) setPhase(p Phase, err error) {
	s.phase = p
	s.since = time.Now()
	if err != nil {
		s.lastError = err.Error()
	} else if p != PhaseFailed {
		s.lastError = ""
	}
}

// Close stops everything the session owns.
func (s *Session) Close() error {
	s.mu.Lock()
	if s.stopBackground != nil {
		s.stopBackground()
		s.stopBackground = nil
	}
	s.mu.Unlock()
	return s.Disconnect()
}
