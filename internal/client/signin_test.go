package client

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
)

// signInServer is a gateway server's sign-in, new or from before sessions
// could be kept.
type signInServer struct {
	*httptest.Server
	t   *testing.T
	old bool

	mu       sync.Mutex
	password string
	n        int
	sessions map[string]bool
	logins   int
	seen     []string // every token presented
}

func newSignInServer(t *testing.T, old bool) *signInServer {
	s := &signInServer{t: t, old: old, password: "first", sessions: map[string]bool{}}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	// issue mints a session; the caller holds s.mu.
	issue := func() string {
		s.n++
		tok := "sess_" + strings.Repeat("x", s.n)
		s.sessions[tok] = true
		return tok
	}
	signedIn := func(next func(w http.ResponseWriter, r *http.Request, tok string)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			s.mu.Lock()
			defer s.mu.Unlock()
			s.seen = append(s.seen, tok)
			if !s.sessions[tok] {
				reply(w, 401, map[string]string{"error": "no"})
				return
			}
			next(w, r, tok)
		}
	}
	mux.HandleFunc("POST /api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Username, Password string
			Remember           bool
		}
		json.NewDecoder(r.Body).Decode(&in)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.logins++
		if in.Username != "bob" || in.Password != s.password {
			reply(w, 401, map[string]any{"ok": false})
			return
		}
		out := map[string]any{"ok": true, "token": issue()}
		if !s.old && in.Remember {
			out["remembered"] = true
		}
		reply(w, 200, out)
	})
	mux.HandleFunc("POST /api/v1/auth/logout", signedIn(func(w http.ResponseWriter, r *http.Request, tok string) {
		delete(s.sessions, tok)
		reply(w, 200, map[string]any{"ok": true})
	}))
	mux.HandleFunc("GET /api/v1/tunnels", signedIn(func(w http.ResponseWriter, r *http.Request, tok string) {
		reply(w, 200, []any{})
	}))
	mux.HandleFunc("PUT /api/v1/auth/password", signedIn(func(w http.ResponseWriter, r *http.Request, tok string) {
		var in struct {
			Current string `json:"current_password"`
			New     string `json:"new_password"`
			Renew   bool   `json:"renew"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if in.Current != s.password {
			reply(w, 400, map[string]any{"error": "that is not the current password"})
			return
		}
		s.password = in.New
		clear(s.sessions)
		out := map[string]any{"ok": true}
		if !s.old && in.Renew {
			out["token"] = issue()
		}
		reply(w, 200, out)
	}))
	if !old {
		mux.HandleFunc("GET /api/v1/auth/me", signedIn(func(w http.ResponseWriter, r *http.Request, tok string) {
			reply(w, 200, map[string]any{"username": "bob", "is_admin": false})
		}))
		mux.HandleFunc("GET /api/v1/client-config", signedIn(func(w http.ResponseWriter, r *http.Request, tok string) {
			reply(w, 200, clientcfg.Bundle{Version: 1, Server: clientcfg.ServerRef{Address: ":8443", ServerName: "gw", CertificatePEM: "PEM"}})
		}))
	}
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func (s *signInServer) live() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.sessions) }
func (s *signInServer) loginCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// forgetSessions is a restart of a server that keeps none.
func (s *signInServer) forgetSessions() { s.mu.Lock(); defer s.mu.Unlock(); clear(s.sessions) }

func (s *signInServer) bundle() []byte {
	b := clientcfg.Bundle{Version: 1, Server: clientcfg.ServerRef{Address: "gw.example:8443", ServerName: "gw", APIURL: s.URL}}
	raw, _ := b.JSON()
	return raw
}

// realGateway has the session sign in and list tunnels for real, over an
// engine that is never started.
func realGateway(s *Session) {
	s.newEngine = func(ctx context.Context, cfg *Config, b *clientcfg.Bundle, token string, log *slog.Logger) (*Client, error) {
		return New(ctx, cfg, b, token, nil, log)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never happened: %s", what)
}

func onDisk(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSigningInByAddressSetsTheGatewayUp(t *testing.T) {
	srv := newSignInServer(t, false)
	s, path := newSession(t)
	realGateway(s)
	t.Cleanup(func() { s.Close() })

	if err := s.SignIn(t.Context(), srv.URL, "bob", "wrong"); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("a wrong password: %v", err)
	}
	if s.Status().Gateway.Configured {
		t.Fatal("a refused sign-in set something up")
	}
	if err := s.SignIn(t.Context(), srv.URL, "bob", "first"); err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if g := st.Gateway; !g.Configured || !g.SignedIn || g.Username != "bob" || g.APIURL != srv.URL {
		t.Errorf("gateway = %+v", g)
	}
	if st.Server != "127.0.0.1:8443" || st.ServerName != "gw" {
		t.Errorf("listener %q (%q)", st.Server, st.ServerName)
	}

	// The token is kept, and neither the username nor the password.
	tokenPath := filepath.Join(filepath.Dir(path), tokenFileName)
	saved := onDisk(t, tokenPath)
	if !strings.Contains(saved, "sess_x") {
		t.Errorf("the token was not saved: %q", saved)
	}
	if info, _ := os.Stat(tokenPath); info.Mode().Perm() != 0o600 {
		t.Errorf("the token file is %v", info.Mode())
	}
	for _, kept := range []string{saved, onDisk(t, path)} {
		if strings.Contains(kept, "first") || strings.Contains(kept, "bob") {
			t.Errorf("credentials on disk:\n%s", kept)
		}
	}

	// It comes up again with the token alone, disconnected and reconnected
	// or started afresh, and learns whose it is.
	for range 2 {
		if err := s.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitPhase(t, s, PhaseConnected, time.Second)
		if err := s.Disconnect(); err != nil {
			t.Fatal(err)
		}
	}
	again := NewSession(path, nil, slog.New(slog.DiscardHandler))
	t.Cleanup(func() { again.Close() })
	eventually(t, "the restarted client knows who is signed in", func() bool {
		g := again.Status().Gateway
		return g.SignedIn && g.Username == "bob"
	})
	if n := srv.loginCount(); n != 2 {
		t.Errorf("signed in %d times, want the two that were asked for", n)
	}
}

func TestSigningOutEndsTheSession(t *testing.T) {
	srv := newSignInServer(t, false)
	s, path := newSession(t)
	realGateway(s)
	t.Cleanup(func() { s.Close() })
	if err := s.SignIn(t.Context(), srv.URL, "bob", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.SignOut(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := s.Status()
	if st.Gateway.SignedIn || !st.Gateway.Configured || st.Phase != PhaseIdle || st.LastError != "" {
		t.Errorf("status = %+v", st)
	}
	if s.Client() != nil {
		t.Error("the engine is still running")
	}
	if srv.live() != 0 {
		t.Error("the session is still good on the server")
	}
	if got := onDisk(t, filepath.Join(filepath.Dir(path), tokenFileName)); got != "" {
		t.Errorf("the token is still on disk: %s", got)
	}
	// And signing in again needs no address. Nobody asked to be connected.
	if err := s.SignIn(t.Context(), "", "bob", "first"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if st := s.Status(); st.Phase != PhaseIdle || !st.Gateway.SignedIn {
		t.Errorf("after signing in again: %+v", st)
	}
	if err := s.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitPhase(t, s, PhaseConnected, 5*time.Second)
}

func TestChangingThePasswordKeepsTheSession(t *testing.T) {
	for _, old := range []bool{false, true} {
		srv := newSignInServer(t, old)
		s, _ := newSession(t)
		realGateway(s)
		t.Cleanup(func() { s.Close() })
		if err := s.ImportBundle(srv.bundle()); err != nil {
			t.Fatal(err)
		}
		if err := s.SignIn(t.Context(), "", "bob", "first"); err != nil {
			t.Fatal(err)
		}
		if err := s.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := s.ChangePassword(t.Context(), "nope", "second"); err == nil || err.Error() != "that is not the current password" {
			t.Errorf("a wrong current password: %v", err)
		}
		if err := s.ChangePassword(t.Context(), "first", "second"); err != nil {
			t.Fatalf("old server %t: %v", old, err)
		}
		awaitPhase(t, s, PhaseConnected, 5*time.Second)
		if g := s.Status().Gateway; !g.SignedIn {
			t.Errorf("old server %t: signed out by the change: %+v", old, g)
		}
	}
}

// With an earlier version's password in the file, the first connection trades
// it for a session. It goes only once the server will keep that session.
func TestASavedPasswordIsTradedForASession(t *testing.T) {
	for _, old := range []bool{false, true} {
		srv := newSignInServer(t, old)
		dir := t.TempDir()
		path := filepath.Join(dir, "client.yaml")
		os.WriteFile(filepath.Join(dir, "client.json"), srv.bundle(), 0o600)
		// No bundle named: one beside the configuration is used anyway.
		os.WriteFile(path, []byte("# kept\nproxy: {enabled: true}\nauth:\n  username: bob\n  password: first\n"), 0o600)
		s := NewSession(path, nil, slog.New(slog.DiscardHandler))
		t.Cleanup(func() { s.Close() })
		realGateway(s)

		if g := s.Status().Gateway; !g.Configured || !g.SignedIn || g.Username != "bob" {
			t.Fatalf("before connecting: %+v", g)
		}
		if err := s.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitPhase(t, s, PhaseConnected, time.Second)
		text := onDisk(t, path)
		if gone := !strings.Contains(text, "first"); gone == old {
			t.Errorf("old server %t: password gone from the file = %t:\n%s", old, gone, text)
		}
		if !strings.Contains(text, "# kept") {
			t.Error("the comments went with it")
		}

		// A server that restarts and forgets is signed in to again, with what
		// was kept for exactly that.
		if old {
			srv.forgetSessions()
			awaitPhase(t, s, PhaseConnecting, 8*time.Second)
			awaitPhase(t, s, PhaseConnected, 8*time.Second)
		}
	}
}

func TestARevokedSessionIsSignedOutAndNotRetried(t *testing.T) {
	srv := newSignInServer(t, false)
	s, path := newSession(t)
	realGateway(s)
	t.Cleanup(func() { s.Close() })
	if err := s.SignIn(t.Context(), srv.URL, "bob", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitPhase(t, s, PhaseConnected, time.Second)
	srv.forgetSessions()
	awaitPhase(t, s, PhaseFailed, 8*time.Second)
	if st := s.Status(); st.Gateway.SignedIn || st.LastError == "" || s.Client() != nil {
		t.Errorf("status = %+v", st)
	}
	if got := onDisk(t, filepath.Join(filepath.Dir(path), tokenFileName)); got != "" {
		t.Error("a dead token was kept")
	}
	srv.mu.Lock()
	before := len(srv.seen)
	srv.mu.Unlock()
	time.Sleep(3 * time.Second)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.seen) != before {
		t.Error("the dead token went on being sent")
	}
	// Signing in again is what the connection was waiting for.
	srv.mu.Unlock()
	err := s.SignIn(t.Context(), "", "bob", "first")
	if err == nil {
		awaitPhase(t, s, PhaseConnected, 5*time.Second)
	}
	srv.mu.Lock()
	if err != nil {
		t.Error(err)
	}
}

// A token, or a password not yet traded for one, belongs to the server it was
// for. A bundle for another one must not have either sent there.
func TestAnotherServersBundleGetsNoCredentials(t *testing.T) {
	first, second := newSignInServer(t, false), newSignInServer(t, false)
	s, path := newSession(t)
	realGateway(s)
	t.Cleanup(func() { s.Close() })
	if err := s.SignIn(t.Context(), first.URL, "bob", "first"); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportBundle(second.bundle()); err != nil {
		t.Fatal(err)
	}
	if g := s.Status().Gateway; g.SignedIn || g.APIURL != second.URL {
		t.Errorf("gateway = %+v", g)
	}
	if err := s.Connect(t.Context()); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("connecting with nobody signed in: %v", err)
	}
	eventually(t, "the session left behind is ended", func() bool { return first.live() == 0 })
	if second.loginCount() != 0 || len(second.seen) != 0 {
		t.Errorf("the second server was sent credentials: %v", second.seen)
	}
	if got := onDisk(t, filepath.Join(filepath.Dir(path), tokenFileName)); got != "" {
		t.Error("the first server's token was kept")
	}
}

func TestAnOldServerNeedsItsBundleFirst(t *testing.T) {
	srv := newSignInServer(t, true)
	s, _ := newSession(t)
	t.Cleanup(func() { s.Close() })
	err := s.SignIn(t.Context(), srv.URL, "bob", "first")
	if err == nil || !strings.Contains(err.Error(), "client.json") {
		t.Fatalf("err = %v, want one that says what to do", err)
	}
	if srv.live() != 0 {
		t.Error("the session it could not use was left open")
	}
	if err := s.ImportBundle(srv.bundle()); err != nil {
		t.Fatal(err)
	}
	if err := s.SignIn(t.Context(), srv.URL, "bob", "first"); err != nil {
		t.Fatal(err)
	}
}

func TestGatewayAddresses(t *testing.T) {
	cur := &clientcfg.Bundle{Server: clientcfg.ServerRef{Address: "10.0.0.1:8443", APIURL: "http://10.0.0.1:9000"}}
	for _, c := range []struct {
		in   string
		cur  *clientcfg.Bundle
		want string
	}{
		{"10.0.0.2", nil, "http://10.0.0.2:8642"},
		{" gw.example:80/ ", nil, "http://gw.example:80"},
		{"https://gw.example/vpn/", nil, "https://gw.example/vpn"},
		{"http://gw.example", nil, "http://gw.example"},
		{"[::1]", nil, "http://[::1]:8642"},
		{"", cur, "http://10.0.0.1:9000"},
		{"10.0.0.1:8443", cur, "http://10.0.0.1:9000"},
		{"10.0.0.2", cur, "http://10.0.0.2:9000"},
		{"", nil, ""},
		{"ftp://gw.example", nil, ""},
		{"http://", nil, ""},
		{"not a host", nil, ""},
	} {
		got, err := gatewayURL(c.in, c.cur)
		if got != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%q: %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

// Signing in while an attempt with nobody signed in is still under way must
// not be lost to that attempt failing.
func TestSigningInWhileConnecting(t *testing.T) {
	srv := newSignInServer(t, false)
	s, _ := newSession(t)
	t.Cleanup(func() { s.Close() })
	if err := s.ImportBundle(srv.bundle()); err != nil {
		t.Fatal(err)
	}
	building, signedIn := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.newEngine = func(ctx context.Context, cfg *Config, b *clientcfg.Bundle, token string, log *slog.Logger) (*Client, error) {
		once.Do(func() { close(building); <-signedIn })
		return New(ctx, cfg, b, token, nil, log)
	}
	done := make(chan error, 1)
	go func() { done <- s.Connect(context.Background()) }()
	<-building
	if err := s.SignIn(t.Context(), "", "bob", "first"); err != nil {
		t.Fatal(err)
	}
	close(signedIn)
	if err := <-done; !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("the first attempt: %v", err)
	}
	awaitPhase(t, s, PhaseConnected, 5*time.Second)
}
