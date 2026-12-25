package client

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
)

// connectFor stands in for building and starting the routing engine, which
// needs a server to log in to and an interface to bring up. What these tests
// are about is when the attempt is made, not what it produces.
func (s *Session) connectFor(t *testing.T, attempt func(context.Context) error) {
	t.Helper()
	s.newEngine = func(ctx context.Context, _ *Config, _ *clientcfg.Bundle, _ string, _ *slog.Logger) (*Client, error) {
		return nil, attempt(ctx)
	}
}

// anEngine is a client that carries nothing, for tests about whether and when
// there is one.
func anEngine(ctx context.Context) (*Client, error) {
	return &Client{log: slog.New(slog.DiscardHandler), selected: map[string]string{}}, nil
}

// readySession is one with a gateway set up, whose attempts to connect go to
// attempt.
func readySession(t *testing.T, attempt func(context.Context) error) *Session {
	t.Helper()
	s, _ := newSession(t)
	if err := s.ImportBundle([]byte(bundleJSON)); err != nil {
		t.Fatal(err)
	}
	s.newEngine = func(ctx context.Context, _ *Config, _ *clientcfg.Bundle, _ string, _ *slog.Logger) (*Client, error) {
		if err := attempt(ctx); err != nil {
			return nil, err
		}
		return anEngine(ctx)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func awaitPhase(t *testing.T, s *Session, want Phase, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) && s.Status().Phase != want {
		time.Sleep(20 * time.Millisecond)
	}
	if st := s.Status(); st.Phase != want {
		t.Fatalf("phase = %q (%s), want %q", st.Phase, st.LastError, want)
	}
}

var errDown = errors.New("dial tcp: connection refused")

// Pressing connect with the server down says so, and leaves it at that: the
// person is there to press it again.
func TestAServerThatIsDownFailsTheConnection(t *testing.T) {
	s := readySession(t, func(context.Context) error { return errDown })
	if err := s.Connect(t.Context()); !errors.Is(err, errDown) {
		t.Fatalf("err = %v", err)
	}
	st := s.Status()
	if st.Phase != PhaseFailed || st.LastError != errDown.Error() || s.Client() != nil {
		t.Errorf("status = %+v, client = %v", st, s.Client())
	}
}

// A connection lost to a server that forgot its sessions comes back by
// itself, however many attempts that takes.
func TestALostConnectionIsBroughtBack(t *testing.T) {
	var attempts atomic.Int32
	s := readySession(t, func(context.Context) error {
		if n := attempts.Add(1); n == 2 {
			return errDown
		}
		return nil
	})
	s.mu.Lock()                                             // whoami may still be reading them
	s.cfg.Auth = AuthConfig{Username: "bob", Password: "p"} // something to sign in with
	s.login = savedLogin{APIURL: "http://vpn.example:8642", Token: "t"}
	s.usedAuth = s.cfg.Auth
	s.mu.Unlock()
	if err := s.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	first := s.Client()
	// The saved session stays good here; only the connection is dropped.
	s.drop(first, PhaseConnecting, errDown)
	s.retry(errDown, 0)
	if st := s.Status(); st.Phase != PhaseConnecting || st.LastError != errDown.Error() {
		t.Errorf("while reconnecting: %+v", st)
	}
	awaitPhase(t, s, PhaseConnected, 8*time.Second)
	if got := attempts.Load(); got != 3 || s.Client() == first {
		t.Errorf("%d attempts, same client = %t", got, s.Client() == first)
	}
}

// A client nobody is sitting at, started before the network was, goes on
// trying; one that was refused, or has nothing to sign in with, does not.
func TestKeepTrying(t *testing.T) {
	var attempts atomic.Int32
	s := readySession(t, func(context.Context) error {
		if attempts.Add(1) == 1 {
			return errDown
		}
		return nil
	})
	err := s.Connect(t.Context())
	if !s.KeepTrying(err) {
		t.Fatal("gave up on a server that was only down")
	}
	awaitPhase(t, s, PhaseConnected, 5*time.Second)

	for _, hopeless := range []error{ErrBadCredentials, ErrNoCredentials, ErrUnauthorized} {
		var attempts atomic.Int32
		s := readySession(t, func(context.Context) error { attempts.Add(1); return hopeless })
		if err := s.Connect(t.Context()); s.KeepTrying(err) {
			t.Errorf("went on trying after %v", err)
		}
		if st := s.Status(); st.Phase != PhaseFailed || attempts.Load() != 1 {
			t.Errorf("%v: %+v after %d attempts", hopeless, st, attempts.Load())
		}
	}
	if empty, _ := newSession(t); empty.KeepTrying(errDown) {
		t.Error("goes on trying with no gateway set up")
	}
}

// Pressing disconnect ends the argument.
func TestDisconnectingStopsTheRetrying(t *testing.T) {
	var attempts atomic.Int32
	s := readySession(t, func(context.Context) error { attempts.Add(1); return errDown })
	s.KeepTrying(s.Connect(t.Context()))
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	settled := attempts.Load()
	time.Sleep(3 * time.Second)
	if got := attempts.Load(); got != settled {
		t.Errorf("kept trying after disconnect: %d then %d", settled, got)
	}
	if st := s.Status(); st.Phase != PhaseIdle || st.LastError != "" {
		t.Errorf("status = %+v after disconnect, want idle", st)
	}
}

// Disconnecting while the engine is still being built has to win over the
// attempt, and connecting again must not trip over it.
func TestDisconnectingWhileConnecting(t *testing.T) {
	building := make(chan struct{}, 1)
	var hold atomic.Bool
	hold.Store(true)
	s := readySession(t, func(ctx context.Context) error {
		if !hold.Load() {
			return nil
		}
		building <- struct{}{}
		<-ctx.Done() // the attempt is given up, not waited out
		time.Sleep(200 * time.Millisecond)
		return nil // and an engine that came up anyway
	})
	done := make(chan error, 1)
	go func() { done <- s.Connect(context.Background()) }()
	<-building
	if err := s.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if st := s.Status(); st.Phase != PhaseIdle {
		t.Errorf("phase = %q, want idle at once", st.Phase)
	}
	hold.Store(false)
	if err := s.Connect(t.Context()); err != nil {
		t.Errorf("connecting again: %v", err)
	}
	if err := <-done; !errors.Is(err, errStopped) {
		t.Errorf("the overtaken attempt returned %v", err)
	}
	if st := s.Status(); st.Phase != PhaseConnected {
		t.Errorf("phase = %q, want connected", st.Phase)
	}
}

// Two callers can want a connection at the same time -- a person pressing
// connect, and the loop bringing a lost connection back. Only one engine may be built: two of them
// fight over the same interface and routing table.
func TestOnlyOneEngineIsEverBuilt(t *testing.T) {
	s, _ := newSession(t)
	if err := s.ImportBundle([]byte(bundleJSON)); err != nil {
		t.Fatal(err)
	}

	var inFlight, peak atomic.Int32
	s.connectFor(t, func(ctx context.Context) error {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(300 * time.Millisecond)
		inFlight.Add(-1)
		return errors.New("dial tcp: connection refused")
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Connect(context.Background())
		}()
	}
	wg.Wait()

	if got := peak.Load(); got > 1 {
		t.Errorf("%d engines were being built at once, want at most 1", got)
	}
}
