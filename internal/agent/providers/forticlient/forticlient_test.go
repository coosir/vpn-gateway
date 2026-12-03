package forticlient

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/agent"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

func TestTheStartScriptsLinesAreRecognised(t *testing.T) {
	for _, tc := range []struct {
		line string
		ev   event
		name string
	}{
		{"vg-forticlient: desktop ready", eventDesktop, ""},
		{"vg-forticlient: vpn connected Corp IPsec", eventConnected, "Corp IPsec"},
		{"vg-forticlient: vpn connected", eventConnected, ""},
		{"  vg-forticlient: vpn disconnected\r", eventDisconnected, ""},
		// FortiClient's own log goes through the same pipe and must not be
		// mistaken for a report, whatever it says.
		{"2026-12-03 ipsec: vpn connected to 203.0.113.9", eventOther, ""},
		{"vg-forticlient: vpn connectedness", eventOther, ""},
		{"registering with EMS", eventOther, ""},
	} {
		ev, name := parseLine(tc.line)
		if ev != tc.ev || name != tc.name {
			t.Errorf("parseLine(%q) = %v, %q; want %v, %q", tc.line, ev, name, tc.ev, tc.name)
		}
	}
}

func TestTheScriptIsToldWhatToRegisterWith(t *testing.T) {
	env := startEnv(agent.Config{
		Server: " ABCD-1234 ",
		Extra:  map[string]string{"vpn_name": "Corp IPsec", "ems_port": "8443"},
	}, 5901)
	for _, want := range []string{
		"VG_FCT_REGISTER=ABCD-1234",
		"VG_FCT_EMS_PORT=8443",
		"VG_FCT_VPN=Corp IPsec",
		"VG_VNC_PORT=5901",
	} {
		if !slices.Contains(env, want) {
			t.Errorf("env is missing %q: %v", want, env)
		}
	}
}

// reporter records what the provider tells the agent.
type reporter struct {
	mu        sync.Mutex
	states    []contract.State
	challenge *contract.Challenge
	asked     int
}

func (r *reporter) SetState(s contract.State, _ error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.states = append(r.states, s)
}
func (r *reporter) SetNetwork(contract.Network) {}
func (r *reporter) SetChallenge(ch *contract.Challenge) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ch != nil {
		r.asked++
	}
	r.challenge = ch
}
func (r *reporter) Log(string, ...any) {}

func (r *reporter) snapshot() ([]contract.State, *contract.Challenge, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.states), r.challenge, r.asked
}

func (r *reporter) waitFor(t *testing.T, what string, ok func([]contract.State, *contract.Challenge, int) bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if ok(r.snapshot()) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	states, ch, asked := r.snapshot()
	t.Fatalf("never saw %s: states %v, challenge %v, asked %d", what, states, ch, asked)
}

// script writes a stand-in for the image's start script.
func script(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "start.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func shorten(t *testing.T, grace, lost time.Duration) {
	t.Helper()
	g, l, w := signInGrace, lostGrace, watchEvery
	signInGrace, lostGrace, watchEvery = grace, lost, 10*time.Millisecond
	t.Cleanup(func() { signInGrace, lostGrace, watchEvery = g, l, w })
}

func TestAPersonIsAskedOnlyWhenFortiClientDoesNotConnectByItself(t *testing.T) {
	shorten(t, 300*time.Millisecond, time.Hour)
	// Connects on its own, as a VPN EMS marks for auto-connect would.
	path := script(t, `
echo "vg-forticlient: desktop ready"
echo "vg-forticlient: vpn connected Corp"
exec sleep 30
`)
	p := &Provider{}
	rep := &reporter{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, agent.Config{Extra: map[string]string{"entrypoint": path}}, rep)
	}()
	rep.waitFor(t, "the tunnel up", func(s []contract.State, _ *contract.Challenge, _ int) bool {
		return slices.Contains(s, contract.StateUp)
	})
	time.Sleep(500 * time.Millisecond)
	if _, _, asked := rep.snapshot(); asked != 0 {
		t.Errorf("asked for a sign-in %d times on a tunnel that connected by itself", asked)
	}
	cancel()
	<-done
}

func TestTheSignInIsAskedForAndClearedOnceConnected(t *testing.T) {
	shorten(t, 100*time.Millisecond, time.Hour)
	// Waits for the person, then connects.
	path := script(t, `
echo "vg-forticlient: desktop ready"
echo "vg-forticlient: vpn disconnected"
sleep 1
echo "vg-forticlient: vpn connected"
exec sleep 30
`)
	p := &Provider{}
	rep := &reporter{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, agent.Config{Extra: map[string]string{"entrypoint": path, "vnc_port": "5999"}}, rep)
	}()
	rep.waitFor(t, "a VNC challenge", func(_ []contract.State, ch *contract.Challenge, _ int) bool {
		return ch != nil && ch.Type == contract.ChallengeVNC && ch.VNCPort == 5999
	})
	rep.waitFor(t, "the challenge cleared and the tunnel up", func(s []contract.State, ch *contract.Challenge, _ int) bool {
		return ch == nil && slices.Contains(s, contract.StateUp)
	})
	cancel()
	<-done
}

func TestATunnelThatStaysDownEndsTheRun(t *testing.T) {
	shorten(t, time.Hour, 200*time.Millisecond)
	path := script(t, `
echo "vg-forticlient: vpn connected Corp"
sleep 0.3
echo "vg-forticlient: vpn disconnected"
exec sleep 30
`)
	p := &Provider{}
	rep := &reporter{}
	done := make(chan error, 1)
	go func() {
		done <- p.Run(context.Background(), agent.Config{Extra: map[string]string{"entrypoint": path}}, rep)
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "down") {
			t.Fatalf("run ended with %v, want the tunnel reported down", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a tunnel that stayed down did not end the run")
	}
}

func TestAnImageWithoutTheScriptIsNotRetried(t *testing.T) {
	err := (&Provider{}).Run(context.Background(),
		agent.Config{Extra: map[string]string{"entrypoint": "/nonexistent/start.sh"}}, &reporter{})
	if err == nil || !strings.Contains(err.Error(), agent.ErrPermanent.Error()) {
		t.Fatalf("err = %v, want permanent", err)
	}
}
