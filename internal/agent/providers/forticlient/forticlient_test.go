package forticlient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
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
		{"vg-forticlient: session bus unix:abstract=/tmp/dbus-x,guid=1", eventSessionBus, "unix:abstract=/tmp/dbus-x,guid=1"},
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
	g, l, w, f := signInGrace, lostGrace, watchEvery, servicePortFile
	signInGrace, lostGrace, watchEvery = grace, lost, 10*time.Millisecond
	// No FortiClient service unless a test brings its own.
	servicePortFile = filepath.Join(t.TempDir(), "no-service")
	t.Cleanup(func() { signInGrace, lostGrace, watchEvery, servicePortFile = g, l, w, f })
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

// fakeService stands in for FortiClient's loopback service: it lists vpns and
// records every connect request sent over its websocket.
type fakeService struct {
	mu       sync.Mutex
	connects []map[string]any
}

func (f *fakeService) start(t *testing.T, vpns string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /vpn", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, vpns)
	})
	mux.HandleFunc("/websocket", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			_, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				f.mu.Lock()
				f.connects = append(f.connects, m)
				f.mu.Unlock()
			}
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	portFile := filepath.Join(t.TempDir(), "service_port")
	if err := os.WriteFile(portFile, []byte(u.Port()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	servicePortFile = portFile
}

func (f *fakeService) sent() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.connects)
}

func (f *fakeService) waitForConnect(t *testing.T) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s := f.sent(); len(s) > 0 {
			return s[0]
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("FortiClient was never asked to connect")
	return nil
}

func connectedName(m map[string]any) (typ, name, bus string) {
	typ, _ = m["type"].(string)
	msg, _ := m["msg"].(map[string]any)
	name, _ = msg["connection_name"].(string)
	bus, _ = msg["dbus_session_bus_address"].(string)
	return typ, name, bus
}

func shortenReconnect(t *testing.T, delay, wait time.Duration) {
	t.Helper()
	d, w := reconnectDelay, autoConnectWait
	reconnectDelay, autoConnectWait = delay, wait
	t.Cleanup(func() { reconnectDelay, autoConnectWait = d, w })
}

// TestADroppedTunnelIsReportedAndConnectedAgain is what a FortiGate ending a
// SAML VPN's session after a day looks like: FortiClient reports the VPN
// down and does nothing more. The tunnel must stop being reported up at once,
// and FortiClient be asked to connect the same VPN again.
func TestADroppedTunnelIsReportedAndConnectedAgain(t *testing.T) {
	shorten(t, time.Hour, time.Hour)
	shortenReconnect(t, 100*time.Millisecond, time.Hour)
	svc := &fakeService{}
	svc.start(t, `[{"connection_name":"Other","corporate":true},{"connection_name":"Corp","corporate":true}]`)
	path := script(t, `
echo "vg-forticlient: session bus unix:path=/run/bus"
echo "vg-forticlient: vpn connected Corp"
sleep 0.5
echo "vg-forticlient: vpn disconnected"
sleep 1.5
echo "vg-forticlient: vpn connected Corp"
exec sleep 30
`)
	p := &Provider{}
	rep := &reporter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, agent.Config{Extra: map[string]string{"entrypoint": path}}, rep)
	}()

	rep.waitFor(t, "the drop reported", func(s []contract.State, _ *contract.Challenge, _ int) bool {
		i := slices.Index(s, contract.StateUp)
		return i >= 0 && slices.Contains(s[i:], contract.StateConnecting)
	})
	typ, name, bus := connectedName(svc.waitForConnect(t))
	if typ != "FCT_VPN_CONNECT" || name != "Corp" || bus != "unix:path=/run/bus" {
		t.Errorf("connect request = %q %q %q, want FCT_VPN_CONNECT for Corp on the session bus", typ, name, bus)
	}
	rep.waitFor(t, "the tunnel up again", func(s []contract.State, _ *contract.Challenge, _ int) bool {
		return len(s) > 0 && s[len(s)-1] == contract.StateUp && slices.Contains(s, contract.StateConnecting)
	})
	if _, _, asked := rep.snapshot(); asked != 0 {
		t.Errorf("a person was asked %d times for a tunnel that came back by itself", asked)
	}
	if n := len(svc.sent()); n != 1 {
		t.Errorf("FortiClient was asked to connect %d times, want once", n)
	}
	cancel()
	<-done
}

// TestAFreshStartConnectsBeforeAskingAPerson: a restarted FortiClient does
// not connect by itself, but a browser that still holds the sign-in can, so
// Connect is pressed first and a person asked only if that goes nowhere.
func TestAFreshStartConnectsBeforeAskingAPerson(t *testing.T) {
	shorten(t, 50*time.Millisecond, time.Hour)
	shortenReconnect(t, time.Hour, 500*time.Millisecond)
	svc := &fakeService{}
	svc.start(t, `[{"connection_name":"Personal","corporate":false},{"connection_name":"Corp IPsec","corporate":true,"type":"ipsec"}]`)
	path := script(t, `
echo "vg-forticlient: desktop ready"
echo "vg-forticlient: vpn disconnected"
exec sleep 30
`)
	p := &Provider{}
	rep := &reporter{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- p.Run(ctx, agent.Config{Extra: map[string]string{"entrypoint": path}}, rep)
	}()

	_, name, _ := connectedName(svc.waitForConnect(t))
	if name != "Corp IPsec" {
		t.Errorf("connected %q, want the VPN EMS pushed", name)
	}
	if _, ch, _ := rep.snapshot(); ch != nil {
		t.Error("a person was asked before the connect had a chance")
	}
	rep.waitFor(t, "a person asked once the connect went nowhere", func(_ []contract.State, ch *contract.Challenge, _ int) bool {
		return ch != nil && ch.Type == contract.ChallengeVNC
	})
	cancel()
	<-done
}

func TestTheVPNToConnectIsPicked(t *testing.T) {
	for _, tc := range []struct {
		list []vpnProfile
		want string
	}{
		{[]vpnProfile{{Name: "A"}, {Name: "B", Default: true}}, "B"},
		{[]vpnProfile{{Name: "Mine"}, {Name: "EMS", Corporate: true}}, "EMS"},
		{[]vpnProfile{{Name: "Only"}}, "Only"},
		{nil, ""},
		{[]vpnProfile{{Name: "A", Corporate: true}, {Name: "B", Corporate: true}}, ""},
	} {
		got, err := pickVPN(tc.list)
		if got != tc.want || (tc.want == "") != (err != nil) {
			t.Errorf("pickVPN(%v) = %q, %v; want %q", tc.list, got, err, tc.want)
		}
	}
}
