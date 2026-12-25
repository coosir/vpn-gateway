//go:build desktop

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// fakeService stands in for the client running as a background service.
type fakeService struct {
	mu       sync.Mutex
	state    ui.State
	token    string
	requests []string
	bodies   map[string]string
	unauthed int
	// refuse makes every write answer this error, as the service does when
	// it will not take a change.
	refuse string
}

func (f *fakeService) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+f.token {
			f.mu.Lock()
			f.unauthed++
			f.mu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		key := r.Method + " " + r.URL.Path
		f.requests = append(f.requests, key)
		if f.bodies == nil {
			f.bodies = map[string]string{}
		}
		f.bodies[key] = string(body)

		switch {
		case key == "GET /api/state":
			json.NewEncoder(w).Encode(f.state)
		case key == "GET /api/events":
			w.Header().Set("Content-Type", "text/event-stream")
			raw, _ := json.Marshal(f.state)
			fmt.Fprintf(w, ": ping\n\ndata: %s\n\n", raw)
			f.state.Session.Phase = client.PhaseConnected
			raw, _ = json.Marshal(f.state)
			fmt.Fprintf(w, "data: %s\n\n", raw)
		case key == "POST /api/nodes/ping":
			json.NewEncoder(w).Encode(map[string]any{"latencies": map[string]int{"node-a": 42}})
		case f.refuse != "" && r.Method != http.MethodGet:
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"error": f.refuse})
		default:
			json.NewEncoder(w).Encode(f.state)
		}
	})
}

func testAPI(t *testing.T, state ui.State) (*fakeService, *api) {
	t.Helper()
	f := &fakeService{state: state, token: "tok123"}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)

	a, err := newAPI(srv.URL + "/?token=" + f.token)
	if err != nil {
		t.Fatal(err)
	}
	return f, a
}

func TestEveryRequestCarriesTheToken(t *testing.T) {
	f, a := testAPI(t, ui.State{})
	ctx := context.Background()
	for _, call := range []func() error{
		func() error { _, err := a.State(ctx); return err },
		func() error { return a.Connect(ctx) },
		func() error { return a.SetMode(ctx, client.ModeGlobal) },
		func() error { return a.SelectNode(ctx, client.TargetAuto) },
		func() error { return a.ImportBundle(ctx, []byte(`{}`)) },
		func() error { return a.Answer(ctx, "p1", "123456") },
	} {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unauthed != 0 {
		t.Errorf("%d requests reached the service without the token", f.unauthed)
	}
}

func TestTheServiceSaysWhyItRefused(t *testing.T) {
	// The service writes its refusals for people to read, and that sentence
	// is what the window shows -- not a status code.
	f, a := testAPI(t, ui.State{})
	f.refuse = "mode must be rule, global or direct"
	err := a.SetMode(context.Background(), "sideways")
	if err == nil || err.Error() != "mode must be rule, global or direct" {
		t.Errorf("err = %v", err)
	}
}

func TestRequestsSayWhatTheyMean(t *testing.T) {
	f, a := testAPI(t, ui.State{})
	ctx := context.Background()
	on := true
	stack := "gvisor"
	calls := []struct {
		do   func() error
		key  string
		body string
	}{
		{func() error { return a.SelectNode(ctx, "node-a") }, "POST /api/nodes/select", `{"id":"node-a"}`},
		{func() error { return a.SetGateway(ctx, false) }, "POST /api/gateway", `{"enabled":false}`},
		{func() error { return a.SignIn(ctx, "gw", "bob", "pw") }, "POST /api/gateway/login", `{"address":"gw","password":"pw","username":"bob"}`},
		{func() error { return a.SignOut(ctx) }, "POST /api/gateway/logout", ""},
		{func() error { return a.ChangePassword(ctx, "a", "b") }, "PUT /api/gateway/password", `{"current_password":"a","new_password":"b"}`},
		{func() error { return a.AddNode(ctx, "ss://x") }, "POST /api/nodes", `{"url":"ss://x"}`},
		{func() error { return a.DeleteNode(ctx, "a/b") }, "DELETE /api/nodes/a/b", ""},
		{func() error { return a.Defer(ctx, "p1") }, "DELETE /api/prompts/p1", ""},
		{func() error { return a.SetProxyRules(ctx, nil) }, "PUT /api/proxy-rules", `[]`},
		{func() error {
			return a.SetSettings(ctx, settingsPatch{TUN: &tunPatch{Enabled: &on, Stack: &stack}})
		}, "PUT /api/settings", `{"tun":{"enabled":true,"stack":"gvisor"}}`},
	}
	for _, c := range calls {
		if err := c.do(); err != nil {
			t.Fatalf("%s: %v", c.key, err)
		}
		f.mu.Lock()
		got, ok := f.bodies[c.key]
		f.mu.Unlock()
		if !ok {
			t.Errorf("%s was never sent; sent %v", c.key, f.requests)
			continue
		}
		if c.body != "" && strings.TrimSpace(got) != c.body {
			t.Errorf("%s sent %s, want %s", c.key, got, c.body)
		}
	}
}

func TestLatencyComesBackByNode(t *testing.T) {
	_, a := testAPI(t, ui.State{})
	got, err := a.Ping(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if got["node-a"] != 42 {
		t.Errorf("latencies = %v", got)
	}
}

func TestWatchingDeliversEachStateAndSaysWhenItEnds(t *testing.T) {
	_, a := testAPI(t, ui.State{Session: client.SessionStatus{Phase: client.PhaseIdle}})
	var phases []client.Phase
	err := a.Watch(context.Background(), func(st ui.State) { phases = append(phases, st.Session.Phase) })
	if len(phases) != 2 || phases[0] != client.PhaseIdle || phases[1] != client.PhaseConnected {
		t.Errorf("phases = %v", phases)
	}
	// A stream that ends is a service that went away, never a clean finish.
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("err = %v", err)
	}
}

func TestALinkWithoutATokenIsRefused(t *testing.T) {
	// Attaching without one would mean every request coming back 401 and a
	// window that says the service is unreachable while it is running fine.
	if _, err := newAPI("http://127.0.0.1:8645/"); err == nil {
		t.Error("a link carrying no token was accepted")
	}
	if _, err := newAPI("://nonsense"); err == nil {
		t.Error("an unparseable link was accepted")
	}
}
