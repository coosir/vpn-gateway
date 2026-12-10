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
		func() error { return a.Connect(ctx) },
		func() error { return a.Disconnect(ctx) },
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
	f.refuse = "the gateway refused the code"
	err := a.Answer(context.Background(), "p1", "000000")
	if err == nil || err.Error() != "the gateway refused the code" {
		t.Errorf("err = %v", err)
	}
}

func TestAnAnswerGoesToItsQuestion(t *testing.T) {
	f, a := testAPI(t, ui.State{})
	if err := a.Answer(context.Background(), "a/b", "123456"); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	got, ok := f.bodies["POST /api/prompts/a/b"]
	if !ok {
		t.Fatalf("the answer was never sent; sent %v", f.requests)
	}
	if strings.TrimSpace(got) != `{"value":"123456"}` {
		t.Errorf("sent %s", got)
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
