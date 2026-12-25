package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/certs"
	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
	"github.com/vpn-gateway/vpn-gateway/internal/server/store"
	"github.com/vpn-gateway/vpn-gateway/internal/server/users"
)

// sessionBed is a server over a real database that can be restarted.
type sessionBed struct {
	t   *testing.T
	dir string
	st  *store.Store
	api *Server
}

func newSessionBed(t *testing.T) *sessionBed {
	b := &sessionBed{t: t, dir: t.TempDir()}
	b.start()
	t.Cleanup(func() { b.st.Close() })
	return b
}

func (b *sessionBed) start() {
	b.t.Helper()
	log := slog.New(slog.DiscardHandler)
	st, err := store.Open(b.dir)
	if err != nil {
		b.t.Fatal(err)
	}
	um, err := users.NewManagerWith(st, log)
	if err != nil {
		b.t.Fatal(err)
	}
	b.st, b.api = st, New(nil, "master", um, log)
}

func (b *sessionBed) restart() { b.st.Close(); b.start() }

func (b *sessionBed) call(tok, method, path, body string, want int) map[string]any {
	b.t.Helper()
	req := httptest.NewRequest(method, "http://vpn.example:8642/api/v1/"+path, bytes.NewBufferString(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	w := httptest.NewRecorder()
	b.api.Handler().ServeHTTP(w, req)
	if w.Code != want {
		b.t.Fatalf("%s %s: got %d, want %d: %s", method, path, w.Code, want, w.Body)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return out
}

func (b *sessionBed) login(body string) string {
	b.t.Helper()
	tok, _ := b.call("", "POST", "auth/login", body, 200)["token"].(string)
	if tok == "" {
		b.t.Fatal("the login issued no token")
	}
	return tok
}

func TestOnlyARememberedSessionOutlivesARestart(t *testing.T) {
	b := newSessionBed(t)
	if err := b.api.usersMgr.Add("bob", "bobspass", false); err != nil {
		t.Fatal(err)
	}
	// What a client from before this sends, and what it always got.
	old := b.login(`{"username":"bob","password":"bobspass"}`)
	kept := b.login(`{"username":"bob","password":"bobspass","remember":true}`)
	b.call(old, "GET", "auth/me", "", 200)

	b.restart()
	b.call(old, "GET", "auth/me", "", 401)
	if me := b.call(kept, "GET", "auth/me", "", 200); me["username"] != "bob" || me["is_admin"] != false {
		t.Errorf("the token belongs to %v", me)
	}

	// Signing out is for good, on disk as well.
	b.call(kept, "POST", "auth/logout", "", 200)
	b.restart()
	b.call(kept, "GET", "auth/me", "", 401)
}

func TestTheDatabaseHoldsNoToken(t *testing.T) {
	b := newSessionBed(t)
	b.api.usersMgr.Add("bob", "bobspass", false)
	tok := b.login(`{"username":"bob","password":"bobspass","remember":true}`)
	b.st.Close()
	defer b.start()
	files, _ := filepath.Glob(filepath.Join(b.dir, "*"))
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(tok)) || bytes.Contains(raw, []byte(strings.TrimPrefix(tok, "sess_"))) {
			t.Errorf("%s holds the session token itself", filepath.Base(f))
		}
	}
}

// Whatever became of the account while the server was down, a session opened
// under the old password must not come back with it.
func TestARememberedSessionEndsWithThePassword(t *testing.T) {
	b := newSessionBed(t)
	b.api.usersMgr.Add("bob", "bobspass", false)
	tok := b.login(`{"username":"bob","password":"bobspass","remember":true}`)

	list, err := b.st.LoadUsers()
	if err != nil {
		t.Fatal(err)
	}
	list[0].PasswordHash = "changed elsewhere"
	if err := b.st.SaveUsers(list); err != nil {
		t.Fatal(err)
	}
	b.restart()
	b.call(tok, "GET", "auth/me", "", 401)
	if left, _ := b.st.LoadSessions(); len(left) != 0 {
		t.Errorf("%d sessions of the old password are still kept", len(left))
	}
}

func TestAnyUserChangesTheirOwnPassword(t *testing.T) {
	b := newSessionBed(t)
	b.api.usersMgr.Add("bob", "bobspass", false)
	tok := b.login(`{"username":"bob","password":"bobspass","remember":true}`)
	other := b.login(`{"username":"bob","password":"bobspass","remember":true}`)

	b.call(tok, "PUT", "auth/password", `{"current_password":"wrong","new_password":"newpass"}`, 400)
	b.call(tok, "GET", "auth/me", "", 200)

	reply := b.call(tok, "PUT", "auth/password", `{"current_password":"bobspass","new_password":"newpass","renew":true}`, 200)
	next, _ := reply["token"].(string)
	b.call(tok, "GET", "auth/me", "", 401)
	b.call(other, "GET", "auth/me", "", 401)
	b.call(next, "GET", "auth/me", "", 200)

	b.restart()
	b.call(next, "GET", "auth/me", "", 200)
	b.call(other, "GET", "auth/me", "", 401)

	// Without being asked for one, the reply carries no token, as before.
	if reply := b.call(next, "PUT", "auth/password", `{"current_password":"newpass","new_password":"again"}`, 200); reply["token"] != nil {
		t.Errorf("an unasked for token came back: %v", reply)
	}
}

func TestASignedInClientLearnsHowToReachTheListener(t *testing.T) {
	b := newSessionBed(t)
	b.api.usersMgr.Add("bob", "bobspass", false)
	tok := b.login(`{"username":"bob","password":"bobspass"}`)
	b.call("", "GET", "client-config", "", 401)
	b.call(tok, "GET", "client-config", "", 503)

	mat := &certs.Material{ServerName: "gw", SelfSigned: true, Fingerprint: "AA:BB", CertPEM: "PEM"}
	get := func() clientcfg.ServerRef {
		raw, _ := json.Marshal(b.call(tok, "GET", "client-config", "", 200))
		var c clientcfg.Bundle
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		return c.Server
	}
	b.api.SetClientConfig("0.0.0.0:8443", "", mat)
	if got := get(); got.Address != ":8443" || got.ServerName != "gw" || got.CertificatePEM != "PEM" || got.APIURL != "" {
		t.Errorf("got %+v", got)
	}
	// The port the listener has from outside is only known for the host it
	// was configured with.
	b.api.SetClientConfig("0.0.0.0:8443", "vpn.example:443", mat)
	if got := get(); got.Address != "vpn.example:443" {
		t.Errorf("address %q", got.Address)
	}
	b.api.SetClientConfig("0.0.0.0:8443", "elsewhere.example:443", mat)
	if got := get(); got.Address != ":8443" {
		t.Errorf("address %q", got.Address)
	}
}

// A session in use lasts; one nobody has used for months is not a credential
// left lying around.
func TestARememberedSessionLastsWhileItIsUsed(t *testing.T) {
	b := newSessionBed(t)
	b.api.usersMgr.Add("bob", "pw-one-long", false)
	tok := b.login(`{"username":"bob","password":"pw-one-long","remember":true}`)

	// age rewrites when the session was last used, as the server that comes
	// back finds it.
	age := func(d time.Duration) {
		t.Helper()
		list, err := b.st.LoadSessions()
		if err != nil || len(list) != 1 {
			t.Fatalf("sessions = %v, %v", list, err)
		}
		list[0].UsedAt = time.Now().UTC().Add(-d)
		if err := b.st.PutSession(list[0]); err != nil {
			t.Fatal(err)
		}
		b.restart()
	}
	age(80 * 24 * time.Hour)
	b.call(tok, "GET", "auth/me", "", 200)
	list, _ := b.st.LoadSessions()
	if len(list) != 1 || time.Since(list[0].UsedAt) > time.Minute {
		t.Errorf("using the session was not written down: %+v", list)
	}
	age(91 * 24 * time.Hour)
	b.call(tok, "GET", "auth/me", "", 401)
	if list, _ := b.st.LoadSessions(); len(list) != 0 {
		t.Error("the expired session is still in the database")
	}
}
