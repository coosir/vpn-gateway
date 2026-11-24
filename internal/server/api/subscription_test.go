package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/vpn-gateway/vpn-gateway/internal/server"
	"github.com/vpn-gateway/vpn-gateway/internal/server/certs"
	"github.com/vpn-gateway/vpn-gateway/internal/server/proxy"
	"github.com/vpn-gateway/vpn-gateway/internal/server/subscription"
	"github.com/vpn-gateway/vpn-gateway/internal/server/tunnel"
	"github.com/vpn-gateway/vpn-gateway/internal/server/users"
	"gopkg.in/yaml.v3"
)

type subscriptionStore struct {
	records map[string]subscription.Record
}

func (s *subscriptionStore) LoadSubscriptions() ([]subscription.Record, error) {
	var out []subscription.Record
	for _, r := range s.records {
		out = append(out, r)
	}
	return out, nil
}
func (s *subscriptionStore) PutSubscription(r subscription.Record) error {
	s.records[r.ID] = r
	return nil
}
func (s *subscriptionStore) DeleteSubscription(id string) error { delete(s.records, id); return nil }

func TestSubscriptionsAreConnectionOnlyAndRevocable(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	um, err := users.NewManager(t.TempDir(), nil, log)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alice", "bob"} {
		if err := um.Add(name, "password", false); err != nil {
			t.Fatal(err)
		}
	}
	if err := um.SetAccess("alice", true, []string{"office"}); err != nil {
		t.Fatal(err)
	}
	cfg := &server.Config{StateDir: t.TempDir(), Tunnels: []server.TunnelConfig{{Name: "office", Provider: "direct"}, {Name: "lab", Provider: "direct"}, {Name: "disabled", Provider: "direct", Disabled: true}}}
	mgr, err := tunnel.NewManager(cfg, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	st := &subscriptionStore{records: map[string]subscription.Record{}}
	subs, err := subscription.New(st, um)
	if err != nil {
		t.Fatal(err)
	}
	auth := proxy.NewDynamicAuthenticator(subscription.Validator{Sessions: um, Subscriptions: subs}, log)
	subs.SetPasswords(auth, []string{"office", "lab"})
	um.SetRevokeHooks(auth.RevokeUser, auth.RevokeSession)
	um.SetAccessHook(auth.CloseDisallowed)
	srv := New(mgr, "admin", um, log, auth)
	mat := &certs.Material{ServerName: "vpn.example.com", SelfSigned: true, Fingerprint: strings.TrimSuffix(strings.Repeat("AB:", 32), ":")}
	sc := server.SubscriptionConfig{BaseURL: "https://subscriptions.example.com", ServerAddress: "vpn.example.com:443"}
	if err := srv.SetSubscriptions(subs, sc, mat); err != nil {
		t.Fatal(err)
	}
	handler := srv.Handler()
	request := func(token, method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	alice, _, err := um.Authenticate("alice", "password")
	if err != nil {
		t.Fatal(err)
	}
	create := func(user string) struct {
		subscription.Summary
		Links map[string]string `json:"links"`
	} {
		t.Helper()
		w := request("admin", "POST", "/api/v1/users/"+user+"/subscriptions", map[string]string{"label": "laptop"})
		if w.Code != 201 {
			t.Fatalf("create: %d %s", w.Code, w.Body)
		}
		var out struct {
			subscription.Summary
			Links map[string]string `json:"links"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	grant := create("alice")
	token := strings.Split(grant.Links["clash"], "/")[4]
	clashPath := "/sub/" + token + "/clash"
	w := request("", "GET", clashPath, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("download: %d %s", w.Code, w.Body)
	}
	var profile struct {
		Proxies []struct {
			Name, Password, Fingerprint string
			Skip                        bool `yaml:"skip-cert-verify"`
		}
		Rules []string
	}
	if err := yaml.Unmarshal(w.Body.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if len(profile.Proxies) != 1 || profile.Proxies[0].Name != "tunnel-office" || profile.Proxies[0].Fingerprint != strings.Repeat("ab", 32) || profile.Proxies[0].Skip {
		t.Fatalf("bad profile: %+v", profile)
	}
	password := profile.Proxies[0].Password
	if strings.Contains(password, token) || strings.Contains(password, alice) {
		t.Fatal("subscription reused download or login token")
	}
	key := trojan.Key(password)
	if res, ok := auth.ValidateTrojanKey(key); !ok || res.Username != "alice" || res.TunnelName != "office" {
		t.Fatalf("proxy denied: %+v %v", res, ok)
	}
	surge := request("", "GET", "/sub/"+token+"/surge", nil)
	if surge.Code != 200 || !strings.HasPrefix(surge.Body.String(), "#!MANAGED-CONFIG "+grant.Links["surge"]+" ") || !strings.Contains(surge.Body.String(), "server-cert-fingerprint-sha256="+strings.Repeat("ab", 32)) || strings.Contains(surge.Body.String(), "skip-cert-verify=true") || strings.Contains(surge.Body.String(), "tunnel-lab") {
		t.Fatalf("bad surge: %s", surge.Body)
	}
	// Neither secret can read the API, access events, manage tunnels, or issue grants.
	secret := strings.TrimSuffix(strings.TrimPrefix(password, "vpngw_"), "_office")
	for _, credential := range []string{token, secret, password} {
		for _, entry := range [][2]string{{"GET", "/api/v1/tunnels"}, {"GET", "/api/v1/events"}, {"GET", "/api/v1/users"}, {"POST", "/api/v1/tunnels/office/start"}, {"POST", "/api/v1/tunnels/office/stop"}, {"POST", "/api/v1/tunnels/office/reconnect"}, {"POST", "/api/v1/tunnels/office/auth"}, {"POST", "/api/v1/users/alice/subscriptions"}} {
			if got := request(credential, entry[0], entry[1], map[string]any{}); got.Code != 401 {
				t.Errorf("credential entered %s: %d", entry[1], got.Code)
			}
		}
	}
	if got := request(alice, "POST", "/api/v1/users/alice/subscriptions", map[string]any{}); got.Code != 403 {
		t.Fatalf("ordinary user minted grant: %d", got.Code)
	}
	listing := request("admin", "GET", "/api/v1/users/alice/subscriptions", nil)
	if strings.Contains(listing.Body.String(), token) || strings.Contains(listing.Body.String(), secret) {
		t.Fatal("list disclosed secrets")
	}
	for _, path := range []string{"/sub/invalid/clash", "/sub/" + token + "/unknown"} {
		if got := request("admin", "GET", path, nil); got.Code != 404 {
			t.Fatalf("invalid path: %d", got.Code)
		}
	}
	// Restore cached passwords after a restart, without requiring a new download.
	restored, err := subscription.New(st, um)
	if err != nil {
		t.Fatal(err)
	}
	restoredAuth := proxy.NewDynamicAuthenticator(subscription.Validator{Sessions: um, Subscriptions: restored}, log)
	restored.SetPasswords(restoredAuth, []string{"office", "lab"})
	if _, ok := restoredAuth.ValidateTrojanKey(key); !ok {
		t.Fatal("cached profile broke after restart")
	}
	// A saved node loses permission immediately, even before the next refresh.
	conn, peer := net.Pipe()
	defer peer.Close()
	untrack := auth.TrackConnection("alice", secret, "office", conn)
	defer untrack()
	if err := um.SetAccess("alice", true, []string{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := auth.ValidateTrojanKey(key); ok {
		t.Fatal("saved node escaped access change")
	}
	peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("revocation did not close stream: %v", err)
	}
	empty := request("", "GET", clashPath, nil)
	if empty.Code != 200 || !strings.Contains(empty.Body.String(), "REJECT") || strings.Contains(empty.Body.String(), "DIRECT") {
		t.Fatalf("empty access did not fail closed: %s", empty.Body)
	}
	if err := um.SetAccess("alice", true, []string{"office"}); err != nil {
		t.Fatal(err)
	}
	// Deleting someone else's grant cannot revoke it.
	if got := request("admin", "DELETE", "/api/v1/users/bob/subscriptions/"+grant.ID, nil); got.Code != 404 {
		t.Fatalf("cross owner delete: %d", got.Code)
	}
	if got := request("admin", "DELETE", "/api/v1/users/alice/subscriptions/"+grant.ID, nil); got.Code != 200 {
		t.Fatalf("delete: %d", got.Code)
	}
	if got := request("", "GET", clashPath, nil); got.Code != 404 {
		t.Fatal("revoked download still worked")
	}
	if _, ok := auth.ValidateTrojanKey(key); ok {
		t.Fatal("revoked cached node still worked")
	}
	if _, _, valid := um.Validate(alice); !valid {
		t.Fatal("subscription revoke logged native client out")
	}
	// Password changes invalidate subscriptions, including persisted credentials.
	second := create("alice")
	if err := um.UpdatePassword("alice", "newpassword"); err != nil {
		t.Fatal(err)
	}
	secondToken := strings.Split(second.Links["clash"], "/")[4]
	if _, ok := subs.Resolve(secondToken); ok {
		t.Fatal("password change kept subscription valid")
	}
	// Ordinary API login remains available.
	if _, _, err := um.Authenticate("alice", "newpassword"); err != nil {
		t.Fatal(err)
	}
}

func TestSubscriptionCertificateValidation(t *testing.T) {
	srv := &Server{}
	cfg := server.SubscriptionConfig{BaseURL: "https://subscriptions.example.com", ServerAddress: "vpn.example.com:443"}
	// The owner manager is unused here; configuration must reject missing or
	// malformed TLS pins before serving a profile.
	manager := &subscription.Manager{}
	for _, mat := range []*certs.Material{nil, {ServerName: "vpn.example.com", SelfSigned: true, Fingerprint: "bad"}, {ServerName: "bad,skip-cert-verify=true"}} {
		if err := srv.SetSubscriptions(manager, cfg, mat); err == nil {
			t.Fatalf("accepted invalid TLS material: %+v", mat)
		}
	}
	if err := srv.SetSubscriptions(manager, cfg, &certs.Material{ServerName: "vpn.example.com"}); err != nil {
		t.Fatal(err)
	}
	body, err := srv.clashProfile("vpn.example.com", 443, []subscriptionNode{{"tunnel-office", "password"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "fingerprint:") || !strings.Contains(string(body), "skip-cert-verify: false") {
		t.Fatalf("public certificate verification changed: %s", body)
	}
	if strings.Contains(string(srv.surgeProfile("vpn.example.com", 443, []subscriptionNode{{"tunnel-office", "password"}})), "fingerprint") {
		t.Fatal("public certificate was pinned, breaking renewal")
	}
}
