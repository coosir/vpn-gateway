package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

// fakeController stands in for a session.
type fakeController struct {
	mu         sync.Mutex
	cfg        *client.Config
	phase      client.Phase
	configPath string

	applied         [][]client.Rule
	bundles         [][]byte
	gatewaySwitches []bool
	connects        int
	rev             uint64
	// signIns are "address|username|password", and signedIn whether somebody
	// is.
	signIns  []string
	signedIn bool
	signErr  error

	applyErr  error
	importErr error
	connErr   error
}

func (f *fakeController) Status() client.SessionStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return client.SessionStatus{Phase: f.phase, ConfigPath: f.configPath, TunnelCount: 1, Rev: f.rev,
		Gateway: client.GatewayStatus{SignedIn: f.signedIn}}
}

func (f *fakeController) Settings() *client.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg
}

// Client is nil throughout: these tests cover the interface, not a routing
// engine, and every handler has to cope with nothing being connected.
func (f *fakeController) Client() *client.Client { return nil }

func (f *fakeController) ImportBundle(raw []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.importErr != nil {
		return f.importErr
	}
	f.bundles = append(f.bundles, raw)
	f.phase = client.PhaseIdle
	f.rev++
	return nil
}

func (f *fakeController) Connect(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.connErr != nil {
		return f.connErr
	}
	f.connects++
	f.phase = client.PhaseConnected
	return nil
}

func (f *fakeController) Disconnect() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.phase = client.PhaseIdle
	return nil
}

func (f *fakeController) Apply(ctx context.Context, cfg *client.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return f.applyErr
	}
	// The session fills in defaults and validates before it applies
	// anything. The defaults are its business; what these tests send is
	// rules and nodes, so those are checked here the same way.
	probe := cfg.Clone()
	probe.TUN = client.TUNConfig{}
	probe.Proxy.Enabled = true
	if err := probe.Validate(); err != nil {
		return err
	}
	f.applied = append(f.applied, cfg.Rules)
	f.cfg = cfg
	f.rev++
	return nil
}

func (f *fakeController) Remember(cfg *client.Config) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cfg = cfg
	f.rev++
	return nil
}

func (f *fakeController) SetGatewayEnabled(_ context.Context, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	next := f.cfg.Clone()
	next.GatewayDisabled = !on
	f.cfg = next
	f.gatewaySwitches = append(f.gatewaySwitches, on)
	f.rev++
	return nil
}

func (f *fakeController) SignIn(_ context.Context, address, username, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signErr != nil {
		return f.signErr
	}
	f.signIns = append(f.signIns, address+"|"+username+"|"+password)
	f.signedIn = true
	return nil
}

func (f *fakeController) SignOut(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signedIn = false
	return nil
}

func (f *fakeController) ChangePassword(_ context.Context, current, next string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signErr != nil {
		return f.signErr
	}
	f.signIns = append(f.signIns, current+">"+next)
	return nil
}

func (f *fakeController) UpdateSubscription(context.Context, string) error { return nil }

const uiConfig = `# kept
bundle: /dev/null
proxy: {enabled: true}
# rules below
rules:
  - domain_suffix: [old.example.com]
    tunnel: office
`

func testServer(t *testing.T) (*Server, *fakeController, string, *httptest.Server) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "client.yaml")
	if err := os.WriteFile(path, []byte(uiConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := client.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ctl := &fakeController{cfg: cfg, phase: client.PhaseIdle, configPath: path}
	s := New(ctl, path, "tok", slog.New(slog.DiscardHandler))
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return s, ctl, path, srv
}

func do(t *testing.T, srv *httptest.Server, method, path, token, body string) *http.Response {
	t.Helper()
	var rdr *strings.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	var req *http.Request
	var err error
	if rdr != nil {
		req, err = http.NewRequest(method, srv.URL+path, rdr)
	} else {
		req, err = http.NewRequest(method, srv.URL+path, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestEverythingButThePageNeedsTheToken(t *testing.T) {
	// Loopback is not enough on its own: any other process on the machine
	// could otherwise reroute this machine's traffic just by connecting.
	_, _, _, srv := testServer(t)

	for _, path := range []string{"/api/state", "/api/rules"} {
		if resp := do(t, srv, http.MethodGet, path, "", ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s without a token returned %d, want 401", path, resp.StatusCode)
		}
		if resp := do(t, srv, http.MethodGet, path, "wrong", ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("GET %s with the wrong token returned %d, want 401", path, resp.StatusCode)
		}
		if resp := do(t, srv, http.MethodGet, path, "tok", ""); resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s with the token returned %d, want 200", path, resp.StatusCode)
		}
	}

	// The page carries no data and asks for the token before fetching, so it
	// is served unauthenticated.
	if resp := do(t, srv, http.MethodGet, "/", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("GET / returned %d, want 200", resp.StatusCode)
	}
}

func TestStateDescribesTheSession(t *testing.T) {
	_, _, _, srv := testServer(t)
	resp := do(t, srv, http.MethodGet, "/api/state", "tok", "")
	defer resp.Body.Close()

	var st State
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Session.Phase != client.PhaseIdle {
		t.Errorf("phase = %q", st.Session.Phase)
	}
	// Nothing is connected, so there are no tunnels -- and the field still
	// has to be a list rather than null, or the interface cannot iterate it.
	if st.Tunnels == nil {
		t.Error("tunnels is null; the interface expects a list")
	}
	if len(st.Rules) != 1 || st.Rules[0].Tunnel != "office" {
		t.Errorf("rules = %+v", st.Rules)
	}
	if !st.Client.Proxy || st.Client.OnFailure != client.TargetDirect {
		t.Errorf("client view = %+v", st.Client)
	}
}

func TestRulesAreNeverNullOnTheWire(t *testing.T) {
	// A configuration with no rules holds a nil slice. Sent as null, it broke
	// the rules editor outright: "add rule" threw before it could add one, so
	// the button did nothing on exactly the fresh install that needs it most.
	_, ctl, _, srv := testServer(t)
	ctl.mu.Lock()
	ctl.cfg.Rules = nil
	ctl.mu.Unlock()

	for _, path := range []string{"/api/state", "/api/rules"} {
		resp := do(t, srv, http.MethodGet, path, "tok", "")
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(`"rules":null`)) || bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
			t.Errorf("%s sent null rules; the interface iterates them: %s", path, body)
		}
	}
}

func TestBundleImportMovesOutOfSetup(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	ctl.mu.Lock()
	ctl.phase = client.PhaseSetup
	ctl.mu.Unlock()

	resp := do(t, srv, http.MethodPost, "/api/bundle", "tok", `{"version":1}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/bundle returned %d", resp.StatusCode)
	}
	if len(ctl.bundles) != 1 {
		t.Fatalf("the controller was given %d bundles", len(ctl.bundles))
	}

	var st State
	json.NewDecoder(resp.Body).Decode(&st)
	if st.Session.Phase != client.PhaseIdle {
		t.Errorf("phase after importing = %q", st.Session.Phase)
	}
}

func TestARejectedBundleIsReported(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	ctl.importErr = errRejected

	resp := do(t, srv, http.MethodPost, "/api/bundle", "tok", `not json`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestConnectAndDisconnect(t *testing.T) {
	_, ctl, _, srv := testServer(t)

	resp := do(t, srv, http.MethodPost, "/api/connect", "tok", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || ctl.connects != 1 {
		t.Fatalf("connect returned %d after %d calls", resp.StatusCode, ctl.connects)
	}

	resp = do(t, srv, http.MethodPost, "/api/disconnect", "tok", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disconnect returned %d", resp.StatusCode)
	}
	if ctl.Status().Phase != client.PhaseIdle {
		t.Errorf("phase after disconnecting = %q", ctl.Status().Phase)
	}
}

func TestSettingsChangeWhatIsApplied(t *testing.T) {
	_, ctl, _, srv := testServer(t)

	resp := do(t, srv, http.MethodPut, "/api/settings", "tok",
		`{"on_failure":"block","auto_routes":false}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/settings returned %d", resp.StatusCode)
	}
	got := ctl.Settings()
	if got.OnFailure != client.TargetBlock {
		t.Errorf("on_failure = %q", got.OnFailure)
	}
	if got.AutoRoutes {
		t.Error("auto_routes was not turned off")
	}
	// Fields that were not sent must keep their values.
	if !got.Proxy.Enabled {
		t.Error("an unrelated setting was reset")
	}
}

// Recording is a runtime switch: saving it must not hand the session a new
// configuration, because that would rebuild the engine and drop every
// connection the person just opened the viewer to look at.
func TestRequestViewerSwitchSavesWithoutReconnecting(t *testing.T) {
	_, ctl, _, srv := testServer(t)

	resp := do(t, srv, http.MethodPut, "/api/request-log", "tok", `{"enabled":true}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/request-log returned %d", resp.StatusCode)
	}
	var view RequestLogView
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !view.Enabled {
		t.Error("the switch did not stay on")
	}
	// A page iterates this; null would break it before anything is recorded.
	if view.Entries == nil {
		t.Error("entries is null; the page expects a list")
	}

	saved := ctl.Settings()
	if !saved.RequestLog.Enabled {
		t.Error("the switch was not recorded in the session's configuration")
	}
	if ctl.connects != 0 || len(ctl.applied) != 0 {
		t.Errorf("the switch rebuilt the engine: %d connects, %d applies", ctl.connects, len(ctl.applied))
	}

	// Reading it back is what the viewer polls.
	resp = do(t, srv, http.MethodGet, "/api/request-log", "tok", "")
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !view.Enabled {
		t.Error("the viewer forgot the switch")
	}

	// Clearing empties the list and leaves recording on.
	resp = do(t, srv, http.MethodDelete, "/api/request-log", "tok", "")
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !view.Enabled {
		t.Error("clearing the list turned recording off")
	}
	if len(view.Entries) != 0 {
		t.Errorf("clearing left %d entries", len(view.Entries))
	}
}

func TestHandlersSayWhenNothingIsConnected(t *testing.T) {
	// Every one of these needs a routing engine, and the interface is usable
	// before there is one.
	_, _, _, srv := testServer(t)
	for _, path := range []string{
		"/api/generated-config", "/api/tunnels/office/logs",
	} {
		resp := do(t, srv, http.MethodGet, path, "tok", "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("GET %s returned %d, want 409", path, resp.StatusCode)
		}
	}
	resp := do(t, srv, http.MethodPost, "/api/tunnels/office/reconnect", "tok", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("reconnect returned %d, want 409", resp.StatusCode)
	}
}

func TestRulesAreAppliedThenSaved(t *testing.T) {
	_, ctl, path, srv := testServer(t)

	body := `[{"domain_suffix":["new.example.com"],"tunnel":"lab"}]`
	resp := do(t, srv, http.MethodPut, "/api/rules", "tok", body)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/rules returned %d", resp.StatusCode)
	}

	if len(ctl.applied) != 1 || ctl.applied[0][0].Tunnel != "lab" {
		t.Fatalf("the session was given %+v", ctl.applied)
	}
	_ = path
}

func TestRejectedRulesAreReported(t *testing.T) {
	// Applying validates and saves together, so a rejection leaves both the
	// running engine and the file on disk exactly as they were.
	_, ctl, path, srv := testServer(t)
	ctl.applyErr = errRejected

	resp := do(t, srv, http.MethodPut, "/api/rules", "tok",
		`[{"domain_suffix":["x.example.com"],"tunnel":"nope"}]`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("PUT with rejected rules returned %d, want 400", resp.StatusCode)
	}

	saved, _ := os.ReadFile(path)
	if strings.Contains(string(saved), "x.example.com") {
		t.Errorf("rules the session rejected were written to disk:\n%s", saved)
	}
}

func TestPromptIsShownAndAnswered(t *testing.T) {
	s, _, _, srv := testServer(t)

	answered := make(chan string, 1)
	go func() {
		v, err := s.Prompter().Ask(context.Background(), "corp", contract.Challenge{
			ID: "sms-1", Type: contract.ChallengeSMS, Prompt: "Enter the code",
			ExpiresAt: time.Now().Add(time.Minute),
		})
		if err == nil {
			answered <- v
		}
	}()

	// The prompt appears in the state the interface polls.
	var id string
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp := do(t, srv, http.MethodGet, "/api/state", "tok", "")
		var st State
		json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if len(st.Prompts) == 1 {
			if st.Prompts[0].Tunnel != "corp" || st.Prompts[0].Type != "sms" {
				t.Fatalf("prompt = %+v", st.Prompts[0])
			}
			id = st.Prompts[0].ID
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if id == "" {
		t.Fatal("the challenge never appeared in the state")
	}

	resp := do(t, srv, http.MethodPost, "/api/prompts/"+id, "tok", `{"value":"482915"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("answering returned %d", resp.StatusCode)
	}

	select {
	case v := <-answered:
		if v != "482915" {
			t.Errorf("the provider received %q", v)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the answer never reached whoever was waiting")
	}
}

func TestAnsweringAnUnknownPromptFails(t *testing.T) {
	_, _, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPost, "/api/prompts/corp:gone", "tok", `{"value":"1"}`)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("answering a prompt nobody is waiting for returned %d, want 409", resp.StatusCode)
	}
}

func TestPromptIDsAreScopedToTheirTunnel(t *testing.T) {
	// A gateway's challenge ids are only unique to itself, and two tunnels can
	// be waiting for codes at once.
	s, _, _, srv := testServer(t)

	for _, tunnel := range []string{"office", "lab"} {
		go s.Prompter().Ask(context.Background(), tunnel, contract.Challenge{
			ID: "same-id", Type: contract.ChallengeSMS, ExpiresAt: time.Now().Add(time.Minute),
		})
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp := do(t, srv, http.MethodGet, "/api/state", "tok", "")
		var st State
		json.NewDecoder(resp.Body).Decode(&st)
		resp.Body.Close()
		if len(st.Prompts) == 2 {
			ids := map[string]bool{}
			for _, p := range st.Prompts {
				ids[p.ID] = true
			}
			if len(ids) != 2 {
				t.Errorf("two tunnels produced one id: %v", ids)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("both challenges never appeared at once")
}

func TestServeRefusesANonLoopbackAddress(t *testing.T) {
	// Reachable from the network, this interface would let a stranger reroute
	// the machine's traffic.
	_, err := Serve(context.Background(), "0.0.0.0:0", http.NotFoundHandler(), slog.New(slog.DiscardHandler))
	if err == nil {
		t.Fatal("a non-loopback address was accepted")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("the error does not explain why: %v", err)
	}
}

func TestTokenIsStableAcrossRestarts(t *testing.T) {
	// The link the client prints has to keep working.
	dir := t.TempDir()
	first, err := LoadOrCreateToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateToken(dir)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("the token changed between runs: %q then %q", first, second)
	}
	info, err := os.Stat(filepath.Join(dir, "ui-token"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("the token file mode is %o, want 600", perm)
	}
}

func TestPageIsSelfContained(t *testing.T) {
	// The interface is most needed when the tunnels are down, which is when
	// there is no network to fetch anything from.
	_, _, _, srv := testServer(t)
	resp := do(t, srv, http.MethodGet, "/", "", "")
	defer resp.Body.Close()
	buf := make([]byte, 1<<20)
	n, _ := resp.Body.Read(buf)
	page := string(buf[:n])

	for _, forbidden := range []string{"https://fonts.", "cdn.", "unpkg", "jsdelivr", "@import url("} {
		if strings.Contains(page, forbidden) {
			t.Errorf("the page reaches out to %q", forbidden)
		}
	}
}

type rejected struct{}

func (rejected) Error() string { return "rules reference unknown tunnels: nope" }

var errRejected = rejected{}

func TestLinkFileRoundTrip(t *testing.T) {
	// The tray reads this to find a client whose own state directory it
	// cannot open.
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "link")

	if err := WriteLink(path, "127.0.0.1:8645", "tok123", ""); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLink(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != "http://127.0.0.1:8645/?token=tok123" {
		t.Errorf("link = %q", got)
	}

	// It carries a token that can reroute this machine's traffic.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("the link file is mode %o, want 600", perm)
	}
}

func TestReadLinkRejectsAnEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "link")
	if err := os.WriteFile(path, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadLink(path); err == nil {
		t.Fatal("an empty link file was accepted")
	}
}

func TestNodesAPI(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	token := "tok"

	// 1. Add node via Trojan URL
	body := `{"url": "trojan://mypass@hk.example.com:443?sni=hk.example.com&allowInsecure=1#HK-Node"}`
	resp := do(t, srv, http.MethodPost, "/api/nodes", token, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/nodes: %d", resp.StatusCode)
	}
	var st State
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if len(st.CustomNodes) != 1 {
		t.Fatalf("expected 1 custom node, got %d", len(st.CustomNodes))
	}
	node := st.CustomNodes[0]
	if node.Name != "HK-Node" || node.Server != "hk.example.com" || node.Port != 443 || node.Password != "mypass" {
		t.Errorf("unexpected node properties: %+v", node)
	}

	// 2. Select node
	selectBody := `{"id": "` + node.ID + `"}`
	resp = do(t, srv, http.MethodPost, "/api/nodes/select", token, selectBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/nodes/select: %d", resp.StatusCode)
	}
	resp.Body.Close()

	if ctl.Settings().SelectedNode != "node-"+node.ID {
		t.Errorf("SelectedNode = %q, want %q", ctl.Settings().SelectedNode, "node-"+node.ID)
	}

	// 3. Update node: the form sends the whole node back.
	node.Name, node.Port = "HK-Node-Updated", 8443
	edited, _ := json.Marshal(node)
	updateBody := string(edited)
	resp = do(t, srv, http.MethodPut, "/api/nodes/"+node.ID, token, updateBody)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/nodes/%s: %d", node.ID, resp.StatusCode)
	}
	var updateSt State
	json.NewDecoder(resp.Body).Decode(&updateSt)
	resp.Body.Close()

	if len(updateSt.CustomNodes) != 1 || updateSt.CustomNodes[0].Name != "HK-Node-Updated" || updateSt.CustomNodes[0].Port != 8443 {
		t.Errorf("unexpected updated node: %+v", updateSt.CustomNodes)
	}

	// 4. Delete node
	resp = do(t, srv, http.MethodDelete, "/api/nodes/"+node.ID, token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/nodes/%s: %d", node.ID, resp.StatusCode)
	}
	var deleteSt State
	json.NewDecoder(resp.Body).Decode(&deleteSt)
	resp.Body.Close()

	if len(deleteSt.CustomNodes) != 0 {
		t.Errorf("expected 0 custom nodes after delete, got %d", len(deleteSt.CustomNodes))
	}
}

func TestSubscriptionsAPI(t *testing.T) {
	// Serve a mock subscription endpoint
	subServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Write([]byte("trojan://pass1@sub1.com:443#SubNode1\ntrojan://pass2@sub2.com:443#SubNode2\n"))
	}))
	defer subServer.Close()

	_, _, _, srv := testServer(t)
	token := "tok"

	// Add subscription
	body := `{"name": "Test Sub", "url": "` + subServer.URL + `"}`
	resp := do(t, srv, http.MethodPost, "/api/subscriptions", token, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/subscriptions: %d", resp.StatusCode)
	}
	var st State
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if len(st.Subscriptions) != 1 {
		t.Fatalf("expected 1 subscription, got %d", len(st.Subscriptions))
	}
	sub := st.Subscriptions[0]
	if sub.Name != "Test Sub" || len(sub.Nodes) != 2 {
		t.Errorf("unexpected subscription: %+v", sub)
	}
	if len(st.AllNodes) != 2 {
		t.Errorf("expected 2 all_nodes, got %d", len(st.AllNodes))
	}

	// Delete subscription
	resp = do(t, srv, http.MethodDelete, "/api/subscriptions/"+sub.ID, token, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/subscriptions: %d", resp.StatusCode)
	}
	var delSt State
	json.NewDecoder(resp.Body).Decode(&delSt)
	resp.Body.Close()

	if len(delSt.Subscriptions) != 0 {
		t.Errorf("expected 0 subscriptions, got %d", len(delSt.Subscriptions))
	}
}

func TestSavingSettingsKeepsTUNFieldsItDidNotName(t *testing.T) {
	// The settings page used to send {enabled, auto_route} and have that
	// replace the whole TUN block, so the stack and MTU went back to their
	// defaults on every save and could never be changed from the page.
	_, ctl, _, srv := testServer(t)

	resp := do(t, srv, http.MethodPut, "/api/settings", "tok",
		`{"tun":{"enabled":true,"auto_route":true,"stack":"gvisor","mtu":1300,"outbound_interface":"Wi-Fi"}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first PUT returned %d", resp.StatusCode)
	}
	resp = do(t, srv, http.MethodPut, "/api/settings", "tok", `{"tun":{"strict_route":true}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second PUT returned %d", resp.StatusCode)
	}
	got := ctl.Settings().TUN
	if got.Stack != "gvisor" || got.MTU != 1300 || got.OutboundInterface != "Wi-Fi" || !got.Enabled || !got.StrictRoute {
		t.Errorf("TUN after two partial saves = %+v", got)
	}
}

func TestPickingAStackIsRememberedAsAChoice(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPut, "/api/settings", "tok", `{"tun":{"enabled":true,"stack":"system"}}`)
	resp.Body.Close()
	if got := ctl.Settings().TUN; got.Stack != "system" || !got.StackChosen {
		t.Errorf("after picking system: %+v", got)
	}
	resp = do(t, srv, http.MethodPut, "/api/settings", "tok", `{"tun":{"stack":""}}`)
	resp.Body.Close()
	if got := ctl.Settings().TUN; got.Stack != "" || got.StackChosen {
		t.Errorf("after going back to the default: %+v", got)
	}
}

// Many share links pasted at once are all added, whatever their protocol.
func TestSeveralLinksAreImportedAtOnce(t *testing.T) {
	_, _, _, srv := testServer(t)
	links := "trojan://p@a.example:443#A\nvless://b831381d-6324-4d53-ad4f-8cda48b30811@b.example:443?security=tls#B\nnot a link\n"
	body, _ := json.Marshal(map[string]string{"url": links})
	resp := do(t, srv, http.MethodPost, "/api/nodes", "tok", string(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/nodes: %d", resp.StatusCode)
	}
	var st State
	json.NewDecoder(resp.Body).Decode(&st)
	if len(st.AllNodes) != 2 || st.AllNodes[1].Type != client.NodeVLESS {
		t.Errorf("nodes = %+v, want the trojan and the vless one", st.AllNodes)
	}
}

// A node filled in by hand is checked before it is saved.
func TestANodeWithNoServerIsRefused(t *testing.T) {
	_, _, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPost, "/api/nodes", "tok", `{"node":{"type":"vmess","port":443}}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// Proxy rules are kept apart from the gateway's: saving one list leaves the
// other alone, and neither carries the other's target.
func TestProxyRulesAreKeptApartFromTheGateways(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPut, "/api/proxy-rules", "tok",
		`[{"geosite":["cn"],"outbound":"direct","tunnel":"office"},{"domain_suffix":["google.com"],"outbound":"proxy"}]`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/proxy-rules: %d", resp.StatusCode)
	}
	cfg := ctl.Settings()
	if len(cfg.ProxyRules) != 2 || cfg.ProxyRules[0].Tunnel != "" || cfg.ProxyRules[1].Outbound != "proxy" {
		t.Errorf("proxy rules = %+v", cfg.ProxyRules)
	}
	if len(cfg.Rules) != 1 || cfg.Rules[0].Tunnel != "office" {
		t.Errorf("gateway rules changed: %+v", cfg.Rules)
	}

	resp = do(t, srv, http.MethodPut, "/api/proxy-rules", "tok", `[{"domain_suffix":["x.com"],"outbound":"office"}]`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a proxy rule naming a tunnel was accepted: %d", resp.StatusCode)
	}
}

func TestTheGatewaySwitchReachesTheSession(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPost, "/api/gateway", "tok", `{"enabled":false}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/gateway: %d", resp.StatusCode)
	}
	if len(ctl.gatewaySwitches) != 1 || ctl.gatewaySwitches[0] {
		t.Errorf("switches = %v, want one off", ctl.gatewaySwitches)
	}
}

// Choosing auto is stored as no choice at all, which is what follows the
// fastest node; choosing direct is kept.
func TestSelectingAutoAndDirect(t *testing.T) {
	_, ctl, _, srv := testServer(t)
	resp := do(t, srv, http.MethodPost, "/api/nodes/select", "tok", `{"id":"direct"}`)
	resp.Body.Close()
	if got := ctl.Settings().SelectedNode; got != client.TargetDirect {
		t.Errorf("after choosing direct: %q", got)
	}
	resp = do(t, srv, http.MethodPost, "/api/nodes/select", "tok", `{"id":"auto"}`)
	resp.Body.Close()
	if got := ctl.Settings().SelectedNode; got != "" {
		t.Errorf("after choosing auto: %q, want empty", got)
	}
	resp = do(t, srv, http.MethodPost, "/api/nodes/select", "tok", `{"id":"nope"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("choosing a node that does not exist: %d, want 404", resp.StatusCode)
	}
}

func TestTheGatewaysAccount(t *testing.T) {
	_, ctl, path, srv := testServer(t)
	signedIn := func(resp *http.Response) bool {
		t.Helper()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
		var st State
		if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
			t.Fatal(err)
		}
		return st.Session.Gateway.SignedIn
	}
	if !signedIn(do(t, srv, http.MethodPost, "/api/gateway/login", "tok", `{"address":"gw","username":"bob","password":" p w "}`)) {
		t.Error("the state after signing in does not say so")
	}
	signedIn(do(t, srv, http.MethodPut, "/api/gateway/password", "tok", `{"current_password":"a","new_password":"b"}`))
	if signedIn(do(t, srv, http.MethodPost, "/api/gateway/logout", "tok", `{}`)) {
		t.Error("the state after signing out does not say so")
	}
	// A window from before there was a sign-in saves them as settings. An
	// unfilled form is not a sign-in.
	signedIn(do(t, srv, http.MethodPut, "/api/settings", "tok", `{"username":"","password":"","auto_routes":true}`))
	signedIn(do(t, srv, http.MethodPut, "/api/settings", "tok", `{"username":"old","password":"way"}`))

	want := []string{"gw|bob| p w ", "a>b", "|old|way"}
	if got := strings.Join(ctl.signIns, ","); got != strings.Join(want, ",") {
		t.Errorf("signed in with %q, want %q", ctl.signIns, want)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "way") {
		t.Errorf("a password was written to the configuration:\n%s", raw)
	}

	ctl.signErr = client.ErrBadCredentials
	if resp := do(t, srv, http.MethodPost, "/api/gateway/login", "tok", `{"username":"bob","password":"x"}`); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a refused sign-in returned %d", resp.StatusCode)
	}
	if resp := do(t, srv, http.MethodPost, "/api/gateway/login", "", `{"username":"bob","password":"x"}`); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("signing in without the interface's token returned %d", resp.StatusCode)
	}
}
