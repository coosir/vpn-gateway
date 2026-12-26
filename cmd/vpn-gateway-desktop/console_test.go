//go:build desktop

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// startAttached shows the console of a service that answers, the fake one,
// over the state given.
func startAttached(t *testing.T, lang string, st vgui.State, bundleDirs ...string) (*testConsole, *fakeService) {
	t.Helper()
	f, a := testAPI(t, st)
	cs := connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true, Running: true},
		Reachable: true, State: st}
	tc := &testConsole{}
	tc.app = nsgotest.Start(t, func(cx *core.Scope) core.Node {
		tc.state = core.NewSignal(cx, &cs)
		tc.conn = newConn(t.TempDir()+"/client.yaml", slog.New(slog.DiscardHandler), func(next connState) {
			cx.Post(func() { tc.state.Set(&next) })
		})
		tc.conn.state = cs
		tc.conn.bundleDirs = bundleDirs
		tc.conn.api = a
		tc.conn.act = func(x action) error {
			tc.mu.Lock()
			tc.done = append(tc.done, x)
			tc.mu.Unlock()
			return nil
		}
		return console(cx, tc.state, tc.conn, newUIPrefs(cx, "", lang))
	}, nsgotest.Size(920, 620))
	return tc, f
}

// sent waits for the fake service to receive key and returns its body.
func (f *fakeService) sent(t *testing.T, app *nsgotest.App, key string) string {
	t.Helper()
	var body string
	app.WaitUntil(2*time.Second, func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		b, ok := f.bodies[key]
		body = b
		return ok
	})
	return body
}

func someState() vgui.State {
	var st vgui.State
	st.Session.Phase = client.PhaseConnected
	st.Session.Gateway = client.GatewayStatus{Configured: true, APIURL: "http://gw:8642", SignedIn: true, Username: "bob"}
	st.Tunnels = []vgui.TunnelView{
		{Name: "lab", Wanted: true, UDP: true},
		{Name: "office", Wanted: true, Up: true, UDP: true, Routes: []string{"10.8.0.0/16"}, DNS: []string{"10.8.0.1"}},
	}
	st.Rules = []client.Rule{
		{Domain: []string{"git.example.com"}, ProcessName: []string{"git"}, Tunnel: "office"},
		{IPCIDR: []string{"10.8.0.0/16"}, Tunnel: "office", Auto: true},
	}
	return st
}

func (f *fakeService) wasSent(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.bodies[key]
	return ok
}

func TestTheMainButtonDoesWhatTheConnectionNeeds(t *testing.T) {
	st := someState()
	tc, f := startAttached(t, "en", st)
	tc.app.WaitFor("role:button Disconnect", time.Second)
	tc.app.Press("id:home-toggle")
	f.sent(t, tc.app, "POST /api/disconnect")

	st.Session.Phase = client.PhaseIdle
	tc, f = startAttached(t, "en", st)
	tc.app.WaitFor("role:button Connect", time.Second)
	tc.app.Press("id:home-toggle")
	f.sent(t, tc.app, "POST /api/connect")

	// Connecting for the first time has nothing to call off; a connection
	// that was lost is tried again until somebody does.
	st.Session.Phase = client.PhaseConnecting
	tc, _ = startAttached(t, "en", st)
	tc.app.WaitFor("id:home-toggle", time.Second)
	if tc.app.Enabled("id:home-toggle") {
		t.Error("the button can be pressed while connecting")
	}
	st.Session.LastError = "the server is away"
	tc, f = startAttached(t, "en", st)
	tc.app.WaitFor("text:the server is away", time.Second)
	tc.app.Press("id:home-toggle")
	f.sent(t, tc.app, "POST /api/disconnect")
}

func TestConnectingWithNobodySignedInLeadsToSigningIn(t *testing.T) {
	for name, st := range map[string]vgui.State{
		"no gateway": {Session: client.SessionStatus{Phase: client.PhaseSetup}},
		"signed out": {Session: client.SessionStatus{Phase: client.PhaseIdle, Gateway: client.GatewayStatus{Configured: true}}},
		"dropped":    {Session: client.SessionStatus{Phase: client.PhaseFailed, Gateway: client.GatewayStatus{Configured: true}}},
	} {
		tc, f := startAttached(t, "en", st)
		tc.app.Press("id:home-toggle")
		// Without a gateway that is importing its client.json, and nothing
		// asks where it is.
		want, other := "id:gateway-username", "id:bundle-text"
		if !st.Session.Gateway.Configured {
			want, other = other, want
		}
		tc.app.WaitFor(want, time.Second)
		if tc.app.Exists(other) {
			t.Errorf("%s: %s is there as well", name, other)
		}
		if f.wasSent("POST /api/connect") {
			t.Errorf("%s: it tried to connect", name)
		}
	}
}

// Nothing about tunnels is there to go to without a gateway.
func TestThePanesFollowWhatThereIsToShow(t *testing.T) {
	has := func(st vgui.State, id string) bool {
		tc, _ := startAttached(t, "en", st)
		tc.app.WaitFor("id:nav-gateway", time.Second)
		return tc.app.Exists("id:nav-" + id)
	}
	if st := someState(); !has(st, paneTunnels) || !has(st, paneRules) || !has(st, paneSettings) {
		t.Error("the wrong panes with a gateway")
	}
	if bare := (vgui.State{}); has(bare, paneTunnels) || has(bare, paneRules) || !has(bare, paneSettings) {
		t.Error("the wrong panes without a gateway")
	}
}

// The menu, the home pane, the tray and the list agree on how many tunnels
// there are: the ones in use. The menu once counted the disabled ones too.
func TestEveryCountOfTunnelsIsTheSame(t *testing.T) {
	st := someState()
	st.Tunnels = append(st.Tunnels, vgui.TunnelView{Name: "old"}, vgui.TunnelView{Name: "older"})
	tc, _ := startAttached(t, "en", st)
	tc.app.WaitFor("text:1/2 >> nth=1", time.Second)
	if v := buildView(snapshotOf(*stateOf(tc)), translator("en")); !strings.HasPrefix(v.Status, "1/2 ") {
		t.Errorf("the tray says %q", v.Status)
	}
	tc.app.Press("id:nav-tunnels")
	tc.app.WaitFor("text:2 more disabled on the gateway.", time.Second)
	if !tc.app.Exists("id:tunnel >> nth=1") || tc.app.Exists("id:tunnel >> nth=2") {
		t.Error("the list is not of the two tunnels in use")
	}
}

func TestSwitchingARuleOffSendsThemAll(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:nav-rules")
	tc.app.WaitFor("text:git.example.com", time.Second)
	tc.app.Press("id:rule-toggle >> nth=1")
	var rules []client.Rule
	if err := json.Unmarshal([]byte(f.sent(t, tc.app, "PUT /api/rules")), &rules); err != nil || len(rules) != 2 {
		t.Fatalf("sent %+v (%v)", rules, err)
	}
	// Whatever else a rule matches on goes back with it.
	if rules[0].Disabled || len(rules[0].ProcessName) != 1 || !rules[1].Disabled || !rules[1].Auto {
		t.Errorf("sent %+v", rules)
	}
}

func TestTheGeneratedConfigurationIsShownWhenOpened(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:nav-gateway")
	tc.app.WaitFor("id:config-toggle", time.Second)
	if f.wasSent("GET /api/generated-config") {
		t.Error("it was read before anybody asked to see it")
	}
	tc.app.Press("id:config-toggle")
	tc.app.WaitFor("text:{\n  \"outbounds\": []\n}", 2*time.Second)
}

func TestSettingsSaveWhatHappensWhenATunnelIsDown(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:nav-settings")
	tc.app.WaitFor("id:settings-autoroutes", time.Second)
	tc.app.Press("id:settings-autoroutes")
	tc.app.Press("id:settings-save")
	var got settingsPatch
	if err := json.Unmarshal([]byte(f.sent(t, tc.app, "PUT /api/settings")), &got); err != nil {
		t.Fatal(err)
	}
	if got.OnFailure == nil || *got.OnFailure != client.TargetDirect || got.AutoRoutes == nil || !*got.AutoRoutes || got.AutoDomains == nil || *got.AutoDomains {
		t.Errorf("saved %+v", got)
	}
}

func TestACodeIsAskedForAndSent(t *testing.T) {
	st := someState()
	st.Prompts = []vgui.PromptView{{ID: "p1", Tunnel: "corp", Type: "sms"}}
	tc, f := startAttached(t, "en", st)
	tc.app.WaitFor("text:SMS Verification Code", time.Second)
	tc.app.Type("id:prompt-value", "123456")
	tc.app.Press("id:prompt-send")
	if body := f.sent(t, tc.app, "POST /api/prompts/p1"); !strings.Contains(body, "123456") {
		t.Errorf("answered %s", body)
	}
}

func TestUninstallingAsksFirst(t *testing.T) {
	tc, _ := startAttached(t, "en", someState())
	tc.app.Press("id:nav-settings")
	tc.app.Press("id:service-uninstall")
	tc.app.WaitFor("text:Uninstall the background service?", time.Second)
	if len(tc.performed()) != 0 {
		t.Fatal("uninstalled before it was confirmed")
	}
	tc.app.Press("id:uninstall-confirm-yes")
	tc.app.WaitUntil(time.Second, func() bool { return len(tc.performed()) == 1 })
	if got := tc.performed(); got[0] != actionUninstall {
		t.Errorf("confirming did %v", got)
	}
}

func TestTheConsoleIsChineseByDefault(t *testing.T) {
	tc, _ := startAttached(t, "zh", someState())
	tc.app.WaitFor("text:流量入口", time.Second)
}

func TestTheLanguageButtonSwitchesTheWords(t *testing.T) {
	tc, _ := startAttached(t, "zh", someState())
	tc.app.WaitFor("text:流量入口", time.Second)
	tc.app.Press("id:bar-lang")
	tc.app.WaitFor("text:Ingress", time.Second)
}

// A sign-on that ends in a cookie is the sign-on window's, and is not asked
// a second time in the dialog.
func TestACookieSignOnIsLeftToItsWindow(t *testing.T) {
	sso := vgui.PromptView{ID: "s", Type: "url", URL: "https://idp", CookieName: "SESSION"}
	code := vgui.PromptView{ID: "c", Type: "totp"}
	if _, ok := askable([]vgui.PromptView{sso}); ok {
		t.Error("a cookie sign-on was asked in the dialog")
	}
	if p, ok := askable([]vgui.PromptView{sso, code}); !ok || p.ID != "c" {
		t.Errorf("asked %+v", p)
	}
}

func TestCaptchaClicksAreInThePicturesPixels(t *testing.T) {
	var buf bytes.Buffer
	png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 300, 150)))
	img, ok := decodeCaptcha("data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()))
	if !ok || img.width != 300 || img.height != 150 {
		t.Fatalf("decoded %v %dx%d", ok, img.width, img.height)
	}
	got := captchaAnswer([]click{{10, 20}, {250, 100}}, img)
	if want := `{"coordinates":[[10,20],[250,100]],"width":300,"height":150}`; got != want {
		t.Errorf("answer = %s, want %s", got, want)
	}
}

func TestSigningInAndOutOfTheGateway(t *testing.T) {
	st := someState()
	st.Session.Phase = client.PhaseIdle
	st.Session.Gateway = client.GatewayStatus{Configured: true, APIURL: "http://gw:8642"}
	tc, f := startAttached(t, "en", st)
	tc.app.Press("id:nav-gateway")
	tc.app.WaitFor("id:gateway-username", time.Second)
	tc.app.Type("id:gateway-username", "bob")
	tc.app.Type("id:gateway-password", "secret")
	tc.app.Press("id:gateway-signin")
	if body := f.sent(t, tc.app, "POST /api/gateway/login"); strings.TrimSpace(body) != `{"password":"secret","username":"bob"}` {
		t.Errorf("signed in with %s", body)
	}

	st.Session.Gateway.SignedIn, st.Session.Gateway.Username = true, "bob"
	next := *stateOf(tc)
	next.State = st
	tc.conn.update(func(s *connState) { *s = next })
	tc.app.WaitFor("id:gateway-pass-open", time.Second)
	tc.app.Press("id:gateway-pass-open")
	tc.app.WaitFor("id:gateway-pass-current", time.Second)
	tc.app.Type("id:gateway-pass-current", "secret")
	tc.app.Type("id:gateway-pass-new", "better")
	tc.app.Type("id:gateway-pass-again", "bettre")
	tc.app.Press("id:gateway-pass-save")
	tc.app.WaitFor("text:The new passwords do not match.", time.Second)
	f.mu.Lock()
	if _, sent := f.bodies["PUT /api/gateway/password"]; sent {
		t.Error("a mistyped password was sent")
	}
	f.mu.Unlock()
	tc.app.Press("id:gateway-pass-cancel")
	tc.app.WaitFor("id:gateway-signout", time.Second)
	tc.app.Press("id:gateway-signout")
	f.sent(t, tc.app, "POST /api/gateway/logout")
}

func TestAClientJSONBesideTheApplicationIsImported(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tc, f := startAttached(t, "en", vgui.State{Session: client.SessionStatus{Phase: client.PhaseSetup}}, t.TempDir(), dir)
	if body := f.sent(t, tc.app, "POST /api/bundle"); body != `{"version":1}` {
		t.Errorf("imported %q", body)
	}
	tc.app.WaitFor("text:Imported "+path, time.Second)

	// A gateway that is set up is not replaced by one lying about. Another
	// is imported by pasting it.
	tc, f = startAttached(t, "en", someState(), dir)
	tc.app.Press("id:nav-gateway")
	tc.app.WaitFor("id:bundle-toggle", time.Second)
	tc.app.Press("id:bundle-toggle")
	tc.app.WaitFor("id:bundle-text", time.Second)
	f.mu.Lock()
	_, early := f.bodies["POST /api/bundle"]
	f.mu.Unlock()
	if early {
		t.Fatal("it replaced a gateway in use without being asked")
	}
	tc.app.Type("id:bundle-text", `{"version":2}`)
	tc.app.Press("id:bundle-import")
	if body := f.sent(t, tc.app, "POST /api/bundle"); body != `{"version":2}` {
		t.Errorf("imported %q", body)
	}
}

func stateOf(tc *testConsole) *connState {
	st, _ := tc.conn.current()
	return &st
}
