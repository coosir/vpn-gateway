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
	st.Mode = client.ModeRule
	st.Session.Phase = client.PhaseConnected
	st.Session.ServerName = "corp"
	st.AllNodes = []vgui.NodeView{
		{CustomNode: client.CustomNode{ID: "a", Name: "Tokyo", Type: "trojan", Server: "t.example", Port: 443}},
	}
	return st
}

func TestTheHomePageDisconnects(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.WaitFor("text:Traffic Routing Mode", time.Second)
	tc.app.Press("id:home-toggle")
	f.sent(t, tc.app, "POST /api/disconnect")
}

func TestAModeCardSetsTheMode(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:mode-global")
	if body := f.sent(t, tc.app, "POST /api/mode"); !strings.Contains(body, client.ModeGlobal) {
		t.Errorf("mode %s", body)
	}
}

func TestChoosingANodeTellsTheService(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:nav-nodes")
	tc.app.WaitFor("text:Tokyo", time.Second)
	tc.app.Press("id:node-a")
	if body := f.sent(t, tc.app, "POST /api/nodes/select"); !strings.Contains(body, `"a"`) {
		t.Errorf("selected %s", body)
	}
}

func TestARuleIsAppliedOnlyWhenAsked(t *testing.T) {
	tc, f := startAttached(t, "en", someState())
	tc.app.Press("id:nav-rules")
	tc.app.Press("id:rules-add")
	tc.app.WaitFor("id:rule-value", time.Second)
	tc.app.Type("id:rule-value", "example.com")

	f.mu.Lock()
	_, early := f.bodies["PUT /api/proxy-rules"]
	f.mu.Unlock()
	if early {
		t.Fatal("the rule was sent before Apply")
	}
	tc.app.Press("id:rules-apply")
	body := f.sent(t, tc.app, "PUT /api/proxy-rules")
	var rules []client.Rule
	if err := json.Unmarshal([]byte(body), &rules); err != nil || len(rules) != 1 ||
		len(rules[0].DomainSuffix) != 1 || rules[0].DomainSuffix[0] != "example.com" || rules[0].Outbound != client.TargetProxy {
		t.Errorf("applied %s (%v)", body, err)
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
	tc.app.WaitFor("text:路由模式切换", time.Second)
}

func TestTheLanguageButtonSwitchesTheWords(t *testing.T) {
	tc, _ := startAttached(t, "zh", someState())
	tc.app.WaitFor("text:路由模式切换", time.Second)
	tc.app.Press("id:bar-lang")
	tc.app.WaitFor("text:Traffic Routing Mode", time.Second)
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

func TestRuleDrafts(t *testing.T) {
	r := client.Rule{Port: []int{443, 8443}, GeoIP: []string{"cn"}, Outbound: client.TargetDirect}
	d := draftOf(r)
	if len(d.Matchers) != 2 || d.Matchers[0] != [2]string{"geoip", "cn"} || d.Matchers[1] != [2]string{"port", "443, 8443"} {
		t.Fatalf("draft = %+v", d)
	}
	d.Matchers = append(d.Matchers, [2]string{"port", "https"}, [2]string{"domain", "  "})
	back := ruleOf(d)
	if len(back.Port) != 2 || back.Port[1] != 8443 || len(back.Domain) != 0 || back.Outbound != client.TargetDirect {
		t.Errorf("rule = %+v", back)
	}
}

func TestSigningInAndOutOfTheGateway(t *testing.T) {
	st := someState()
	st.Session.Gateway = client.GatewayStatus{Configured: true, Enabled: true, Phase: client.GatewayFailed, APIURL: "http://gw:8642"}
	tc, f := startAttached(t, "en", st)
	tc.app.WaitFor("text:Signed out >> nth=0", time.Second)
	tc.app.Press("id:home-gw-manage")
	tc.app.WaitFor("id:gateway-username", time.Second)
	tc.app.Type("id:gateway-username", "bob")
	tc.app.Type("id:gateway-password", "secret")
	tc.app.Press("id:gateway-signin")
	if body := f.sent(t, tc.app, "POST /api/gateway/login"); strings.TrimSpace(body) != `{"address":"http://gw:8642","password":"secret","username":"bob"}` {
		t.Errorf("signed in with %s", body)
	}

	st.Session.Gateway.SignedIn, st.Session.Gateway.Username, st.Session.Gateway.Phase = true, "bob", client.GatewayConnected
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
	tc, f := startAttached(t, "en", someState(), t.TempDir(), dir)
	if body := f.sent(t, tc.app, "POST /api/bundle"); body != `{"version":1}` {
		t.Errorf("imported %q", body)
	}
	tc.app.WaitFor("text:Imported "+path, time.Second)

	// A gateway that is set up is not replaced by one lying about; it is
	// offered.
	st := someState()
	st.Session.Gateway = client.GatewayStatus{Configured: true, Enabled: true, SignedIn: true, Phase: client.GatewayConnected}
	tc, f = startAttached(t, "en", st, dir)
	tc.app.Press("id:nav-gateway")
	tc.app.WaitFor("id:bundle-toggle", time.Second)
	tc.app.Press("id:bundle-toggle")
	tc.app.WaitFor("id:bundle-beside", time.Second)
	f.mu.Lock()
	_, early := f.bodies["POST /api/bundle"]
	f.mu.Unlock()
	if early {
		t.Fatal("it replaced a gateway in use without being asked")
	}
	tc.app.Press("id:bundle-beside")
	f.sent(t, tc.app, "POST /api/bundle")
}

func stateOf(tc *testConsole) *connState {
	st, _ := tc.conn.current()
	return &st
}
