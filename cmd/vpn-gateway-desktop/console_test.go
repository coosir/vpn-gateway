//go:build desktop

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"log/slog"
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
func startAttached(t *testing.T, lang string, st vgui.State) (*testConsole, *fakeService) {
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
		tc.conn.api = a
		tc.conn.act = func(x action) error {
			tc.mu.Lock()
			tc.done = append(tc.done, x)
			tc.mu.Unlock()
			return nil
		}
		return console(cx, tc.state, tc.conn, translator(lang))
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
	tc.app.WaitFor("text:Connected", time.Second)
	tc.app.Press("id:home-toggle")
	f.sent(t, tc.app, "POST /api/disconnect")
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
	tc.app.WaitFor("id:rule-value", time.Second)
	tc.app.Type("id:rule-value", "example.com")
	tc.app.Press("id:rule-add")
	tc.app.WaitFor("text:domain_suffix: example.com", time.Second)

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
		rules[0].DomainSuffix[0] != "example.com" || rules[0].Outbound != client.TargetProxy {
		t.Errorf("applied %s (%v)", body, err)
	}
}

func TestACodeIsAskedForAndSent(t *testing.T) {
	st := someState()
	st.Prompts = []vgui.PromptView{{ID: "p1", Tunnel: "corp", Type: "sms"}}
	tc, f := startAttached(t, "en", st)
	tc.app.WaitFor("text:SMS code", time.Second)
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
	tc.app.WaitFor("text:已连接", time.Second)
	tc.app.WaitFor("text:出站模式", time.Second)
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

func TestNewRules(t *testing.T) {
	r, err := newRule("port", "443, 8443", client.TargetDirect)
	if err != nil || len(r.Port) != 2 || r.Port[1] != 8443 || r.Outbound != client.TargetDirect {
		t.Errorf("port rule = %+v, %v", r, err)
	}
	if _, err := newRule("port", "https", client.TargetDirect); err == nil {
		t.Error("a port that is not a number was taken")
	}
	if _, err := newRule("domain", "  ", client.TargetDirect); err == nil {
		t.Error("a rule matching nothing was taken")
	}
	if s := ruleSummary(client.Rule{GeoIP: []string{"cn"}, Port: []int{80}}); s != "geoip: cn; port: 80" {
		t.Errorf("summary = %q", s)
	}
}
