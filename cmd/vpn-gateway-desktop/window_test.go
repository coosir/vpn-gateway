//go:build desktop

package main

import (
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestMain(m *testing.M) { nsgotest.Main(m) }

// testConsole shows the window's content over a state the test controls,
// with a connection whose actions are recorded rather than performed.
type testConsole struct {
	app   *nsgotest.App
	state *core.Signal[*connState]
	conn  *conn

	mu   sync.Mutex
	done []action
}

func startConsole(t *testing.T, lang string, st connState) *testConsole {
	t.Helper()
	tc := &testConsole{}
	tc.app = nsgotest.Start(t, func(cx *core.Scope) core.Node {
		tc.state = core.NewSignal(cx, &st)
		tc.conn = newConn(t.TempDir()+"/client.yaml", slog.New(slog.DiscardHandler), func(next connState) {
			cx.Post(func() { tc.state.Set(&next) })
		})
		tc.conn.state = st
		tc.conn.act = func(a action) error {
			tc.mu.Lock()
			tc.done = append(tc.done, a)
			tc.mu.Unlock()
			return nil
		}
		return console(cx, tc.state, tc.conn, newUIPrefs(cx, "", lang))
	}, nsgotest.Size(920, 620))
	return tc
}

func (tc *testConsole) performed() []action {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return append([]action(nil), tc.done...)
}

func TestAFirstRunAsksToInstallTheService(t *testing.T) {
	tc := startConsole(t, "en", connState{Service: serviceInfo{Inspected: true, Supported: true}})
	tc.app.WaitFor("text:Install the background service", time.Second)

	tc.app.Press("role:button Install and start")
	tc.app.WaitUntil(time.Second, func() bool { return len(tc.performed()) == 1 })
	if got := tc.performed(); got[0] != actionInstall {
		t.Errorf("pressing install did %v", got)
	}
}

func TestAStoppedServiceIsStartedNotReinstalled(t *testing.T) {
	tc := startConsole(t, "en", connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true}})
	tc.app.WaitFor("text:The background service is stopped", time.Second)

	tc.app.Press("role:button Start service")
	tc.app.WaitUntil(time.Second, func() bool { return len(tc.performed()) == 1 })
	if got := tc.performed(); got[0] != actionStart {
		t.Errorf("pressing start did %v", got)
	}
}

// An install that would fail says why before anyone is asked for an
// administrator password, and the button that would ask is not offered.
func TestAnInstallThatWouldFailSaysWhyFirst(t *testing.T) {
	tc := startConsole(t, "en", connState{Service: serviceInfo{Inspected: true, Supported: true,
		Blocker: "could not find the vpn-gateway executable"}})
	tc.app.WaitFor("text:could not find the vpn-gateway executable", time.Second)
	if tc.app.Enabled("id:setup-action") {
		t.Error("install was offered although it would fail")
	}
}

func TestAFailedInstallSaysWhy(t *testing.T) {
	tc := startConsole(t, "en", connState{Service: serviceInfo{Inspected: true, Supported: true},
		Err: "the service did not start"})
	tc.app.WaitFor("text:the service did not start", time.Second)
}

func TestTheSetupScreenIsChineseByDefault(t *testing.T) {
	tc := startConsole(t, "zh", connState{Service: serviceInfo{Inspected: true, Supported: true}})
	tc.app.WaitFor("text:安装后台服务", time.Second)
	tc.app.WaitFor("role:button 安装并启动", time.Second)
}

func TestSetupSteps(t *testing.T) {
	for _, c := range []struct {
		name string
		st   connState
		want setupStep
	}{
		{"before looking", connState{}, stepLooking},
		{"nothing to install with", connState{Service: serviceInfo{Inspected: true}}, stepUnsupported},
		{"not installed", connState{Service: serviceInfo{Inspected: true, Supported: true}}, stepInstall},
		{"someone else's", connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true,
			Running: true, Foreign: true}}, stepForeign},
		{"stopped", connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true}}, stepStart},
		{"starting up", connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true,
			Running: true}}, stepWaiting},
	} {
		if got := setupStepOf(c.st); got != c.want {
			t.Errorf("%s: step = %v, want %v", c.name, got, c.want)
		}
	}
}
