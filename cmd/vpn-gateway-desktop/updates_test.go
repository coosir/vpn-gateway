//go:build desktop

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/updater"

	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

func TestTheUpdateSettingsAreAccepted(t *testing.T) {
	if err := updater.Configure(updateConfig()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { updater.Configure(updater.Config{}) })
	if s := updateConfig().Schedule; !s.Checks || s.Downloads {
		t.Errorf("schedule = %+v; an update is offered, never downloaded unasked", *s)
	}
}

// A newer version is offered in the window's language, and installed only
// once somebody says so.
func TestANewVersionIsOfferedFirst(t *testing.T) {
	tc, _ := startAttached(t, "zh", someState())
	next := "v1.0 build(9999)"
	tc.app.Update = func(bool) core.UpdateCheck {
		return core.UpdateCheck{Managed: updater.ManagedSelf, App: "vpn-gateway", Current: version.Full(), Version: next, URL: "https://example.com/x.exe",
			Download: "https://example.com/x.exe", Size: 1, SHA256: strings.Repeat("0", 64)}
	}
	tc.app.Press("id:nav-settings")
	tc.app.Press("id:update-check")
	tc.app.WaitUntil(2*time.Second, func() bool { return len(tc.app.Alerts()) == 1 })
	a := tc.app.Alerts()[0]
	if !strings.Contains(a.Message, next) || !strings.Contains(a.Message, version.Full()) || a.Actions[0].Label != "更新" || a.Actions[1].Label != "稍后" {
		t.Errorf("offered %+v", a)
	}
	tc.app.Answer(1)
	if tc.app.Restarts != 0 {
		t.Error("restarted after being told later")
	}
	tc.app.WaitFor("text:查看更新", time.Second)

	// From any pane, beside the version.
	tc.app.Press("id:nav-home")
	tc.app.WaitFor("text:有新版本", time.Second)
	tc.app.Press("id:rail-update")
	tc.app.WaitUntil(2*time.Second, func() bool { return len(tc.app.Alerts()) == 1 })
	tc.app.Answer(1)
}

func TestTheTrayChecksForUpdates(t *testing.T) {
	tm := &trayMenu{t: translator("zh")}
	checked := false
	for _, it := range tm.items(nil, nil, func() { checked = true }, nil) {
		if it.Label == "检查更新…" {
			it.OnSelect()
		}
	}
	if !checked {
		t.Error("the tray has no way to check")
	}
	if n := len(tm.items(nil, nil, nil, nil)); n != 7 {
		t.Errorf("%d items in a copy that does not update itself", n)
	}
}
