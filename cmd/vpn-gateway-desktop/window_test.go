//go:build desktop

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAFirstRunAsksToInstallTheService(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true}}, translator("en"))
	if v.Title != "Install the background service" || v.Button != "Install and start" {
		t.Errorf("a first run shows %q with %q", v.Title, v.Button)
	}
	if v.Action != actionInstall {
		t.Errorf("the button would %q", v.Action)
	}
}

func TestAStoppedServiceIsStartedNotReinstalled(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true}}, translator("en"))
	if v.Action != actionStart || v.Button != "Start service" {
		t.Errorf("a stopped service offers %q (%q)", v.Action, v.Button)
	}
}

func TestAServiceOfAnotherConfigurationIsInstalledOver(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true,
		Running: true, Foreign: true}}, translator("en"))
	if v.Action != actionInstall {
		t.Errorf("someone else's service offers %q", v.Action)
	}
}

// Where nothing can be pressed, the page shows that it is waiting rather than
// a button that does nothing.
func TestWaitingOffersNothingToPress(t *testing.T) {
	for _, st := range []connState{
		{},
		{Service: serviceInfo{Inspected: true}},
		{Service: serviceInfo{Inspected: true, Supported: true, Installed: true, Running: true}},
	} {
		if v := setupViewOf(st, translator("en")); v.Action != actionNone || v.Title == "" {
			t.Errorf("%+v: shows %q and offers %q", st.Service, v.Title, v.Action)
		}
	}
}

// An install that would fail says why before anyone is asked for an
// administrator password; the page disables the button that would ask.
func TestAnInstallThatWouldFailSaysWhyFirst(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true,
		Blocker: "could not find the vpn-gateway executable"}}, translator("en"))
	if v.Blocker != "could not find the vpn-gateway executable" {
		t.Errorf("the blocker reads %q", v.Blocker)
	}
	// Starting does not install anything, so what would stop an install is
	// not a reason to refuse it.
	v = setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true, Installed: true,
		Blocker: "could not find the vpn-gateway executable"}}, translator("en"))
	if v.Blocker != "" {
		t.Errorf("starting is refused for %q", v.Blocker)
	}
}

func TestAFailedInstallSaysWhy(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true},
		Err: "the service did not start"}, translator("en"))
	if v.Err != "the service did not start" {
		t.Errorf("the error reads %q", v.Err)
	}
}

func TestSomethingUnderWayShowsAsBusy(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true}, Busy: actionInstall},
		translator("en"))
	if !v.Busy || v.BusyLabel == "" {
		t.Errorf("an install under way shows busy=%v %q", v.Busy, v.BusyLabel)
	}
}

func TestTheSetupScreenIsChineseByDefault(t *testing.T) {
	v := setupViewOf(connState{Service: serviceInfo{Inspected: true, Supported: true}}, translator("zh"))
	if v.Title != "安装后台服务" || v.Button != "安装并启动" || v.Lang != "zh" {
		t.Errorf("the Chinese setup screen shows %q / %q / %q", v.Title, v.Button, v.Lang)
	}
}

// The page reads the view by these names; renaming a field in Go would
// otherwise leave it blank without any error.
func TestThePageReadsTheNamesTheViewIsSentUnder(t *testing.T) {
	raw, err := json.Marshal(setupView{})
	if err != nil {
		t.Fatal(err)
	}
	page, err := frontend.ReadFile("frontend/index.html")
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for name := range fields {
		if !strings.Contains(string(page), "v."+name) {
			t.Errorf("the page never reads %q", name)
		}
	}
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
