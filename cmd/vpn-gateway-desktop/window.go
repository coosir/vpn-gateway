//go:build desktop

package main

import (
	"github.com/egoist/mygo"
)

// setupURL is this application's own page, shown while there is no service
// to drive. It is in the console's look, so the window does not change
// character when the service's console replaces it.
const setupURL = "/"

// setupChanged carries each new setup view to the page.
var setupChanged = mygo.NewEvent[setupView]("setup")

// setupView is everything the setup page shows, words included: the page
// only lays it out, so the decisions and the language stay in Go, where they
// can be checked without a window.
type setupView struct {
	Lang   string `json:"lang"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	// Action is what the button does, empty when there is nothing to press
	// and the page shows that it is waiting instead.
	Action action `json:"action"`
	Button string `json:"button"`
	Busy   bool   `json:"busy"`
	// BusyLabel is what the button says while it works.
	BusyLabel string `json:"busyLabel"`
	// Blocker says why installing would fail, before anyone is asked for an
	// administrator password; the button is disabled meanwhile.
	Blocker string `json:"blocker"`
	Err     string `json:"error"`
}

// setupStep is what the window asks for when there is no service to drive.
type setupStep int

const (
	stepLooking setupStep = iota
	stepUnsupported
	stepInstall
	stepForeign
	stepStart
	stepWaiting
)

// setupStepOf works out which step a state is at.
func setupStepOf(st connState) setupStep {
	svc := st.Service
	switch {
	case !svc.Inspected:
		return stepLooking
	case !svc.Supported:
		// Nothing here can install it; the service is started some other
		// way and this waits for it to answer.
		return stepUnsupported
	case !svc.Installed:
		return stepInstall
	case svc.Foreign:
		return stepForeign
	case !svc.Running:
		return stepStart
	}
	return stepWaiting
}

func setupViewOf(st connState, t func(string, ...any) string) setupView {
	v := setupView{
		Lang:      t("lang"),
		Busy:      st.Busy != actionNone,
		BusyLabel: t("setup.busy"),
		Err:       st.Err,
	}
	switch setupStepOf(st) {
	case stepUnsupported:
		v.Title, v.Detail = t("setup.unsupported.title"), t("setup.unsupported.detail")
	case stepInstall:
		v.Title, v.Detail = t("setup.install.title"), t("setup.install.detail")
		v.Action, v.Button = actionInstall, t("setup.install.button")
	case stepForeign:
		v.Title, v.Detail = t("setup.foreign.title"), t("setup.foreign.detail")
		v.Action, v.Button = actionInstall, t("setup.install.button")
	case stepStart:
		v.Title, v.Detail = t("setup.start.title"), t("setup.start.detail")
		v.Action, v.Button = actionStart, t("setup.start.button")
	case stepWaiting:
		v.Title, v.Detail = t("setup.waiting.title"), t("setup.waiting.detail")
	default:
		v.Title = t("setup.looking.title")
	}
	if v.Action == actionInstall {
		v.Blocker = st.Service.Blocker
	}
	return v
}

// setupService is what the setup page calls.
type setupService struct{ sh *shell }

// View returns what the page shows now; later views arrive as the "setup"
// event.
func (s *setupService) View() setupView {
	st, _ := s.sh.c.current()
	return setupViewOf(st, s.sh.t)
}

// Act does what the page's button offers in the state the service is in now,
// not what the page thought it offered: a page a moment behind cannot install
// over a service that has just started. It returns once that is done.
func (s *setupService) Act() {
	st, _ := s.sh.c.current()
	v := setupViewOf(st, s.sh.t)
	if v.Action == actionNone || v.Busy || v.Blocker != "" {
		return
	}
	s.sh.c.perform(v.Action)
}
