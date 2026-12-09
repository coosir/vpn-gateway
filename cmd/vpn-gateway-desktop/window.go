//go:build desktop

package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// console is the window's content: the service's console when the service is
// there to drive, and otherwise what it takes to get it there.
func console(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
	return core.View{
		StyleFunc: func() core.Style {
			return core.Style{FlexGrow: 1, Background: ui.ColorsOf(cx).Background()}
		},
		Children: []core.Node{
			core.Show{
				When: func() bool { return state.Get().ready() },
				Then: func(cx *core.Scope) core.Node { return attachedView(cx, state, c, t) },
				Else: func(cx *core.Scope) core.Node { return setupView(cx, state, c, t) },
			},
		},
	}
}

// attachedView is the console of a service that is answering.
func attachedView(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
	return core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
		outdatedBanner(cx, state, c, t),
		core.WebView{
			Style:        core.Style{FlexGrow: 1},
			SourceFunc:   func() core.WebSource { return core.WebSrc(state.Get().Link) },
			OnOpenWindow: func(r core.WebWindowRequest) { openOutside(cx, r.URL) },
		},
	}}
}

// outdatedBanner offers to update a service older or newer than this
// application. Its interface may not be the one this application expects, so
// the offer stays in view until it is taken.
func outdatedBanner(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
	return core.Show{
		When: func() bool { st := state.Get(); return st.Service.Outdated },
		Then: func(cx *core.Scope) core.Node {
			colors := ui.ColorsOf(cx)
			return core.View{
				StyleFunc: func() core.Style {
					return core.Style{
						Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12,
						Padding:    core.Edges{Top: 8, Bottom: 8, Left: 16, Right: 16},
						Background: colors.Inset(),
					}
				},
				Children: []core.Node{
					grow(ui.Textf(func() string {
						st := state.Get()
						return t("service.outdated", st.Service.Version)
					}, 13, core.FontWeightNormal, colors.Text)),
					ui.Button{
						TextFunc: func() string { return t("service.upgrade") },
						Variant:  ui.ButtonPrimary,
						Size:     ui.SizeSmall,
						Busy:     func() bool { return state.Get().Busy == actionUpgrade },
						Disabled: func() bool { return state.Get().Busy != actionNone },
						OnPress:  func() { go c.perform(actionUpgrade) },
					},
				},
			}
		},
	}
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

// setupView puts the service in place: installing it, starting it, or saying
// what is being waited for.
func setupView(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
	colors := ui.ColorsOf(cx)
	step := core.NewMemo(cx, func() setupStep { return setupStepOf(*state.Get()) })

	title := func() string {
		switch step.Get() {
		case stepUnsupported:
			return t("setup.unsupported.title")
		case stepInstall:
			return t("setup.install.title")
		case stepForeign:
			return t("setup.foreign.title")
		case stepStart:
			return t("setup.start.title")
		case stepWaiting:
			return t("setup.waiting.title")
		}
		return t("setup.looking.title")
	}
	detail := func() string {
		switch step.Get() {
		case stepUnsupported:
			return t("setup.unsupported.detail")
		case stepInstall:
			return t("setup.install.detail")
		case stepForeign:
			return t("setup.foreign.detail")
		case stepStart:
			return t("setup.start.detail")
		case stepWaiting:
			return t("setup.waiting.detail")
		}
		return ""
	}
	// What pressing the button does, and what it says while it does it.
	act := func() action {
		switch step.Get() {
		case stepInstall, stepForeign:
			return actionInstall
		case stepStart:
			return actionStart
		}
		return actionNone
	}

	return core.View{
		Style: core.Style{FlexGrow: 1, JustifyContent: core.JustifyCenter, AlignItems: core.AlignCenter, Padding: core.All(32)},
		Children: []core.Node{
			core.View{Style: core.Style{MaxWidth: core.Pt(460), Gap: 14, AlignItems: core.AlignStretch}, Children: []core.Node{
				ui.Textf(title, 20, core.FontWeightSemibold, colors.Text),
				ui.Textf(detail, 14, core.FontWeightNormal, colors.Muted),
				core.Show{
					When: func() bool { return act() != actionNone },
					Then: func(cx *core.Scope) core.Node {
						return ui.Button{
							TestID: "setup-action",
							TextFunc: func() string {
								if act() == actionStart {
									return t("setup.start.button")
								}
								return t("setup.install.button")
							},
							BusyLabelFunc: func() string { return t("setup.busy") },
							Variant:       ui.ButtonPrimary,
							Busy:          func() bool { return state.Get().Busy != actionNone },
							Disabled: func() bool {
								st := state.Get()
								return st.Busy != actionNone || (act() == actionInstall && st.Service.Blocker != "")
							},
							OnPress: func() { what := act(); go c.perform(what) },
						}
					},
					Else: func(cx *core.Scope) core.Node {
						return core.View{Style: core.Style{AlignItems: core.AlignStart}, Children: []core.Node{ui.Spinner{}}}
					},
				},
				// Why installing would fail, said before anyone is asked for
				// an administrator password.
				ui.Textf(func() string {
					st := state.Get()
					if act() == actionInstall && st.Service.Blocker != "" {
						return st.Service.Blocker
					}
					return ""
				}, 13, core.FontWeightNormal, colors.Warn),
				ui.Textf(func() string { return state.Get().Err }, 13, core.FontWeightNormal, colors.Danger),
			}},
		},
	}
}

// grow lets a line of text take the room its row has left, and wrap there.
func grow(t core.Text) core.Text {
	t.Style.FlexGrow = 1
	t.Style.FlexShrink = core.Shrink(1)
	return t
}
