//go:build desktop

package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// console is the window's content: the top bar over the service's console
// when the service is there to drive, and otherwise over what it takes to get
// it there.
func console(cx *core.Scope, state *core.Signal[*connState], c *conn, prefs *uiPrefs) core.Node {
	return core.View{
		StyleFunc: func() core.Style { p := pal(cx); return core.Style{FlexGrow: 1, Background: p.bg} },
		Children: []core.Node{
			topBar(cx, state, prefs),
			core.Show{
				When: func() bool { return state.Get().ready() },
				Then: func(cx *core.Scope) core.Node { return attachedView(cx, state, c, prefs) },
				Else: func(cx *core.Scope) core.Node { return setupView(cx, state, c, prefs.t) },
			},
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
// what is being waited for, on a card like the web interface's service
// banner.
func setupView(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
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
	// What pressing the button does.
	what := func() action {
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
			core.View{
				StyleFunc: func() core.Style {
					s := cardStyle(pal(cx))
					s.Width, s.MaxWidth, s.Gap, s.Padding = core.Pt(480), core.Pct(100), 14, core.All(24)
					return s
				},
				Children: []core.Node{
					row(12,
						serviceIcon(cx, "shield"),
						growing(label(cx, title, inkText(16, core.FontWeightBold))),
					),
					label(cx, detail, func(p palette) core.Style { return core.Style{FontSize: 13, Color: p.dim, LineHeightMultiple: 1.5} }),
					core.Show{
						When: func() bool { return what() != actionNone },
						Then: func(cx *core.Scope) core.Node {
							return row(8, spacer(), act{
								TestID: "setup-action", Kind: btnPrimary,
								Text: func() string {
									switch {
									case state.Get().Busy != actionNone:
										return t("setup.busy")
									case what() == actionStart:
										return t("setup.start.button")
									}
									return t("setup.install.button")
								},
								Disabled: func() bool {
									st := state.Get()
									return st.Busy != actionNone || (what() == actionInstall && st.Service.Blocker != "")
								},
								OnPress: func() { w := what(); go c.perform(w) },
							})
						},
						Else: func(cx *core.Scope) core.Node {
							return core.View{Style: core.Style{AlignItems: core.AlignStart}, Children: []core.Node{ui.Spinner{}}}
						},
					},
					// Why installing would fail, said before anyone is asked
					// for an administrator password.
					banner(cx, "warn", func() bool {
						st := state.Get()
						return what() == actionInstall && st.Service.Blocker != ""
					}, func() string { return state.Get().Service.Blocker }),
					banner(cx, "danger", func() bool { return state.Get().Err != "" }, func() string { return state.Get().Err }),
				},
			},
		},
	}
}

// serviceIcon is the web interface's .service-icon: an icon on a tinted
// tile.
func serviceIcon(cx *core.Scope, name string) core.Node {
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Width: core.Pt(38), Height: core.Pt(38), CornerRadius: 10, Background: p.primaryBg,
				AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.Shrink(0)}
		},
		Children: []core.Node{icon(cx, name, 20, func(p palette) core.Color { return p.primary })},
	}
}
