//go:build desktop

package main

import (
	"context"
	"strconv"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// homePane is the connection's card and the background service.
func homePane(cx *core.Scope, k *ctl) []core.Node {
	toggling := core.NewSignal(cx, false)
	phase := func() client.Phase { return phaseOf(k.st()) }

	press := func() {
		st := k.st()
		switch {
		case mustSignIn(st):
			k.pane.Set(paneGateway)
		case canStop(phase(), st.Session.LastError):
			k.run(toggling, nil, "", func(ctx context.Context, a *api) error { return a.Disconnect(ctx) })
		case phase() != client.PhaseConnecting:
			k.run(toggling, nil, "", func(ctx context.Context, a *api) error { return a.Connect(ctx) })
		}
	}

	offline := banner(cx, "danger", func() bool {
		return phase() == client.PhaseFailed && k.st().Session.LastError != ""
	}, func() string { return k.st().Session.LastError })

	return []core.Node{
		offline,
		heroCard(cx, k, phase, toggling, press),
		serviceBanner(cx, k),
	}
}

// heroCard is the connection: its state, the button that changes it, and how
// traffic gets in and which tunnels carry it.
func heroCard(cx *core.Scope, k *ctl, phase func() client.Phase, toggling *core.Signal[bool], press func()) core.Node {
	t := k.t
	orb := core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Width: core.Pt(44), Height: core.Pt(44), CornerRadius: radiusLg, Background: p.inset,
				BorderWidth: 1, BorderColor: p.hair,
				AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.Shrink(0)}
			switch phase() {
			case client.PhaseConnected:
				s.Background, s.BorderColor = p.liveBg, p.liveBorder
			case client.PhaseConnecting:
				s.Background, s.BorderColor = p.amberBg, p.amberBorder
			case client.PhaseFailed:
				s.Background, s.BorderColor = p.downBg, p.downBorder
			}
			return s
		},
		Children: []core.Node{core.Icon{SVG: materialIcon("check"), StyleFunc: func() core.Style {
			return core.Style{Width: core.Pt(22), Height: core.Pt(22), Color: pillColor(pal(cx), phase())}
		}}},
	}

	sub := func() string {
		switch phase() {
		case client.PhaseSetup:
			return t("home.phaseSetupSub")
		case client.PhaseConnecting:
			// Tried again and again: why it was lost says more.
			if e := k.st().Session.LastError; e != "" {
				return e
			}
			return t("home.phaseConnectingSub")
		case client.PhaseConnected:
			return t("home.phaseConnectedSub")
		case client.PhaseFailed:
			if e := k.st().Session.LastError; e != "" {
				return e
			}
			return t("home.phaseFailedSub")
		}
		if mustSignIn(k.st()) {
			return t("home.phaseSignedOutSub")
		}
		return t("home.phaseIdleSub")
	}

	stops := func() bool { return canStop(phase(), k.st().Session.LastError) }
	text := func() string { return masterText(t, k.st(), toggling.Get()) }
	masterInk := func(p palette) core.Color {
		switch {
		case stops():
			return p.down
		case phase() == client.PhaseConnecting:
			return p.dim
		}
		return p.onAccent
	}
	master := core.View{
		Role: core.RoleButton, TestID: "home-toggle",
		LabelFunc: text,
		Disabled:  func() bool { return (phase() == client.PhaseConnecting && !stops()) || toggling.Get() },
		Focusable: func() bool { return true },
		OnPress: func(core.PressEvent) {
			if !toggling.GetUntracked() {
				press()
			}
		},
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Gap: 8, FlexShrink: core.Shrink(0),
				MinHeight: core.Pt(heightLg), MinWidth: core.Pt(128), Padding: core.Edges{Left: 18, Right: 18}, CornerRadius: radius,
				BorderWidth: 1, BorderColor: p.accent, Background: p.accent, Shadows: shadowControl(p), Cursor: core.CursorPointer,
				Active: &core.Style{Background: p.accentPressed, BorderColor: p.accentPressed}, FocusVisible: focusRing(p),
			}
			switch {
			case stops():
				// Connecting is what the page is for; disconnecting is there
				// when it is wanted.
				s.Background, s.BorderColor = p.downBg, p.downBorder
				s.Active = &core.Style{Background: p.pressed}
			case phase() == client.PhaseConnecting:
				s.Background, s.BorderColor, s.Shadows = p.inset, p.hair, nil
				s.Active, s.Cursor = nil, core.CursorWait
			}
			return s
		},
		Children: []core.Node{
			core.Icon{
				SVGFunc: func() *core.SVG {
					if !stops() && !mustSignIn(k.st()) && (phase() == client.PhaseConnecting || phase() == client.PhaseFailed) {
						return materialIcon("spin")
					}
					return materialIcon("power")
				},
				StyleFunc: func() core.Style {
					return core.Style{Width: core.Pt(16), Height: core.Pt(16), Color: masterInk(pal(cx))}
				},
			},
			label(cx, text, func(p palette) core.Style {
				return core.Style{FontSize: 13.5, FontWeight: core.FontWeightSemibold, Color: masterInk(p)}
			}),
		},
	}

	stat := func(name string, value func() string) core.Node {
		return core.View{Style: core.Style{Gap: 3, MinWidth: core.Pt(0)}, Children: []core.Node{
			label(cx, func() string { return t(name) }, func(p palette) core.Style {
				return core.Style{FontSize: 12, Color: p.dim}
			}),
			oneLine(label(cx, value, inkText(14, core.FontWeightSemibold))),
		}}
	}

	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := cardStyle(p)
			s.BorderColor = p.tintBorder
			s.Gradients = []core.Gradient{{Angle: 145, Stops: []core.ColorStop{{Color: p.surface}, {Color: p.tint}}}}
			s.Padding, s.Gap = core.Edges{Top: 22, Bottom: 22, Left: 24, Right: 24}, 20
			return s
		},
		Children: []core.Node{
			wrapRow(16,
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
					orb,
					core.View{Style: core.Style{Gap: 3, FlexShrink: core.Shrink(1)}, Children: []core.Node{
						label(cx, func() string { return t("phase." + string(phase())) }, inkText(18, core.FontWeightSemibold)),
						label(cx, sub, dimText(12.5)),
					}},
				}},
				master,
			),
			core.View{
				StyleFunc: func() core.Style {
					p := pal(cx)
					return core.Style{Display: core.DisplayGrid, GridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", Gap: 12,
						Padding: core.Edges{Top: 18}, Borders: core.Edges{Top: 1}, BorderColor: p.hair}
				},
				Children: []core.Node{
					stat("home.statIngress", func() string {
						c := k.st().Client
						switch {
						case c.TUN:
							return t("bar.tun")
						case c.Proxy:
							return t("bar.proxy")
						}
						return t("bar.none")
					}),
					stat("home.statTunnels", func() string {
						up, wanted := tunnelsUp(k.st())
						return strconv.Itoa(up) + " / " + strconv.Itoa(wanted)
					}),
				},
			},
		},
	}
}

func masterText(t func(string, ...any) string, st vgui.State, busy bool) string {
	p := phaseOf(st)
	stops := canStop(p, st.Session.LastError)
	switch {
	case stops && busy:
		return t("home.disconnecting")
	case stops:
		return t("home.disconnect")
	case p == client.PhaseConnecting || busy:
		return t("home.connecting")
	case p == client.PhaseSetup:
		return t("home.importNow")
	case mustSignIn(st):
		return t("home.signIn")
	case p == client.PhaseFailed:
		return t("home.retry")
	}
	return t("home.connect")
}

// serviceBanner is the background service: running, or a version apart from
// this application and offering to update it.
func serviceBanner(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	svc := func() serviceInfo { return k.state.Get().Service }
	busy := func() action { return k.state.Get().Busy }
	confirming := core.NewSignal(cx, false)
	return core.View{Children: []core.Node{
		core.View{
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Direction: core.Row, Wrap: core.Wrap, AlignItems: core.AlignCenter, JustifyContent: core.JustifySpaceBetween,
					Gap: 16, Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
					Padding: core.Edges{Top: 18, Bottom: 18, Left: 20, Right: 20}, Shadows: shadowSm(p)}
				if svc().Outdated {
					s.BorderColor, s.Background = p.amberBorder, p.amberBg
				}
				return s
			},
			Children: []core.Node{
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignStart, Gap: 14, FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(320), MaxWidth: core.Pt(700)}, Children: []core.Node{
					serviceIcon(cx, "shield"),
					core.View{Style: core.Style{Gap: 4, FlexShrink: core.Shrink(1)}, Children: []core.Node{
						row(8,
							label(cx, func() string { return t("service.title") }, inkText(14, core.FontWeightSemibold)),
							badge(cx, func() string {
								if svc().Outdated {
									return t("service.outdatedBadge")
								}
								return t("service.runningShort")
							}, func() string {
								if svc().Outdated {
									return tagAmber
								}
								return tagLive
							}, false),
						),
						label(cx, func() string {
							s := svc()
							switch {
							case s.Outdated && s.Version == "":
								return t("service.outdatedUnknownDesc")
							case s.Outdated:
								return t("service.outdatedDesc", s.Version)
							}
							return t("service.why")
						}, func(p palette) core.Style { return core.Style{FontSize: 12, Color: p.dim, LineHeightMultiple: 1.45} }),
					}},
				}},
				row(8,
					core.Show{When: func() bool { return svc().Outdated }, Then: func(cx *core.Scope) core.Node {
						return act{TestID: "service-update", Kind: btnPrimary, Text: func() string {
							if busy() == actionUpgrade {
								return t("service.updatingShort")
							}
							return t("service.update")
						}, Disabled: func() bool { return busy() != actionNone }, OnPress: func() { go k.conn.perform(actionUpgrade) }}
					}},
					act{TestID: "service-uninstall", Kind: btnQuiet, Text: func() string {
						if busy() == actionUninstall {
							return t("service.uninstallingShort")
						}
						return t("service.uninstall")
					}, Disabled: func() bool { return busy() != actionNone || !svc().Supported }, OnPress: func() { confirming.Set(true) }},
				),
			},
		},
		uninstallConfirm(cx, k, confirming),
	}}
}

// uninstallConfirm asks before the service is removed: every connection goes
// with it.
func uninstallConfirm(cx *core.Scope, k *ctl, open *core.Signal[bool]) core.Node {
	t := k.t
	return modal(cx, open.Get, 460, "uninstall-confirm", func(cx *core.Scope) []core.Node {
		return []core.Node{
			modalTitle(cx, func() string { return t("service.uninstallConfirm") }),
			label(cx, func() string { return t("service.uninstallConfirmDesc") }, func(p palette) core.Style {
				return core.Style{FontSize: 13, Color: p.dim, LineHeightMultiple: 1.6}
			}),
			row(8, spacer(),
				act{Kind: btnQuiet, Text: func() string { return t("cancel") }, OnPress: func() { open.Set(false) }},
				act{TestID: "uninstall-confirm-yes", Kind: btnDanger, Text: func() string { return t("service.uninstall") },
					OnPress: func() { open.Set(false); go k.conn.perform(actionUninstall) }},
			),
		}
	})
}
