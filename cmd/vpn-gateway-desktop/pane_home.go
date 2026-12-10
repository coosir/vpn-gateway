//go:build desktop

package main

import (
	"context"
	"strconv"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// homePane is the web interface's home: the connection's hero card, the
// routing mode, the enterprise gateway and the background service.
func homePane(cx *core.Scope, k *ctl) []core.Node {
	toggling := core.NewSignal(cx, false)
	switching := core.NewSignal(cx, false)
	phase := func() client.Phase { return shownPhase(k.st()) }

	press := func() {
		switch phase() {
		case client.PhaseConnected:
			k.run(toggling, nil, "", func(ctx context.Context, a *api) error { return a.Disconnect(ctx) })
		case client.PhaseConnecting:
		default:
			k.run(toggling, nil, "", func(ctx context.Context, a *api) error { return a.Connect(ctx) })
		}
	}

	offline := banner(cx, "danger", func() bool {
		return phase() == client.PhaseFailed && k.st().Session.LastError != ""
	}, func() string { return k.st().Session.LastError })

	return []core.Node{
		offline,
		heroCard(cx, k, phase, toggling, press),
		modeSection(cx, k),
		gatewayCard(cx, k, switching, true),
		serviceBanner(cx, k),
	}
}

// heroCard is the status orb, the master button and the four facts under
// them.
func heroCard(cx *core.Scope, k *ctl, phase func() client.Phase, toggling *core.Signal[bool], press func()) core.Node {
	t := k.t
	orb := core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Width: core.Pt(44), Height: core.Pt(44), CornerRadius: radiusLg, Background: p.hair,
				AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Shadows: shadowSm(p), FlexShrink: core.Shrink(0),
				Transition: core.Transition{Duration: 250 * time.Millisecond}}
			glow := func(c core.Color, hexv uint32, a float32) {
				s.Background = c
				s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 14, Color: core.RGBA(hexv, a)}}
			}
			switch phase() {
			case client.PhaseConnected:
				glow(p.live, 0x10b981, 0.35)
			case client.PhaseConnecting:
				glow(p.amber, 0xf59e0b, 0.4)
			case client.PhaseFailed:
				glow(p.down, 0xef4444, 0.35)
			}
			return s
		},
		Children: []core.Node{core.Icon{SVG: webIcon("check"), StyleFunc: func() core.Style {
			p := pal(cx)
			c := p.dim
			if phase() != client.PhaseIdle {
				c = p.onAccent
			}
			return core.Style{Width: core.Pt(22), Height: core.Pt(22), Color: c}
		}}},
	}

	sub := func() string {
		switch phase() {
		case client.PhaseConnecting:
			return t("home.phaseConnectingSub")
		case client.PhaseConnected:
			return t("home.phaseConnectedSub")
		case client.PhaseFailed:
			if e := k.st().Session.LastError; e != "" {
				return e
			}
			return t("home.phaseFailedSub")
		}
		return t("home.phaseIdleSub")
	}

	master := core.View{
		Role: core.RoleButton, TestID: "home-toggle",
		LabelFunc: func() string { return masterText(t, phase(), toggling.Get()) },
		Disabled:  func() bool { return phase() == client.PhaseConnecting || toggling.Get() },
		Focusable: func() bool { return true },
		OnPress: func(core.PressEvent) {
			if !toggling.GetUntracked() {
				press()
			}
		},
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, FlexShrink: core.Shrink(0),
				Padding: core.Edges{Top: 10, Bottom: 10, Left: 24, Right: 24}, CornerRadius: 30, Cursor: core.CursorPointer,
				Gradients:  []core.Gradient{core.LinearGradient(135, p.primary, p.primaryActive)},
				Shadows:    []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 12, Color: core.RGBA(0x2080f0, 0.28)}},
				Transition: core.Transition{Duration: 200 * time.Millisecond},
				Hover: &core.Style{Gradients: []core.Gradient{core.LinearGradient(135, p.primaryHover, p.primary)},
					Transform: core.Transform{TranslateY: -1}},
			}
			switch phase() {
			case client.PhaseConnecting:
				s.Gradients = []core.Gradient{core.LinearGradient(135, rgb(0xf59e0b), rgb(0xd97706))}
				s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 14, Color: core.RGBA(0xf59e0b, 0.35)}}
				s.Hover, s.Cursor = nil, core.CursorWait
			case client.PhaseConnected:
				s.Gradients = []core.Gradient{core.LinearGradient(135, rgb(0xef4444), rgb(0xdc2626))}
				s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 12, Color: core.RGBA(0xef4444, 0.28)}}
				s.Hover = &core.Style{Gradients: []core.Gradient{core.LinearGradient(135, rgb(0xf87171), rgb(0xef4444))},
					Transform: core.Transform{TranslateY: -1}}
			}
			return s
		},
		Children: []core.Node{
			core.Icon{
				SVGFunc: func() *core.SVG {
					if phase() == client.PhaseConnecting || phase() == client.PhaseFailed {
						return webIcon("spin")
					}
					return webIcon("power")
				},
				StyleFunc: func() core.Style { return core.Style{Width: core.Pt(18), Height: core.Pt(18), Color: pal(cx).onAccent} },
			},
			label(cx, func() string { return masterText(t, phase(), toggling.Get()) }, func(p palette) core.Style {
				return core.Style{FontSize: 14, FontWeight: core.FontWeightBold, Color: p.onAccent}
			}),
		},
	}

	stat := func(name string, value func() string) core.Node {
		return core.View{Style: core.Style{Gap: 3, MinWidth: core.Pt(0)}, Children: []core.Node{
			label(cx, func() string { return t(name) }, func(p palette) core.Style {
				return core.Style{FontSize: 11, FontWeight: core.FontWeightMedium, Color: p.dim}
			}),
			oneLine(label(cx, value, func(p palette) core.Style {
				return core.Style{FontSize: 13.5, FontWeight: core.FontWeightBold, Color: p.ink, FontFamily: mono}
			})),
		}}
	}
	mode := func() string { return modeOf(k) }

	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Gradients: []core.Gradient{core.LinearGradient(145, p.heroFrom, p.heroTo)},
				BorderWidth: 1, BorderColor: p.heroBorder, CornerRadius: radiusXl,
				Padding: core.Edges{Top: 24, Bottom: 24, Left: 28, Right: 28}, Gap: 20,
				Shadows: []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 20, Spread: -2, Color: core.RGBA(0x2080f0, 0.08)}}}
		},
		Children: []core.Node{
			wrapRow(16,
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 12, FlexGrow: 1, FlexShrink: core.Shrink(1)}, Children: []core.Node{
					orb,
					core.View{Style: core.Style{Gap: 3, FlexShrink: core.Shrink(1)}, Children: []core.Node{
						label(cx, func() string { return t("phase." + string(phase())) }, inkText(18, core.FontWeightBold)),
						label(cx, sub, dimText(12.5)),
					}},
				}},
				master,
			),
			core.View{
				StyleFunc: func() core.Style {
					p := pal(cx)
					return core.Style{Display: core.DisplayGrid, GridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))", Gap: 12,
						Padding: core.Edges{Top: 18}, Borders: core.Edges{Top: 1}, BorderColor: p.heroLine}
				},
				Children: []core.Node{
					stat("home.statMode", func() string { return t("mode." + mode()) }),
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
					stat("home.statProxy", func() string {
						if mode() == client.ModeDirect {
							return t("mode.direct")
						}
						return proxyLabel(t, k.st())
					}),
					stat("home.statGateway", func() string {
						st := k.st()
						switch g := gatewayPhase(st.Session.Gateway); g {
						case "unconfigured", "off":
							return t("home.statGatewayOff")
						case "connected":
							up, wanted := tunnelsUp(st)
							return strconv.Itoa(up) + " / " + strconv.Itoa(wanted)
						default:
							return t("gw." + g)
						}
					}),
				},
			},
		},
	}
}

// modeOf is the routing mode, rule when the service has not said.
func modeOf(k *ctl) string {
	if m := k.st().Mode; m != "" {
		return m
	}
	return client.ModeRule
}

func masterText(t func(string, ...any) string, phase client.Phase, busy bool) string {
	switch {
	case phase == client.PhaseConnected && busy:
		return t("home.disconnecting")
	case phase == client.PhaseConnected:
		return t("home.disconnect")
	case phase == client.PhaseConnecting || busy:
		return t("home.connecting")
	case phase == client.PhaseFailed:
		return t("home.retry")
	}
	return t("home.connect")
}

// modeSection is the three mode cards and the proxy bar under them.
func modeSection(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	modeCard := func(mode, iconName string, primaryBadge bool) core.Node {
		active := func() bool { return modeOf(k) == mode }
		return core.View{
			Role: core.RoleRadio, Checked: active, LabelFunc: func() string { return t("mode." + mode) }, TestID: "mode-" + mode,
			Focusable: func() bool { return true },
			OnPress: func(core.PressEvent) {
				if active() {
					return
				}
				k.run(nil, nil, "", func(ctx context.Context, a *api) error { return a.SetMode(ctx, mode) })
			},
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Background: p.surface, BorderWidth: 2, BorderColor: p.hair, CornerRadius: radiusLg,
					Padding: core.Edges{Top: 16, Bottom: 16, Left: 18, Right: 18}, Gap: 8, Cursor: core.CursorPointer,
					Transition: core.Transition{Duration: 200 * time.Millisecond},
					Hover: &core.Style{BorderColor: p.primaryBorder, Background: p.cardHover, Transform: core.Transform{TranslateY: -2},
						Shadows: []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 6, Spread: -1, Color: core.RGBA(0, 0.07)}}}}
				if active() {
					s.BorderColor, s.Background = p.modeActive, p.modeLine
					s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 16, Spread: -2, Color: core.RGBA(0x2080f0, 0.15)}}
					s.Hover = nil
				}
				return s
			},
			Children: []core.Node{
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifySpaceBetween}, Children: []core.Node{
					core.View{
						StyleFunc: func() core.Style {
							p := pal(cx)
							bg := p.bg
							if active() {
								bg = p.primary
							}
							return core.Style{Width: core.Pt(32), Height: core.Pt(32), CornerRadius: radius, Background: bg,
								AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter}
						},
						Children: []core.Node{core.Icon{SVG: webIcon(iconName), StyleFunc: func() core.Style {
							p := pal(cx)
							c := p.dim
							if active() {
								c = p.onAccent
							}
							return core.Style{Width: core.Pt(18), Height: core.Pt(18), Color: c}
						}}},
					},
					badge(cx, func() string { return t("mode." + mode + "Badge") }, func() string {
						if primaryBadge {
							return tagPrimary
						}
						return tagPlain
					}, false),
				}},
				label(cx, func() string { return t("mode." + mode) }, inkText(14, core.FontWeightBold)),
				label(cx, func() string { return t("mode." + mode + "Desc") }, func(p palette) core.Style {
					return core.Style{FontSize: 11.5, Color: p.dim, LineHeightMultiple: 1.45}
				}),
			},
		}
	}

	return column(12,
		column(2,
			row(8,
				icon(cx, "info", 18, func(p palette) core.Color { return p.primary }),
				cardTitle(cx, func() string { return t("home.modeSelectTitle") }),
			),
			label(cx, func() string { return t("home.modeSelectSub") }, dimText(12)),
		),
		core.View{StyleFunc: func() core.Style {
			cols := core.GridTracks("repeat(3, 1fr)")
			if k.narrow() {
				cols = "1fr"
			}
			return core.Style{Display: core.DisplayGrid, GridTemplateColumns: cols, Gap: 14, Margin: core.Edges{Bottom: 8}}
		},
			Children: []core.Node{
				modeCard(client.ModeRule, "mode-rule", true),
				modeCard(client.ModeGlobal, "mode-global", false),
				modeCard(client.ModeDirect, "mode-direct", false),
			}},
		pickBar(cx, k, true,
			act{Kind: btnQuiet, Text: func() string { return t("home.manageNodes") }, OnPress: func() { k.pane.Set(paneNodes) }}),
	)
}

// pickBar is the web interface's .pick-bar: what the proxy group uses now,
// and what can be done about it.
func pickBar(cx *core.Scope, k *ctl, withPing bool, trailing ...core.Node) core.Node {
	t := k.t
	children := []core.Node{
		label(cx, func() string { return t("nodes.activeProxy") }, dimText(12)),
		label(cx, func() string { return proxyLabel(t, k.st()) }, inkText(13, core.FontWeightSemibold)),
	}
	if withPing {
		children = append(children, core.Show{
			When: func() bool {
				n, ok := activeNode(k.st())
				if !ok {
					return false
				}
				_, has := k.latency.Get()[n.ID]
				return has
			},
			Then: func(cx *core.Scope) core.Node {
				ms := func() int { n, _ := activeNode(k.st()); return k.latency.Get()[n.ID] }
				return badge(cx, func() string { return latencyText(t, ms()) }, func() string { return latencyKind(ms()) }, true)
			},
		})
	}
	children = append(children, spacer())
	children = append(children, trailing...)
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Direction: core.Row, Wrap: core.Wrap, AlignItems: core.AlignCenter, Gap: 10,
				Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
				Padding: core.Edges{Top: 12, Bottom: 12, Left: 16, Right: 16}, Shadows: shadowSm(p)}
		},
		Children: children,
	}
}

// gatewayCard is the gateway's switch with its state. On the home pane it
// leads to the gateway pane; on that pane it has the facts under it.
func gatewayCard(cx *core.Scope, k *ctl, switching *core.Signal[bool], onHome bool) core.Node {
	t := k.t
	gw := func() client.GatewayStatus { return k.st().Session.Gateway }
	phase := func() string { return gatewayPhase(gw()) }
	titleKey := "gw.switchTitle"
	var children []core.Node
	if onHome {
		titleKey = "gw.title"
		children = append(children, serviceIcon(cx, "gateway"))
	}
	children = append(children,
		core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0), Gap: 3}, Children: []core.Node{
			row(8,
				label(cx, func() string { return t(titleKey) }, inkText(15, core.FontWeightBold)),
				badge(cx, func() string { return t("gw." + phase()) }, func() string { return gatewayBadge(phase()) }, false),
			),
			label(cx, func() string { return gatewaySub(t, k.st()) }, dimText(12)),
		}},
	)
	if onHome {
		children = append(children, act{TestID: "home-gw-manage", Text: func() string {
			if gw().Configured {
				return t("gw.manage")
			}
			return t("gw.importNow")
		}, OnPress: func() { k.pane.Set(paneGateway) }})
	}
	children = append(children, core.Show{When: func() bool { return gw().Configured }, Then: func(cx *core.Scope) core.Node {
		return onOff{
			Big: true, TestID: "gateway-switch", Label: func() string { return t("gw.switchTitle") },
			Checked: func() bool { return gw().Enabled }, Disabled: switching.Get,
			OnChange: func(on bool) {
				k.run(switching, nil, "", func(ctx context.Context, a *api) error { return a.SetGateway(ctx, on) })
			},
		}
	}})

	top := core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 14}, Children: children}
	if onHome {
		return card(cx, top)
	}
	fact := func(name string, value func() string) core.Node {
		return core.Show{When: func() bool { return value() != "" }, Then: func(cx *core.Scope) core.Node {
			return row(0,
				label(cx, func() string { return t(name) + ": " }, dimText(12)),
				label(cx, value, inkText(12, core.FontWeightSemibold)),
			)
		}}
	}
	facts := core.Show{When: func() bool { return gw().Configured }, Then: func(cx *core.Scope) core.Node {
		return wrapRow(18,
			fact("gw.server", func() string {
				s := k.st().Session
				if s.ServerName != "" {
					return s.Server + " (" + s.ServerName + ")"
				}
				return s.Server
			}),
			fact("gw.tunnelsUp", func() string {
				st := k.st()
				if phase() != "connected" {
					return ""
				}
				up, _ := tunnelsUp(st)
				return strconv.Itoa(up) + " / " + strconv.Itoa(len(st.Tunnels))
			}),
			fact("gw.user", func() string { return k.st().Client.Username }),
		)
	}}
	return card(cx, column(12, top, facts))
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
					s.BorderColor = core.RGBA(0xf59e0b, 0.6)
					s.Gradients = []core.Gradient{core.LinearGradient(135, core.RGBA(0xfef3c7, 0.4), p.surface)}
					if cx.Env().Dark() {
						s.BorderColor = core.RGBA(0xf59e0b, 0.5)
						s.Gradients = []core.Gradient{core.LinearGradient(135, core.RGBA(0x78350f, 0.25), p.surface)}
					}
					s.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 4}, Blur: 14, Color: core.RGBA(0xf59e0b, 0.15)}}
				}
				return s
			},
			Children: []core.Node{
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignStart, Gap: 14, FlexGrow: 1, FlexShrink: core.Shrink(1), FlexBasis: core.Pt(320), MaxWidth: core.Pt(700)}, Children: []core.Node{
					serviceIcon(cx, "shield"),
					core.View{Style: core.Style{Gap: 4, FlexShrink: core.Shrink(1)}, Children: []core.Node{
						row(8,
							label(cx, func() string { return t("service.title") }, inkText(13.5, core.FontWeightBold)),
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
				act{Kind: btnQuiet, Text: func() string { return t("nodes.cancel") }, OnPress: func() { open.Set(false) }},
				act{TestID: "uninstall-confirm-yes", Kind: btnDanger, Text: func() string { return t("service.uninstall") },
					OnPress: func() { open.Set(false); go k.conn.perform(actionUninstall) }},
			),
		}
	})
}
