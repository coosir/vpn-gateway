//go:build desktop

package main

import (
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// The console's panes, by id.
const (
	paneHome     = "home"
	paneTunnels  = "tunnels"
	paneRules    = "rules"
	paneSettings = "settings"
	paneGateway  = "gateway"
)

// paneShown reports whether a pane is there to go to: the tunnels and their
// rules mean nothing until there is a gateway.
func paneShown(st vgui.State, id string) bool {
	switch id {
	case paneTunnels, paneRules:
		return st.Session.Gateway.Configured
	}
	return true
}

// topBar is the brand, the connection's pill, and the language and theme
// buttons.
func topBar(cx *core.Scope, state *core.Signal[*connState], prefs *uiPrefs) core.Node {
	t := prefs.t
	phase := func() client.Phase { return phaseOf(state.Get().State) }
	attached := func() bool { return state.Get().ready() }
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 14, Height: core.Pt(52),
				Padding: core.Edges{Left: 20, Right: 20}, Background: p.chrome,
				Borders: core.Edges{Bottom: 1}, BorderColor: p.hair, ZIndex: 30}
		},
		Children: []core.Node{
			row(10,
				core.View{
					StyleFunc: func() core.Style {
						p := pal(cx)
						return core.Style{Width: core.Pt(26), Height: core.Pt(26), CornerRadius: radiusSm, Background: p.accent,
							AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter}
					},
					Children: []core.Node{icon(cx, "brand", 15, func(p palette) core.Color { return p.onAccent })},
				},
				label(cx, fixed("vpn-gateway"), inkText(14, core.FontWeightSemibold)),
			),
			core.Show{When: attached, Then: func(cx *core.Scope) core.Node {
				return core.View{
					TestID: "bar-status",
					StyleFunc: func() core.Style {
						p := pal(cx)
						s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
							Padding: core.Edges{Top: 3, Bottom: 3, Left: 10, Right: 10}, CornerRadius: 20,
							BorderWidth: 1, BorderColor: p.hairFirm, Background: p.surface}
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
					Children: []core.Node{
						core.View{StyleFunc: func() core.Style {
							return core.Style{Width: core.Pt(7), Height: core.Pt(7), CornerRadius: 3.5, Background: pillColor(pal(cx), phase())}
						}},
						label(cx, func() string { return phaseText(t, phase()) }, func(p palette) core.Style {
							return core.Style{FontSize: 11.5, FontWeight: core.FontWeightMedium, Color: pillColor(p, phase())}
						}),
					},
				}
			}},
			spacer(),
			barButton(cx, "lang", func() string { return t("lang.name") }, func() string { return t("bar.langTitle") },
				"bar-lang", func() { prefs.toggleLang(cx) }),
			barButton(cx, "theme", func() string { return t("theme." + prefs.theme.Get()) }, func() string { return t("bar.themeTitle") },
				"bar-theme", func() { prefs.cycleTheme(cx) }),
		},
	}
}

func pillColor(p palette, phase client.Phase) core.Color {
	switch phase {
	case client.PhaseConnected:
		return p.live
	case client.PhaseConnecting:
		return p.amber
	case client.PhaseFailed:
		return p.down
	}
	return p.dim
}

// barButton is a button of the bar: an icon and a word.
func barButton(cx *core.Scope, iconName string, text, name func() string, testID string, onPress func()) core.Node {
	return core.View{
		Role: core.RoleButton, LabelFunc: name, TestID: testID,
		Focusable: func() bool { return true },
		OnPress:   func(core.PressEvent) { onPress() },
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
				MinHeight: core.Pt(30), Padding: core.Edges{Left: 11, Right: 11}, CornerRadius: radius,
				BorderWidth: 1, BorderColor: p.hairFirm, Background: p.surface, Shadows: shadowControl(p), Cursor: core.CursorPointer,
				Active: &core.Style{Background: p.pressed}, FocusVisible: focusRing(p)}
		},
		Children: []core.Node{
			icon(cx, iconName, 14, func(p palette) core.Color { return p.dim }),
			label(cx, text, inkText(12.5, core.FontWeightMedium)),
		},
	}
}

// attachedView is the console of a service that is answering: the rail of
// panes beside the pane showing.
func attachedView(cx *core.Scope, state *core.Signal[*connState], c *conn, prefs *uiPrefs) core.Node {
	k := &ctl{
		app:   cx,
		state: state,
		conn:  c,
		t:     prefs.t,
		ui:    prefs,
		pane:  core.NewSignal(cx, paneHome),
		alert: core.NewSignal(cx, note{}),
	}
	// What went wrong on one pane is not news on the next.
	cx.Effect(func() { k.pane.Get(); k.alert.Set(note{}) })
	cx.Effect(func() {
		if !paneShown(k.st(), k.pane.Get()) {
			k.pane.Set(paneHome)
		}
	})
	importBeside(cx, k)

	paneOf := func(id string, build func(cx *core.Scope, k *ctl) []core.Node) core.Node {
		return core.Show{
			When: func() bool { return k.pane.Get() == id },
			Then: func(cx *core.Scope) core.Node {
				return ui.ScrollView{Children: []core.Node{core.View{
					Style: core.Style{Padding: core.Edges{Top: 24, Bottom: 60, Left: 30, Right: 30}, Gap: 18},
					Children: append([]core.Node{
						banner(cx, "danger", func() bool { n := k.alert.Get(); return n.Text != "" && n.Kind != "good" }, func() string { return k.alert.Get().Text }),
						banner(cx, "info", func() bool { n := k.alert.Get(); return n.Text != "" && n.Kind == "good" }, func() string { return k.alert.Get().Text }),
					}, build(cx, k)...),
				}}}
			},
		}
	}

	return core.View{Style: core.Style{FlexGrow: 1, Direction: core.Row, MinHeight: core.Pt(0)},
		Children: []core.Node{
			rail(cx, k),
			core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, Children: []core.Node{
				paneOf(paneHome, homePane),
				paneOf(paneTunnels, tunnelsPane),
				paneOf(paneRules, rulesPane),
				paneOf(paneSettings, settingsPane),
				paneOf(paneGateway, gatewayPane),
			}},
		}}
}

// rail is the panes in their groups, with counts, and what is in effect under
// them.
func rail(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	group := func(text func() string) core.Node {
		return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
			Padding: core.Edges{Top: 8, Bottom: 4, Left: 12, Right: 12}}, Children: []core.Node{
			label(cx, text, func(p palette) core.Style {
				return core.Style{FontSize: 11, FontWeight: core.FontWeightMedium, Color: p.faint}
			}),
		}}
	}
	item := func(id, iconName, textKey string, count func() string) core.Node {
		current := func() bool { return k.pane.Get() == id }
		children := []core.Node{
			core.Icon{SVG: materialIcon(iconName), StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Width: core.Pt(16), Height: core.Pt(16), Color: p.dim}
				if current() {
					s.Color = p.accent
				}
				return s
			}},
			growing(label(cx, func() string { return t(textKey) }, func(p palette) core.Style {
				s := core.Style{FontSize: 13, FontWeight: core.FontWeightMedium, Color: p.dim}
				if current() {
					s.Color = p.accent
				}
				return s
			})),
		}
		if count != nil {
			children = append(children, core.Show{When: func() bool { return count() != "" }, Then: func(cx *core.Scope) core.Node {
				return core.View{StyleFunc: func() core.Style {
					p := pal(cx)
					s := core.Style{Padding: core.Edges{Top: 1, Bottom: 1, Left: 6, Right: 6}, CornerRadius: 10, Background: p.pressed}
					if current() {
						s.Background = p.tintFirm
					}
					return s
				}, Children: []core.Node{label(cx, count, func(p palette) core.Style {
					s := core.Style{FontSize: 11, FontFamily: mono, Color: p.dim}
					if current() {
						s.Color = p.onTintFirm
					}
					return s
				})}}
			}})
		}
		tab := core.View{
			Role: core.RoleTab, Selected: current, LabelFunc: func() string { return t(textKey) }, TestID: "nav-" + id,
			Focusable: func() bool { return true },
			OnPress:   func(core.PressEvent) { k.pane.Set(id) },
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10,
					MinHeight: core.Pt(34), Padding: core.Edges{Left: 12, Right: 12}, CornerRadius: radius, Cursor: core.CursorPointer,
					Active: &core.Style{Background: p.pressed}, FocusVisible: focusRing(p)}
				if current() {
					s.Background, s.Active = p.tint, nil
				}
				return s
			},
			Children: children,
		}
		return core.Show{When: func() bool { return paneShown(k.st(), id) }, Then: func(cx *core.Scope) core.Node { return tab }}
	}

	onOrOff := func(v bool) string {
		if v {
			return t("on")
		}
		return t("off")
	}
	meta := func() string {
		st := k.st()
		var bits []string
		if u := st.Session.Gateway.Username; u != "" {
			bits = append(bits, t("gw.user")+": "+u)
		}
		switch d := st.Client.DNSDefault; d {
		case "":
		case "local":
			bits = append(bits, "DNS: "+t("dns.system"))
		default:
			bits = append(bits, "DNS: "+d)
		}
		return strings.Join(append(bits,
			t("settings.autoroutes")+": "+onOrOff(st.Client.AutoRoutes),
			t("settings.autodomains")+": "+onOrOff(st.Client.AutoDomains)), "\n")
	}

	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Width: core.Pt(210), FlexShrink: core.Shrink(0), Background: p.chrome,
				Borders: core.Edges{Right: 1}, BorderColor: p.hair}
		},
		Children: []core.Node{
			ui.ScrollView{Children: []core.Node{core.View{Style: core.Style{Padding: core.Edges{Top: 16, Bottom: 8, Left: 10, Right: 10}, Gap: 3},
				Children: []core.Node{
					group(func() string { return t("nav.overviewGroup") }),
					item(paneHome, "home", "nav.home", nil),
					// A heading with nothing under it, before there is a gateway,
					// is not shown.
					core.Show{When: func() bool { return paneShown(k.st(), paneTunnels) }, Then: func(cx *core.Scope) core.Node {
						return group(func() string { return t("nav.networkGroup") })
					}},
					item(paneTunnels, "tunnels", "nav.tunnels", func() string {
						// The number the home pane and the tray show.
						if up, enabled := tunnelsUp(k.st().Tunnels); enabled > 0 {
							return tunnelCount(up, enabled)
						}
						return ""
					}),
					item(paneRules, "rules", "nav.rules", func() string {
						if n := len(k.st().Rules); n > 0 {
							return strconv.Itoa(n)
						}
						return ""
					}),
					group(func() string { return t("nav.systemGroup") }),
					item(paneGateway, "gateway", "nav.gateway", nil),
					item(paneSettings, "settings", "nav.settings", nil),
					core.View{StyleFunc: func() core.Style {
						return core.Style{Height: core.Pt(1), Background: pal(cx).hair, Margin: core.Edges{Top: 10, Bottom: 10, Left: 8, Right: 8}}
					}},
					label(cx, meta, func(p palette) core.Style {
						return core.Style{FontSize: 11, FontFamily: mono, Color: p.faint, Padding: core.Edges{Top: 8, Bottom: 8, Left: 12, Right: 12}}
					}),
				}}}},
			core.View{
				StyleFunc: func() core.Style {
					return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, JustifyContent: core.JustifySpaceBetween, MinHeight: core.Pt(38),
						Padding: core.Edges{Left: 22, Right: 10}, Borders: core.Edges{Top: 1}, BorderColor: pal(cx).hair}
				},
				Children: []core.Node{
					label(cx, func() string { return version.Full() }, func(p palette) core.Style {
						return core.Style{FontSize: 11, FontFamily: mono, Color: p.faint}
					}),
					updateLink(cx, k),
				},
			},
		},
	}
}
