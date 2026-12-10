//go:build desktop

package main

import (
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// The console's panes, by id. Tunnels themselves -- starting, stopping,
// reconnecting, their logs and the rules that route into them -- are run from
// the server's admin panel, so none of that is here.
const (
	paneHome     = "home"
	paneNodes    = "nodes"
	paneRules    = "rules"
	paneGateway  = "gateway"
	paneRequests = "requests"
	paneSettings = "settings"
)

// topBar is the web interface's .bar: the brand, the connection's pill, and
// the language and theme buttons.
func topBar(cx *core.Scope, state *core.Signal[*connState], prefs *uiPrefs) core.Node {
	t := prefs.t
	phase := func() client.Phase { return shownPhase(state.Get().State) }
	attached := func() bool { return state.Get().ready() }
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 14, Height: core.Pt(52),
				Padding: core.Edges{Left: 20, Right: 20}, Background: p.surface,
				Borders: core.Edges{Bottom: 1}, BorderColor: p.hair, Shadows: shadowSm(p), ZIndex: 30}
		},
		Children: []core.Node{
			row(10,
				core.View{
					StyleFunc: func() core.Style {
						p := pal(cx)
						return core.Style{Width: core.Pt(26), Height: core.Pt(26), CornerRadius: 6,
							Gradients:  []core.Gradient{core.LinearGradient(135, p.primary, p.primaryActive)},
							AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter,
							Shadows: []core.BoxShadow{{Offset: core.Point{Y: 2}, Blur: 6, Color: core.RGBA(0x2080f0, 0.3)}}}
					},
					Children: []core.Node{icon(cx, "brand", 15, func(p palette) core.Color { return p.onAccent })},
				},
				label(cx, fixed("vpn-gateway"), inkText(14, core.FontWeightBold)),
			),
			core.Show{When: attached, Then: func(cx *core.Scope) core.Node {
				return core.View{
					TestID: "bar-status",
					StyleFunc: func() core.Style {
						p := pal(cx)
						s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
							Padding: core.Edges{Top: 3, Bottom: 3, Left: 10, Right: 10}, CornerRadius: 20, Background: p.hair}
						switch phase() {
						case client.PhaseConnected:
							s.Background, s.BorderWidth, s.BorderColor = p.liveBg, 1, p.liveBorder
						case client.PhaseConnecting:
							s.Background, s.BorderWidth, s.BorderColor = p.amberBg, 1, p.amberBorder
						case client.PhaseFailed:
							s.Background, s.BorderWidth, s.BorderColor = p.downBg, 1, p.downBorder
						}
						return s
					},
					Children: []core.Node{
						core.View{StyleFunc: func() core.Style {
							return core.Style{Width: core.Pt(7), Height: core.Pt(7), CornerRadius: 3.5, Background: pillColor(pal(cx), phase())}
						}},
						label(cx, func() string { return phaseText(t, phase()) }, func(p palette) core.Style {
							return core.Style{FontSize: 11, FontWeight: core.FontWeightSemibold, Color: pillColor(p, phase())}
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
				Padding: core.Edges{Top: 6, Bottom: 6, Left: 12, Right: 12}, CornerRadius: radius,
				BorderWidth: 1, BorderColor: p.hairFirm, Background: p.surface, Cursor: core.CursorPointer,
				Transition: core.Transition{Duration: 150 * time.Millisecond},
				Hover:      &core.Style{BorderColor: p.primary, Background: p.primaryBg}}
		},
		Children: []core.Node{
			icon(cx, iconName, 14, func(p palette) core.Color { return p.ink }),
			label(cx, text, inkText(12, core.FontWeightMedium)),
		},
	}
}

// attachedView is the console of a service that is answering: the rail of
// panes beside the pane showing, drawn as the web interface drew them.
func attachedView(cx *core.Scope, state *core.Signal[*connState], c *conn, prefs *uiPrefs) core.Node {
	k := &ctl{
		app:     cx,
		state:   state,
		conn:    c,
		t:       prefs.t,
		ui:      prefs,
		pane:    core.NewSignal(cx, paneHome),
		alert:   core.NewSignal(cx, note{}),
		latency: core.NewSignalFunc(cx, map[string]int{}, func(a, b map[string]int) bool { return false }),
		width:   core.NewSignal(cx, core.Points(0)),
	}
	// What went wrong on one pane is not news on the next.
	cx.Effect(func() { k.pane.Get(); k.alert.Set(note{}) })

	paneOf := func(id string, build func(cx *core.Scope, k *ctl) []core.Node) core.Node {
		return core.Show{
			When: func() bool { return k.pane.Get() == id },
			Then: func(cx *core.Scope) core.Node {
				return ui.ScrollView{Children: []core.Node{core.View{
					Style: core.Style{Padding: core.Edges{Top: 24, Bottom: 60, Left: 30, Right: 30}, Gap: 18},
					Children: append([]core.Node{
						banner(cx, "danger", func() bool { return k.alert.Get().Text != "" }, func() string { return k.alert.Get().Text }),
					}, build(cx, k)...),
				}}}
			},
		}
	}

	return core.View{Style: core.Style{FlexGrow: 1, Direction: core.Row, MinHeight: core.Pt(0)},
		OnLayout: func(b core.Bounds) { k.width.Set(b.Size.Width) },
		Children: []core.Node{
			rail(cx, k),
			core.View{Style: core.Style{FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, Children: []core.Node{
				paneOf(paneHome, homePane),
				paneOf(paneNodes, nodesPane),
				paneOf(paneRules, rulesPane),
				paneOf(paneGateway, gatewayPane),
				paneOf(paneRequests, requestsPane),
				paneOf(paneSettings, settingsPane),
			}},
			promptDialog(cx, k),
		}}
}

// rail is the web interface's .rail: the panes in their groups, with counts,
// and what is in effect under them.
func rail(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	group := func(text func() string, extra ...core.Node) core.Node {
		return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
			Padding: core.Edges{Top: 8, Bottom: 4, Left: 12, Right: 12}}, Children: append([]core.Node{
			label(cx, text, func(p palette) core.Style {
				return core.Style{FontSize: 10, FontWeight: core.FontWeightBold, Color: p.faint,
					TextTransform: core.TextTransformUppercase, LetterSpacingEm: 0.08}
			}),
		}, extra...)}
	}
	item := func(id, iconName, textKey string, count func() int) core.Node {
		current := func() bool { return k.pane.Get() == id }
		children := []core.Node{
			core.Icon{SVG: webIcon(iconName), StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Width: core.Pt(16), Height: core.Pt(16), Color: p.dim, Opacity: core.Alpha(0.75)}
				if current() {
					s.Color, s.Opacity = p.railCurrent, core.Alpha(1)
				}
				return s
			}},
			growing(label(cx, func() string { return t(textKey) }, func(p palette) core.Style {
				s := core.Style{FontSize: 12.5, FontWeight: core.FontWeightMedium, Color: p.dim}
				if current() {
					s.Color, s.FontWeight = p.railCurrent, core.FontWeightSemibold
				}
				return s
			})),
		}
		if count != nil {
			children = append(children, core.Show{When: func() bool { return count() > 0 }, Then: func(cx *core.Scope) core.Node {
				return core.View{StyleFunc: func() core.Style {
					p := pal(cx)
					s := core.Style{Padding: core.Edges{Top: 1, Bottom: 1, Left: 6, Right: 6}, CornerRadius: 10, Background: p.hair}
					if current() {
						s.Background = p.railCount
					}
					return s
				}, Children: []core.Node{label(cx, func() string { return strconv.Itoa(count()) }, func(p palette) core.Style {
					s := core.Style{FontSize: 11, FontFamily: mono, Color: p.dim}
					if current() {
						s.Color = p.railCountText
					}
					return s
				})}}
			}})
		}
		return core.View{
			Role: core.RoleTab, Selected: current, LabelFunc: func() string { return t(textKey) }, TestID: "nav-" + id,
			Focusable: func() bool { return true },
			OnPress:   func(core.PressEvent) { k.pane.Set(id) },
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10,
					Padding: core.Edges{Top: 8, Bottom: 8, Left: 12, Right: 12}, CornerRadius: radius, Cursor: core.CursorPointer,
					Transition: core.Transition{Duration: 150 * time.Millisecond},
					Hover:      &core.Style{Background: p.bg}}
				if current() {
					s.Background, s.Hover = p.primaryBg, nil
				}
				return s
			},
			Children: children,
		}
	}

	gwDot := core.View{StyleFunc: func() core.Style {
		p := pal(cx)
		c := p.faint
		switch gatewayPhase(k.st().Session.Gateway) {
		case "connected":
			c = p.live
		case "connecting":
			c = p.amber
		case "failed":
			c = p.down
		}
		return core.Style{Width: core.Pt(7), Height: core.Pt(7), CornerRadius: 3.5, Background: c}
	}}

	meta := func() string {
		st := k.st()
		mode := st.Mode
		if mode == "" {
			mode = client.ModeRule
		}
		bits := []string{
			t("mode.title") + ": " + t("mode."+mode),
			t("home.statProxy") + ": " + proxyLabel(t, st),
		}
		if g := st.Session.Gateway; g.Configured {
			bits = append(bits, t("gw.title")+": "+t("gw."+gatewayPhase(g)))
		}
		if st.Client.DNSDefault != "" {
			bits = append(bits, "DNS: "+st.Client.DNSDefault)
		}
		return strings.Join(bits, "\n")
	}

	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Width: core.Pt(210), FlexShrink: core.Shrink(0), Background: p.surface,
				Borders: core.Edges{Right: 1}, BorderColor: p.hair}
		},
		Children: []core.Node{
			ui.ScrollView{Children: []core.Node{core.View{Style: core.Style{Padding: core.Edges{Top: 16, Bottom: 8, Left: 10, Right: 10}, Gap: 3},
				Children: []core.Node{
					group(func() string { return t("nav.overviewGroup") }),
					item(paneHome, "home", "nav.home", nil),
					group(func() string { return t("nav.proxyGroup") }),
					item(paneNodes, "nodes", "nav.nodes", func() int { return len(k.st().AllNodes) }),
					item(paneRules, "rules", "nav.proxyRules", func() int { return len(k.st().ProxyRules) }),
					group(func() string { return t("nav.gatewayGroup") }, gwDot),
					item(paneGateway, "gateway", "nav.gateway", nil),
					group(func() string { return t("nav.monitorGroup") }),
					item(paneRequests, "requests", "nav.requests", nil),
					group(func() string { return t("nav.systemGroup") }),
					item(paneSettings, "settings", "nav.settings", nil),
					core.View{StyleFunc: func() core.Style {
						return core.Style{Height: core.Pt(1), Background: pal(cx).hair, Margin: core.Edges{Top: 10, Bottom: 10, Left: 8, Right: 8}}
					}},
					label(cx, meta, func(p palette) core.Style {
						return core.Style{FontSize: 11, FontFamily: mono, Color: p.faint, Padding: core.Edges{Top: 8, Bottom: 8, Left: 12, Right: 12}}
					}),
				}}}},
			label(cx, func() string { return version.Full() }, func(p palette) core.Style {
				return core.Style{FontSize: 11, FontFamily: mono, Color: p.faint,
					Padding: core.Edges{Top: 10, Bottom: 10, Left: 22, Right: 12}, Borders: core.Edges{Top: 1}, BorderColor: p.hair}
			}),
		},
	}
}
