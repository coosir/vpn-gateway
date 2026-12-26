//go:build desktop

package main

import (
	"strings"

	"github.com/nsgo-dev/nsgo/core"

	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// tunnelsPane is the gateway's tunnels: which are up, and what each carries,
// then those not in use. They are run on the server's admin page, not here.
func tunnelsPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	tunnels := func() []vgui.TunnelView {
		var inUse, off []vgui.TunnelView
		for _, tn := range k.st().Tunnels {
			if enabled(tn) {
				inUse = append(inUse, tn)
			} else {
				off = append(off, tn)
			}
		}
		return append(inUse, off...)
	}

	return []core.Node{
		paneHeader(cx, func() string { return t("tunnels.title") }, func() string { return t("tunnels.sub") }),
		core.Show{
			When: func() bool { return len(tunnels()) == 0 },
			Then: func(cx *core.Scope) core.Node {
				return emptyState(cx, func() string {
					if !canStop(phaseOf(k.st()), "") {
						// The list comes from the gateway, once connected.
						return t("tunnels.notConnected")
					}
					return t("tunnels.empty")
				})
			},
			Else: func(cx *core.Scope) core.Node {
				return core.View{Style: core.Style{Gap: 10}, Children: []core.Node{core.Each(tunnels,
					func(tn vgui.TunnelView) string { return tn.Name },
					func(cx *core.Scope, tn func() vgui.TunnelView, _ func() int) core.Node { return tunnelCard(cx, k, tn) })}}
			},
		},
	}
}

func tunnelCard(cx *core.Scope, k *ctl, tn func() vgui.TunnelView) core.Node {
	t := k.t
	fact := func(key string, value func() string) core.Node {
		return core.Show{When: func() bool { return value() != "" }, Then: func(cx *core.Scope) core.Node {
			return core.View{StyleFunc: func() core.Style {
				p := pal(cx)
				return core.Style{Direction: core.Row, AlignItems: core.AlignStart, Gap: 4, MaxWidth: core.Pct(100), FlexShrink: core.Shrink(1), Padding: core.Edges{Top: 2, Bottom: 2, Left: 7, Right: 7},
					Background: p.inset, BorderWidth: 1, BorderColor: p.hair, CornerRadius: 4}
			}, Children: []core.Node{
				label(cx, func() string { return t(key) + ":" }, monoText(11, func(p palette) core.Color { return p.dim })),
				growing(label(cx, value, monoText(11, func(p palette) core.Color { return p.ink }))),
			}}
		}}
	}
	tag := func(key string, when func() bool) core.Node {
		return core.Show{When: when, Then: func(cx *core.Scope) core.Node {
			return badge(cx, func() string { return t(key) }, fixed(tagPlain), true)
		}}
	}

	return core.View{
		TestID: "tunnel",
		StyleFunc: func() core.Style {
			s := cardStyle(pal(cx))
			s.Gap, s.Padding = 10, core.Edges{Top: 14, Bottom: 14, Left: 18, Right: 18}
			return s
		},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 10, MinHeight: core.Pt(heightMd)}, Children: []core.Node{
				core.View{StyleFunc: func() core.Style {
					p := pal(cx)
					s := core.Style{Width: core.Pt(10), Height: core.Pt(10), CornerRadius: 5, Background: p.down, FlexShrink: core.Shrink(0)}
					switch {
					case tn().Up:
						s.Background = p.live
					case tn().AuthRequired:
						s.Background = p.amber
					case !enabled(tn()):
						s.Background = p.hairFirm
					}
					return s
				}},
				label(cx, func() string { return tn().Name }, func(p palette) core.Style {
					s := core.Style{FontSize: 13.5, FontWeight: core.FontWeightSemibold, Color: p.ink}
					if !enabled(tn()) {
						s.Color = p.dim
					}
					return s
				}),
				badge(cx, func() string {
					switch {
					case tn().Up:
						return t("tunnels.up")
					case tn().AuthRequired:
						return t("tunnels.auth")
					case tn().Disabled:
						return t("tunnels.disabled")
					case !enabled(tn()):
						return t("tunnels.stopped")
					}
					return t("tunnels.down")
				}, func() string {
					switch {
					case tn().Up:
						return tagLive
					case tn().AuthRequired:
						return tagAmber
					case !enabled(tn()):
						return tagPlain
					}
					return tagDown
				}, false),
			}},
			// One not in use has nothing to say here, unless it still names
			// what it carried.
			core.Show{
				When: func() bool { return enabled(tn()) || len(tn().Routes)+len(tn().DNS)+len(tn().SearchDomains) > 0 },
				Then: func(cx *core.Scope) core.Node {
					return wrapRow(6,
						fact("tunnels.routes", func() string { return strings.Join(tn().Routes, " ") }),
						fact("tunnels.dns", func() string { return strings.Join(tn().DNS, " ") }),
						fact("tunnels.search", func() string { return strings.Join(tn().SearchDomains, " ") }),
						tag("tunnels.tcpdns", func() bool { return enabled(tn()) && !tn().UDP }),
						tag("tunnels.nothing", func() bool {
							return enabled(tn()) && tn().UDP && len(tn().Routes)+len(tn().DNS)+len(tn().SearchDomains) == 0
						}),
					)
				},
			},
		},
	}
}
