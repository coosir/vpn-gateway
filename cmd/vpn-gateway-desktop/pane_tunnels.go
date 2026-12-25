//go:build desktop

package main

import (
	"context"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// tunnelsPane is the gateway's tunnels: which are up, and what each carries.
// An administrator can start and stop them and read their logs.
func tunnelsPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	refreshing := core.NewSignal(cx, false)
	tunnels := func() []vgui.TunnelView { return k.st().Tunnels }

	return []core.Node{
		paneHeader(cx, func() string { return t("tunnels.title") }, func() string { return t("tunnels.subManual") }),
		wrapRow(8,
			act{TestID: "tunnels-refresh", Text: func() string { return t("tunnels.refresh") }, Disabled: refreshing.Get, OnPress: func() {
				k.run(refreshing, nil, "", k.refresh)
			}},
			label(cx, func() string {
				at := k.st().At
				if at.IsZero() {
					return t("tunnels.never")
				}
				return t("tunnels.updated", at.Local().Format(time.TimeOnly))
			}, dimText(12)),
		),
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

// refresh reads the state again rather than waiting for the next change.
func (k *ctl) refresh(ctx context.Context, a *api) error {
	st, err := a.State(ctx)
	if err == nil {
		k.conn.update(func(c *connState) { c.State = st })
	}
	return err
}

func tunnelCard(cx *core.Scope, k *ctl, tn func() vgui.TunnelView) core.Node {
	t := k.t
	busy := core.NewSignal(cx, false)
	kind := func() string {
		switch {
		case tn().Up:
			return tagLive
		case tn().Wanted:
			return tagDown
		}
		return tagPlain
	}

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

	actions := core.Show{When: func() bool { return k.st().IsAdmin }, Then: func(cx *core.Scope) core.Node {
		return row(8,
			core.Show{When: func() bool { return tn().Wanted },
				Then: func(cx *core.Scope) core.Node {
					return act{TestID: "tunnel-stop", Kind: btnDanger, Text: func() string { return t("tunnels.stop") }, Disabled: busy.Get,
						OnPress: func() { k.tunnel(busy, nil, "", tn().Name, tunnelStop) }}
				},
				Else: func(cx *core.Scope) core.Node {
					return act{TestID: "tunnel-start", Kind: btnPrimary, Text: func() string { return t("tunnels.start") }, Disabled: busy.Get,
						OnPress: func() { k.tunnel(busy, nil, "", tn().Name, tunnelStart) }}
				}},
			act{TestID: "tunnel-logs", Kind: btnQuiet, Text: func() string { return t("tunnels.logs") }, OnPress: func() {
				k.logsOf.Set(tn().Name)
				k.pane.Set(paneLogs)
			}},
		)
	}}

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
					s := core.Style{Width: core.Pt(10), Height: core.Pt(10), CornerRadius: 5, Background: p.faint, FlexShrink: core.Shrink(0)}
					switch kind() {
					case tagLive:
						s.Background = p.live
					case tagDown:
						s.Background = p.down
					}
					return s
				}},
				label(cx, func() string { return tn().Name }, inkText(13.5, core.FontWeightSemibold)),
				badge(cx, func() string {
					switch kind() {
					case tagLive:
						return t("tunnels.up")
					case tagDown:
						return t("tunnels.down")
					}
					return t("tunnels.stopped")
				}, kind, false),
				spacer(),
				actions,
			}},
			wrapRow(6,
				fact("tunnels.routes", func() string { return strings.Join(tn().Routes, " ") }),
				fact("tunnels.dns", func() string { return strings.Join(tn().DNS, " ") }),
				fact("tunnels.search", func() string { return strings.Join(tn().SearchDomains, " ") }),
				tag("tunnels.tcpdns", func() bool { return !tn().UDP }),
				tag("tunnels.nothing", func() bool {
					return tn().UDP && len(tn().Routes)+len(tn().DNS)+len(tn().SearchDomains) == 0
				}),
			),
		},
	}
}

// tunnel asks the gateway to do something with a tunnel, and shows what came
// of it.
func (k *ctl) tunnel(busy *core.Signal[bool], n *core.Signal[note], done, name, what string) {
	k.run(busy, n, done, func(ctx context.Context, a *api) error {
		if err := a.Tunnel(ctx, name, what); err != nil {
			return err
		}
		return k.refresh(ctx, a)
	})
}
