//go:build desktop

package main

import (
	"context"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// requestPoll is how often the request list is fetched while it is showing.
const requestPoll = 2 * time.Second

// requestsShown caps the rows drawn at once; the newest are what anyone
// reading this is looking for.
const requestsShown = 300

// requestsPane is the web interface's request log.
func requestsPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	view := core.NewSignalFunc(cx, vgui.RequestLogView{}, func(a, b vgui.RequestLogView) bool { return false })
	filter := core.NewSignal(cx, "")
	n := core.NewSignal(cx, note{})
	toggling := core.NewSignal(cx, false)
	failed := core.NewSignal(cx, "")

	// The list is fetched only while this pane is showing, and stops with
	// it: a request log nobody is reading is not worth asking for.
	ctx, stop := context.WithCancel(context.Background())
	cx.Cleanup(stop)
	refresh := func() {
		_, a := k.conn.current()
		if a == nil {
			return
		}
		v, err := a.RequestLog(ctx)
		cx.Post(func() {
			if err != nil {
				if ctx.Err() == nil {
					failed.Set(err.Error())
				}
				return
			}
			failed.Set("")
			view.Set(v)
		})
	}
	go func() {
		tick := time.NewTicker(requestPoll)
		defer tick.Stop()
		for {
			refresh()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()

	matches := func(e client.RequestEntry, needle string) bool {
		if needle == "" {
			return true
		}
		hay := strings.ToLower(strings.Join([]string{e.Target, e.Destination, e.Rule, e.Outbound, strings.Join(e.Chain, " "),
			e.Network, e.Protocol, e.Inbound, e.Source, outboundLabel(t, k.st(), e.Outbound)}, " "))
		return strings.Contains(hay, needle)
	}
	shown := func() []client.RequestEntry {
		entries := view.Get().Entries
		q := strings.ToLower(strings.TrimSpace(filter.Get()))
		out := make([]client.RequestEntry, 0, min(len(entries), requestsShown))
		// Newest first.
		for i := len(entries) - 1; i >= 0 && len(out) < requestsShown; i-- {
			if matches(entries[i], q) {
				out = append(out, entries[i])
			}
		}
		return out
	}
	status := func() note {
		v := view.Get()
		total := len(v.Entries)
		switch {
		case failed.Get() != "":
			return note{Text: failed.Get(), Kind: "bad"}
		case n.Get().Text != "":
			return n.Get()
		case strings.TrimSpace(filter.Get()) != "":
			return note{Text: t("req.filtered", len(shown()), total)}
		case total > 0:
			return note{Text: t("req.count", total, v.Limit)}
		}
		return note{}
	}
	statusSig := core.NewMemo(cx, status)
	statusNote := core.NewSignal(cx, note{})
	cx.Effect(func() { statusNote.Set(statusSig.Get()) })

	bar := wrapRow(10,
		onOff{TestID: "requests-enabled", Label: func() string { return t("req.recordTitle") },
			Checked: func() bool { return view.Get().Enabled }, Disabled: toggling.Get,
			OnChange: func(on bool) {
				k.run(toggling, nil, "", func(ctx context.Context, a *api) error {
					if err := a.SetRequestLog(ctx, on); err != nil {
						return err
					}
					go refresh()
					return nil
				})
			}},
		label(cx, func() string {
			if view.Get().Enabled {
				return t("req.recording")
			}
			return t("req.paused")
		}, func(p palette) core.Style {
			return core.Style{FontSize: 12, FontWeight: core.FontWeightSemibold, Color: p.dim}
		}),
		field{Value: filter.Get, OnChange: filter.Set, Placeholder: func() string { return t("req.filter") }, Width: 260,
			Label: func() string { return t("req.filter") }, TestID: "requests-filter"},
		spacer(),
		noteView(cx, statusNote),
		act{TestID: "requests-clear", Kind: btnQuiet, Text: func() string { return t("req.clear") }, OnPress: func() {
			k.run(nil, nil, "", func(ctx context.Context, a *api) error {
				if err := a.ClearRequestLog(ctx); err != nil {
					return err
				}
				k.app.Post(func() {
					n.Set(note{Text: t("req.cleared"), Kind: "good"})
					// Held long enough to be read rather than replaced by
					// the next poll.
					time.AfterFunc(2*time.Second, func() { k.app.Post(func() { n.Set(note{}) }) })
				})
				go refresh()
				return nil
			})
		}},
	)

	columns := func() core.GridTracks {
		if k.narrow() {
			return "64px minmax(0, 1.3fr) minmax(0, 1.4fr) minmax(96px, 0.9fr) 66px"
		}
		return "70px minmax(0, 1.3fr) minmax(0, 1.4fr) minmax(110px, 0.9fr) 104px 60px 72px"
	}
	rowStyle := func(head bool) core.Style {
		p := pal(cx)
		s := core.Style{Display: core.DisplayGrid, GridTemplateColumns: columns(), ColumnGap: 12, AlignItems: core.AlignCenter,
			Padding: core.Edges{Top: 8, Bottom: 8, Left: 14, Right: 14}, Borders: core.Edges{Top: 1}, BorderColor: p.hair, MinWidth: core.Pt(0)}
		if head {
			s.Background, s.Borders = p.bg, core.Edges{}
		} else {
			s.Hover = &core.Style{Background: p.cardHover}
		}
		return s
	}
	wide := func(node core.Node) core.Node {
		return core.Show{When: func() bool { return !k.narrow() }, Then: func(cx *core.Scope) core.Node { return node }}
	}
	headCell := func(key string) core.Node {
		return label(cx, func() string { return t(key) }, func(p palette) core.Style {
			return core.Style{FontSize: 11, FontWeight: core.FontWeightSemibold, Color: p.dim, LetterSpacingEm: 0.02}
		})
	}
	head := core.View{StyleFunc: func() core.Style { return rowStyle(true) }, Children: []core.Node{
		headCell("req.colTime"), headCell("req.colTarget"), headCell("req.colRule"), headCell("req.colOut"),
		wide(headCell("req.colTraffic")), wide(headCell("req.colDuration")), headCell("req.colStatus"),
	}}

	entryRow := func(cx *core.Scope, e func() client.RequestEntry, _ func() int) core.Node {
		dim := func(p palette) core.Color { return p.dim }
		faint := func(p palette) core.Color { return p.faint }
		return core.View{StyleFunc: func() core.Style { return rowStyle(false) }, Children: []core.Node{
			oneLine(label(cx, func() string { return e().Time.Local().Format("15:04:05") }, monoText(11.5, dim))),
			core.View{Style: core.Style{MinWidth: core.Pt(0)}, Children: []core.Node{
				oneLine(label(cx, func() string {
					if e().Target == "" {
						return "—"
					}
					return e().Target
				}, inkText(12, core.FontWeightSemibold))),
				oneLine(label(cx, func() string { return requestKind(e()) }, monoText(10.5, faint))),
			}},
			oneLine(label(cx, func() string {
				if e().Rule == "" {
					return t("req.final")
				}
				return e().Rule
			}, func(p palette) core.Style {
				if e().Rule == "" {
					return core.Style{FontSize: 11, FontStyle: core.FontStyleItalic, Color: p.faint}
				}
				return core.Style{FontSize: 11, FontFamily: mono, Color: p.dim}
			})),
			core.View{Style: core.Style{MinWidth: core.Pt(0), AlignItems: core.AlignStart, Gap: 2}, Children: []core.Node{
				badge(cx, func() string { return outboundLabel(t, k.st(), e().Outbound) }, func() string { return outboundKind(e().Outbound) }, false),
				oneLine(label(cx, func() string { return requestChain(t, k.st(), e()) }, monoText(10.5, faint))),
			}},
			wide(core.View{Children: []core.Node{
				label(cx, func() string { return "↑ " + formatBytes(e().Upload) }, monoText(10.5, dim)),
				label(cx, func() string { return "↓ " + formatBytes(e().Download) }, monoText(10.5, func(p palette) core.Color { return p.ink })),
			}}),
			wide(label(cx, func() string { return formatMillis(e().DurationMS) }, monoText(11, dim))),
			core.View{Style: core.Style{AlignItems: core.AlignStart}, Children: []core.Node{
				badge(cx, func() string { return requestStatusText(t, e()) }, func() string { return requestStatusKind(e()) }, false),
			}},
		}}
	}

	table := core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg, Background: p.surface,
				Shadows: shadowSm(p), Overflow: core.Hidden}
		},
		Children: []core.Node{
			head,
			core.Show{
				When: func() bool { return len(shown()) == 0 },
				Then: func(cx *core.Scope) core.Node {
					return core.View{Style: core.Style{Padding: core.Edges{Top: 40, Bottom: 40, Left: 20, Right: 20}, AlignItems: core.AlignCenter},
						Children: []core.Node{label(cx, func() string {
							switch {
							case !view.Get().Enabled:
								return t("req.emptyOff")
							case strings.TrimSpace(filter.Get()) != "":
								return t("req.emptyFilter")
							}
							return t("req.empty")
						}, func(p palette) core.Style {
							return core.Style{FontSize: 13, Color: p.dim, TextAlign: core.TextAlignCenter}
						})}}
				},
				Else: func(cx *core.Scope) core.Node {
					return core.View{Children: []core.Node{core.Each(shown, func(e client.RequestEntry) uint64 { return e.ID }, entryRow)}}
				},
			},
		},
	}

	return []core.Node{
		paneHeader(cx, func() string { return t("req.title") }, func() string { return t("req.sub") }),
		bar,
		table,
	}
}

// outboundLabel names where a request went, as the web interface's
// outboundBadge.
func outboundLabel(t func(string, ...any) string, st vgui.State, tag string) string {
	switch {
	case tag == "":
		return "—"
	case tag == client.TargetDirect:
		return t("req.outDirect")
	case tag == client.TargetBlock:
		return t("req.outBlock")
	case tag == client.TargetProxy:
		return t("req.outProxy")
	case tag == client.TargetAuto:
		return t("req.outAuto")
	case strings.HasPrefix(tag, "route-"):
		return t("req.outTunnel", strings.TrimPrefix(tag, "route-"))
	case strings.HasPrefix(tag, "tunnel-"):
		return t("req.outTunnel", strings.TrimPrefix(tag, "tunnel-"))
	case strings.HasPrefix(tag, "node-"):
		if n, ok := nodeByTag(st, tag); ok {
			return t("req.outNode", n.Name)
		}
		return t("req.outNode", strings.TrimPrefix(tag, "node-"))
	}
	return tag
}

func outboundKind(tag string) string {
	switch {
	case tag == client.TargetBlock:
		return tagDown
	case tag == client.TargetProxy, tag == client.TargetAuto,
		strings.HasPrefix(tag, "route-"), strings.HasPrefix(tag, "tunnel-"), strings.HasPrefix(tag, "node-"):
		return tagPrimary
	}
	return tagPlain
}

// requestChain is what the chosen outbound resolved to, left out when it says
// the same thing as the badge above it.
func requestChain(t func(string, ...any) string, st vgui.State, e client.RequestEntry) string {
	var labels []string
	for _, tag := range e.Chain {
		l := outboundLabel(t, st, tag)
		if len(labels) == 0 || labels[len(labels)-1] != l {
			labels = append(labels, l)
		}
	}
	if len(labels) < 2 {
		return ""
	}
	return strings.Join(labels, " → ")
}

func requestKind(e client.RequestEntry) string {
	var bits []string
	if e.Network != "" {
		bits = append(bits, strings.ToUpper(e.Network))
	}
	if e.Protocol != "" {
		bits = append(bits, strings.ToUpper(e.Protocol))
	}
	if e.Destination != "" && e.Destination != e.Target {
		bits = append(bits, e.Destination)
	}
	return strings.Join(bits, " · ")
}

func requestStatusText(t func(string, ...any) string, e client.RequestEntry) string {
	switch {
	case e.Blocked:
		return t("req.blocked")
	case e.Error != "":
		return t("req.failed")
	case !e.Closed:
		return t("req.active")
	}
	return t("req.done")
}

func requestStatusKind(e client.RequestEntry) string {
	switch {
	case e.Blocked, e.Error != "":
		return tagDown
	case !e.Closed:
		return tagLive
	}
	return tagPlain
}
