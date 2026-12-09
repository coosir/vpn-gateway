//go:build desktop

package main

import (
	"context"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// requestPoll is how often the request list is fetched while it is showing.
const requestPoll = 2 * time.Second

// requestsShown caps the rows drawn at once; the newest are what anyone
// reading this is looking for.
const requestsShown = 300

// requestsPage lists recent connections: where each went, the rule it
// matched and how much it carried.
func requestsPage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	colors := ui.ColorsOf(cx)
	view := core.NewSignalFunc(cx, vgui.RequestLogView{}, func(a, b vgui.RequestLogView) bool { return false })
	filter := core.NewSignal(cx, "")
	clearing := core.NewSignal(cx, false)

	// The list is fetched only while this page is showing, and stops with
	// it: a request log nobody is reading is not worth asking for.
	ctx, stop := context.WithCancel(context.Background())
	cx.Cleanup(stop)
	refresh := func() {
		_, a := k.conn.current()
		if a == nil {
			return
		}
		v, err := a.RequestLog(ctx)
		if err != nil {
			return
		}
		cx.Post(func() { view.Set(v) })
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

	shown := func() []client.RequestEntry {
		entries := view.Get().Entries
		q := strings.ToLower(strings.TrimSpace(filter.Get()))
		out := make([]client.RequestEntry, 0, min(len(entries), requestsShown))
		// Newest first.
		for i := len(entries) - 1; i >= 0 && len(out) < requestsShown; i-- {
			e := entries[i]
			if q != "" && !strings.Contains(strings.ToLower(e.Target+" "+e.Destination+" "+e.Rule+" "+e.Outbound), q) {
				continue
			}
			out = append(out, e)
		}
		return out
	}

	toolbar := row(8,
		ui.Switch{TestID: "requests-enabled", Label: t("requests.record"),
			Checked: func() bool { return view.Get().Enabled },
			OnChange: func(on bool) {
				k.run(nil, "", func(ctx context.Context, a *api) error {
					if err := a.SetRequestLog(ctx, on); err != nil {
						return err
					}
					go refresh()
					return nil
				})
			}},
		textOf(cx, 13, core.FontWeightNormal, func() string { return t("requests.record") }),
		core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
			ui.Input{Value: filter.Get, OnChange: filter.Set, Placeholder: t("requests.filter"),
				Label: t("requests.filter"), TestID: "requests-filter"},
		}},
		ui.Button{Text: t("requests.clear"), Variant: ui.ButtonOutline, Icon: lucide.Trash, Busy: clearing.Get,
			OnPress: func() {
				k.run(clearing, "", func(ctx context.Context, a *api) error {
					if err := a.ClearRequestLog(ctx); err != nil {
						return err
					}
					go refresh()
					return nil
				})
			}},
	)

	note := core.Show{
		When: func() bool { return !view.Get().Enabled },
		Then: func(cx *core.Scope) core.Node {
			return mutedOf(cx, 13, func() string { return t("requests.off") })
		},
	}

	list := ui.FormSection{
		FooterFunc: func() string {
			if view.Get().Enabled && len(shown()) == 0 {
				return t("requests.empty")
			}
			return ""
		},
		Children: []core.Node{
			core.Each(shown, func(e client.RequestEntry) uint64 { return e.ID },
				func(cx *core.Scope, item func() client.RequestEntry, _ func() int) core.Node {
					return ui.FormRow{
						TitleFunc: func() string { return item().Target },
						DetailFunc: func() string {
							e := item()
							parts := []string{e.Time.Local().Format("15:04:05"), strings.ToUpper(e.Network)}
							if e.Rule != "" {
								parts = append(parts, e.Rule)
							}
							parts = append(parts, "→ "+nodeLabel(t, k.st(), e.Outbound))
							return strings.Join(parts, " · ")
						},
						Value: func() string {
							e := item()
							if e.Blocked {
								return t("requests.blocked")
							}
							return "↑" + bytesText(e.Upload) + " ↓" + bytesText(e.Download)
						},
					}
				}),
		},
	}

	_ = colors
	return page(toolbar, note, list)
}
