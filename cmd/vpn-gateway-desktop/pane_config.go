//go:build desktop

package main

import (
	"context"

	"github.com/nsgo-dev/nsgo/core"
)

// runningConfig is what the routing engine is running, folded away: it is for
// finding out why something is routed the way it is, not for every day.
func runningConfig(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	open := core.NewSignal(cx, false)
	return foldCard(cx, open, "config-toggle", func() string { return t("config.title") }, func(cx *core.Scope) core.Node {
		text := core.NewSignal(cx, t("loading"))
		// Read again whenever a connection comes or goes, which is what
		// changes it from outside this window.
		phase := core.NewMemo(cx, func() string { return string(phaseOf(k.st())) })
		cx.Effect(func() {
			phase.Get()
			go func() {
				var got string
				err := errNoService
				if _, a := k.conn.current(); a != nil {
					got, err = a.GeneratedConfig(context.Background())
				}
				cx.Post(func() {
					if err != nil {
						got = k.errText(err)
					}
					text.Set(got)
				})
			}()
		})
		return column(10,
			label(cx, func() string { return t("config.sub") }, dimText(12.5)),
			// Dark in both themes, and can be selected and copied.
			core.View{
				Style: core.Style{Background: logPalette.bg, BorderWidth: 1, BorderColor: logPalette.border, CornerRadius: radiusLg,
					Padding: core.Edges{Top: 14, Bottom: 14, Left: 16, Right: 16}},
				Children: []core.Node{core.Text{ContentFunc: text.Get, TestID: "genconfig", Selectable: core.SelectableOn,
					Style: core.Style{FontFamily: mono, FontSize: 12, LineHeightMultiple: 1.6, Color: logPalette.ink}}},
			},
		)
	})
}
