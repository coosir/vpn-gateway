//go:build desktop

package main

import (
	"context"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

// logTail is how much of a tunnel's log is shown.
const logTail = 300

// logsPane is the end of one tunnel's log.
func logsPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	n := core.NewSignal(cx, note{})
	busy := core.NewSignal(cx, false)
	text := core.NewSignal(cx, "")
	// shown is the tunnel text is the log of. Answers can arrive in another
	// order than they were asked for.
	shown := core.NewSignal(cx, "")

	names := core.NewMemo(cx, func() string {
		var out []string
		for _, tn := range k.st().Tunnels {
			out = append(out, tn.Name)
		}
		return strings.Join(out, "\n")
	})
	// The tunnel picked, or the first while the one picked is not there.
	picked := core.NewMemo(cx, func() string {
		all := strings.Split(names.Get(), "\n")
		for _, name := range all {
			if name == k.logsOf.Get() {
				return name
			}
		}
		return all[0]
	})
	load := func(name string) {
		if name == "" {
			return
		}
		if shown.GetUntracked() != name {
			text.Set("")
		}
		shown.Set(name)
		n.Set(note{Text: "…"})
		go func() {
			var got string
			err := errNoService
			if _, a := k.conn.current(); a != nil {
				got, err = a.Logs(context.Background(), name, logTail)
			}
			cx.Post(func() {
				if shown.GetUntracked() != name {
					return
				}
				if err != nil {
					n.Set(note{Text: k.errText(err), Kind: "bad"})
					return
				}
				n.Set(note{})
				if got = strings.TrimSpace(got); got == "" {
					got = t("logs.empty")
				}
				text.Set(got)
			})
		}()
	}
	cx.Effect(func() {
		name := picked.Get()
		cx.Untrack(func() { load(name) })
	})

	return []core.Node{
		paneHeader(cx, func() string { return t("logs.title") }, func() string { return t("logs.sub") }),
		wrapRow(8,
			choice(cx, func() []ui.Option[string] {
				var out []ui.Option[string]
				for _, tn := range k.st().Tunnels {
					out = append(out, opt(tn.Name, tn.Name))
				}
				return out
			}, picked.Get, k.logsOf.Set, 220, "logs-tunnel", func() string { return t("logs.title") }),
			act{TestID: "logs-refresh", Text: func() string { return t("logs.refresh") }, OnPress: func() { load(picked.GetUntracked()) }},
			act{TestID: "logs-reconnect", Text: func() string { return t("logs.reconnect") },
				Disabled: func() bool { return busy.Get() || picked.Get() == "" },
				OnPress: func() {
					name := picked.GetUntracked()
					k.tunnel(busy, n, t("logs.reconnecting", name), name, tunnelReconnect)
				}},
			noteView(cx, n),
		),
		terminal(cx, "logs", func() string {
			if s := text.Get(); s != "" || picked.Get() != "" {
				return s
			}
			return t("logs.pick")
		}),
	}
}

// configPane is what the routing engine is running.
func configPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	text := core.NewSignal(cx, t("loading"))
	// Read again whenever a connection comes or goes, which is what changes
	// it from outside this window.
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
	return []core.Node{
		paneHeader(cx, func() string { return t("config.title") }, func() string { return t("config.sub") }),
		terminal(cx, "genconfig", text.Get),
	}
}

// terminal is a box of output, dark in both themes, that can be selected and
// copied.
func terminal(cx *core.Scope, testID string, text func() string) core.Node {
	return core.View{
		Style: core.Style{Background: logPalette.bg, BorderWidth: 1, BorderColor: logPalette.border, CornerRadius: radiusLg,
			Padding: core.Edges{Top: 14, Bottom: 14, Left: 16, Right: 16}, MinHeight: core.Pt(300)},
		Children: []core.Node{core.Text{ContentFunc: text, TestID: testID, Selectable: core.SelectableOn,
			Style: core.Style{FontFamily: mono, FontSize: 12, LineHeightMultiple: 1.6, Color: logPalette.ink}}},
	}
}
