//go:build desktop

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// errNoService is what an action meets when the service went away between
// the press and the request.
var errNoService = errors.New("the background service is not answering")

// ctl is what every page of the console shares: the connection, its state,
// the words and somewhere to say what went wrong.
type ctl struct {
	// app is the scope actions report back to. It outlives every page, so a
	// request that finishes after somebody moved to another page still lands.
	app   *core.Scope
	state *core.Signal[*connState]
	conn  *conn
	t     func(string, ...any) string
	toast *ui.Toaster
	// page is the console page showing, which pages change to send somebody
	// where something is done.
	page *core.Signal[string]
}

// st is the service's state, read where it is shown so only that part
// follows it.
func (k *ctl) st() vgui.State { return k.state.Get().State }

// run does fn against the service on a goroutine of its own -- requests wait
// on the network, and the window has to keep drawing -- and says how it went.
// busy, when not nil, is true while it runs; done, when not empty, is said
// once it worked. Errors are always said: the service writes them for people.
func (k *ctl) run(busy *core.Signal[bool], done string, fn func(ctx context.Context, a *api) error) {
	if busy != nil {
		if busy.GetUntracked() {
			return
		}
		busy.Set(true)
	}
	go func() {
		_, a := k.conn.current()
		err := errNoService
		if a != nil {
			err = fn(context.Background(), a)
		}
		k.app.Post(func() {
			if busy != nil {
				busy.Set(false)
			}
			if err != nil {
				k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: k.t("error.title"), Description: err.Error()})
				return
			}
			if done != "" {
				k.toast.Show(ui.ToastContent{Type: ui.ToastSuccess, Title: done})
			}
		})
	}()
}

// page wraps a page's content in a scroll view, padded inside it so the
// scroll bar stays against the window's edge.
func page(children ...core.Node) core.Node {
	return ui.ScrollView{Children: []core.Node{
		core.View{Style: core.Style{Padding: core.All(20), Gap: 20}, Children: children},
	}}
}

// row lays nodes out side by side, centred on one line.
func row(gap core.Points, children ...core.Node) core.Node {
	return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: gap}, Children: children}
}

// spacer takes the room a row has left.
func spacer() core.Node { return core.View{Style: core.Style{FlexGrow: 1}} }

// textOf is a line that follows fn, in the theme's text color.
func textOf(cx *core.Scope, size core.Points, weight core.FontWeight, fn func() string) core.Text {
	return ui.Textf(fn, size, weight, ui.ColorsOf(cx).Text)
}

// mutedOf is a line that follows fn, in the theme's muted color.
func mutedOf(cx *core.Scope, size core.Points, fn func() string) core.Text {
	return ui.Textf(fn, size, core.FontWeightNormal, ui.ColorsOf(cx).Muted)
}

// grow lets a line of text take the room its row has left, and wrap there.
func grow(t core.Text) core.Text {
	t.Style.FlexGrow = 1
	t.Style.FlexShrink = core.Shrink(1)
	return t
}

// phaseText says a session's phase in words.
func phaseText(t func(string, ...any) string, p client.Phase) string {
	switch p {
	case client.PhaseConnected:
		return t("status.connected")
	case client.PhaseConnecting:
		return t("status.connecting")
	case client.PhaseFailed:
		return t("status.failed")
	case client.PhaseSetup:
		return t("status.setup")
	}
	return t("status.idle")
}

// gatewayText says the gateway's phase in words.
func gatewayText(t func(string, ...any) string, g client.GatewayStatus) string {
	switch {
	case !g.Configured:
		return t("gateway.unconfigured")
	case !g.Enabled:
		return t("gateway.off")
	}
	switch g.Phase {
	case client.GatewayConnected:
		return t("gateway.connected")
	case client.GatewayConnecting:
		return t("gateway.connecting")
	case client.GatewayFailed:
		return t("gateway.failed")
	}
	return t("gateway.idle")
}

// nodeLabel names what the proxy group points at: a node by its name, or one
// of the targets that are not nodes in the language of the window.
func nodeLabel(t func(string, ...any) string, st vgui.State, target string) string {
	switch target {
	case "", client.TargetAuto:
		return t("node.auto")
	case client.TargetDirect:
		return t("node.direct")
	case client.TargetProxy:
		return t("node.proxy")
	case client.TargetBlock:
		return t("node.block")
	}
	id := strings.TrimPrefix(target, "node-")
	for _, n := range st.AllNodes {
		if n.ID == id {
			return n.Name
		}
	}
	return target
}

// latencyText says one latency measurement.
func latencyText(t func(string, ...any) string, ms int, ok bool) string {
	switch {
	case !ok:
		return ""
	case ms < 0 || ms == 0:
		return t("node.timeout")
	}
	return fmt.Sprintf("%d ms", ms)
}

// bytesText says an amount of traffic the way people read it.
func bytesText(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// since says how long ago something happened, roughly.
func since(t func(string, ...any) string, at time.Time, now time.Time) string {
	if at.IsZero() {
		return ""
	}
	d := now.Sub(at)
	switch {
	case d < time.Minute:
		return t("time.now")
	case d < time.Hour:
		return t("time.minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return t("time.hours", int(d.Hours()))
	}
	return t("time.days", int(d.Hours()/24))
}
