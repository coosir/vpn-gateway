//go:build desktop

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// errNoService is what an action meets when the service went away between
// the press and the request.
var errNoService = errors.New("the background service is not answering")

// ctl is what every pane of the console shares: the connection, its state,
// the words, and the latencies measured from this window.
type ctl struct {
	// app is the scope actions report back to. It outlives every pane, so a
	// request that finishes after somebody moved to another pane still lands.
	app   *core.Scope
	state *core.Signal[*connState]
	conn  *conn
	t     func(string, ...any) string
	ui    *uiPrefs
	// pane is the pane showing, which panes change to send somebody where
	// something is done.
	pane *core.Signal[string]
	// alert is said over every pane: what went wrong where there was no
	// toolbar to say it beside.
	alert *core.Signal[note]
	// latency is the last test of each node, by node ID.
	latency *core.Signal[map[string]int]
	// width is the window's, for the web interface's narrow layout.
	width *core.Signal[core.Points]
}

// narrow is the web interface's layout for windows under 860 points.
func (k *ctl) narrow() bool { return k.width.Get() > 0 && k.width.Get() < 860 }

// st is the service's state, read where it is shown so only that part
// follows it.
func (k *ctl) st() vgui.State { return k.state.Get().State }

// run does fn against the service on a goroutine of its own -- requests wait
// on the network, and the window has to keep drawing -- and says how it went
// in n, or over the pane when there is no n. busy, when not nil, is true while
// it runs; done, when not empty, is said once it worked.
func (k *ctl) run(busy *core.Signal[bool], n *core.Signal[note], done string, fn func(ctx context.Context, a *api) error) {
	if busy != nil {
		if busy.GetUntracked() {
			return
		}
		busy.Set(true)
	}
	if n != nil {
		n.Set(note{Text: "…"})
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
			switch {
			case err != nil && n != nil:
				n.Set(note{Text: k.errText(err), Kind: "bad"})
			case err != nil:
				k.alert.Set(note{Text: k.errText(err), Kind: "bad"})
			case n != nil:
				n.Set(note{Text: done, Kind: "good"})
			}
		})
	}()
}

func (k *ctl) errText(err error) string {
	if errors.Is(err, errOldService) {
		return k.t("service.tooOld")
	}
	return err.Error()
}

// nodeByTag finds a node from an outbound tag ("node-…").
func nodeByTag(st vgui.State, tag string) (vgui.NodeView, bool) {
	if tag == "" {
		return vgui.NodeView{}, false
	}
	id := strings.TrimPrefix(tag, "node-")
	for _, n := range st.AllNodes {
		if n.ID == id {
			return n, true
		}
	}
	return vgui.NodeView{}, false
}

// proxyLabel says where the proxy group sends traffic: the node chosen, or
// auto and the node auto has settled on, or direct.
func proxyLabel(t func(string, ...any) string, st vgui.State) string {
	sel := st.SelectedNode
	if len(st.AllNodes) == 0 || sel == client.TargetDirect {
		return t("nodes.noActiveProxy")
	}
	if strings.HasPrefix(sel, "node-") {
		if n, ok := nodeByTag(st, sel); ok {
			return n.Name
		}
	}
	if n, ok := nodeByTag(st, st.AutoNow); ok {
		return t("nodes.autoNow", n.Name)
	}
	return t("nodes.autoPending")
}

// activeNode is the node traffic is actually leaving through, if any.
func activeNode(st vgui.State) (vgui.NodeView, bool) {
	sel := st.SelectedNode
	if sel == client.TargetDirect {
		return vgui.NodeView{}, false
	}
	if strings.HasPrefix(sel, "node-") {
		return nodeByTag(st, sel)
	}
	return nodeByTag(st, st.AutoNow)
}

// shownPhase is the session's phase as the console shows it: a client not
// set up yet is simply not connected.
func shownPhase(st vgui.State) client.Phase {
	p := st.Session.Phase
	if p == "" || p == client.PhaseSetup {
		return client.PhaseIdle
	}
	return p
}

// phaseText says a session's phase in words.
func phaseText(t func(string, ...any) string, p client.Phase) string {
	return t("phase." + string(p))
}

// gatewayPhase is the gateway's phase as the web interface named them.
func gatewayPhase(g client.GatewayStatus) string {
	switch {
	case !g.Configured:
		return "unconfigured"
	case !g.Enabled:
		return "off"
	case !g.SignedIn && g.Phase != client.GatewayConnected && g.Phase != client.GatewayConnecting:
		// Nobody being signed in is why it is not up, whatever it last tried.
		return "signedOut"
	case g.Phase == "":
		return "idle"
	}
	return string(g.Phase)
}

func gatewayBadge(phase string) string {
	switch phase {
	case "connected":
		return tagLive
	case "failed":
		return tagDown
	case "connecting", "signedOut":
		return tagAmber
	case "idle":
		return tagPrimary
	}
	return tagPlain
}

// tunnelsUp counts the tunnels wanted and those of them up.
func tunnelsUp(st vgui.State) (up, wanted int) {
	for _, tn := range st.Tunnels {
		if tn.Wanted {
			wanted++
			if tn.Up {
				up++
			}
		}
	}
	return up, wanted
}

// gatewaySub is the line under the gateway's title.
func gatewaySub(t func(string, ...any) string, st vgui.State) string {
	g := st.Session.Gateway
	switch gatewayPhase(g) {
	case "unconfigured":
		return t("gw.subUnconfigured")
	case "off":
		return t("gw.subOff")
	case "signedOut":
		if g.LastError != "" {
			return g.LastError + " " + t("gw.subSignedOut")
		}
		return t("gw.subSignedOut")
	case "idle":
		return t("gw.subIdle")
	case "connecting":
		if g.LastError != "" {
			return t("gw.subConnecting") + " " + g.LastError
		}
		return t("gw.subConnecting")
	case "failed":
		if g.LastError != "" {
			return t("gw.subFailed") + " " + g.LastError
		}
		return t("gw.subFailed")
	case "connected":
		up, _ := tunnelsUp(st)
		return t("gw.subConnected", up, len(st.Tunnels))
	}
	return ""
}

func latencyKind(ms int) string {
	switch {
	case ms < 0:
		return tagDown
	case ms < 300:
		return tagLive
	case ms < 800:
		return tagAmber
	}
	return tagDown
}

func latencyText(t func(string, ...any) string, ms int) string {
	if ms < 0 {
		return t("nodes.timeout")
	}
	return fmt.Sprintf("%d ms", ms)
}

// formatBytes says an amount of traffic as the web interface did.
func formatBytes(n int64) string {
	if n == 0 {
		return "0"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v, i := float64(n), 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if v >= 100 || i == 0 {
		return fmt.Sprintf("%.0f %s", v, units[i])
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
}

// formatMillis says how long a connection lasted.
func formatMillis(ms int64) string {
	switch {
	case ms < 1000:
		return fmt.Sprintf("%d ms", ms)
	case ms < 60000:
		return fmt.Sprintf("%.1f s", float64(ms)/1000)
	}
	m := ms / 60000
	s := int64(math.Round(float64(ms%60000) / 1000))
	return fmt.Sprintf("%dm %02ds", m, s)
}

// duration says how long is left, in the language showing.
func duration(t func(string, ...any) string, d time.Duration) string {
	total := int(d.Seconds())
	m, s := total/60, total%60
	out := ""
	if m > 0 {
		out = t("dur.m", m)
	}
	return out + t("dur.s", s)
}
