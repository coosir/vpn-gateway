//go:build desktop

package main

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// errNoService is what an action meets when the service went away between
// the press and the request.
var errNoService = errors.New("the background service is not answering")

// ctl is what every pane of the console shares: the connection, its state,
// and the words.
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
}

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

// phaseOf is where the session is; a service that has not said is not set up.
func phaseOf(st vgui.State) client.Phase {
	if p := st.Session.Phase; p != "" {
		return p
	}
	return client.PhaseSetup
}

// mustSignIn reports whether connecting has to wait for a person: there is no
// gateway yet, or nobody is signed in to it.
func mustSignIn(st vgui.State) bool {
	switch phaseOf(st) {
	case client.PhaseSetup:
		return true
	case client.PhaseConnected, client.PhaseConnecting:
		return false
	}
	return !st.Session.Gateway.SignedIn
}

// canStop reports whether there is something to disconnect: a connection, or
// one that was lost and is being tried again and again.
func canStop(p client.Phase, lastError string) bool {
	return p == client.PhaseConnected || (p == client.PhaseConnecting && lastError != "")
}

// phaseText says a session's phase in words.
func phaseText(t func(string, ...any) string, p client.Phase) string {
	return t("phase." + string(p))
}

// enabled reports whether a tunnel is in use. One that is disabled or stopped
// on the server is not down: nobody at this client can do anything about it.
func enabled(tn vgui.TunnelView) bool { return tn.Wanted || tn.Up }

// tunnelsUp counts the tunnels in use and those of them up. Every place that
// says how many tunnels there are counts them here, so that they agree.
func tunnelsUp(tunnels []vgui.TunnelView) (up, inUse int) {
	for _, tn := range tunnels {
		if enabled(tn) {
			inUse++
			if tn.Up {
				up++
			}
		}
	}
	return up, inUse
}

// tunnelCount writes what tunnelsUp counted.
func tunnelCount(up, inUse int) string { return strconv.Itoa(up) + "/" + strconv.Itoa(inUse) }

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
