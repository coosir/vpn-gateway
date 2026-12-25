//go:build desktop

package main

import (
	"sort"
	"strings"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// snapshot is the little of the service's state that fits in a menu.
type snapshot struct {
	Phase client.Phase
	// Retrying is a connection that was lost and is being tried again.
	Retrying bool
	// SignedOut means nobody is signed in to the gateway, which is done in
	// the window.
	SignedOut   bool
	TunnelCount int
	Tunnels     []tunnelLine

	// NoService means there is no service to drive: it is not installed, not
	// running, or belongs to another configuration. The window is where
	// that is put right, so the menu says so and offers nothing else.
	NoService bool
	// Unreachable means the service is running and not answering. It is its
	// own state rather than an error: the routing is still up, and saying
	// nothing would show a healthy menu bar over a client nobody can reach.
	Unreachable bool
}

type tunnelLine struct {
	Name string
	Up   bool
	// Wanted is whether the tunnel was asked to dial at all. One that was not
	// is stopped on purpose -- disabled on the server, or stopped by hand --
	// and counting it as a tunnel that ought to be up turns every deliberate
	// choice into a warning nobody can clear.
	Wanted bool
}

// snapshotOf reduces the application's view of the service to the menu's.
func snapshotOf(c connState) snapshot {
	svc := c.Service
	switch {
	case !svc.Inspected:
		// Nothing has been asked yet; the menu waits on the window's first
		// look rather than claiming anything is missing.
		return snapshot{Phase: client.PhaseSetup}
	case !svc.Installed || !svc.Running || svc.Foreign:
		return snapshot{Phase: client.PhaseSetup, NoService: true}
	case !c.Reachable:
		return snapshot{Unreachable: true}
	}

	st := c.State
	snap := snapshot{
		Phase:       phaseOf(st),
		Retrying:    canStop(st.Session.Phase, st.Session.LastError) && st.Session.Phase == client.PhaseConnecting,
		SignedOut:   phaseOf(st) != client.PhaseSetup && mustSignIn(st),
		TunnelCount: st.Session.TunnelCount,
	}
	for _, t := range st.Tunnels {
		snap.Tunnels = append(snap.Tunnels, tunnelLine{Name: t.Name, Up: t.Up, Wanted: t.Wanted})
	}
	sortTunnels(snap.Tunnels)
	return snap
}

// sortTunnels keeps the menu from reordering itself between refreshes.
func sortTunnels(lines []tunnelLine) {
	sort.Slice(lines, func(i, j int) bool { return strings.Compare(lines[i].Name, lines[j].Name) < 0 })
}
