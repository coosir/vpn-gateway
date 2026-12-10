//go:build desktop

package main

import (
	"net/url"

	"github.com/egoist/mygo"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// trayView is the icon in the menu bar or notification area and its menu.
//
// A click on the icon opens the window; the menu is for a right click. The
// menu is attached only for the moment it is shown, because a tray with a
// menu shows it on every click and the click would never reach the window.
type trayView struct {
	tray    *mygo.Tray
	menu    *mygo.Menu
	status  *mygo.MenuItem
	connect *mygo.MenuItem
	remove  *mygo.MenuItem
}

func newTrayView(t func(string, ...any) string, open, toggle, uninstall, quit func()) (*trayView, error) {
	tv := &trayView{
		status:  &mygo.MenuItem{Label: t("status.setup"), Disabled: true},
		connect: &mygo.MenuItem{Label: t("connect"), Disabled: true, Click: func(*mygo.MenuItem, *mygo.Window) { toggle() }},
		// Removing the service is rare and takes the network with it, so it
		// is out of the window and asks before it does anything.
		remove: &mygo.MenuItem{Label: t("uninstall"), Hidden: true, Click: func(*mygo.MenuItem, *mygo.Window) { uninstall() }},
	}
	tv.menu = mygo.NewMenu([]*mygo.MenuItem{
		{Label: t("title") + " — " + version.Full(), Disabled: true},
		mygo.Separator(),
		tv.status,
		mygo.Separator(),
		tv.connect,
		{Label: t("open"), Click: func(*mygo.MenuItem, *mygo.Window) { open() }},
		mygo.Separator(),
		tv.remove,
		{Label: t("quit"), Click: func(*mygo.MenuItem, *mygo.Window) { quit() }},
	})

	icon, template := trayIcon(client.PhaseSetup, false)
	tray, err := mygo.NewTray(mygo.TrayOptions{
		ID:             "vpn-gateway",
		Icon:           icon,
		IconIsTemplate: template,
		ToolTip:        t("tip.setup"),
	})
	if err != nil {
		return nil, err
	}
	tv.tray = tray
	tray.OnClick(open)
	tray.OnRightClick(func() {
		tray.SetMenu(tv.menu)
		tray.PopUpMenu()
		tray.SetMenu(nil)
	})
	return tv, nil
}

// show puts one frame in the tray. It is only called when the frame differs
// from the one showing: rewriting a menu somebody is reading is how a menu
// closes itself under their cursor.
func (tv *trayView) show(f frame) {
	tv.status.SetLabel(f.Status)
	tv.connect.SetLabel(f.Action)
	tv.connect.SetEnabled(f.CanToggle)
	tv.remove.SetVisible(f.CanUninstall)
	icon, template := trayIcon(f.phase, f.Healthy)
	_ = tv.tray.SetIcon(icon, template)
	tv.tray.SetToolTip(f.Tooltip)
}

// openOutside sends a web address to the system's browser. Only web
// addresses: a page does not get to launch whatever handles some other
// scheme on this machine.
func openOutside(raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	go mygo.Shell.OpenExternal(u.String())
}

// redactLink drops the token from a link before it is written to a log.
func redactLink(link string) string {
	u, err := url.Parse(link)
	if err != nil || u.RawQuery == "" {
		return link
	}
	q := u.Query()
	if q.Has("token") {
		q.Set("token", "redacted")
		u.RawQuery = q.Encode()
	}
	return u.String()
}

// frame is everything the tray shows at one moment. It is compared with what
// is already showing, so a tray that has nothing new to say is left alone.
type frame struct {
	view
	phase client.Phase
	// CanUninstall offers to remove the service: one this application can
	// manage, installed for its configuration, with nothing else under way.
	CanUninstall bool
}

func frameOf(snap snapshot, t func(string, ...any) string) frame {
	return frame{view: buildView(snap, t), phase: snap.Phase}
}

// canUninstall is whether the tray offers to remove the service.
func canUninstall(st connState) bool {
	svc := st.Service
	return svc.Supported && svc.Installed && !svc.Foreign && st.Busy == actionNone
}

// view is what the menu should show. It is worked out separately from the
// menu itself so the decisions can be checked without a menu bar.
type view struct {
	Healthy   bool
	CanToggle bool
	Status    string
	Action    string
	Tooltip   string
}

func buildView(st snapshot, t func(string, ...any) string) view {
	v := view{Action: t("connect")}

	// There is no service to drive. The window is where that is put right --
	// installing it, starting it, updating it -- so the menu says so and
	// offers nothing it could not do.
	if st.NoService {
		v.Status = t("status.noservice")
		v.Tooltip = t("tip.noservice")
		return v
	}

	// The service is running and not answering. Nothing here can fix that,
	// and offering a connect button that goes nowhere would be worse than
	// saying so.
	if st.Unreachable {
		v.Status = t("status.unreachable")
		v.Tooltip = t("tip.unreachable")
		return v
	}

	switch st.Phase {
	case client.PhaseSetup:
		v.Status = t("status.setup")
		v.Tooltip = t("tip.setup")
		return v
	case client.PhaseConnecting:
		v.Status = t("status.connecting")
		v.Tooltip = t("tip.connecting")
		return v
	case client.PhaseFailed:
		v.Status = t("status.failed")
		v.Tooltip = t("tip.failed")
		v.CanToggle = true
		return v
	case client.PhaseIdle:
		v.Status = t("status.idle")
		v.Tooltip = t("tip.idle")
		v.CanToggle = true
		return v
	}

	// Connected: the tunnels themselves decide what this looks like, and only
	// the ones that were asked to dial. A tunnel disabled on the server, or
	// stopped by hand, is not a tunnel that is down: counting it turns a
	// deliberate choice into a warning that can never be cleared.
	v.CanToggle = true
	v.Action = t("disconnect")

	wanted, up := 0, 0
	for _, tn := range st.Tunnels {
		if !tn.Wanted {
			continue
		}
		wanted++
		if tn.Up {
			up++
		}
	}

	if wanted == 0 {
		v.Status = t("status.connected")
		v.Tooltip = t("tip.connected")
		v.Healthy = true
		return v
	}

	v.Status = t("status.up", up, wanted)
	v.Tooltip = t("tip.ok", up, wanted)
	// A tunnel that was asked to dial and is not carrying traffic has to show
	// in the menu bar. Otherwise the one moment someone needs to look is the
	// one moment it looks fine.
	v.Healthy = up == wanted
	return v
}
