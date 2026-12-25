//go:build desktop

package main

import (
	"context"
	"log/slog"
	"net/url"
	"os"
	"sync"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// Window geometry. The console wants width more than height, and stays
// usable well below this.
const (
	windowWidth  = 920
	windowHeight = 620
	windowMinW   = 680
	windowMinH   = 440
)

// run builds the application and blocks until it quits.
//
// The application holds nothing on the machine: no port, no session, no
// routes. The background service owns all of that, so quitting the window
// leaves the network exactly as it was, and a second launch is handed to the
// running instance by nsgo before it gets as far as the app function.
func run(configPath, lang string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var stop func()
	// A menu bar tool: no Dock icon until a window shows.
	nsgo.Run(func(app *core.Scope) {
		prefs := newUIPrefs(app, prefsPath(configPath), lang)
		stop = start(app, configPath, prefs, log)
	}, nsgo.HideDock())
	if stop != nil {
		stop()
	}
	return nil
}

// start runs once, on nsgo's graph goroutine, in the first instance. It
// returns what has to be stopped once the app has ended.
func start(app *core.Scope, configPath string, prefs *uiPrefs, log *slog.Logger) func() {
	t := prefs.tAny
	// Closing the window hides it; only Quit in the tray ends the
	// application.
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)

	ctx, cancel := context.WithCancel(context.Background())

	// The connection's state is one signal, which the window and the tray
	// both read. The connection runs on goroutines of its own and posts every
	// change here.
	state := core.NewSignal(app, &connState{})
	c := newConn(configPath, log, func(st connState) { app.Post(func() { state.Set(&st) }) })

	window := desktop.OpenWindow(app, desktop.WindowOptions{
		Key:    "console",
		Title:  t("title"),
		Width:  windowWidth,
		Height: windowHeight,
		Constraints: desktop.WindowConstraints{
			MinWidth:  windowMinW,
			MinHeight: windowMinH,
		},
	}, func(cx *core.Scope) core.Node { return console(cx, state, c, prefs) })
	show := func() { showWindow(app, window) }

	// On close, hide to the tray instead of destroying the window: the
	// service goes on carrying traffic, and the window comes back from the
	// tray.
	window.OnClosing(app, func(cl *desktop.WindowClosing) {
		cl.Cancel()
		window.Hide()
		desktop.SetDockVisible(app, false)
	})
	// A second launch, or a click on the Dock icon, is somebody looking for
	// the window.
	desktop.OnReopen(app, show)

	// The tray asks for its menu as it opens, so the menu always reads the
	// newest frame. There is no menu to rebuild and re-attach behind the
	// tray's back, which is how a Windows tray once went on offering to
	// connect a client that was already connected.
	tm := &trayMenu{t: t}
	tm.set(frameOf(snapshot{Phase: client.PhaseSetup}, t))
	icon, template := trayIcon(client.PhaseSetup, false)
	tray := desktop.NewTray(app, desktop.TrayOptions{
		Icon:     icon,
		Template: template,
		Tooltip:  t("tip.setup"),
		OnClick:  show,
		Menu: func() []desktop.MenuItem {
			return tm.items(
				// Connecting waits for the gateway, so it runs off the graph
				// goroutine: the window has to keep drawing meanwhile.
				func() { go toggle(c, log) },
				show,
				func() { app.Quit() },
			)
		},
	})

	// The tray follows the same signal as the window, and is only told when
	// what it shows has changed: rewriting a menu somebody is reading is how
	// a menu closes itself under their cursor.
	var shown frame
	app.Effect(func() {
		// Reading the language here redraws the tray in a new one.
		prefs.lang.Get()
		next := frameOf(snapshotOf(*state.Get()), t)
		if next == shown {
			return
		}
		shown = next
		tm.set(next)
		icon, template := trayIcon(next.phase, next.Healthy)
		tray.SetIcon(icon, template)
		tray.SetTooltip(next.Tooltip)
	})

	go c.run(ctx)

	// A gateway that signs people in through an identity provider asks for
	// something no page served from loopback can produce, so this application
	// shows that one in a window of its own.
	signOn := newSignOnWatcher(app, c, t, log)
	go signOn.watch(ctx)

	return func() {
		cancel()
		signOn.closeAll()
	}
}

// toggle connects or disconnects, whichever the service's state calls for.
func toggle(c *conn, log *slog.Logger) {
	st, a := c.current()
	if a == nil {
		return
	}
	var err error
	if s := st.State.Session; canStop(s.Phase, s.LastError) {
		err = a.Disconnect(context.Background())
	} else {
		err = a.Connect(context.Background())
	}
	if err != nil {
		log.Error("could not change the connection", "error", err)
	}
}

// trayMenu is what the tray's menu shows. It is written by an effect and read
// as the menu opens, both on the graph goroutine; the lock is for anything
// that reads it from elsewhere.
type trayMenu struct {
	t     func(string, ...any) string
	mu    sync.Mutex
	shown frame
}

func (m *trayMenu) set(f frame) {
	m.mu.Lock()
	m.shown = f
	m.mu.Unlock()
}

func (m *trayMenu) items(toggle, open, quit func()) []desktop.MenuItem {
	m.mu.Lock()
	f := m.shown
	m.mu.Unlock()
	return []desktop.MenuItem{
		{Label: m.t("title") + " — " + version.Full(), Disabled: true},
		{Separator: true},
		{Label: f.Status, Disabled: true},
		{Separator: true},
		{Label: f.Action, Disabled: !f.CanToggle, OnSelect: toggle},
		{Label: m.t("open"), OnSelect: open},
		{Label: m.t("quit"), OnSelect: quit},
	}
}

// openOutside sends a web address to the system's browser. Only web
// addresses: a page does not get to launch whatever handles some other
// scheme on this machine.
func openOutside(cx *core.Scope, raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	cx.OpenURL(u.String(), nil)
}

// showWindow brings the window forward, with the Dock icon that a window on
// macOS needs in order to be switched to.
func showWindow(app *core.Scope, w *desktop.Window) {
	desktop.SetDockVisible(app, true)
	w.Show()
	w.Focus()
}

// frame is everything the tray shows at one moment. It is compared with what
// is already showing, so a tray that has nothing new to say is left alone.
type frame struct {
	view
	phase client.Phase
}

func frameOf(snap snapshot, t func(string, ...any) string) frame {
	return frame{view: buildView(snap, t), phase: snap.Phase}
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

	if st.SignedOut {
		v.Status = t("status.signedout")
		v.Tooltip = t("tip.signedout")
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
		if st.Retrying {
			// It goes on until it works or somebody calls it off.
			v.CanToggle, v.Action = true, t("disconnect")
		}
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
