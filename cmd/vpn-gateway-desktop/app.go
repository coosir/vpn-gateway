//go:build desktop

package main

import (
	"context"
	"embed"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// Window geometry. The console is a dense table, so it wants width more than
// height, and it stays usable well below this.
const (
	windowWidth  = 920
	windowHeight = 620
	windowMinW   = 680
	windowMinH   = 440
)

// unreachableGrace is how long the console stays in the window after the
// service stopped answering while it is still running. A service restarting
// comes back within it, and sending the window to the setup page and back
// would reload the console under whoever is using it; the console says by
// itself that it lost the service meanwhile.
const unreachableGrace = 8 * time.Second

// frontend is this application's own page: what the window shows while there
// is no service to drive. Once there is, the window shows the console the
// service serves, the same page a browser would open.
//
//go:embed frontend
var frontend embed.FS

// run builds the application and blocks until it quits.
//
// The application holds nothing on the machine: no port, no session, no
// routes. The background service owns all of that, so quitting the window
// leaves the network exactly as it was.
func run(configPath, lang string) error {
	t := translator(lang)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	mygo.App.SetName("vpn-gateway")
	mygo.App.SetVersion(version.Full())

	// A second launch -- somebody double-clicking again because the first
	// had not shown a window yet -- hands its command line to the first and
	// leaves. It is decided before anything else, so the second copy never
	// gets as far as touching the service.
	if !mygo.App.RequestSingleInstanceLock() {
		return nil
	}

	// A menu bar tool: no Dock icon until a window shows.
	mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)

	page, err := fs.Sub(frontend, "frontend")
	if err != nil {
		return err
	}
	mygo.SetFrontend(page)

	sh := newShell(configPath, t, log)
	// The setup page calls this; nothing else in the window can, because
	// the console is served from the service's own origin, which is not
	// trusted to call Go.
	mygo.BindAs("Setup", &setupService{sh: sh})

	mygo.App.OnSecondInstance(func([]string, string) { sh.showWindow() })
	// A click on the Dock icon while the window is hidden is somebody looking
	// for it.
	mygo.App.OnActivate(func(visible bool) {
		if !visible {
			sh.showWindow()
		}
	})
	// Only Quit in the tray ends the application; closing the window hides
	// it. A quit started anywhere closes the window for real.
	mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) { sh.setQuitting(true) })
	mygo.App.OnQuitCanceled(func() { sh.setQuitting(false) })

	mygo.App.WhenReady(sh.start)

	err = mygo.App.Run()
	sh.stop()
	return err
}

// shell is the window, the tray and the connection to the service that both
// follow.
type shell struct {
	t   func(string, ...any) string
	log *slog.Logger
	c   *conn

	ctx    context.Context
	cancel context.CancelFunc

	// changed is told about every new state of the connection. The window
	// and the tray are moved from one goroutine that reads it, so they never
	// see the states out of order.
	changed chan struct{}

	mu       sync.Mutex
	window   *mygo.Window
	tray     *trayView
	quitting bool
	// shown is where the window's page was last sent.
	shown string
	// lostAt is when the service shown in the window stopped answering, zero
	// while it answers. Only follow's goroutine reads and writes it.
	lostAt time.Time
	// offered is the service version an update was last offered for, so the
	// question is asked once and not on every state that follows.
	offered string
	signOn  *signOnWatcher
}

func newShell(configPath string, t func(string, ...any) string, log *slog.Logger) *shell {
	sh := &shell{t: t, log: log, changed: make(chan struct{}, 1)}
	sh.ctx, sh.cancel = context.WithCancel(context.Background())
	sh.c = newConn(configPath, log, func(connState) { sh.nudge() })
	return sh
}

// nudge says the connection's state changed. One pending nudge is as good as
// several: what follows is a fresh look at the newest state either way.
func (sh *shell) nudge() {
	select {
	case sh.changed <- struct{}{}:
	default:
	}
}

func (sh *shell) setQuitting(v bool) {
	sh.mu.Lock()
	sh.quitting = v
	sh.mu.Unlock()
}

// start runs once the application is ready, on the main thread.
func (sh *shell) start() {
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:           sh.t("title"),
		URL:             setupURL,
		Width:           windowWidth,
		Height:          windowHeight,
		MinWidth:        windowMinW,
		MinHeight:       windowMinH,
		BackgroundColor: "light-dark(#f5f7fa, #0f172a)",
	})
	// Links the console opens in a new window go to the browser, and only web
	// addresses: a page does not get to launch whatever handles some other
	// scheme on this machine.
	win.Page().SetWindowOpenHandler(func(req mygo.WindowOpenRequest) *mygo.WindowOptions {
		openOutside(req.URL)
		return nil
	})
	// Closing the window hides it: the service goes on carrying traffic, and
	// the window comes back from the tray.
	win.OnClose(func(e *mygo.CloseEvent) {
		sh.mu.Lock()
		quitting := sh.quitting
		sh.mu.Unlock()
		if quitting {
			return
		}
		e.PreventDefault()
		win.Hide()
		if runtime.GOOS == "darwin" {
			mygo.App.Dock.Hide()
		}
	})
	mygo.App.Dock.Show()

	tray, err := newTrayView(sh.t, sh.showWindow, func() { go sh.toggle() },
		func() { go sh.confirmUninstall() }, mygo.App.Quit)
	if err != nil {
		// A desktop without a notification area still has the window, and
		// the window still has everything the tray offers.
		sh.log.Warn("could not add the tray icon", "error", err)
	}

	sh.mu.Lock()
	sh.window, sh.tray, sh.shown = win, tray, setupURL
	sh.mu.Unlock()

	go sh.c.run(sh.ctx)
	go sh.follow()

	// A gateway that signs people in through an identity provider asks for
	// something no page served from loopback can produce, so this application
	// shows that one in a window of its own.
	sh.signOn = newSignOnWatcher(sh.c, sh.t, sh.log)
	go sh.signOn.watch(sh.ctx)
}

// stop ends what start began, once the event loop is over.
func (sh *shell) stop() {
	sh.cancel()
	if sh.signOn != nil {
		sh.signOn.closeAll()
	}
}

// follow moves the window and the tray to each new state of the connection.
func (sh *shell) follow() {
	var shown frame
	for {
		select {
		case <-sh.ctx.Done():
			return
		case <-sh.changed:
		}
		st, _ := sh.c.current()

		sh.place(st)
		setupChanged.Broadcast(setupViewOf(st, sh.t))
		sh.offerUpgrade(st)

		next := frameOf(snapshotOf(st), sh.t)
		next.CanUninstall = canUninstall(st)
		if next != shown {
			shown = next
			sh.mu.Lock()
			tray := sh.tray
			sh.mu.Unlock()
			if tray != nil {
				tray.show(next)
			}
		}
	}
}

// place sends the window to the page that belongs there: the service's
// console while it answers, this application's setup page otherwise. The
// address is only set when it changes, because setting it again reloads a
// page somebody may be in the middle of using.
func (sh *shell) place(st connState) {
	want := setupURL
	switch {
	case st.ready() && st.Link != "":
		want = st.Link
		sh.lostAt = time.Time{}
	case st.Service.Running && !st.Service.Foreign && st.Busy == actionNone:
		// Running, and not answering for the moment: give it the grace
		// before the console is taken away.
		if sh.lostAt.IsZero() {
			sh.lostAt = time.Now()
			time.AfterFunc(unreachableGrace, sh.nudge)
		}
		if time.Since(sh.lostAt) < unreachableGrace {
			return
		}
	default:
		sh.lostAt = time.Time{}
	}
	sh.mu.Lock()
	win := sh.window
	if win == nil || want == sh.shown {
		sh.mu.Unlock()
		return
	}
	sh.shown = want
	sh.mu.Unlock()
	if err := win.Page().LoadURL(want); err != nil {
		sh.log.Error("could not show the page", "url", redactLink(want), "error", err)
	}
}

// offerUpgrade asks, once for each version, whether a service that is not the
// version this application carries should be updated. Its interface may not
// be the one this application expects, but it is still working, so this asks
// rather than takes the administrator prompt for granted.
func (sh *shell) offerUpgrade(st connState) {
	if !st.Service.Outdated || st.Busy != actionNone {
		return
	}
	sh.mu.Lock()
	if sh.offered == st.Service.Version {
		sh.mu.Unlock()
		return
	}
	sh.offered = st.Service.Version
	win := sh.window
	sh.mu.Unlock()

	go func() {
		res, err := mygo.Dialog.Message(mygo.MessageOptions{
			Parent:  win,
			Type:    mygo.MessageQuestion,
			Title:   sh.t("title"),
			Message: sh.t("service.outdated", st.Service.Version),
			Detail:  sh.t("service.outdated.detail", version.Full()),
			Buttons: []string{sh.t("service.upgrade"), sh.t("service.later")},
		})
		if err == nil && res.Button == 0 {
			sh.c.perform(actionUpgrade)
		}
	}()
}

// confirmUninstall asks before removing the service. It blocks on the dialog,
// so it is called on a goroutine of its own.
func (sh *shell) confirmUninstall() {
	sh.mu.Lock()
	win := sh.window
	sh.mu.Unlock()
	res, err := mygo.Dialog.Message(mygo.MessageOptions{
		Parent:             win,
		Type:               mygo.MessageWarning,
		Title:              sh.t("title"),
		Message:            sh.t("uninstall.confirm"),
		Detail:             sh.t("uninstall.detail"),
		Buttons:            []string{sh.t("uninstall.button"), sh.t("cancel")},
		CancelButton:       1,
		DestructiveButtons: []int{0},
	})
	if err != nil || res.Button != 0 {
		return
	}
	sh.c.perform(actionUninstall)
	if st, _ := sh.c.current(); st.Err != "" {
		_, _ = mygo.Dialog.Message(mygo.MessageOptions{
			Parent: win, Type: mygo.MessageError, Title: sh.t("title"), Message: st.Err,
		})
	}
}

// showWindow brings the window forward, with the Dock icon that a window on
// macOS needs in order to be switched to.
func (sh *shell) showWindow() {
	sh.mu.Lock()
	win := sh.window
	sh.mu.Unlock()
	if win == nil {
		return
	}
	mygo.App.Dock.Show()
	if win.IsMinimized() {
		win.Restore()
	}
	win.Show()
	win.Focus()
	mygo.App.Focus()
}

// toggle connects or disconnects, whichever the service's state calls for.
// Connecting waits for the gateway, so it is called on a goroutine of its
// own.
func (sh *shell) toggle() {
	st, a := sh.c.current()
	if a == nil {
		return
	}
	var err error
	if st.State.Session.Phase == client.PhaseConnected {
		err = a.Disconnect(context.Background())
	} else {
		err = a.Connect(context.Background())
	}
	if err != nil {
		sh.log.Error("could not change the connection", "error", err)
	}
}
