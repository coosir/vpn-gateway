//go:build desktop

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/nsgo-dev/nsgo"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/client/helper"
	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// pollInterval is how often the tray refreshes. The window streams its own
// updates; the menu bar only needs to be roughly current, and a tray that
// polls hard is a laptop that runs warm.
const pollInterval = 3 * time.Second

// serviceCheckInterval is how often the background service is looked for.
//
// Answering runs launchctl, so it is not asked on every menu bar refresh: a
// service is installed or removed by hand perhaps twice in the life of a
// machine, and spawning two processes every few seconds to notice is the kind
// of thing that shows up as battery. A service that stops answering shortens
// this to the next tick, which is the case that actually needs to be quick.
const serviceCheckInterval = 15 * time.Second

// Window geometry. The interface is a dense table, so it wants width more
// than height, and it stays usable well below this.
const (
	windowWidth  = 920
	windowHeight = 620
	windowMinW   = 680
	windowMinH   = 440
)

// run builds the application and blocks until it quits.
//
// Everything that claims something on the machine -- a port, the link file,
// the session -- happens inside the app's function, which nsgo only runs in
// the first instance. A second launch (somebody double-clicking again because
// the first had not shown a window yet) is handed to the running process
// before it gets that far, so it can no longer write this application's link
// over the first one's on its way out.
func run(configPath, lang string) error {
	t := translator(lang)
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var sh shell
	// A menu bar tool: no Dock icon until a window shows.
	nsgo.Run(func(app *core.Scope) { sh.start(app, configPath, t, log) }, nsgo.HideDock())

	// nsgo.Run returns once the app has ended, which is the time to let go of
	// the machine. Quit handlers inside the app get a fifth of a second, and
	// taking a TUN interface and its routes down can take longer than that;
	// leaving them behind would take the machine offline.
	sh.stop()
	return sh.err
}

// shell is the application around the client: the window, the tray and what
// has to be undone when it quits.
type shell struct {
	err error

	cancelWatch context.CancelFunc
	appLink     string
	session     *client.Session
	signOn      *signOnWatcher
}

// start runs once, on nsgo's graph goroutine, in the first instance.
func (sh *shell) start(app *core.Scope, configPath string, t func(string, ...any) string, log *slog.Logger) {
	// Closing the window hides it; only Quit in the tray ends the
	// application, because the session keeps running underneath.
	desktop.SetShutdownMode(app, desktop.ShutdownOnExplicit)

	fail := func(err error) {
		sh.err = err
		app.Quit()
	}

	session := client.NewSession(configPath, log)
	sh.session = session

	// The interface listens on a port of its own choosing, so two copies of
	// this and a headless client can coexist rather than one refusing to
	// start because another holds a fixed port.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fail(fmt.Errorf("could not open a local port for the interface: %w", err))
		return
	}
	token, err := ui.NewToken()
	if err != nil {
		listener.Close()
		fail(err)
		return
	}

	server := ui.New(session, configPath, token, log)
	// The window belongs to this application, so the interface in it leaves
	// moving it alone: this is the side that can check a service answers
	// before pointing anything at it. Said before it serves a request, which
	// is the last moment nothing is reading it.
	server.Managed()

	// Login prompts have to have somewhere to go before one is raised. When
	// the engine in this process is the one connected there is no service to
	// carry them, so this application watches its own session: a gateway
	// asking for an SMS code or a captcha would otherwise hold the tunnel at
	// auth-required with nobody being asked anything.
	//
	// It follows the session across connects and disconnects rather than
	// binding to the first one, because each connection carries a session
	// token of its own and the previous one is revoked as it goes.
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	sh.cancelWatch = cancelWatch
	go client.FollowChallenges(watchCtx, session.CurrentAPI, server.Prompter())

	link := fmt.Sprintf("http://%s/?token=%s", listener.Addr().String(), token)
	if err := ui.ServeOn(listener, server.Handler(), log); err != nil {
		fail(err)
		return
	}
	// Printed for anyone who started this from a terminal, or who would
	// rather use a browser than the window. Nobody sees it when it is opened
	// from a launcher, which is why nothing depends on it.
	fmt.Println("interface:", link)

	// Published so the background service can find its way back here. A
	// service cannot install over its own executable or stop itself while
	// serving the page that asked it to, and this is the process that
	// outlives both, so its interface is where that work is sent.
	sh.appLink = ui.AppLinkPath(configPath)
	if err := ui.WriteLink(sh.appLink, listener.Addr().String(), token, ""); err != nil {
		log.Warn("could not record this application's interface link", "path", sh.appLink, "error", err)
	}

	// The window opens on this application's own interface, which is ready
	// now. Whether a background service is running is found out after it is
	// on screen: asking the service manager, and the service, took long
	// enough on a first run -- with the executables still being scanned --
	// that nothing appeared, and people launched it again thinking it had
	// failed. If a service is in charge the window moves to it a moment later.
	//
	// The address is a signal: the web view loads again when it changes,
	// which is how the supervisor moves the window between engines.
	address := core.NewSignal(app, link)

	// Which engine is in charge is decided here, not chosen: the background
	// service either exists or it does not, and it can be installed or removed
	// from somewhere this application never hears about.
	sv := &supervisor{
		wake:       make(chan struct{}, 1),
		configPath: absPath(configPath),
		session:    session,
		local:      &localEngine{session: session, srv: server, link: link},
		srv:        server,
		log:        log,
		navigate:   func(url string) { app.Post(func() { address.Set(url) }) },
	}
	sv.current = sv.local
	sv.pointed, sv.want = link, link

	window := desktop.OpenWindow(app, desktop.WindowOptions{
		Key:    "console",
		Title:  t("title"),
		Width:  windowWidth,
		Height: windowHeight,
		Constraints: desktop.WindowConstraints{
			MinWidth:  windowMinW,
			MinHeight: windowMinH,
		},
	}, func(cx *core.Scope) core.Node {
		return core.WebView{
			Style:      core.Style{FlexGrow: 1},
			SourceFunc: func() core.WebSource { return core.WebSrc(address.Get()) },
			// A link the interface opens in a new window -- a gateway's own
			// login page, offered for a challenge -- belongs in the browser,
			// where somebody's saved passwords and sessions are.
			OnOpenWindow: func(r core.WebWindowRequest) { openOutside(cx, r.URL) },
		}
	})
	show := func() { showWindow(app, window) }

	// On close, hide to the tray instead of destroying the window so the
	// session keeps running and can be reopened from the tray.
	window.OnClosing(app, func(c *desktop.WindowClosing) {
		c.Cancel()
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
	tm.shown = frameOf(snapshot{Phase: client.PhaseSetup}, t)
	icon, template := trayIcon(client.PhaseSetup, false)
	tray := desktop.NewTray(app, desktop.TrayOptions{
		Icon:     icon,
		Template: template,
		Tooltip:  t("tip.setup"),
		OnClick:  show,
		Menu: func() []desktop.MenuItem {
			return tm.items(
				// Toggling waits until the change has happened, so it runs off
				// the graph goroutine: the window has to keep drawing meanwhile.
				func() { go sv.toggle() },
				show,
				func() { app.Quit() },
			)
		},
	})

	// A service installed on an earlier run is already in charge, so the
	// window moves to its interface as soon as that is confirmed.
	go func() {
		_ = sv.engine()
		sv.settle()
	}()
	go refresh(sv, t, func(next frame) {
		app.Post(func() {
			tm.set(next)
			icon, template := trayIcon(next.phase, next.Healthy)
			tray.SetIcon(icon, template)
			tray.SetTooltip(next.Tooltip)
		})
	})

	// A gateway that signs people in through an identity provider asks for
	// something no page served from loopback can produce, so this application
	// shows that one in a window of its own. It follows whichever engine is in
	// charge, because the question belongs to the client that is connected,
	// not to this process.
	sh.signOn = newSignOnWatcher(app, sv, t, log)
	go sh.signOn.watch(watchCtx)
}

// stop lets go of everything start claimed, after the app has ended.
func (sh *shell) stop() {
	if sh.cancelWatch != nil {
		sh.cancelWatch()
	}
	if sh.signOn != nil {
		sh.signOn.closeAll()
	}
	// A link left behind by an application that has quit points at nothing,
	// which is the error page this exists to prevent.
	if sh.appLink != "" {
		os.Remove(sh.appLink)
	}
	// Disconnecting tears down the interface and the routes pointing at it;
	// leaving them behind would take the machine offline.
	if sh.session != nil {
		sh.session.Close()
	}
}

// trayMenu is what the tray's menu shows. It is written from the refresh loop
// and read as the menu opens, both on the graph goroutine; the lock is for
// anything that reads it from elsewhere.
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
// addresses: a page in the window does not get to launch whatever handles
// some other scheme on this machine.
func openOutside(cx *core.Scope, raw string) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	cx.OpenURL(u.String(), nil)
}

// supervisor decides which engine is in charge and tells the window when that
// changes.
type supervisor struct {
	configPath string
	session    *client.Session
	local      *localEngine
	// srv is this application's own interface. It is asked whether it is in
	// the middle of installing or removing the service before the window is
	// moved, because moving it then would reload the page doing the work.
	srv *ui.Server
	log *slog.Logger

	// navigate sends the window to an address. It may be called from any
	// goroutine; the move itself happens on nsgo's.
	navigate func(url string)

	// wake asks the menu bar to look again now rather than at the next tick.
	// Something this application did itself is the one change it does not
	// have to wait to discover.
	wake chan struct{}

	mu      sync.Mutex
	current engine
	checked time.Time
	// want is where the window belongs, and pointed is where it was last
	// sent. They differ only while something is in the way: setting the same
	// address again reloads a page that is already right, and setting a new
	// one during an install would take the page running it away.
	want    string
	pointed string
}

// engine returns the engine in charge, handing over first if that has changed.
func (sv *supervisor) engine() engine {
	sv.mu.Lock()
	checkInterval := serviceCheckInterval
	if sv.current == engine(sv.local) {
		checkInterval = pollInterval
	}
	if time.Since(sv.checked) < checkInterval {
		cur := sv.current
		sv.mu.Unlock()
		return cur
	}
	sv.checked = time.Now()
	sv.mu.Unlock()

	// Asking runs launchctl/sc.exe, so it happens outside the lock.
	link := sv.serviceLink()

	if link == "" {
		sv.mu.Lock()
		defer sv.mu.Unlock()
		if sv.current != engine(sv.local) {
			// The service is gone. It owned the configuration file while it
			// ran, so the session reads it again before taking over.
			sv.log.Info("the background service is no longer running; using the engine in this application")
			sv.session.Reload()
			sv.point(sv.local.Link())
			sv.current = sv.local
		}
		return sv.current
	}

	sv.mu.Lock()
	if cur, ok := sv.current.(*serviceEngine); ok && cur.Link() == link {
		sv.mu.Unlock()
		return cur
	}
	sv.mu.Unlock()

	svc, err := newServiceEngine(link)
	if err != nil {
		sv.log.Error("could not attach to the background service", "error", err)
		sv.mu.Lock()
		cur := sv.current
		sv.mu.Unlock()
		return cur
	}

	// Wait up to 3 seconds for the newly started background service HTTP endpoint
	// to be ready and responding before navigating the window and handing over.
	ready := false
	for i := 0; i < 15; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		err := svc.Ping(ctx)
		cancel()
		if err == nil {
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		sv.log.Warn("background service was started but HTTP endpoint is not responding yet, will retry")
		sv.recheck()
		sv.mu.Lock()
		cur := sv.current
		sv.mu.Unlock()
		return cur
	}

	sv.mu.Lock()
	defer sv.mu.Unlock()
	// Handing over means letting go first: two engines would fight over the
	// same routing table.
	if err := sv.session.Disconnect(); err != nil {
		sv.log.Error("could not stop the engine in this application", "error", err)
	}
	sv.log.Info("attached to the background service")
	sv.point(link)
	sv.current = svc
	return svc
}

// pathsEqual checks if two filesystem paths refer to the same location,
// accounting for case-insensitivity on Windows and slash canonicalization.
func pathsEqual(p1, p2 string) bool {
	if p1 == "" || p2 == "" {
		return false
	}
	a := filepath.Clean(absPath(p1))
	b := filepath.Clean(absPath(p2))
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// serviceLink is where the background service serves its interface, empty when
// there is none to attach to.
func (sv *supervisor) serviceLink() string {
	st := helper.Inspect(helper.Options{ConfigPath: sv.configPath})
	if !st.Installed || !st.Running {
		return ""
	}
	// A service running some other configuration belongs to somebody else.
	// Attaching to it would show tunnels that have nothing to do with what
	// this application is configured with.
	if st.ConfigPath != "" && !pathsEqual(st.ConfigPath, sv.configPath) {
		return ""
	}

	link, err := ui.ReadLink(sv.linkPath())
	if err == nil && link != "" {
		return link
	}

	// Fallback if link file is missing: construct link from token
	listen := sv.session.Settings().UI.Listen
	if listen == "" {
		listen = "127.0.0.1:8645"
	}
	stateDir := sv.session.Settings().UI.StateDir
	if stateDir == "" {
		stateDir = filepath.Dir(sv.configPath)
	}
	if tok, tokErr := ui.ReadToken(stateDir); tokErr == nil && tok != "" {
		return fmt.Sprintf("http://%s/?token=%s", listen, tok)
	}
	return ""
}

// linkPath is where the service was told to publish its link.
func (sv *supervisor) linkPath() string {
	if p := sv.session.Settings().UI.LinkFile; p != "" {
		return p
	}
	return ui.ServiceLinkPath(sv.configPath)
}

// point records where the window belongs. It is called while the lock is
// held and does not move anything itself: whether the move can happen now is
// settle's question.
func (sv *supervisor) point(url string) {
	sv.want = url
}

// settle moves the window to where it belongs, when it can. It is called on
// the refresh tick rather than at the moment of the decision, so a move that
// had to wait happens as soon as whatever it was waiting for is over.
func (sv *supervisor) settle() {
	sv.mu.Lock()
	want, pointed := sv.want, sv.pointed
	sv.mu.Unlock()
	if want == "" || want == pointed {
		return
	}
	// The page in the window is installing or removing the service. It has to
	// survive to say how that went, and a page that is reloaded says nothing.
	if sv.srv.Busy() {
		return
	}
	sv.mu.Lock()
	sv.pointed = want
	sv.mu.Unlock()
	sv.navigate(want)
}

// recheck makes the next call look for the service again. It is what an
// engine that has stopped answering asks for: either the service is gone and
// this application takes over, or it is back and nothing changes.
func (sv *supervisor) recheck() {
	sv.mu.Lock()
	sv.checked = time.Time{}
	sv.mu.Unlock()
}

func (sv *supervisor) toggle() {
	e := sv.engine()
	if err := e.Toggle(context.Background()); err != nil {
		sv.log.Error("could not change the connection", "error", err)
	}
	// Toggle does not return until the change has happened, so there is
	// something new to show and no reason to sit on the old label until the
	// next tick comes round.
	sv.nudge()
}

// nudge asks the menu bar to refresh at once. It never blocks: one pending
// nudge is as good as several, since what follows is a fresh look at
// everything either way.
func (sv *supervisor) nudge() {
	select {
	case sv.wake <- struct{}{}:
	default:
	}
}

// absPath is best-effort: a path that cannot be resolved is compared as given,
// which is still right whenever both sides were written the same way.
func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// showWindow brings the window forward, with the Dock icon that a window on
// macOS needs in order to be switched to.
func showWindow(app *core.Scope, w *desktop.Window) {
	desktop.SetDockVisible(app, true)
	w.Show()
	w.Focus()
}

// refresh keeps the tray current. It runs on a goroutine of its own because
// looking at the engine can mean asking the service manager; what it finds is
// handed to apply, which takes it to the graph goroutine.
func refresh(sv *supervisor, t func(string, ...any) string, apply func(frame)) {
	var shown frame
	first := true
	for {
		snap := sv.engine().Snapshot()
		if snap.Unreachable {
			sv.recheck()
		}
		sv.settle()

		// Only a change goes to the tray. Rewriting a menu somebody is
		// reading is how a menu closes itself under their cursor.
		if next := frameOf(snap, t); first || next != shown {
			first = false
			shown = next
			apply(next)
		}

		select {
		case <-sv.wake:
		case <-time.After(pollInterval):
		}
	}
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

	// The service is in charge and not answering. Nothing here can fix that,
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
