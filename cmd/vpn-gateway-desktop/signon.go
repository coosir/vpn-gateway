//go:build desktop

package main

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/egoist/mygo"

	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// A sign-on is the one question this application answers rather than
// displays.
//
// Every other challenge is something a person can read off a screen and type:
// a code from a phone, the characters in a captcha, the address a login page
// redirected to. The console in the window collects those and sends them on.
//
// This one cannot work that way. A gateway that signs people in through an
// identity provider finishes by leaving a cookie on its own website, and says
// so in as many words -- the last page it serves reads "Please close this
// browser window." Nothing on a page served from loopback can read a cookie
// belonging to somebody else's origin, and no browser on the machine will
// hand one over either. What can read it is the cookie store of a web view
// this process opened, which is exactly what the vendor's own client does and
// the only reason it needs to be a client rather than a web page.
//
// So the window is opened here, the person signs in inside it, and the moment
// the cookie appears in the window's store its value is handed to the
// service. Nobody presses anything: arriving at the end of the sign-on is the
// whole signal, and asking for a click afterwards would only be a way to get
// it wrong. Reading the store rather than document.cookie also finds a
// cookie the gateway marked HttpOnly, which no script on the page can see.

// signOnPoll is how often the pending questions are looked at.
//
// Fast enough that a window opens while somebody is still expecting one, slow
// enough that a client sitting idle is not asking the background service for
// its state several times a second.
const signOnPoll = 1500 * time.Millisecond

// cookiePoll is how often an open sign-on window's cookies are looked at,
// besides each time one of its pages loads.
const cookiePoll = time.Second

// signOnWindowSize is roomy enough for an identity provider's own login page,
// which is not designed for anything small.
const (
	signOnWidth  = 520
	signOnHeight = 680
)

// signOnSessionName is the store sign-on windows share. It is kept apart
// from the window's own, and kept between runs, so an identity provider that
// remembers who signed in last time does not ask again on every reconnect.
const signOnSessionName = "signon"

// signOnWatcher opens a window for each sign-on that turns up, and takes the
// answer back to the service that asked.
type signOnWatcher struct {
	c   *conn
	t   func(string, ...any) string
	log *slog.Logger

	mu sync.Mutex
	// open is the window showing each question, by prompt id.
	open map[string]*signOnWindow
	// settled is every question this application has finished with, whether
	// it carried the answer back or the person shut the window on it.
	//
	// Without it a window closed unanswered would be reopened on the next
	// sweep, because the question is still pending -- which is a window that
	// cannot be dismissed.
	settled map[string]bool
}

func newSignOnWatcher(c *conn, t func(string, ...any) string, log *slog.Logger) *signOnWatcher {
	return &signOnWatcher{
		c: c, t: t, log: log,
		open:    map[string]*signOnWindow{},
		settled: map[string]bool{},
	}
}

// watch follows the pending questions until ctx is done.
func (w *signOnWatcher) watch(ctx context.Context) {
	ticker := time.NewTicker(signOnPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			w.closeAll()
			return
		case <-ticker.C:
		}
		w.sweep()
	}
}

// signOnsOf picks the questions that need a window of their own: those that
// name the cookie to wait for and the address to sign in at.
func signOnsOf(prompts []ui.PromptView) map[string]ui.PromptView {
	pending := map[string]ui.PromptView{}
	for _, p := range prompts {
		if p.CookieName == "" || p.URL == "" {
			// Something the console in the window is already showing.
			continue
		}
		pending[p.ID] = p
	}
	return pending
}

func (w *signOnWatcher) sweep() {
	st, e := w.c.current()
	if e == nil {
		// The service is not answering for the moment. That says nothing
		// about the questions it holds, so a window somebody is signing into
		// is left open rather than closed as if it had been answered.
		return
	}
	pending := signOnsOf(st.State.Prompts)

	w.mu.Lock()
	// A question that is no longer pending has been answered, put aside or
	// has expired. Either way the window showing it is stale, and so is the
	// note saying this application is done with it.
	for id, win := range w.open {
		if _, still := pending[id]; !still {
			delete(w.open, id)
			go win.close()
		}
	}
	for id := range w.settled {
		if _, still := pending[id]; !still {
			delete(w.settled, id)
		}
	}
	var toOpen []ui.PromptView
	for id, p := range pending {
		if w.open[id] != nil || w.settled[id] {
			continue
		}
		toOpen = append(toOpen, p)
	}
	w.mu.Unlock()

	for _, p := range toOpen {
		win, err := w.openWindow(e, p)
		if err != nil {
			w.log.Error("could not open a sign-on window", "tunnel", p.Tunnel, "error", err)
			// Marked settled so this is not retried every second and a half.
			// The console in the main window still offers the question, which
			// is the way through when this is not available.
			w.settle(p.ID)
			continue
		}
		w.mu.Lock()
		w.open[p.ID] = win
		w.mu.Unlock()
	}
}

// closeAll stops looking at the windows' cookies when this stops watching.
//
// The windows themselves are left to the application, because the only thing
// that stops the watching is the application quitting, and the windows go
// with it regardless.
func (w *signOnWatcher) closeAll() {
	w.mu.Lock()
	windows := make([]*signOnWindow, 0, len(w.open))
	for id, win := range w.open {
		windows = append(windows, win)
		delete(w.open, id)
	}
	w.mu.Unlock()
	for _, win := range windows {
		win.release()
	}
}

// settle records that this application is finished with a question, so the
// next sweep does not put the window back.
func (w *signOnWatcher) settle(id string) {
	w.mu.Lock()
	w.settled[id] = true
	delete(w.open, id)
	w.mu.Unlock()
}

// signOnWindow is one sign-on being shown.
type signOnWindow struct {
	win *mygo.Window
	// check asks for the cookies to be looked at now. Its loop ends when
	// done closes.
	check chan struct{}
	done  chan struct{}
	once  sync.Once
}

// release stops looking at the window's cookies.
func (s *signOnWindow) release() { s.once.Do(func() { close(s.done) }) }

// close ends the sign-on from this side, closing the window somebody may
// still be looking at.
func (s *signOnWindow) close() {
	s.release()
	s.win.Destroy()
}

func (s *signOnWindow) poke() {
	select {
	case s.check <- struct{}{}:
	default:
	}
}

// openWindow shows one sign-on and waits, on a goroutine of its own, for the
// cookie that answers it.
func (w *signOnWatcher) openWindow(e *api, p ui.PromptView) (*signOnWindow, error) {
	target, err := url.Parse(p.URL)
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		return nil, fmt.Errorf("the gateway gave an address that is not a web page: %q", p.URL)
	}
	host := strings.ToLower(target.Hostname())

	session := mygo.NewSession(signOnSessionName)
	// A cookie of that name left from an earlier sign-on would answer this
	// one before anybody had signed in, with a value the gateway has long
	// since forgotten.
	if stale, err := session.Cookies.List(mygo.CookieFilter{Name: p.CookieName}); err == nil {
		for _, c := range stale {
			if domainMatches(host, c.Domain) {
				_ = session.Cookies.Delete(c)
			}
		}
	}

	sw := &signOnWindow{check: make(chan struct{}, 1), done: make(chan struct{})}
	sw.win = mygo.NewWindow(mygo.WindowOptions{
		Title:  w.t("signon.title", p.Tunnel),
		URL:    target.String(),
		Width:  signOnWidth,
		Height: signOnHeight,
		Page:   mygo.PageOptions{Session: session},
	})
	page := sw.win.Page()
	// An identity provider that opens a window of its own -- a help link, a
	// second factor's enrolment page -- is sent to the browser rather than
	// lost.
	page.SetWindowOpenHandler(func(req mygo.WindowOpenRequest) *mygo.WindowOptions {
		openOutside(req.URL)
		return nil
	})
	page.OnDidNavigate(func(string) { sw.poke() })
	page.OnDidFinishLoad(sw.poke)
	sw.win.OnClosed(func() {
		// Shutting the window is a decision, not a failure. The gateway is
		// still waiting and the question is still in the console; what must
		// not happen is this putting the window straight back a second and a
		// half later.
		w.settle(p.ID)
		sw.release()
	})
	mygo.App.Dock.Show()
	sw.win.Focus()

	go w.await(sw, session, e, p, host)
	return sw, nil
}

// await looks for the cookie until it turns up or the window goes, and hands
// its value to the service.
func (w *signOnWatcher) await(sw *signOnWindow, session *mygo.Session, e *api, p ui.PromptView, host string) {
	ticker := time.NewTicker(cookiePoll)
	defer ticker.Stop()
	for {
		select {
		case <-sw.done:
			return
		case <-ticker.C:
		case <-sw.check:
		}
		value := cookieFor(session, p.CookieName, host)
		if value == "" {
			continue
		}
		sw.release()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err := e.Answer(ctx, p.ID, value)
		cancel()
		if err != nil {
			w.log.Error("could not hand the sign-on back", "tunnel", p.Tunnel, "error", err)
			sw.win.Page().LoadHTML(signOnPage(w.t("signon.lost", err.Error())), "")
			w.settle(p.ID)
			return
		}
		w.log.Info("sign-on completed", "tunnel", p.Tunnel)
		sw.win.Page().LoadHTML(signOnPage(w.t("signon.done")), "")

		// The question is answered; the window has nothing left to show. A
		// moment for the page above to be read first: a window that vanishes
		// without saying anything leaves somebody wondering what happened.
		w.settle(p.ID)
		time.Sleep(1200 * time.Millisecond)
		sw.win.Destroy()
		return
	}
}

// cookieFor returns the value of the named cookie the gateway at host would
// be sent, empty while there is none.
func cookieFor(session *mygo.Session, name, host string) string {
	cookies, err := session.Cookies.List(mygo.CookieFilter{Name: name})
	if err != nil {
		return ""
	}
	for _, c := range cookies {
		if c.Value != "" && domainMatches(host, c.Domain) {
			return c.Value
		}
	}
	return ""
}

// domainMatches reports whether a cookie of domain is sent to host: the
// host's own, or one its parent domain set for its subdomains.
func domainMatches(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(strings.TrimPrefix(domain, "."))
	if domain == "" {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

func signOnPage(message string) string {
	return `<!doctype html><html><head><meta charset="utf-8">` +
		`<style>body{font:15px -apple-system,"Segoe UI","Microsoft YaHei",system-ui,sans-serif;` +
		`margin:3em;color:#1e293b;background:#f5f7fa;text-align:center}` +
		`@media(prefers-color-scheme:dark){body{color:#f1f5f9;background:#0f172a}}</style>` +
		`</head><body><p>` + html.EscapeString(message) + `</p></body></html>`
}
