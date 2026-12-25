//go:build desktop

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/client/helper"
	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// The background service owns the network core: it runs the client, brings
// up the TUN interface, changes the routing table and keeps the
// configuration. This application owns the window and the tray, and drives
// the service through the interface it serves.
//
// There is exactly one engine. An application that ran its own copy until it
// found a service, then handed over, had two engines that could fight over
// one routing table and one configuration file, and a window that had to be
// moved between them. Installing the service is now the first thing the
// application asks for, once, with the system's administrator prompt.

// inspectInterval is how often the service manager is asked about the
// service while there is nothing to talk to. Asking runs sc.exe or launchctl,
// so it is not done in a tight loop.
const inspectInterval = 3 * time.Second

// reconnectDelay is how long to wait after the service's interface stopped
// answering before trying it again.
const reconnectDelay = time.Second

// action is something being done to the service that takes a while.
type action string

const (
	actionNone      action = ""
	actionInstall   action = "install"
	actionUpgrade   action = "upgrade"
	actionStart     action = "start"
	actionUninstall action = "uninstall"
)

// serviceInfo is what the service manager says about the service.
type serviceInfo struct {
	// Inspected is false until the service manager has been asked once.
	Inspected bool
	// Supported is false where this application cannot install a service
	// itself; there the service is started some other way, such as the
	// systemd unit on Linux, and the application only attaches to it.
	Supported bool
	Installed bool
	Running   bool
	// Version is what the installed service executable reports.
	Version string
	// Outdated means the installed service is not the version this
	// application carries, so its interface may not be the one this
	// application expects.
	Outdated bool
	// Foreign is a service installed for another configuration, which is
	// somebody else's and not something to attach to.
	Foreign bool
	// Blocker says why installing would fail right now.
	Blocker string
}

// connState is the application's whole view of the service at one moment.
type connState struct {
	Service serviceInfo
	// Reachable means the service's interface is answering and its state is
	// current.
	Reachable bool
	// State is the service's state as of the last update. It is only
	// meaningful while Reachable.
	State ui.State
	// Link is the service's interface, token included: what a browser
	// would open.
	Link string
	// Busy is what is being done to the service right now.
	Busy action
	// Err is why the last thing done to the service failed.
	Err string
}

// ready reports whether the service is there to be driven.
func (c connState) ready() bool { return c.Reachable }

// conn keeps the application attached to the service.
type conn struct {
	configPath string
	log        *slog.Logger
	// publish is told about every change. It is called from conn's own
	// goroutines, so it must hand the state on rather than touch the
	// interface itself.
	publish func(connState)

	wake chan struct{}

	// act does one thing to the service. It is the service manager outside
	// tests, and a stand-in inside them, so a test pressing Install never
	// reaches the real one.
	act func(action) error

	// bundleDirs are where a client.json somebody was given along with the
	// application would be. imported is set once one has been tried, so a
	// file that does not work is not tried again each time the service comes
	// back. It is only touched on the graph goroutine.
	bundleDirs []string
	imported   bool

	mu    sync.Mutex
	state connState
	api   *api
}

func newConn(configPath string, log *slog.Logger, publish func(connState)) *conn {
	c := &conn{
		configPath: absPath(configPath),
		log:        log,
		publish:    publish,
		wake:       make(chan struct{}, 1),
	}
	c.act = c.do
	c.bundleDirs = besideApp()
	return c
}

// current returns the state and the interface to drive, nil when the service
// cannot be reached.
func (c *conn) current() (connState, *api) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.state.Reachable {
		return c.state, nil
	}
	return c.state, c.api
}

// update changes the state under the lock and publishes the result.
func (c *conn) update(fn func(*connState)) {
	c.mu.Lock()
	fn(&c.state)
	st := c.state
	c.mu.Unlock()
	c.publish(st)
}

// nudge asks the loop to look again now rather than at its next tick.
func (c *conn) nudge() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// run keeps the application attached until ctx ends.
func (c *conn) run(ctx context.Context) {
	for ctx.Err() == nil {
		info := c.inspect()
		c.update(func(s *connState) { s.Service = info })

		if info.Running && !info.Foreign {
			if a := c.attach(); a != nil {
				c.follow(ctx, a)
				// The stream ended: the service stopped, restarted or
				// stopped answering. Look again shortly, not at once, so a
				// service that refuses every connection is not hammered.
				c.sleep(ctx, reconnectDelay)
				continue
			}
		}
		c.sleep(ctx, inspectInterval)
	}
}

func (c *conn) sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-c.wake:
	case <-time.After(d):
	}
}

// inspect asks the service manager about the service.
func (c *conn) inspect() serviceInfo {
	st := helper.Inspect(helper.Options{ConfigPath: c.configPath})
	info := serviceInfo{
		Inspected: true,
		Supported: st.Supported,
		Installed: st.Installed,
		Running:   st.Running,
		Version:   st.InstalledVersion,
		Blocker:   st.Blocker,
	}
	if !st.Supported {
		// Nothing to ask: the service is whatever answers at the link.
		// Attaching is how this finds out whether it is running.
		info.Installed, info.Running = true, true
		return info
	}
	if st.Installed {
		info.Outdated = st.InstalledVersion != "" && st.InstalledVersion != version.Full()
		// A service running some other configuration belongs to somebody
		// else. Attaching to it would show tunnels that have nothing to do
		// with what this application is configured with.
		info.Foreign = st.ConfigPath != "" && !pathsEqual(st.ConfigPath, c.configPath)
	}
	return info
}

// attach finds the service's interface. It returns nil when there is no link
// to follow yet, which is the case for a moment after the service starts.
func (c *conn) attach() *api {
	link := c.serviceLink()
	if link == "" {
		c.update(func(s *connState) { s.Reachable = false })
		return nil
	}
	a, err := newAPI(link)
	if err != nil {
		c.log.Warn("could not read the service's link", "error", err)
		return nil
	}
	return a
}

// follow streams the service's state until the stream breaks.
func (c *conn) follow(ctx context.Context, a *api) {
	err := a.Watch(ctx, func(st ui.State) {
		c.mu.Lock()
		c.api = a
		c.mu.Unlock()
		c.update(func(s *connState) {
			s.Reachable = true
			s.State = st
			s.Link = a.Link()
		})
	})
	if ctx.Err() == nil {
		c.log.Info("lost the service's interface", "error", err)
	}
	c.update(func(s *connState) { s.Reachable = false })
}

// serviceLink is where the service serves its interface, empty when it has
// not said.
func (c *conn) serviceLink() string {
	cfg, err := client.LoadConfig(c.configPath)
	linkPath := client.ServiceLinkPath(c.configPath)
	listen, stateDir := client.DefaultServiceListen, filepath.Dir(c.configPath)
	if err == nil {
		if cfg.UI.LinkFile != "" {
			linkPath = cfg.UI.LinkFile
		}
		if cfg.UI.Listen != "" {
			listen = cfg.UI.Listen
		}
		if cfg.UI.StateDir != "" {
			stateDir = cfg.UI.StateDir
		}
	}
	if link, err := ui.ReadLink(linkPath); err == nil && link != "" {
		return link
	}
	// The link file is written as the service starts. Without it, the token
	// the service keeps beside the configuration still says how to get in.
	if tok, err := ui.ReadToken(stateDir); err == nil && tok != "" {
		return fmt.Sprintf("http://%s/?token=%s", listen, tok)
	}
	return ""
}

// perform does one thing to the service, reporting it as busy meanwhile. It
// blocks, so it is called from a goroutine of its own.
func (c *conn) perform(what action) {
	c.mu.Lock()
	if c.state.Busy != actionNone {
		c.mu.Unlock()
		return
	}
	c.state.Busy, c.state.Err = what, ""
	st := c.state
	c.mu.Unlock()
	c.publish(st)

	err := c.act(what)
	if errors.Is(err, helper.ErrCancelled) {
		// Dismissing the administrator prompt is a decision, not a failure.
		err = nil
	}
	if err != nil {
		c.log.Error("could not change the background service", "action", what, "error", err)
	} else if what != actionNone {
		c.log.Info("changed the background service", "action", what)
	}
	helper.InvalidateVersionCache()
	c.update(func(s *connState) {
		s.Busy = actionNone
		if err != nil {
			s.Err = err.Error()
		}
	})
	c.nudge()
}

func (c *conn) do(what action) error {
	switch what {
	case actionInstall, actionUpgrade:
		// The service runs the configuration this application edits, and it
		// has to serve an interface this application can find. Writing that
		// first means a first run, with no configuration at all, installs a
		// service that has something to start with.
		if _, err := client.PrepareServiceConfig(c.configPath); err != nil {
			return fmt.Errorf("could not prepare the configuration for the service: %w", err)
		}
		return helper.Install(helper.Options{ConfigPath: c.configPath})
	case actionStart:
		return helper.Start()
	case actionUninstall:
		// Removing the service takes the network core with it: the tunnel
		// and the routes go, and nothing carries traffic until the service
		// is installed again. The interface stays where it was asked for.
		return helper.Uninstall()
	}
	return nil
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

// absPath is best-effort: a path that cannot be resolved is compared as given,
// which is still right whenever both sides were written the same way.
func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}
