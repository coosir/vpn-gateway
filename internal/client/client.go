package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

// pollInterval is how often the client refreshes tunnel state from the
// server.
const pollInterval = 5 * time.Second

// Engine is a routing engine built from one configuration.
type Engine = interface {
	Start() error
	// Select points the selector called tag at one of its outbounds without
	// disturbing anything else.
	Select(tag, outbound string) error
	Close() error
}

// BuildEngine makes an engine of a generated configuration without starting
// it. engine.Build is the one there is; it is handed in so that only a
// program that runs a client links it.
type BuildEngine func(ctx context.Context, raw []byte) (Engine, error)

// Client is one connection to an enterprise gateway: the routing engine
// carrying the gateway's tunnels and rules, kept in step with its server.
type Client struct {
	runCtx context.Context
	build  BuildEngine
	log    *slog.Logger

	// reloadMu lets one engine be built at a time. Two things rebuild it -- a
	// person changing a setting and the server changing its tunnels -- and two
	// rebuilds interleaved would each close the engine the other had just
	// started. closed is set once there is to be no engine again: one rebuilt
	// behind Close would hold the machine's routes with nobody left to stop it.
	reloadMu sync.Mutex
	closed   bool

	instanceMu sync.Mutex
	instance   Engine

	mu      sync.RWMutex
	cfg     *Config
	bundle  *clientcfg.Bundle
	api     *API
	tunnels []TunnelState
	// disabled names the tunnels switched off in the server's configuration.
	// They are only ever shown: no routing is built for them.
	disabled     []string
	onAuthFailed func(error)
	stopWatch    context.CancelFunc
	// selected records which outbound each selector currently points at, so
	// a switch is only issued when something actually changed.
	selected map[string]string
}

// ErrNoCredentials means nobody is signed in to the gateway. Like a refused
// password, trying again will not help until somebody does.
var ErrNoCredentials = errors.New("authentication required: sign in to the gateway")

// hopeless reports whether a failure to connect is one only a person can fix,
// so retrying would only knock on an account that may lock.
func hopeless(err error) bool {
	return errors.Is(err, ErrBadCredentials) || errors.Is(err, ErrNoCredentials) || errors.Is(err, ErrUnauthorized)
}

// LoadBundle reads the JSON produced by `vgctl client-config`.
func LoadBundle(path string) (*clientcfg.Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	var b clientcfg.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("parse bundle %s: %w", path, err)
	}
	if b.Server.Address == "" {
		return nil, fmt.Errorf("bundle %s has no server address", path)
	}
	return &b, nil
}

// New builds a client: it presents token to the gateway's server and learns
// the current tunnels before generating any configuration.
func New(ctx context.Context, cfg *Config, bundle *clientcfg.Bundle, token string, build BuildEngine, log *slog.Logger) (*Client, error) {
	c := &Client{
		runCtx:   ctx,
		cfg:      cfg,
		bundle:   bundle,
		build:    build,
		log:      log,
		selected: map[string]string{},
	}
	var err error
	if c.api, c.tunnels, c.disabled, err = c.login(ctx, bundle, token); err != nil {
		return nil, err
	}
	return c, nil
}

// login presents a session token to the gateway's server and asks it which
// tunnels exist.
func (c *Client) login(ctx context.Context, bundle *clientcfg.Bundle, token string) (*API, []TunnelState, []string, error) {
	if token == "" {
		return nil, nil, nil, ErrNoCredentials
	}
	api := NewAPI(bundle.Server.APIURL, token)
	if err := api.Me(ctx); err != nil {
		return nil, nil, nil, err
	}
	tunnels, disabled, err := fetchTunnels(ctx, api, bundle, c.log)
	if err != nil {
		return nil, nil, nil, err
	}
	return api, tunnels, disabled, nil
}

// SetOnAuthFailed registers a callback invoked when the server stops
// recognising the session. The engine is still running then; what it was
// brought up with is no longer good, and closing it is the callback's to do.
func (c *Client) SetOnAuthFailed(fn func(error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onAuthFailed = fn
}

// Config renders the sing-box configuration the client would run. It is
// exposed so `vpn-gateway config` can show it without starting anything.
func (c *Client) Config() ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return BuildConfig(c.cfg, c.bundle, c.tunnels)
}

// API exposes the gateway server's control API, for answering prompts.
func (c *Client) API() *API {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.api
}

// Tunnels returns the client's current view.
func (c *Client) Tunnels() []TunnelState {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]TunnelState(nil), c.tunnels...)
}

// Disabled names the tunnels switched off in the server's configuration.
func (c *Client) Disabled() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.disabled...)
}

// fetchTunnels asks the server which tunnels exist and builds the live tunnel
// list, and the names of those disabled there. Tunnel credentials and routes
// are received directly from the server API.
func fetchTunnels(ctx context.Context, api *API, bundle *clientcfg.Bundle, log *slog.Logger) (out []TunnelState, disabled []string, err error) {
	snapshots, err := api.Tunnels(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("ask the server which tunnels exist: %w", err)
	}

	bundlePasswords := make(map[string]string)
	if bundle != nil {
		for _, bt := range bundle.Tunnels {
			bundlePasswords[bt.Name] = bt.Password
		}
	}

	for _, s := range snapshots {
		if s.Disabled {
			disabled = append(disabled, s.Name)
			continue
		}
		pwd := s.TrojanPassword
		if pwd == "" {
			pwd = s.Password
		}
		if pwd == "" {
			pwd = bundlePasswords[s.Name]
		}
		if pwd == "" {
			log.Warn("tunnel has no trojan password", "tunnel", s.Name)
			continue
		}
		out = append(out, TunnelState{
			Name:          s.Name,
			Password:      pwd,
			Up:            s.Up(),
			Wanted:        s.Wanted,
			AuthRequired:  s.Reachable && s.Status.State == contract.StateAuthRequired,
			Routes:        s.Network.Routes,
			DNS:           s.Network.DNS,
			SearchDomains: s.Network.SearchDomains,
			UDP:           s.Network.UDP,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	sort.Strings(disabled)
	return out, disabled, nil
}

// engineContext is the one engines live in: the client's, never a request's,
// which ends while the engine goes on.
func (c *Client) engineContext() context.Context {
	if c.runCtx != nil {
		return c.runCtx
	}
	return context.Background()
}

// Start brings up the routing engine.
func (c *Client) Start(ctx context.Context) error {
	if c.runCtx == nil && ctx != nil {
		c.runCtx = ctx
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()

	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if err := c.start(); err != nil {
		return err
	}

	c.mu.RLock()
	up, total := countUp(c.tunnels), len(c.tunnels)
	c.mu.RUnlock()
	c.log.Info("routing engine started",
		"tunnels", total, "up", up,
		"tun", cfg.TUN.Enabled, "proxy", cfg.Proxy.Enabled)
	return nil
}

// start builds and starts an engine from the current state. The caller holds
// reloadMu.
func (c *Client) start() error {
	raw, err := c.Config()
	if err != nil {
		return err
	}

	const maxAttempts = 3
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		instance, err := c.build(c.engineContext(), raw)
		if err != nil {
			return err
		}
		if err := instance.Start(); err != nil {
			instance.Close()
			lastErr = err
			if attempt < maxAttempts {
				time.Sleep(time.Duration(attempt*150) * time.Millisecond)
				continue
			}
			c.mu.RLock()
			cfg := c.cfg
			c.mu.RUnlock()
			return startError(cfg, lastErr)
		}
		c.instanceMu.Lock()
		c.instance = instance
		c.instanceMu.Unlock()
		break
	}

	c.mu.Lock()
	c.selected = map[string]string{}
	for _, t := range c.tunnels {
		c.selected[t.RouteTag()] = c.wantedOutbound(t)
	}
	c.mu.Unlock()
	return nil
}

// startError explains the most common reason starting fails.
func startError(cfg *Config, err error) error {
	msg := strings.ToLower(err.Error())
	if cfg.TUN.Enabled && (strings.Contains(msg, "permission denied") || strings.Contains(msg, "operation not permitted") || strings.Contains(msg, "privileges") || strings.Contains(msg, "unable to create tun")) {
		return errors.New("TUN 模式需要系统管理员权限：请在首页安装“后台提权服务”，或在设置中切换为本地代理端口模式")
	}
	return err
}

// Close stops the routing engine, and the gateway watcher with it.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.stopWatch != nil {
		c.stopWatch()
		c.stopWatch = nil
	}
	c.mu.Unlock()
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	c.closed = true
	c.instanceMu.Lock()
	defer c.instanceMu.Unlock()
	if c.instance == nil {
		return nil
	}
	err := c.instance.Close()
	c.instance = nil
	return err
}

// Reload applies a changed configuration.
//
// Routing rules are compiled into the engine, so unlike a tunnel going up or
// down they cannot be swapped in place: the engine has to be rebuilt. That
// interrupts every connection, so the new configuration is built and accepted
// by sing-box before the running one is touched. A rule with a typo in it
// leaves the client running exactly as it was.
func (c *Client) Reload(ctx context.Context, cfg *Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("the new configuration is not valid: %w", err)
	}
	c.reloadMu.Lock()
	defer c.reloadMu.Unlock()
	if c.closed {
		return errors.New("the connection was closed")
	}
	c.mu.RLock()
	bundle := c.bundle
	tunnels := append([]TunnelState(nil), c.tunnels...)
	c.mu.RUnlock()

	raw, err := BuildConfig(cfg, bundle, tunnels)
	if err != nil {
		return fmt.Errorf("the new rules could not be compiled: %w", err)
	}

	if _, err := c.build(c.engineContext(), raw); err != nil {
		return fmt.Errorf("the new configuration could not be used: %w", err)
	}

	// The listening ports and virtual adapter are held by the running engine,
	// so it has to let go before the replacement can take them.
	c.instanceMu.Lock()
	previous := c.instance
	c.instance = nil
	c.instanceMu.Unlock()

	if previous != nil {
		previous.Close()
		// On Windows and other OSes, virtual adapter removal (e.g. Wintun) and
		// socket listener teardown are asynchronous in the kernel.
		// A brief settling period gives the OS time to release resources.
		time.Sleep(150 * time.Millisecond)
	}

	startEngine := func(rawCfg []byte) (Engine, error) {
		const maxAttempts = 5
		var lastErr error
		for attempt := 1; attempt <= maxAttempts; attempt++ {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			inst, err := c.build(c.engineContext(), rawCfg)
			if err != nil {
				return nil, fmt.Errorf("the new configuration could not be used: %w", err)
			}
			if err := inst.Start(); err != nil {
				inst.Close()
				lastErr = err
				c.log.Warn("routing engine start attempt failed; retrying", "attempt", attempt, "error", err)
				if attempt < maxAttempts {
					time.Sleep(time.Duration(attempt*150) * time.Millisecond)
					continue
				}
				break
			}
			return inst, nil
		}
		return nil, lastErr
	}

	next, err := startEngine(raw)
	if err != nil {
		// Nothing is running now. Put the old configuration back rather than
		// leaving the machine with no routing at all.
		c.log.Error("the new configuration failed to start; restoring the previous one", "error", err)
		if restoreErr := c.start(); restoreErr != nil {
			return fmt.Errorf("the new configuration failed to start (%w) and the previous one could not be restored: %w", err, restoreErr)
		}
		return fmt.Errorf("the new configuration failed to start: %w", err)
	}

	c.instanceMu.Lock()
	c.instance = next
	c.instanceMu.Unlock()

	c.mu.Lock()
	c.cfg = cfg
	c.selected = map[string]string{}
	for _, t := range tunnels {
		c.selected[t.RouteTag()] = c.wantedOutbound(t)
	}
	c.mu.Unlock()

	c.log.Info("configuration reloaded", "rules", len(cfg.Rules), "tunnels", len(tunnels))
	return nil
}

// Settings returns the configuration the client is running.
func (c *Client) Settings() *Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// StartWatch keeps the engine in step with the gateway's server until the
// client closes.
func (c *Client) StartWatch() {
	parent := c.runCtx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	c.mu.Lock()
	if c.stopWatch != nil {
		c.stopWatch()
	}
	c.stopWatch = cancel
	c.mu.Unlock()
	go c.watch(ctx)
}

// watch keeps the tunnels in step with the server until ctx is
// cancelled.
//
// A tunnel going up or down switches its selector in place. Rebuilding and
// restarting instead would tear down every other tunnel's connections, which
// is exactly the disruption tunnels are meant to be isolated from.
func (c *Client) watch(ctx context.Context) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		c.mu.RLock()
		api, bundle := c.api, c.bundle
		c.mu.RUnlock()
		if api == nil {
			return
		}
		fetched, disabled, err := fetchTunnels(ctx, api, bundle, c.log)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, ErrUnauthorized) || strings.Contains(err.Error(), "rejected the authorization") || strings.Contains(err.Error(), "unauthorized") {
				// The tunnels go with the session: a user the server no
				// longer recognises must not keep reaching its intranets.
				c.log.Error("the gateway server dropped this session", "error", err)
				c.mu.RLock()
				onFailed := c.onAuthFailed
				c.mu.RUnlock()
				if onFailed != nil {
					onFailed(err)
				}
				return
			}
			c.log.Warn("could not refresh tunnel state; keeping the current routing", "error", err)
			continue
		}

		c.mu.Lock()
		oldTunnels := c.tunnels
		c.tunnels, c.disabled = fetched, disabled
		changed := tunnelsStructurallyChanged(oldTunnels, fetched)
		cfg := c.cfg
		c.mu.Unlock()

		if changed {
			c.log.Info("tunnel configuration changed on server, reloading routing engine",
				"previous_tunnels", len(oldTunnels), "current_tunnels", len(fetched))
			if err := c.Reload(ctx, cfg); err != nil {
				c.log.Error("failed to reload routing engine after server tunnel update", "error", err)
			}
		} else {
			c.applySelection(fetched)
		}
	}
}

// tunnelsStructurallyChanged reports whether tunnel list, passwords, routes or resolvers changed,
// requiring the sing-box routing engine to be rebuilt.
func tunnelsStructurallyChanged(old, new []TunnelState) bool {
	if len(old) != len(new) {
		return true
	}
	for i := range old {
		if old[i].Name != new[i].Name ||
			old[i].Password != new[i].Password ||
			old[i].UDP != new[i].UDP ||
			!slices.Equal(old[i].Routes, new[i].Routes) ||
			!slices.Equal(old[i].DNS, new[i].DNS) ||
			!slices.Equal(old[i].SearchDomains, new[i].SearchDomains) {
			return true
		}
	}
	return false
}

// applySelection points each tunnel's selector at the tunnel or at the
// fallback, depending on whether the server says it is up.
func (c *Client) applySelection(tunnels []TunnelState) {
	c.instanceMu.Lock()
	instance := c.instance
	c.instanceMu.Unlock()
	if instance == nil {
		return
	}

	for _, t := range tunnels {
		want := c.wantedOutbound(t)

		c.mu.Lock()
		current, known := c.selected[t.RouteTag()]
		c.mu.Unlock()
		if known && current == want {
			continue
		}

		if err := instance.Select(t.RouteTag(), want); err != nil {
			c.log.Warn("could not switch tunnel routing", "tunnel", t.Name, "target", want, "error", err)
			continue
		}

		c.mu.Lock()
		c.selected[t.RouteTag()] = want
		c.mu.Unlock()

		if t.Up {
			c.log.Info("tunnel is up; routing restored", "tunnel", t.Name)
		} else {
			c.log.Warn("tunnel is down; falling back", "tunnel", t.Name, "fallback", c.cfg.OnFailure)
		}
	}
}

// wantedOutbound is the outbound a tunnel's selector should point at.
func (c *Client) wantedOutbound(t TunnelState) string {
	if t.Up {
		return tunnelPrefix + t.Name
	}
	if c.cfg.OnFailure == TargetBlock {
		return tagBlock
	}
	return tagDirect
}

func countUp(tunnels []TunnelState) int {
	n := 0
	for _, t := range tunnels {
		if t.Up {
			n++
		}
	}
	return n
}
