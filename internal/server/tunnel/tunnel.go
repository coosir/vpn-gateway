// Package tunnel reconciles configured tunnels into running containers and
// keeps a live view of each one's state for the client-facing API.
package tunnel

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server"
	"github.com/vpn-gateway/vpn-gateway/internal/server/proxy"
	"github.com/vpn-gateway/vpn-gateway/internal/server/runtime"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

const (
	// pollInterval is how often the server refreshes a tunnel's status from
	// its container.
	pollInterval = 3 * time.Second
	// unreachableLimit is how many consecutive failed polls mark a container
	// as wedged and trigger a restart. The agent reconnects internally, so
	// reaching this means the agent itself is gone.
	unreachableLimit = 5

	restartMin = 5 * time.Second
	restartMax = 5 * time.Minute

	stopGraceSeconds = 10

	// adoptProbes is how many times a manual tunnel's control plane is asked
	// whether its session is still up before the answer is taken as no.
	adoptProbes     = 3
	adoptProbeDelay = time.Second

	// probeFailLimit is how many probes in a row must fail before a tunnel
	// is called down. One lost request is a blip, not an outage.
	probeFailLimit = 2
	// probeRetry is how soon a failed probe is asked again, so a real outage
	// is confirmed in seconds rather than a whole interval later.
	probeRetry = 30 * time.Second
	// probeWhileDown is how often a tunnel already called down is probed, so
	// it is seen coming back without waiting out the interval.
	probeWhileDown = time.Minute

	// vncContainerPort is where an image that needs a graphical login serves
	// it, by convention across the tier that wraps a vendor client.
	vncContainerPort = 5901
)

// Snapshot is the server's view of one tunnel, as served to clients.
type Snapshot struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Disabled bool   `json:"disabled"`
	// Wanted is whether this tunnel has been asked to dial. A tunnel that has
	// not is stopped on purpose, not broken.
	Wanted bool `json:"wanted"`

	// TrojanPassword is what a client sends to select this tunnel over Trojan.
	TrojanPassword string `json:"trojan_password,omitempty"`

	// Reachable reports whether the container's control plane answered the
	// most recent poll. When false, Status is the last known value.
	Reachable       bool   `json:"reachable"`
	ContainerExists bool   `json:"container_exists"`
	ContainerUp     bool   `json:"container_up"`
	LastError       string `json:"last_error,omitempty"`
	// FetchingImage is set while the tunnel's image is being fetched. A
	// first pull of a large image over a slow link takes minutes, and the
	// tunnel is not down for any reason worth reporting in that time.
	FetchingImage bool `json:"fetching_image,omitempty"`

	Status    contract.Status     `json:"status"`
	Network   contract.Network    `json:"network"`
	Challenge *contract.Challenge `json:"challenge,omitempty"`
}

// Tunnel supervises one configured tunnel.
type Tunnel struct {
	cfg    server.TunnelConfig
	engine runtime.Engine
	client *contract.Client
	log    *slog.Logger

	stateDir   string
	pullPolicy string
	mgr        *Manager

	// wanted is whether this tunnel should be dialled. It is persisted, so a
	// server restart brings back what was running rather than everything.
	wanted atomic.Bool
	// wake interrupts the supervisor when the wanted state changes.
	wake chan struct{}
	// refresh asks the supervisor to replace a running container, because
	// an administrator fetched a newer build of its image.
	refresh atomic.Bool
	// secret authenticates this tunnel's container on both planes.
	secret string
	// trojanPassword is what a client sends to select this tunnel. It is
	// distinct from secret: one faces the client, the other the container,
	// and leaking either must not compromise the other.
	trojanPassword string

	mu          sync.RWMutex
	initiator   string
	snap        Snapshot
	unreachable int

	// cancel and done belong to the running supervisor, so a tunnel being
	// replaced or removed can be stopped and waited for.
	cancel context.CancelFunc
	done   chan struct{}
}

// Event reports that a tunnel's state changed.
type Event struct {
	At     time.Time `json:"at"`
	Tunnel Snapshot  `json:"tunnel"`
	// StoodDown marks the event of a manual tunnel being put down because
	// its session ended, not because anybody pressed stop. The snapshot alone
	// cannot tell the two apart once the reason is empty, and only one of
	// them is something a person needs to hear about.
	StoodDown bool `json:"stood_down,omitempty"`
	// Removed marks the last event of a tunnel deleted from the server.
	Removed bool `json:"removed,omitempty"`
}

// Prober checks a tunnel that has no agent to report on it.
type Prober interface {
	// Probe fetches url through the tunnel, reporting nil when it answered.
	Probe(ctx context.Context, tunnel, url string) error
	// LastTraffic is when the tunnel last carried an answer back to a client.
	LastTraffic(tunnel string) time.Time
}

// RouteSink is the listener a tunnel's route lives in, told when one is added,
// changed or removed while the server runs.
type RouteSink interface {
	SetRoute(proxy.Route) error
	RemoveRoute(name string)
}

// Manager owns every tunnel.
type Manager struct {
	cfg    *server.Config
	engine runtime.Engine
	log    *slog.Logger
	prober Prober
	routes RouteSink

	// mu guards tunnels and runCtx. Tunnels are added, replaced and removed
	// while everything else reads them.
	mu      sync.RWMutex
	tunnels []*Tunnel
	// runCtx is Run's context once it has started; a tunnel added after that
	// is supervised at once.
	runCtx context.Context
	wg     sync.WaitGroup
	// changeMu puts one change at a time through Put and Remove.
	changeMu sync.Mutex

	subsMu sync.Mutex
	subs   map[int]chan Event
	nextID int
}

// Subscribe returns a channel of state changes and a function to release it.
//
// The channel is buffered and a subscriber that falls behind drops events
// rather than stalling the poll loop. Every event carries the whole snapshot,
// so a dropped one costs nothing: the next event is still complete.
func (m *Manager) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 64)
	m.subsMu.Lock()
	if m.subs == nil {
		m.subs = map[int]chan Event{}
	}
	id := m.nextID
	m.nextID++
	m.subs[id] = ch
	m.subsMu.Unlock()

	return ch, func() {
		m.subsMu.Lock()
		if c, ok := m.subs[id]; ok {
			delete(m.subs, id)
			close(c)
		}
		m.subsMu.Unlock()
	}
}

func (m *Manager) publish(ev Event) {
	m.subsMu.Lock()
	defer m.subsMu.Unlock()
	for _, ch := range m.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// SetProber gives the manager what checks trojan and direct tunnels. Without
// one, as when the listener is disabled, they are taken as up whenever they
// are wanted. It must be called before Run.
func (m *Manager) SetProber(p Prober) {
	m.prober = p
	for _, t := range m.list() {
		if t.probed() {
			t.mu.Lock()
			if t.snap.Status.State == contract.StateUp {
				t.snap.Status.State = contract.StateConnecting
			}
			t.mu.Unlock()
		}
	}
}

// NewManager builds a manager for cfg.
func NewManager(cfg *server.Config, engine runtime.Engine, log *slog.Logger) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "env"), 0o700); err != nil {
		return nil, fmt.Errorf("prepare state dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "secrets"), 0o700); err != nil {
		return nil, fmt.Errorf("prepare secrets dir: %w", err)
	}
	m := &Manager{cfg: cfg, engine: engine, log: log}
	for _, tc := range cfg.Tunnels {
		t, err := m.newTunnel(tc)
		if err != nil {
			return nil, err
		}
		m.tunnels = append(m.tunnels, t)
	}
	return m, nil
}

// newTunnel builds the supervisor for one tunnel, without starting it.
func (m *Manager) newTunnel(tc server.TunnelConfig) (*Tunnel, error) {
	cfg := m.cfg
	log := m.log
	engine := m.engine
	trojanPassword, err := loadOrCreateSecret(cfg.StateDir, tc.Name+".trojan")
	if err != nil {
		return nil, err
	}
	var secret string
	var client *contract.Client
	if tc.NeedsContainer() {
		secret, err = loadOrCreateSecret(cfg.StateDir, tc.Name+".secret")
		if err != nil {
			return nil, err
		}
		client = contract.NewClient(fmt.Sprintf("127.0.0.1:%d", tc.ControlPort), secret)
	}

	var routes, dnsServers, searchDomains []string
	if tc.Extra != nil {
		routes = splitList(tc.Extra["routes"])
		dnsServers = splitList(tc.Extra["dns"])
		searchDomains = append(splitList(tc.Extra["search_domains"]), splitList(tc.Extra["domains"])...)
	}

	initialState := contract.StateDown
	isNoContainer := !tc.NeedsContainer()
	if isNoContainer {
		initialState = contract.StateUp
	}

	t := &Tunnel{
		cfg:            tc,
		engine:         engine,
		mgr:            m,
		secret:         secret,
		trojanPassword: trojanPassword,
		client:         client,
		log:            log.With("tunnel", tc.Name),
		stateDir:       cfg.StateDir,
		pullPolicy:     cfg.PullPolicy,
		wake:           make(chan struct{}, 1),
		snap: Snapshot{
			Name:            tc.Name,
			Provider:        tc.Provider,
			Disabled:        tc.Disabled,
			Reachable:       isNoContainer,
			ContainerExists: false,
			ContainerUp:     isNoContainer,
			Status: contract.Status{
				Contract: contract.Version,
				Provider: tc.Provider,
				State:    initialState,
			},
			Network: contract.Network{
				Routes:        routes,
				DNS:           dnsServers,
				SearchDomains: searchDomains,
				UDP:           true,
			},
		},
	}
	t.wanted.Store(t.restoreWish())
	t.snap.Wanted = t.wanted.Load()
	return t, nil
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// SetRouteSink gives the manager the listener to keep in step with tunnels
// that change while the server runs.
func (m *Manager) SetRouteSink(r RouteSink) { m.routes = r }

// list is the current set of tunnels, safe to range over while it changes.
func (m *Manager) list() []*Tunnel {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.tunnels)
}

// launchLocked starts a tunnel's supervisor. m.mu must be held and Run must
// have started.
func (m *Manager) launchLocked(t *Tunnel) {
	ctx, cancel := context.WithCancel(m.runCtx)
	t.cancel = cancel
	t.done = make(chan struct{})
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer close(t.done)
		t.supervise(ctx)
	}()
}

// retire stops a tunnel's supervisor and waits for it. The container is left
// as it is: whatever replaces the tunnel decides what becomes of it.
func (t *Tunnel) retire() {
	if t.cancel == nil {
		return
	}
	t.cancel()
	<-t.done
}

// Put adds a tunnel, or replaces the one with the same name, while the server
// runs. It takes effect at once: the listener routes to it, and its
// supervisor brings its container in line -- recreating it only when what
// the container runs with has changed, so an edit that does not touch it
// does not cost a fresh login.
func (m *Manager) Put(tc server.TunnelConfig) error {
	m.changeMu.Lock()
	defer m.changeMu.Unlock()

	nt, err := m.newTunnel(tc)
	if err != nil {
		return err
	}
	old, existed := m.Lookup(tc.Name)
	if existed {
		old.retire()
		if old.cfg.NeedsContainer() && !tc.NeedsContainer() {
			// No longer a container tunnel: nothing will look after the
			// old one, and it is still dialled into somebody's network.
			old.removeContainer()
		}
		nt.initiator = old.Initiator()
	}

	if m.routes != nil {
		if tc.Disabled {
			m.routes.RemoveRoute(tc.Name)
		} else if err := m.routes.SetRoute(nt.Route()); err != nil {
			m.log.Warn("the listener did not take the tunnel's route", "tunnel", tc.Name, "error", err)
		}
	}

	m.mu.Lock()
	if i := slices.IndexFunc(m.tunnels, func(t *Tunnel) bool { return t.cfg.Name == tc.Name }); i >= 0 {
		m.tunnels[i] = nt
	} else {
		m.tunnels = append(m.tunnels, nt)
	}
	if m.runCtx != nil {
		m.launchLocked(nt)
	}
	m.mu.Unlock()

	nt.publish(nt.Snapshot())
	if existed {
		nt.log.Info("tunnel updated")
	} else {
		nt.log.Info("tunnel added")
	}
	return nil
}

// Remove deletes a tunnel while the server runs: its supervisor stops, its
// container goes, and the listener refuses it from then on.
func (m *Manager) Remove(name string) error {
	m.changeMu.Lock()
	defer m.changeMu.Unlock()

	t, ok := m.Lookup(name)
	if !ok {
		return fmt.Errorf("no tunnel named %q", name)
	}
	t.retire()
	if m.routes != nil {
		m.routes.RemoveRoute(name)
	}
	m.mu.Lock()
	m.tunnels = slices.DeleteFunc(m.tunnels, func(x *Tunnel) bool { return x == t })
	m.mu.Unlock()

	if t.cfg.NeedsContainer() {
		t.removeContainer()
	}
	// The env file holds the tunnel's password; the wish would bring it back
	// dialling if one of the same name were added later.
	os.Remove(t.cfg.EnvFilePath(t.stateDir))
	os.Remove(t.wishPath())

	snap := t.Snapshot()
	snap.Wanted = false
	snap.Status.State = contract.StateDown
	snap.Challenge = nil
	t.publishEvent(Event{Tunnel: snap, Removed: true})
	t.log.Info("tunnel removed")
	return nil
}

func (t *Tunnel) removeContainer() {
	if t.engine == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := t.engine.Remove(ctx, t.cfg.ContainerName()); err != nil {
		t.log.Warn("removing the container failed", "error", err)
	}
}

// IsManual reports whether the named tunnel only dials when a person asks.
func (m *Manager) IsManual(name string) bool {
	t, ok := m.Lookup(name)
	return ok && t.cfg.Manual
}

// Config returns the named tunnel's configuration.
func (m *Manager) Config(name string) (server.TunnelConfig, bool) {
	t, ok := m.Lookup(name)
	if !ok {
		return server.TunnelConfig{}, false
	}
	return t.cfg, true
}

// Configs returns every tunnel's configuration, in name order.
func (m *Manager) Configs() []server.TunnelConfig {
	var out []server.TunnelConfig
	for _, t := range m.list() {
		out = append(out, t.cfg)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// wishPath records whether a tunnel was asked to dial, so a server restart
// brings back what was running rather than everything at once.
func (t *Tunnel) wishPath() string {
	return filepath.Join(t.stateDir, "wanted", t.cfg.Name)
}

func (t *Tunnel) restoreWish() bool {
	// A tunnel disabled in the configuration is not going to dial whatever
	// anybody wished for it, and saying otherwise describes it as a tunnel
	// that ought to be up and is not -- which is a warning in every interface
	// that reads this, and one nobody can clear.
	if t.cfg.Disabled {
		return false
	}
	// A manual tunnel starts down however it was left. Restoring the wish is
	// how a restart brings back what was running, and for a gateway that
	// wants a code off somebody's phone that is the one thing not to do: the
	// server would dial while nobody is watching and park at auth_required.
	if t.cfg.Manual {
		return false
	}
	b, err := os.ReadFile(t.wishPath())
	if err != nil {
		if !t.cfg.NeedsContainer() {
			return !t.cfg.Disabled
		}
		// Never asked either way: dial only if the configuration says to.
		return t.cfg.Autostart
	}
	return strings.TrimSpace(string(b)) == "yes"
}

func (t *Tunnel) recordWish(want bool) {
	value := "no"
	if want {
		value = "yes"
	}
	if err := os.MkdirAll(filepath.Dir(t.wishPath()), 0o700); err != nil {
		t.log.Warn("could not record whether this tunnel should dial", "error", err)
		return
	}
	if err := os.WriteFile(t.wishPath(), []byte(value+"\n"), 0o600); err != nil {
		t.log.Warn("could not record whether this tunnel should dial", "error", err)
	}
}

// SetInitiator records the user that started the tunnel.
func (t *Tunnel) SetInitiator(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.initiator = user
}

// Initiator returns the user that started the tunnel, if any.
func (t *Tunnel) Initiator() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.initiator
}

// Start asks a tunnel to dial.
func (m *Manager) Start(name string) error {
	return m.StartWithInitiator(name, "")
}

// StartWithInitiator asks a tunnel to dial on behalf of an authenticated user.
func (m *Manager) StartWithInitiator(name, initiator string) error {
	t, ok := m.Lookup(name)
	if !ok {
		return fmt.Errorf("no tunnel named %q", name)
	}
	if t.cfg.Disabled {
		return fmt.Errorf("tunnel %q is disabled in the configuration", name)
	}
	t.SetInitiator(initiator)
	t.setWanted(true)
	return nil
}

// Stop takes a tunnel down and leaves it down.
func (m *Manager) Stop(name string) error {
	t, ok := m.Lookup(name)
	if !ok {
		return fmt.Errorf("no tunnel named %q", name)
	}
	t.setWanted(false)
	return nil
}

func (t *Tunnel) setWanted(want bool) { t.setWish(want, false) }

// standDown leaves a manual tunnel down after it stopped being up, so the
// next dial is a person's decision rather than this server's.
//
// The reason it is down is kept: unlike someone pressing stop, nobody chose
// this, and a tunnel that reports itself as merely stopped gives whoever
// comes back to it nothing to act on.
func (t *Tunnel) standDown() { t.setWish(false, true) }

func (t *Tunnel) setWish(want, keepReason bool) {
	if t.wanted.Swap(want) == want {
		return
	}
	t.recordWish(want)

	t.mu.Lock()
	t.snap.Wanted = want
	if !want {
		t.snap.Reachable = false
		t.snap.ContainerUp = false
		t.snap.Status.State = contract.StateDown
		if !keepReason {
			t.snap.LastError = ""
		}
		// Only poll writes this, and polling stops with the tunnel, so a
		// challenge left here would outlive the container that raised it: a
		// stopped tunnel would go on asking every client that connects for a
		// code no agent is waiting to receive.
		t.snap.Challenge = nil
	} else if !t.cfg.NeedsContainer() {
		t.snap.Reachable = true
		t.snap.ContainerUp = true
		t.snap.Status.State = contract.StateUp
		if t.probed() {
			// Not up until something has come back through it.
			t.snap.Status.State = contract.StateConnecting
		}
		t.snap.LastError = ""
	}
	after := t.snap
	t.mu.Unlock()

	t.publishEvent(Event{Tunnel: after, StoodDown: keepReason && !want})
	if want {
		t.log.Info("asked to dial")
	} else {
		t.log.Info("asked to stop")
	}
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

// Run reconciles and supervises every tunnel until ctx is cancelled,
// including those added while it runs.
func (m *Manager) Run(ctx context.Context) {
	m.mu.Lock()
	m.runCtx = ctx
	for _, t := range m.tunnels {
		m.launchLocked(t)
	}
	m.mu.Unlock()

	<-ctx.Done()
	m.wg.Wait()
}

// Snapshots returns the current view of every tunnel, in name order.
func (m *Manager) Snapshots() []Snapshot {
	tunnels := m.list()
	out := make([]Snapshot, 0, len(tunnels))
	for _, t := range tunnels {
		out = append(out, t.Snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Lookup returns the tunnel with the given name.
func (m *Manager) Lookup(name string) (*Tunnel, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.tunnels {
		if t.cfg.Name == name {
			return t, true
		}
	}
	return nil, false
}

// Shutdown leaves the tunnel containers running, so the next start adopts the
// sessions that are already dialled instead of replacing them.
//
// Stopping them would not preserve anything: the VPN client lives inside the
// container, and killing it ends the session no matter that the container is
// kept around. reconcile already treats a running container with a matching
// configuration as the one it wanted, so the cost of a restart is the moment
// the listener is unbound rather than a fresh login at every gateway.
//
// stop_containers_on_exit asks for the older behaviour, for a server whose
// stopping should leave nothing dialled behind it.
func (m *Manager) Shutdown(ctx context.Context) {
	if !m.cfg.StopContainersOnExit {
		return
	}
	for _, t := range m.list() {
		if !t.cfg.NeedsContainer() {
			continue
		}
		if err := t.engine.Stop(ctx, t.cfg.ContainerName(), stopGraceSeconds); err != nil {
			t.log.Warn("stopping container failed", "error", err)
		}
	}
}

// Snapshot returns this tunnel's current state.
func (t *Tunnel) Snapshot() Snapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := t.snap
	s.TrojanPassword = t.trojanPassword
	return s
}

// Client exposes the container's control plane, for relaying interactive
// authentication from a client.
func (t *Tunnel) Client() *contract.Client { return t.client }

// Logs returns recent container output.
func (t *Tunnel) Logs(ctx context.Context, tail int) (string, error) {
	if t.cfg.IsDirect() {
		return fmt.Sprintf("tunnel %q is a direct host tunnel routing through the server's network without a container", t.cfg.Name), nil
	}
	if t.cfg.IsTrojan() {
		return fmt.Sprintf("tunnel %q is an upstream Trojan tunnel forwarding traffic to %s (sni: %s)", t.cfg.Name, t.cfg.Server, t.cfg.UpstreamServerName()), nil
	}
	return t.engine.Logs(ctx, t.cfg.ContainerName(), tail)
}

func (t *Tunnel) supervise(ctx context.Context) {
	if t.cfg.Disabled {
		t.log.Info("tunnel is disabled, not starting")
		// A disabled tunnel must not keep a container from a previous run.
		if t.cfg.NeedsContainer() {
			if err := t.engine.Remove(ctx, t.cfg.ContainerName()); err != nil {
				t.log.Warn("removing disabled tunnel's container failed", "error", err)
			}
		}
		return
	}

	if t.probed() {
		t.superviseProbed(ctx)
		return
	}
	if !t.cfg.NeedsContainer() {
		start := time.Now()
		for {
			wanted := t.wanted.Load()
			t.mu.Lock()
			t.snap.Wanted = wanted
			t.snap.Reachable = wanted
			t.snap.ContainerUp = wanted
			if wanted {
				t.snap.Status.State = contract.StateUp
				t.snap.Status.Since = start
				t.snap.Status.ConnectedAt = &start
				t.snap.Status.UptimeSeconds = int64(time.Since(start).Seconds())
			} else {
				t.snap.Status.State = contract.StateDown
				t.snap.Status.UptimeSeconds = 0
			}
			after := t.snap
			t.mu.Unlock()
			t.publish(after)

			select {
			case <-ctx.Done():
				return
			case <-t.wake:
			}
		}
	}

	// A manual tunnel does not dial by itself, but a session already up was
	// dialled by a person and holds whatever they typed to get it. Restarting
	// this server must not cost them another code, so what is carrying
	// traffic is adopted rather than stopped: manual governs dialling, not
	// what is already up.
	//
	// Done once, here, rather than in the loop: pressing stop has to stop it.
	if t.cfg.Manual && !t.wanted.Load() && t.sessionIsUp(ctx) {
		t.log.Info("adopting the session that is already up rather than asking for another code")
		t.setWanted(true)
	}

	backoff := restartMin
	for {
		// A tunnel nobody has asked for stays down. Dialling on our own
		// schedule is what turns a gateway refusing us into an account
		// getting locked while nobody is watching.
		if !t.wanted.Load() {
			t.stopContainer(ctx)
			if !t.awaitWish(ctx) {
				return
			}
			backoff = restartMin
			continue
		}

		if err := t.reconcile(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			t.setError(err)
			wait := jitter(backoff)
			t.log.Warn("reconcile failed, retrying", "error", err, "in", wait.Round(time.Second))
			if !sleepCtx(ctx, wait) {
				return
			}
			backoff = min(backoff*2, restartMax)
			continue
		}
		backoff = restartMin

		// Poll until the container needs attention again.
		switch t.pollUntilUnhealthy(ctx) {
		case pollShuttingDown:
			return
		case pollAskedToStop:
			continue // the top of the loop takes it down
		case pollRefresh:
			// Asked for by an administrator, who was told it dials again;
			// reconcile makes the new container from the newer build.
			t.refresh.Store(false)
			t.log.Info("replacing the container with the newer image", "image", t.cfg.Image)
			if err := t.engine.Remove(ctx, t.cfg.ContainerName()); err != nil {
				t.log.Warn("removing the container for the newer image failed", "error", err)
			}
			continue
		}
		t.log.Warn("container is unresponsive, recreating")
		if err := t.engine.Remove(ctx, t.cfg.ContainerName()); err != nil {
			t.log.Warn("removing unresponsive container failed", "error", err)
		}
		if t.cfg.Manual {
			// Recreating dials again, and this tunnel's gateway wants
			// something only a person can give it.
			t.setError(errors.New("the tunnel stopped answering; start it again when you can answer the gateway"))
			t.standDown()
			continue
		}
	}
}

// probeTarget is the URL this tunnel is checked with, "" when it is not.
func (t *Tunnel) probeTarget() string {
	if t.mgr == nil || t.mgr.prober == nil {
		return ""
	}
	return t.cfg.ProbeTarget(t.mgr.cfg.Probe.URL)
}

func (t *Tunnel) probed() bool { return t.probeTarget() != "" }

// superviseProbed keeps a tunnel with no agent -- an upstream trojan node, or
// a direct tunnel given a URL -- honest about whether it carries traffic.
//
// Nothing here dials anything on the tunnel's behalf beyond the probe: there is
// no session to hold up, so all there is to do is look.
func (t *Tunnel) superviseProbed(ctx context.Context) {
	fails := 0
	for {
		wait := time.Duration(0)
		if t.wanted.Load() {
			wait = t.checkPath(ctx, &fails)
		} else {
			fails = 0
			t.mu.Lock()
			t.snap.Wanted = false
			t.snap.ContainerUp = false
			t.snap.Status.State = contract.StateDown
			t.snap.Status.UptimeSeconds = 0
			t.mu.Unlock()
		}

		var timer *time.Timer
		var fire <-chan time.Time
		if wait > 0 {
			timer = time.NewTimer(wait)
			fire = timer.C
		}
		select {
		case <-ctx.Done():
		case <-t.wake:
		case <-fire:
		}
		if timer != nil {
			timer.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// checkPath takes one look at whether the tunnel works and says how long to
// wait before the next.
func (t *Tunnel) checkPath(ctx context.Context, fails *int) time.Duration {
	interval := t.mgr.cfg.Probe.Interval
	now := time.Now()

	t.mu.RLock()
	wasUp := t.snap.Status.State == contract.StateUp
	t.mu.RUnlock()

	// An answer a client already got through it is as good as a probe, and
	// costs nothing. Only while it is working, though: a node refusing us
	// hands the stream to its cover website, whose reply to a client is data
	// coming back all the same, and that must not be what calls it recovered.
	var err error
	if !wasUp || now.Sub(t.mgr.prober.LastTraffic(t.cfg.Name)) >= interval {
		err = t.mgr.prober.Probe(ctx, t.cfg.Name, t.probeTarget())
		if ctx.Err() != nil {
			return 0
		}
	}

	t.mu.Lock()
	// Stopped while the probe was out: what it found no longer matters, and
	// writing it would put a stopped tunnel back up.
	if !t.wanted.Load() {
		t.mu.Unlock()
		return 0
	}
	before := t.snap
	t.snap.Wanted = true
	t.snap.Reachable = true
	t.snap.ContainerUp = true
	var next time.Duration
	switch {
	case err == nil:
		*fails = 0
		if !wasUp {
			t.snap.Status.Since = now
			t.snap.Status.ConnectedAt = &now
			t.log.Info("the tunnel carries traffic")
		}
		t.snap.Status.State = contract.StateUp
		t.snap.Status.Error = ""
		t.snap.LastError = ""
		if t.snap.Status.ConnectedAt != nil {
			t.snap.Status.UptimeSeconds = int64(now.Sub(*t.snap.Status.ConnectedAt).Seconds())
		}
		next = interval
	default:
		*fails++
		if *fails < probeFailLimit {
			next = probeRetry
			break
		}
		if t.snap.Status.State != contract.StateError {
			t.snap.Status.Since = now
			t.log.Warn("the tunnel does not carry traffic", "error", err)
		}
		t.snap.Status.State = contract.StateError
		t.snap.Status.Error = err.Error()
		t.snap.Status.UptimeSeconds = 0
		t.snap.LastError = err.Error()
		next = min(interval, probeWhileDown)
	}
	after := t.snap
	t.mu.Unlock()

	if changed(before, after) {
		t.publish(after)
	}
	return next
}

// sessionIsUp reports whether this tunnel's container is running and its agent
// says the VPN is connected.
//
// A running container is not enough on its own: an agent that has given up is
// still a running container, and adopting that would put a manual tunnel back
// to dialling without anybody having asked it to.
func (t *Tunnel) sessionIsUp(ctx context.Context) bool {
	if t.client == nil {
		return false
	}
	st, err := t.engine.Inspect(ctx, t.cfg.ContainerName())
	if err != nil || !st.Running {
		return false
	}
	// The container has been up for a while, but if the whole machine just
	// started the control plane inside it may still be settling, and reading
	// that as "no session" would throw away the one thing this exists to keep.
	for attempt := range adoptProbes {
		if attempt > 0 && !sleepCtx(ctx, adoptProbeDelay) {
			return false
		}
		if status, err := t.client.Status(ctx); err == nil {
			return status.State == contract.StateUp
		}
	}
	return false
}

// stopContainer takes the container down without removing it, so a tunnel
// that authenticated interactively does not have to do it again.
func (t *Tunnel) stopContainer(ctx context.Context) {
	st, err := t.engine.Inspect(ctx, t.cfg.ContainerName())
	if err != nil || !st.Running {
		return
	}
	if err := t.engine.Stop(ctx, t.cfg.ContainerName(), stopGraceSeconds); err != nil {
		t.log.Warn("stopping the container failed", "error", err)
	}
}

// awaitWish blocks until the tunnel is asked to dial, reporting false when
// the server is shutting down instead.
func (t *Tunnel) awaitWish(ctx context.Context) bool {
	for {
		// Checked before waiting as well as after: a start can arrive between
		// the supervisor deciding to wait and it actually doing so, and the
		// wish is the truth rather than the signal.
		if t.wanted.Load() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.wake:
		}
	}
}

// reconcile brings the container in line with the configuration, creating or
// recreating it as needed.
func (t *Tunnel) reconcile(ctx context.Context) error {
	if err := t.engine.EnsureNetwork(ctx, t.cfg.NetworkName()); err != nil {
		return err
	}
	hash, err := t.writeEnvFile()
	if err != nil {
		return err
	}

	name := t.cfg.ContainerName()
	st, err := t.engine.Inspect(ctx, name)
	if err != nil {
		return err
	}

	// Recreate when the configuration behind the container changed. Comparing
	// a hash of the whole spec catches a rotated password just as well as a
	// new image.
	if st.Exists && st.ConfigHash != hash {
		t.log.Info("configuration changed, recreating container")
		if err := t.engine.Remove(ctx, name); err != nil {
			return err
		}
		st = runtime.Status{}
	}

	// A container about to be started again is the moment to move it to a
	// newer build: nothing is dialled in it, so nothing is lost. With
	// pull_policy always the registry is asked first; with any policy, a
	// build already fetched here (by the admin page's update, or by hand)
	// replaces the one the container was made from. A running container is
	// never touched here -- a server restart adopts its session as it is.
	fetched := false
	if st.Exists && !st.Running {
		if t.pullPolicy == "always" {
			if err := t.ensureImage(ctx); err != nil {
				return err
			}
			fetched = true
		}
		if t.imageChanged(ctx, st) {
			t.log.Info("a newer build of the image is here, recreating container", "image", t.cfg.Image)
			if err := t.engine.Remove(ctx, name); err != nil {
				return err
			}
			st = runtime.Status{}
		}
	}

	ports := []runtime.PortMap{
		{HostPort: t.cfg.DataPort, ContainerPort: contract.PortData},
		{HostPort: t.cfg.ControlPort, ContainerPort: contract.PortControl},
	}
	if t.cfg.VNCPort > 0 {
		// A graphical login screen. It has no password of its own, so it is
		// published on the host's loopback only: people reach it through the
		// admin page, which relays it to an administrator's browser.
		ports = append(ports, runtime.PortMap{HostPort: t.cfg.VNCPort, ContainerPort: vncContainerPort})
	}

	if !st.Exists {
		if !fetched {
			if err := t.ensureImage(ctx); err != nil {
				return err
			}
		}
		tunnelDir := filepath.Join(t.stateDir, "tunnels", t.cfg.Name)
		if err := os.MkdirAll(tunnelDir, 0o777); err != nil {
			t.log.Warn("could not create tunnel data directory", "path", tunnelDir, "error", err)
		} else {
			_ = os.Chmod(tunnelDir, 0o777)
		}

		spec := runtime.Spec{
			Name:        name,
			Image:       t.cfg.Image,
			Network:     t.cfg.NetworkName(),
			Hostname:    cleanHostname("pc-" + t.cfg.Name),
			MacAddress:  deterministicMAC(t.cfg.Name),
			Volumes:     []string{fmt.Sprintf("%s:/data", tunnelDir)},
			EnvFile:     t.cfg.EnvFilePath(t.stateDir),
			Ports:       ports,
			CapAdd:      t.cfg.CapAdd,
			Devices:     t.cfg.Devices,
			SecurityOpt: t.cfg.SecurityOpt,
			Labels: map[string]string{
				runtime.LabelConfigHash: hash,
				contract.LabelProvider:  t.cfg.Provider,
				contract.LabelContract:  fmt.Sprint(contract.Version),
			},
		}
		if err := t.engine.Create(ctx, spec); err != nil {
			return fmt.Errorf("create container: %w", err)
		}
	}
	if !st.Running {
		if err := t.engine.Start(ctx, name); err != nil {
			return fmt.Errorf("start container: %w", err)
		}
		t.log.Info("container started", "data_port", t.cfg.DataPort, "control_port", t.cfg.ControlPort)
	}

	t.mu.Lock()
	t.snap.ContainerExists = true
	t.snap.ContainerUp = true
	t.snap.LastError = ""
	t.unreachable = 0
	t.mu.Unlock()
	return nil
}

// ensureImage fetches the tunnel's image when it is needed.
//
// Images are built on a workstation and pushed to a registry, so a server
// that has never run this tunnel does not have one. Creating the container
// would fail with the engine's own message about an unknown image, which says
// nothing about where it was meant to come from.
func (t *Tunnel) ensureImage(ctx context.Context) error {
	// Whether a copy already on this machine is an acceptable answer when the
	// registry cannot be reached.
	settleForWhatIsHere := false

	switch t.pullPolicy {
	case "never":
		present, err := t.engine.HasImage(ctx, t.cfg.Image)
		if err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("%s is not on this machine and pull_policy is never; "+
				"push it from wherever it is built, or change the policy", t.cfg.Image)
		}
		return nil
	case "always":
		// "always" asks for the newest image, not for the tunnel to stay down
		// whenever the registry is out of reach. A copy from the last pull
		// still carries traffic, and refusing to start with one in hand
		// trades a stale agent for no agent at all.
		settleForWhatIsHere = true
	default: // "missing"
		present, err := t.engine.HasImage(ctx, t.cfg.Image)
		if err != nil {
			return err
		}
		if present {
			return nil
		}
		// Nothing here to fall back on: this policy only fetches when the
		// image is absent, so a failed fetch leaves nothing to run.
	}

	t.log.Info("fetching the image", "image", t.cfg.Image)
	t.setFetching(true)
	defer t.setFetching(false)
	if err := t.engine.Pull(ctx, t.cfg.Image); err != nil {
		// A cancelled fetch is the server shutting down, not a registry that
		// is unreachable, and starting a container on the way out helps
		// nobody.
		if !settleForWhatIsHere || ctx.Err() != nil {
			return fmt.Errorf("fetch %s: %w", t.cfg.Image, err)
		}
		present, hasErr := t.engine.HasImage(ctx, t.cfg.Image)
		if hasErr != nil || !present {
			return fmt.Errorf("fetch %s: %w", t.cfg.Image, err)
		}
		t.log.Warn("could not reach the registry, running the copy already here",
			"image", t.cfg.Image, "error", err)
		return nil
	}
	t.log.Info("image fetched", "image", t.cfg.Image)
	return nil
}

// imageChanged reports whether the tunnel's image now names a different build
// from the one the container was created from. Anything it cannot tell is
// "no": a container is never thrown away on a guess.
func (t *Tunnel) imageChanged(ctx context.Context, st runtime.Status) bool {
	if !st.Exists || st.ImageID == "" {
		return false
	}
	id, err := t.engine.ImageID(ctx, t.cfg.Image)
	if err != nil || id == "" {
		return false
	}
	return !runtime.SameImage(id, st.ImageID)
}

// ImageUpdate is what UpdateImage did.
type ImageUpdate struct {
	// Changed is whether the registry had a build other than the one the
	// container runs (or, with no container, whether anything was fetched
	// that differs from what was here).
	Changed bool `json:"changed"`
	// Restarting is whether the running container is being replaced now;
	// otherwise the newer build is used the next time the tunnel starts.
	Restarting bool `json:"restarting"`
}

// UpdateImage fetches the newest build of a tunnel's image and, when it
// differs from the one its container runs, has the container replaced: now
// if the tunnel is running -- which dials it again -- or at its next start.
func (m *Manager) UpdateImage(ctx context.Context, name string) (ImageUpdate, error) {
	t, ok := m.Lookup(name)
	if !ok {
		return ImageUpdate{}, fmt.Errorf("no tunnel named %q", name)
	}
	return t.updateImage(ctx)
}

func (t *Tunnel) updateImage(ctx context.Context) (ImageUpdate, error) {
	if !t.cfg.NeedsContainer() || t.engine == nil {
		return ImageUpdate{}, fmt.Errorf("tunnel %q runs no container, so it has no image", t.cfg.Name)
	}
	if t.pullPolicy == "never" {
		return ImageUpdate{}, fmt.Errorf("pull_policy is never: this server does not fetch images")
	}
	before, err := t.engine.ImageID(ctx, t.cfg.Image)
	if err != nil {
		return ImageUpdate{}, err
	}

	t.log.Info("fetching the image, as asked", "image", t.cfg.Image)
	t.setFetching(true)
	err = t.engine.Pull(ctx, t.cfg.Image)
	t.setFetching(false)
	if err != nil {
		return ImageUpdate{}, fmt.Errorf("fetch %s: %w", t.cfg.Image, err)
	}

	st, err := t.engine.Inspect(ctx, t.cfg.ContainerName())
	if err != nil {
		return ImageUpdate{}, err
	}
	if !st.Exists {
		after, _ := t.engine.ImageID(ctx, t.cfg.Image)
		return ImageUpdate{Changed: !runtime.SameImage(before, after)}, nil
	}
	if !t.imageChanged(ctx, st) {
		t.log.Info("the image is already the newest", "image", t.cfg.Image)
		return ImageUpdate{}, nil
	}
	if st.Running && t.wanted.Load() {
		t.refresh.Store(true)
		select {
		case t.wake <- struct{}{}:
		default:
		}
		return ImageUpdate{Changed: true, Restarting: true}, nil
	}
	// Stopped: reconcile swaps it on the next start.
	return ImageUpdate{Changed: true}, nil
}

// setFetching records whether the image is being fetched, and says so to
// whoever is watching.
func (t *Tunnel) setFetching(on bool) {
	t.mu.Lock()
	if t.snap.FetchingImage == on {
		t.mu.Unlock()
		return
	}
	t.snap.FetchingImage = on
	after := t.snap
	t.mu.Unlock()
	t.publish(after)
}

// pollOutcome says why polling stopped, because the three reasons call for
// three different things and telling them apart is what keeps a container
// from being recreated for no reason.
type pollOutcome int

const (
	// pollShuttingDown: the server is stopping.
	pollShuttingDown pollOutcome = iota
	// pollAskedToStop: someone asked for this tunnel to come down.
	pollAskedToStop
	// pollUnhealthy: the container stopped answering and needs recreating.
	pollUnhealthy
	// pollRefresh: a newer build of the image is here and was asked for.
	pollRefresh
)

// pollUntilUnhealthy refreshes status until something needs doing.
func (t *Tunnel) pollUntilUnhealthy(ctx context.Context) pollOutcome {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return pollShuttingDown

		case <-t.wake:
			// A wake means the wish may have changed, not that anything is
			// wrong. It can also be stale: a start that arrived before this
			// loop began still leaves one buffered. Treating that as a fault
			// would tear the container down and dial the gateway again for
			// nothing, which is the opposite of what waiting to be asked is
			// for. So the wish is what decides.
			if !t.wanted.Load() {
				return pollAskedToStop
			}
			if t.refresh.Load() {
				return pollRefresh
			}
			continue

		case <-ticker.C:
		}

		if !t.wanted.Load() {
			return pollAskedToStop
		}
		if t.poll(ctx) {
			continue
		}
		t.mu.Lock()
		t.unreachable++
		n := t.unreachable
		t.mu.Unlock()
		if n >= unreachableLimit {
			return pollUnhealthy
		}
	}
}

// poll refreshes one tunnel's state, reporting whether the control plane
// answered.
func (t *Tunnel) poll(ctx context.Context) bool {
	status, err := t.client.Status(ctx)
	if err != nil {
		t.mu.Lock()
		t.snap.Reachable = false
		t.snap.LastError = err.Error()
		t.mu.Unlock()
		return false
	}

	// Routes and DNS only become meaningful once the tunnel is up, so there
	// is no point fetching them before that.
	var network contract.Network
	if status.State == contract.StateUp {
		if n, err := t.client.Network(ctx); err == nil {
			network = n
		}
	}
	var challenge *contract.Challenge
	if status.State == contract.StateAuthRequired {
		challenge, _ = t.client.Challenge(ctx)
		if challenge != nil {
			t.mu.RLock()
			initUser := t.initiator
			t.mu.RUnlock()
			if initUser != "" {
				challenge.TargetUser = initUser
			}
			// The agent knows the screen by its port in the container; a
			// person reaches it on the port the server published it on.
			if challenge.Type == contract.ChallengeVNC && t.cfg.VNCPort > 0 {
				challenge.VNCPort = t.cfg.VNCPort
			}
		}
	}

	// StateDown and StateError are where the agent parks once it has given
	// up; dialling is StateConnecting and StateAuthRequired. So this fires
	// when the tunnel has actually stopped being up, not part way through
	// coming up.
	standDown := t.cfg.Manual &&
		(status.State == contract.StateDown || status.State == contract.StateError)

	t.mu.Lock()
	if status.State == contract.StateUp || status.State == contract.StateDown || status.State == contract.StateError {
		t.initiator = ""
	}
	before := t.snap
	t.snap.Reachable = true
	t.snap.ContainerExists = true
	t.snap.ContainerUp = true
	t.snap.Status = status
	t.snap.Challenge = challenge
	if status.State == contract.StateUp {
		t.snap.Network = network
	}
	t.snap.LastError = status.Error
	t.unreachable = 0
	after := t.snap
	t.mu.Unlock()

	if changed(before, after) {
		t.publish(after)
	}
	if standDown {
		t.log.Info("manual tunnel is no longer up; waiting to be asked again",
			"state", status.State, "error", status.Error)
		t.standDown()
	}
	return true
}

// changed reports whether a snapshot differs in a way a client cares about.
// Uptime and byte counters move on every poll, so comparing whole snapshots
// would turn the event stream into a firehose.
func changed(before, after Snapshot) bool {
	if before.Reachable != after.Reachable ||
		before.Status.State != after.Status.State ||
		before.LastError != after.LastError ||
		before.ContainerUp != after.ContainerUp {
		return true
	}
	beforeID, afterID := "", ""
	if before.Challenge != nil {
		beforeID = before.Challenge.ID
	}
	if after.Challenge != nil {
		afterID = after.Challenge.ID
	}
	if beforeID != afterID {
		return true
	}
	return !slices.Equal(before.Network.Routes, after.Network.Routes) ||
		!slices.Equal(before.Network.DNS, after.Network.DNS)
}

func (t *Tunnel) publish(snap Snapshot) { t.publishEvent(Event{Tunnel: snap}) }

func (t *Tunnel) publishEvent(ev Event) {
	if t.mgr != nil {
		ev.At = time.Now()
		ev.Tunnel.TrojanPassword = t.trojanPassword
		t.mgr.publish(ev)
	}
}

func (t *Tunnel) setError(err error) {
	t.mu.Lock()
	before := t.snap
	t.snap.Reachable = false
	t.snap.ContainerUp = false
	t.snap.LastError = err.Error()
	t.snap.Status.State = contract.StateError
	// Whatever it was asking died with the attempt.
	t.snap.Challenge = nil
	after := t.snap
	t.mu.Unlock()

	if changed(before, after) {
		t.publish(after)
	}
}

// writeEnvFile renders the container's environment to a 0600 file and returns
// a hash of it. Credentials go through a file so they never appear in the
// container engine's command line.
func (t *Tunnel) writeEnvFile() (string, error) {
	password, err := t.cfg.ResolvePassword()
	if err != nil {
		return "", err
	}
	// Two of the tunnel's own settings belong to the agent, so they travel
	// with the rest of the provider settings rather than as flags nobody
	// would find: the attempt cap, and whether this tunnel dials on its own.
	//
	// Keeping the server from asking is only half of manual. The agent
	// redials inside the container when a session it had dies, and on a
	// gateway that wants a code off somebody's phone that is a login nobody
	// asked for.
	//
	// Composed into a map of its own rather than written back into the
	// tunnel's configuration, which is read by everything else here while
	// this runs on the supervisor's goroutine.
	settings := make(map[string]string, len(t.cfg.Extra)+2)
	maps.Copy(settings, t.cfg.Extra)
	if _, set := settings["max_attempts"]; !set && t.cfg.MaxAttempts > 0 {
		settings["max_attempts"] = strconv.Itoa(t.cfg.MaxAttempts)
	}
	if _, set := settings["manual"]; !set && t.cfg.Manual {
		settings["manual"] = "true"
	}

	extra := "{}"
	if len(settings) > 0 {
		b, err := json.Marshal(settings)
		if err != nil {
			return "", fmt.Errorf("encode extra: %w", err)
		}
		extra = string(b)
	}

	// An env-file is parsed line by line, so a newline in a value would
	// silently truncate it or inject another variable.
	vars := [][2]string{
		{"VG_PROVIDER", t.cfg.Provider},
		{"VG_SERVER", t.cfg.Server},
		{"VG_USERNAME", t.cfg.Username},
		{"VG_PASSWORD", password},
		{"VG_EXTRA_JSON", extra},
		{contract.EnvAgentSecret, t.secret},
	}
	var b strings.Builder
	for _, kv := range vars {
		if strings.ContainsAny(kv[1], "\r\n") {
			return "", fmt.Errorf("%s must not contain a newline", kv[0])
		}
		fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
	}
	body := b.String()

	// The hash covers everything that would require a new container, not just
	// the environment.
	spec := body + "\x00" + t.cfg.Image + "\x00" +
		strings.Join(t.cfg.CapAdd, ",") + "\x00" + strings.Join(t.cfg.Devices, ",") + "\x00" +
		fmt.Sprint(t.cfg.DataPort, t.cfg.ControlPort, t.cfg.VNCPort)
	// Only when set, so the containers of every tunnel without it keep the
	// hash they were created with and are not recreated by an upgrade.
	if len(t.cfg.SecurityOpt) > 0 {
		spec += "\x00" + strings.Join(t.cfg.SecurityOpt, ",")
	}
	sum := sha256.Sum256([]byte(spec))
	hash := hex.EncodeToString(sum[:8])

	path := t.cfg.EnvFilePath(t.stateDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return "", fmt.Errorf("write env file: %w", err)
	}
	return hash, nil
}

// Route describes this tunnel's place in the trojan listener.
func (t *Tunnel) Route() proxy.Route {
	if t.cfg.IsDirect() {
		return proxy.Route{
			Name:           t.cfg.Name,
			TrojanPassword: t.trojanPassword,
			Direct:         true,
		}
	}
	if t.cfg.IsTrojan() {
		host, port, _ := t.cfg.UpstreamHostPort()
		pass, _ := t.cfg.ResolvePassword()
		return proxy.Route{
			Name:           t.cfg.Name,
			TrojanPassword: t.trojanPassword,
			TrojanOutbound: &proxy.TrojanOutboundConfig{
				Server:     host,
				ServerPort: port,
				Password:   pass,
				ServerName: t.cfg.UpstreamServerName(),
				Insecure:   t.cfg.Insecure,
			},
		}
	}
	return proxy.Route{
		Name:           t.cfg.Name,
		TrojanPassword: t.trojanPassword,
		DataHost:       "127.0.0.1",
		DataPort:       t.cfg.DataPort,
		SOCKSUser:      contract.SOCKSUsername,
		SOCKSPassword:  t.secret,
	}
}

// Name is the tunnel's configured name.
func (t *Tunnel) Name() string { return t.cfg.Name }

// TrojanPassword is the client-facing credential for this tunnel.
func (t *Tunnel) TrojanPassword() string { return t.trojanPassword }

// Routes returns every enabled tunnel's listener entry. Disabled tunnels are
// left out so a client cannot select a tunnel that will never answer.
func (m *Manager) Routes() []proxy.Route {
	var out []proxy.Route
	for _, t := range m.list() {
		if t.cfg.Disabled {
			continue
		}
		out = append(out, t.Route())
	}
	return out
}

// Tunnels returns every managed tunnel, in configuration order.
func (m *Manager) Tunnels() []*Tunnel { return m.list() }

// loadOrCreateSecret returns a persisted random secret, generating one on
// first use. Persisting matters: a fresh secret each run would change every
// container's configuration hash and force every tunnel to redial, and would
// invalidate every client's saved trojan password.
func loadOrCreateSecret(stateDir, name string) (string, error) {
	path := filepath.Join(stateDir, "secrets", name)
	if b, err := os.ReadFile(path); err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("read secret for %q: %w", name, err)
	}

	raw := make([]byte, 32)
	if _, err := cryptorand.Read(raw); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(raw)
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("write secret for %q: %w", name, err)
	}
	return secret, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func jitter(d time.Duration) time.Duration {
	return d/2 + time.Duration(rand.Int63n(int64(d/2)+1))
}

func deterministicMAC(name string) string {
	h := sha256.Sum256([]byte(name))
	return fmt.Sprintf("02:42:%02x:%02x:%02x:%02x", h[0], h[1], h[2], h[3])
}

func cleanHostname(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if len(res) > 63 {
		res = res[:63]
	}
	if res == "" {
		res = "vpngw-pc"
	}
	return res
}
