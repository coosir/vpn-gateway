// Package forticlient runs Fortinet's own FortiClient, managed by EMS, inside
// the container.
//
// This is for a Fortinet VPN that the endpoint is not configured for at all.
// FortiClient registers with EMS -- by invitation code or by address --
// someone signs in on the web page EMS sends them to, and EMS pushes the
// remote access VPN, usually IPsec with SAML. None of that has a
// reimplementation, and FortiClient's own CLI refuses a SAML VPN login, so the
// full client runs with its window on a virtual screen served over VNC. The
// person signs in there; the image's start script reports the VPN's state, and
// once it is connected the client's routes in this container's network
// namespace carry an ordinary dial.
//
// A FortiGate SSL VPN that takes a password does not need any of this: that
// is provider fortinet, through OpenConnect.
//
// VG_SERVER, when set, is what to register with: an EMS address or an
// invitation code. It is done once; the registration, the pushed profiles and
// the browser's sign-in cookies are kept in /data across containers.
//
// Recognised VG_EXTRA_JSON keys, beyond the shared network overrides:
//
//	ems_port     the EMS port when registering by address (8013)
//	vpn_name     the pushed VPN to wait for, when EMS pushes several
//	vnc_port     the container port serving the screen (5901)
//	ready_probe  a host:port inside the tunnel to connect to as proof the
//	             tunnel works, instead of FortiClient's own status
//	entrypoint   the script that runs FortiClient (the image's start script)
package forticlient

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/agent"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

func init() {
	agent.Register("forticlient", func() agent.Provider { return &Provider{} })
}

const (
	defaultEntrypoint = "/opt/vpn-gateway/start-forticlient.sh"
	defaultVNCPort    = 5901

	// signInTimeout is how long a person has for the sign-ins. Registering,
	// the EMS page and the VPN's own SAML page can all come up in one go.
	signInTimeout = 30 * time.Minute
)

// Variables so tests need not wait them out.
var (
	// signInGrace is how long FortiClient gets to connect by itself -- with
	// a VPN EMS set to connect automatically, or a SAML session the browser
	// still holds -- before a person is asked to sign in on the screen.
	signInGrace = 20 * time.Second

	// lostGrace is how long a tunnel that was up may stay down before
	// FortiClient is restarted. FortiClient reconnects a dropped tunnel by
	// itself when it can, and the agent asks it to when it does not, so this
	// leaves room for a SAML sign-in to go through in the browser.
	lostGrace = 3 * time.Minute

	// reconnectDelay is how long FortiClient gets to bring a dropped tunnel
	// back by itself before the agent presses Connect. A FortiGate ends a
	// SAML VPN's session once a day or so, and FortiClient leaves it at that.
	reconnectDelay = 10 * time.Second

	// autoConnectWait is how long a Connect the agent pressed gets to finish
	// -- the browser going through the identity provider on the session it
	// still holds -- before a person is asked to sign in on the screen.
	autoConnectWait = 90 * time.Second

	// connectTimeout bounds one request to FortiClient's service.
	connectTimeout = 10 * time.Second

	// watchEvery is how often the sign-in and the lost tunnel are checked.
	watchEvery = time.Second
)

// Provider supervises FortiClient.
type Provider struct {
	runner  agent.Runner
	vncPort int

	connected atomic.Bool

	mu sync.Mutex
	// lostAt is when a tunnel that had been up went down; zero while it is up
	// or before it ever was.
	lostAt time.Time
	wasUp  bool
	// asked records that the person has been asked to sign in on the screen
	// in this run, so a tunnel that drops is not met with a second prompt
	// while FortiClient is still reconnecting it.
	asked bool
	// pressed is when the agent last asked FortiClient to connect, in this
	// run and since the tunnel was last up; zero if it has not.
	pressed time.Time
	// vpnName is the VPN last seen connected, or the one configured.
	vpnName string
	// sessionBus is the desktop session's D-Bus address, from the script.
	sessionBus string
}

func (p *Provider) Capabilities() []string {
	return []string{contract.CapTCP, contract.CapRoutes, contract.CapDNS, contract.CapVNC}
}

func (p *Provider) Run(ctx context.Context, cfg agent.Config, rep agent.Reporter) error {
	entrypoint := cfg.Str("entrypoint", defaultEntrypoint)
	if _, err := os.Stat(entrypoint); err != nil {
		return agent.Permanent(fmt.Errorf("%s is not in this image; use the vg-forticlient image: %w", entrypoint, err))
	}
	p.vncPort = cfg.Int("vnc_port", defaultVNCPort)
	if p.vncPort <= 0 || p.vncPort > 65535 {
		return agent.Permanent(fmt.Errorf("extra.vnc_port is not a port: %d", p.vncPort))
	}

	p.connected.Store(false)
	p.mu.Lock()
	p.lostAt, p.wasUp, p.asked, p.pressed = time.Time{}, false, false, time.Time{}
	if name := cfg.Str("vpn_name", ""); name != "" {
		p.vpnName = name
	}
	p.mu.Unlock()

	rep.SetNetwork(agent.ApplyNetworkOverrides(cfg, contract.Network{UDP: false, MTU: 1400}))

	probe := cfg.Str("ready_probe", "")
	p.runner = agent.Runner{
		Path:       entrypoint,
		Env:        startEnv(cfg, p.vncPort),
		DirectDial: true,
		Upstream:   probe,
		// Bounded by the sign-in, not by the client: the challenge raised
		// for it does not pause this deadline the way a runner prompt would.
		ReadyTimeout: signInTimeout,
		OnLine:       p.onLine,
	}
	if probe == "" {
		p.runner.ReadyWhen = p.connected.Load
	}

	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go p.watch(watchCtx, rep)

	err := p.runner.Run(ctx, rep)
	rep.SetChallenge(nil)
	return err
}

// startEnv hands the start script what it needs.
func startEnv(cfg agent.Config, vncPort int) []string {
	return []string{
		"VG_FCT_REGISTER=" + strings.TrimSpace(cfg.Server),
		"VG_FCT_EMS_PORT=" + cfg.Str("ems_port", ""),
		"VG_FCT_VPN=" + cfg.Str("vpn_name", ""),
		"VG_VNC_PORT=" + strconv.Itoa(vncPort),
	}
}

// onLine reads the start script's reports. Everything else it relays is
// FortiClient's own log, kept for whoever reads the agent's.
func (p *Provider) onLine(line string, rep agent.Reporter) {
	ev, name := parseLine(line)
	switch ev {
	case eventDesktop:
		rep.Log("FortiClient is on screen at container port %d", p.vncPort)
	case eventSessionBus:
		p.mu.Lock()
		p.sessionBus = name
		p.mu.Unlock()
	case eventConnected:
		p.connected.Store(true)
		p.mu.Lock()
		back := p.wasUp
		p.wasUp, p.lostAt, p.pressed, p.asked = true, time.Time{}, time.Time{}, false
		if name != "" {
			p.vpnName = name
		}
		p.mu.Unlock()
		rep.SetChallenge(nil)
		if back {
			// Up again within the same run: the runner reported up once,
			// when the run began, and will not again.
			rep.SetState(contract.StateUp, nil)
		}
		if name != "" {
			rep.Log("FortiClient connected %s", name)
		} else {
			rep.Log("FortiClient connected")
		}
	case eventDisconnected:
		p.connected.Store(false)
		p.mu.Lock()
		lost := p.wasUp && p.lostAt.IsZero()
		if lost {
			p.lostAt = time.Now()
		}
		p.mu.Unlock()
		if lost {
			// Said at once: the tunnel carries nothing from here on, and the
			// admin page must not go on calling it up while FortiClient
			// reconnects or the agent waits to restart it.
			rep.SetState(contract.StateConnecting, nil)
			rep.Log("FortiClient's VPN went down; reconnecting")
		}
	}
}

// watch gets FortiClient connected without a person where it can. A tunnel
// FortiClient has not connected by itself -- on a fresh start, or after the
// FortiGate ended its session -- is connected the way the window's button
// does it, and a SAML sign-in the browser still holds a session for goes
// through on its own. Only when that does not bring it up is a person asked
// to sign in on the screen. A tunnel that was up and stays down ends the run,
// so FortiClient starts over.
func (p *Provider) watch(ctx context.Context, rep agent.Reporter) {
	started := time.Now()
	t := time.NewTicker(watchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		p.mu.Lock()
		up := p.connected.Load()
		lostFor := time.Duration(0)
		if !p.lostAt.IsZero() {
			lostFor = now.Sub(p.lostAt)
		}
		var press, ask bool
		switch {
		case up:
		case p.wasUp:
			press = p.pressed.IsZero() && lostFor >= reconnectDelay
		case p.asked:
		case now.Sub(started) < signInGrace:
		case p.pressed.IsZero():
			press = true
		default:
			ask = now.Sub(p.pressed) >= autoConnectWait
		}
		if press {
			p.pressed = now
		}
		name, bus := p.vpnName, p.sessionBus
		p.mu.Unlock()

		if press {
			if err := p.pressConnect(ctx, name, bus, rep); err != nil {
				rep.Log("could not ask FortiClient to connect: %v", err)
				// Nothing is on its way, so a person is asked now rather
				// than after the wait for a connect that was never sent.
				ask = !p.wasUpNow()
			}
		}
		if ask {
			p.mu.Lock()
			p.asked = true
			p.mu.Unlock()
			rep.SetState(contract.StateAuthRequired, nil)
			rep.SetChallenge(signInChallenge(p.vncPort, now))
		}
		if lostFor > lostGrace {
			p.runner.Fail(fmt.Errorf("the FortiClient VPN has been down for %s", lostGrace))
			return
		}
	}
}

func (p *Provider) wasUpNow() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wasUp
}

// pressConnect asks FortiClient to connect name, or the VPN it would pick
// when there is no name.
func (p *Provider) pressConnect(ctx context.Context, name, sessionBus string, rep agent.Reporter) error {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	api, err := newFCTAPI()
	if err != nil {
		return err
	}
	if name == "" {
		list, err := api.vpns(ctx)
		if err != nil {
			return fmt.Errorf("list FortiClient's VPNs: %w", err)
		}
		if name, err = pickVPN(list); err != nil {
			return err
		}
	}
	rep.Log("asking FortiClient to connect %s", name)
	return api.connect(ctx, name, sessionBus)
}

// signInChallenge asks a person to finish on FortiClient's screen whatever it
// is waiting for: the EMS sign-in, or connecting the pushed VPN.
func signInChallenge(vncPort int, now time.Time) *contract.Challenge {
	return &contract.Challenge{
		ID:   fmt.Sprintf("vnc-%d", now.UnixNano()),
		Type: contract.ChallengeVNC,
		Prompt: "FortiClient is waiting on its screen. Open the tunnel's screen from the gateway admin page (画面), " +
			"finish the EMS sign-in if it asks, then connect the VPN that EMS pushed and sign in on its page. " +
			"The registration and the browser's session are kept for next time.",
		VNCPort:   vncPort,
		ExpiresAt: now.Add(signInTimeout),
	}
}

type event int

const (
	eventOther event = iota
	eventDesktop
	eventConnected
	eventDisconnected
	eventSessionBus
)

const marker = "vg-forticlient: "

// parseLine recognises the start script's own lines. For a connected VPN it
// also returns the VPN's name, which may be empty; for the session bus, its
// address.
func parseLine(line string) (event, string) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), marker)
	if !ok {
		return eventOther, ""
	}
	switch {
	case rest == "desktop ready":
		return eventDesktop, ""
	case rest == "vpn disconnected":
		return eventDisconnected, ""
	case strings.HasPrefix(rest, "session bus "):
		return eventSessionBus, strings.TrimSpace(strings.TrimPrefix(rest, "session bus "))
	case rest == "vpn connected":
		return eventConnected, ""
	case strings.HasPrefix(rest, "vpn connected "):
		return eventConnected, strings.TrimSpace(strings.TrimPrefix(rest, "vpn connected "))
	}
	return eventOther, ""
}

func (p *Provider) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return p.runner.Dial(ctx, network, addr)
}

// Answer accepts the acknowledgement of a sign-in on the screen. There is
// nothing to pass on: FortiClient goes on by itself, and the challenge clears
// when the VPN connects.
func (p *Provider) Answer(a contract.AuthAnswer) error {
	_ = p.runner.Answer(a)
	return nil
}
