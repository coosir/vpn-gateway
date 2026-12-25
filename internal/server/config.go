package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"

	"github.com/vpn-gateway/vpn-gateway/internal/addrmap"
)

// DefaultPortBase is the first loopback port handed to a tunnel container.
// These ports are an implementation detail of the server: clients never see
// them, they reach tunnels through the trojan listener instead.
const DefaultPortBase = 21000

// Config is the vpn-gateway server configuration, normally
// /etc/vpn-gateway/config.yaml.
type Config struct {
	// APIListen is where the control API for clients listens.
	APIListen string `yaml:"api_listen"`
	// StateDir holds generated env files and runtime state.
	StateDir string `yaml:"state_dir"`
	// Runtime selects the container engine: "docker", "podman", or "auto".
	Runtime string `yaml:"runtime"`
	// PortBase is the first loopback port allocated to containers.
	PortBase int `yaml:"port_base"`

	// PullPolicy decides when to fetch an image from its registry:
	// "missing" (default) pulls only what is not here, "always" checks every
	// time a container is created or started again, "never" refuses rather
	// than reaching out. A stopped container whose image has a newer build
	// here is recreated on it when the tunnel starts, under any policy.
	// "always" falls back to the copy already on the machine when the
	// registry cannot be reached, so an outage there cannot take a tunnel
	// down that has an image to run.
	//
	// Images are built elsewhere and pushed, so a server that has never seen
	// one has to fetch it; without this it would fail to create the container
	// with nothing explaining why.
	PullPolicy string `yaml:"pull_policy"`

	// StopContainersOnExit tears every tunnel container down when the server
	// exits, rather than leaving them running for the next start to adopt.
	//
	// It is off by default because the usual reason this process exits is a
	// restart -- an upgrade, a configuration change -- and stopping a
	// container kills the VPN client inside it. What comes back is not the
	// session that was there before: it is a fresh authentication against a
	// corporate gateway, which is both an outage for whoever was using the
	// tunnel and one more login attempt against an account that locks after
	// enough of them.
	//
	// Turn it on where a stopped server must leave nothing dialled.
	StopContainersOnExit bool `yaml:"stop_containers_on_exit,omitempty"`

	// Trojan configures the listener clients connect to.
	Trojan TrojanConfig `yaml:"trojan"`

	Subscriptions SubscriptionConfig `yaml:"subscriptions,omitempty"`

	// Probe checks that tunnels without an agent of their own -- an upstream
	// trojan node above all -- actually carry traffic.
	Probe ProbeConfig `yaml:"probe,omitempty"`

	// Alerts tells someone when a tunnel goes offline and will not come back
	// by itself.
	Alerts AlertsConfig `yaml:"alerts,omitempty"`

	// Users defines authorized clients that must authenticate to connect.
	Users []UserConfig `yaml:"users,omitempty"`

	Tunnels []TunnelConfig `yaml:"tunnels"`
}

// UserConfig describes an authorized user on the server.
type UserConfig struct {
	IsSuperAdmin bool   `yaml:"is_super_admin,omitempty" json:"is_super_admin,omitempty"`
	Username     string `yaml:"username" json:"username"`
	PasswordHash string `yaml:"password_hash" json:"password_hash"`
	IsAdmin      bool   `yaml:"is_admin,omitempty" json:"is_admin,omitempty"`
}

// Authenticate verifies the plaintext password against the configured password hash.
func (u UserConfig) Authenticate(password string) bool {
	if u.PasswordHash == "" {
		return false
	}
	// bcrypt hash ($2a$, $2b$, $2y$)
	if strings.HasPrefix(u.PasswordHash, "$2a$") ||
		strings.HasPrefix(u.PasswordHash, "$2b$") ||
		strings.HasPrefix(u.PasswordHash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
	}
	// sha256 prefix
	if strings.HasPrefix(u.PasswordHash, "sha256:") {
		h := sha256.Sum256([]byte(password))
		expected := strings.TrimPrefix(u.PasswordHash, "sha256:")
		return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(expected)) == 1
	}
	// raw 64-char sha256 hex
	if len(u.PasswordHash) == 64 {
		h := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(u.PasswordHash)) == 1
	}
	// direct constant-time match
	return subtle.ConstantTimeCompare([]byte(u.PasswordHash), []byte(password)) == 1
}

// TrojanConfig describes the single TLS port that carries every tunnel.
type TrojanConfig struct {
	// Listen is the address to bind, normally ":443" so the traffic looks
	// like ordinary HTTPS.
	Listen string `yaml:"listen"`
	// ServerName is the name clients send as SNI and verify. For a home
	// server this is usually a dynamic DNS name.
	ServerName string `yaml:"server_name"`

	// TLSMode is "selfsigned" or "files".
	//
	// "selfsigned" generates a long-lived certificate on first run and the
	// client pins its fingerprint. This is the default because a home server
	// behind NAT usually cannot answer an HTTP-01 challenge.
	//
	// "files" uses CertFile and KeyFile. Any ACME client that supports
	// DNS-01, such as certbot or lego, produces exactly these, which is the
	// right way to get a Let's Encrypt certificate without exposing port 80.
	TLSMode  string `yaml:"tls_mode"`
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`

	// LogLevel is sing-box's own log level, separate from the server's.
	LogLevel string `yaml:"log_level"`

	// Disabled runs the server without a listener, for managing containers
	// before any client exists.
	Disabled bool `yaml:"disabled"`
}

// ProbeConfig describes how tunnels with no agent are checked.
//
// A container tunnel has an agent that says whether its VPN is up. An upstream
// trojan node has nobody to ask, and the protocol will not say either: a node
// that is down, a password it no longer takes and a node whose own network is
// gone all look like a TLS port that answers. The only way to know is to send
// something through it and see what comes back.
type ProbeConfig struct {
	// Interval is how long a tunnel that works goes between checks. Real
	// traffic coming back through it in that time counts as a check.
	Interval time.Duration `yaml:"interval"`
	// URL is what is fetched through the tunnel. It must answer below 400;
	// see TunnelConfig.ProbeURL for pointing one tunnel somewhere else.
	URL string `yaml:"url"`
}

// Probe defaults.
const (
	DefaultProbeInterval = 5 * time.Minute
	DefaultProbeURL      = "http://cp.cloudflare.com/generate_204"
)

// ProbeOff as a tunnel's probe_url turns probing off for it.
const ProbeOff = "off"

// AlertsConfig describes where offline tunnels are reported.
type AlertsConfig struct {
	// BarkURL is a Bark push endpoint, e.g. https://api.day.app/<device key>.
	// Empty turns alerts off. Query parameters (sound, group, level...) are
	// kept and sent along with every push.
	BarkURL string `yaml:"bark_url"`

	// Grace is how long a tunnel that should be up may spend coming up --
	// dialling, waiting on a code, being recreated -- before that is reported
	// too. A tunnel whose agent gave up is reported at once, whatever this is.
	Grace time.Duration `yaml:"grace"`

	// Name labels this server in every alert, for someone running more than
	// one. Defaults to trojan.server_name, then the host name.
	Name string `yaml:"name"`
}

// DefaultAlertGrace is how long a wanted tunnel may take to come up before an
// alert says it has not.
const DefaultAlertGrace = 3 * time.Minute

// TunnelConfig describes one VPN connection. Each becomes one container and
// one trojan user.
type TunnelConfig struct {
	AlertsDisabled bool `yaml:"alerts_disabled,omitempty" json:"alerts_disabled,omitempty"`
	// Name identifies the tunnel everywhere: container name, trojan user,
	// routing rule target. It must be a valid DNS label.
	Name string `yaml:"name" json:"name,omitempty"`
	// Provider is the VG_PROVIDER passed to the agent, e.g. "easyconnect".
	Provider string `yaml:"provider" json:"provider,omitempty"`
	// Image is the container image implementing the contract.
	Image string `yaml:"image" json:"image,omitempty"`

	Server   string `yaml:"server" json:"server,omitempty"`
	Username string `yaml:"username" json:"username,omitempty"`
	// Password is the credential in plain text. Prefer PasswordEnv or
	// PasswordFile so it never lands in the config file.
	Password string `yaml:"password" json:"password,omitempty"`
	// PasswordEnv names an environment variable on the server holding the
	// password.
	PasswordEnv string `yaml:"password_env" json:"password_env,omitempty"`
	// PasswordFile names a file whose entire contents are the password.
	PasswordFile string `yaml:"password_file" json:"password_file,omitempty"`

	// SNI or ServerName overrides the TLS SNI when connecting to an upstream trojan node.
	SNI        string `yaml:"sni" json:"sni,omitempty"`
	ServerName string `yaml:"server_name" json:"server_name,omitempty"`
	// Insecure skips certificate validation when connecting to an upstream trojan node.
	Insecure bool `yaml:"insecure" json:"insecure,omitempty"`

	// Extra is passed through as VG_EXTRA_JSON. Provider-specific; see each
	// provider's package documentation.
	Extra map[string]string `yaml:"extra" json:"extra,omitempty"`

	// Capabilities the image needs from the container runtime. Providers that
	// wrap a vendor client usually need NET_ADMIN and /dev/net/tun; native
	// reimplementations need neither, so this defaults to empty.
	CapAdd  []string `yaml:"cap_add" json:"cap_add,omitempty"`
	Devices []string `yaml:"devices" json:"devices,omitempty"`
	// SecurityOpt relaxes the container's confinement, e.g.
	// "seccomp=unconfined" for FortiClient, which uses the kernel keyring
	// that the engine's default seccomp profile refuses.
	SecurityOpt []string `yaml:"security_opt" json:"security_opt,omitempty"`

	// Disabled keeps a tunnel's configuration without starting it, and
	// without offering it to a client either.
	Disabled bool `yaml:"disabled" json:"disabled,omitempty"`

	// Autostart dials this tunnel as soon as the server comes up, rather
	// than waiting to be told.
	//
	// It defaults to off. Every dial is a full authentication against a
	// corporate gateway, and a server that reconnects on its own schedule is
	// a server that can lock an account while nobody is watching. Turn it on
	// for a tunnel that should be up without anyone logging in, and accept
	// that trade.
	Autostart bool `yaml:"autostart" json:"autostart,omitempty"`

	// Manual keeps this tunnel from ever dialling on its own. It comes up
	// only when a person asks, and once it is no longer up it waits to be
	// asked again.
	//
	// It is for a gateway that wants something only a person can supply: an
	// SMS code, a captcha. Such a tunnel dialling by itself -- because the
	// server restarted, or because the session dropped at three in the
	// morning -- asks a question nobody is there to answer, and leaves the
	// tunnel sitting at auth_required until somebody notices. Turning this on
	// makes every dial a deliberate act, at the cost of the tunnel not coming
	// back by itself.
	//
	// It is the opposite of Autostart, so setting both is a contradiction.
	Manual bool `yaml:"manual" json:"manual,omitempty"`

	// MaxAttempts bounds how many times this tunnel dials before it waits to
	// be told to try again. Zero uses the agent's own default.
	MaxAttempts int `yaml:"max_attempts" json:"max_attempts,omitempty"`

	// ProbeURL is what is fetched through this tunnel to check it works,
	// overriding probe.url. An address inside the network the node leads to
	// is the better check -- it proves the way in, not only the way out --
	// provided it answers with a status below 400. "off" stops probing.
	//
	// Trojan tunnels are probed unless this is "off"; direct tunnels only
	// when this is set. Container tunnels have an agent to ask instead.
	ProbeURL string `yaml:"probe_url" json:"probe_url,omitempty"`

	// DataPort and ControlPort pin the loopback ports. Zero means the server
	// allocates them from PortBase in name order.
	DataPort    int `yaml:"data_port" json:"data_port,omitempty"`
	ControlPort int `yaml:"control_port" json:"control_port,omitempty"`

	// VNCPort publishes the container's graphical login screen on this port
	// of the server's loopback. Only needed by vendor clients that cannot log
	// in headlessly; zero leaves the screen unpublished. The screen has no
	// password, so nothing reaches it from outside: administrators open it in
	// the browser from the admin page, which relays it through the API.
	VNCPort int `yaml:"vnc_port" json:"vnc_port,omitempty"`
}

// IsDirect reports whether this tunnel routes directly through the server host's
// network (such as the server's LAN or intranet) without using a container.
func (t TunnelConfig) IsDirect() bool {
	switch strings.ToLower(t.Provider) {
	case "direct", "host", "server", "local", "lan":
		return true
	default:
		return false
	}
}

// IsTrojan reports whether this tunnel routes out to an upstream Trojan node.
func (t TunnelConfig) IsTrojan() bool {
	switch strings.ToLower(t.Provider) {
	case "trojan", "upstream_trojan", "proxy_trojan":
		return true
	default:
		return false
	}
}

// NeedsContainer reports whether this tunnel requires running a container runtime.
func (t TunnelConfig) NeedsContainer() bool {
	return !t.IsDirect() && !t.IsTrojan()
}

// ProbeTarget returns the URL to probe this tunnel with, or "" when it is not
// probed.
func (t TunnelConfig) ProbeTarget(defaultURL string) string {
	switch {
	case t.ProbeURL == ProbeOff || t.NeedsContainer():
		return ""
	case t.ProbeURL != "":
		return t.ProbeURL
	case t.IsTrojan():
		return defaultURL
	default:
		return ""
	}
}

// UpstreamHostPort returns the target host and port for an upstream trojan tunnel.
func (t TunnelConfig) UpstreamHostPort() (string, int, error) {
	if t.Server == "" {
		return "", 0, errors.New("server address is required")
	}
	host, portStr, err := net.SplitHostPort(t.Server)
	if err != nil {
		return t.Server, 443, nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, fmt.Errorf("invalid server port in %q", t.Server)
	}
	return host, port, nil
}

// UpstreamServerName returns the TLS SNI to present to an upstream trojan node.
func (t TunnelConfig) UpstreamServerName() string {
	if t.SNI != "" {
		return t.SNI
	}
	if t.ServerName != "" {
		return t.ServerName
	}
	host, _, err := net.SplitHostPort(t.Server)
	if err == nil {
		return host
	}
	return t.Server
}

// nameRE matches names safe to use as a container name, a trojan user and a
// routing rule target at once.
var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true) // a typo in a key must fail loudly, not be ignored
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.assignPorts()
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.APIListen == "" {
		c.APIListen = "127.0.0.1:8642"
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/vpn-gateway"
	}
	if c.Runtime == "" {
		c.Runtime = "auto"
	}
	if c.PortBase == 0 {
		c.PortBase = DefaultPortBase
	}
	if c.PullPolicy == "" {
		c.PullPolicy = "missing"
	}
	if c.Trojan.Listen == "" {
		c.Trojan.Listen = ":443"
	}
	if c.Trojan.TLSMode == "" {
		c.Trojan.TLSMode = "selfsigned"
	}
	if c.Trojan.LogLevel == "" {
		c.Trojan.LogLevel = "warn"
	}
	if c.Probe.Interval == 0 {
		c.Probe.Interval = DefaultProbeInterval
	}
	if c.Probe.URL == "" {
		c.Probe.URL = DefaultProbeURL
	}
	if c.Alerts.Grace == 0 {
		c.Alerts.Grace = DefaultAlertGrace
	}
}

// Validate reports every problem it finds rather than only the first, so a
// misconfigured file can be fixed in one pass.
func (c *Config) Validate() error {
	var errs []error

	switch c.Runtime {
	case "auto", "docker", "podman":
	default:
		errs = append(errs, fmt.Errorf("runtime: want auto, docker or podman, got %q", c.Runtime))
	}
	if c.PortBase < 1024 || c.PortBase > 65000 {
		errs = append(errs, fmt.Errorf("port_base: want 1024-65000, got %d", c.PortBase))
	}
	switch c.PullPolicy {
	case "missing", "always", "never":
	default:
		errs = append(errs, fmt.Errorf("pull_policy: want missing, always or never, got %q", c.PullPolicy))
	}
	errs = append(errs, c.Trojan.validate()...)
	if err := c.Subscriptions.Validate(); err != nil {
		errs = append(errs, err)
	}
	if c.Subscriptions.Enabled() && c.Trojan.Disabled {
		errs = append(errs, errors.New("subscriptions require the trojan listener"))
	}
	errs = append(errs, c.Alerts.validate()...)
	if c.Probe.Interval < 10*time.Second {
		errs = append(errs, fmt.Errorf("probe.interval: want at least 10s, got %s", c.Probe.Interval))
	}
	if err := validateProbeURL(c.Probe.URL); err != nil {
		errs = append(errs, fmt.Errorf("probe.url: %w", err))
	}

	seenUsers := map[string]bool{}
	for i, u := range c.Users {
		where := fmt.Sprintf("users[%d]", i)
		if u.Username == "" {
			errs = append(errs, fmt.Errorf("%s: username is required", where))
		} else if seenUsers[u.Username] {
			errs = append(errs, fmt.Errorf("%s: duplicate username %q", where, u.Username))
		} else {
			seenUsers[u.Username] = true
		}
		if u.PasswordHash == "" {
			errs = append(errs, fmt.Errorf("%s (user %q): password_hash is required", where, u.Username))
		}
	}

	seen := map[string]bool{}
	for i, t := range c.Tunnels {
		where := fmt.Sprintf("tunnels[%d]", i)
		if t.Name != "" {
			where = fmt.Sprintf("tunnels[%q]", t.Name)
		}
		if seen[t.Name] {
			errs = append(errs, fmt.Errorf("%s: duplicate name", where))
		}
		seen[t.Name] = true
		for _, err := range t.problems() {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	return errors.Join(errs...)
}

// Validate checks one tunnel on its own, as the admin page does before
// saving it. What it cannot see -- another tunnel with the same name or the
// same ports -- is for whoever holds the whole set.
func (t TunnelConfig) Validate() error { return errors.Join(t.problems()...) }

func (t TunnelConfig) problems() []error {
	var errs []error
	if !nameRE.MatchString(t.Name) {
		errs = append(errs, errors.New("name must be 1-32 chars of a-z, 0-9 and -, not starting or ending with -"))
	}
	if t.Provider == "" {
		errs = append(errs, errors.New("provider is required"))
	}
	if t.Manual && t.Autostart {
		errs = append(errs, errors.New("manual and autostart contradict each other; manual means this tunnel only dials when a person asks"))
	}
	if t.IsTrojan() {
		if t.Server == "" {
			errs = append(errs, errors.New("server is required for trojan provider"))
		} else if _, _, err := t.UpstreamHostPort(); err != nil {
			errs = append(errs, fmt.Errorf("invalid server address %q: %w", t.Server, err))
		}
		if t.Password == "" && t.PasswordEnv == "" && t.PasswordFile == "" {
			errs = append(errs, errors.New("password, password_env, or password_file is required for trojan provider"))
		}
	} else if t.NeedsContainer() && t.Image == "" {
		errs = append(errs, errors.New("image is required"))
	}
	if t.ProbeURL != "" && t.ProbeURL != ProbeOff {
		if t.NeedsContainer() {
			errs = append(errs, errors.New("probe_url is for trojan and direct tunnels; a container tunnel's agent reports its own state"))
		} else if err := validateProbeURL(t.ProbeURL); err != nil {
			errs = append(errs, fmt.Errorf("probe_url: %w", err))
		}
	}
	if v := t.Extra["map"]; v != "" {
		if !t.NeedsContainer() {
			// The rewriting is done by a tunnel's agent, and these have none.
			errs = append(errs, fmt.Errorf("extra.map is for container tunnels; a %s tunnel has no agent to rewrite addresses", t.Provider))
		} else if _, err := addrmap.Parse(v); err != nil {
			errs = append(errs, fmt.Errorf("extra.map: %w", err))
		}
	}
	n := 0
	for _, set := range []bool{t.Password != "", t.PasswordEnv != "", t.PasswordFile != ""} {
		if set {
			n++
		}
	}
	if n > 1 {
		errs = append(errs, errors.New("set at most one of password, password_env, password_file"))
	}
	for _, p := range []int{t.DataPort, t.ControlPort, t.VNCPort} {
		if p < 0 || p > 65535 {
			errs = append(errs, fmt.Errorf("port %d is out of range", p))
		}
	}
	return errs
}

func validateProbeURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("want an http(s) URL or %q, got %q", ProbeOff, raw)
	}
	return nil
}

func (a AlertsConfig) validate() []error {
	var errs []error
	if a.BarkURL != "" {
		u, err := url.Parse(a.BarkURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			errs = append(errs, fmt.Errorf("alerts.bark_url: want an http(s) URL such as https://api.day.app/<key>, got %q", a.BarkURL))
		}
	}
	if a.Grace < 0 {
		errs = append(errs, fmt.Errorf("alerts.grace: must not be negative, got %s", a.Grace))
	}
	return errs
}

func (t TrojanConfig) validate() []error {
	if t.Disabled {
		return nil
	}
	var errs []error
	if _, _, err := net.SplitHostPort(t.Listen); err != nil {
		errs = append(errs, fmt.Errorf("trojan.listen: %q is not a host:port address", t.Listen))
	}
	switch t.TLSMode {
	case "selfsigned":
		// The name is baked into the generated certificate and pinned by
		// clients, so it cannot be inferred later.
		if t.ServerName == "" {
			errs = append(errs, errors.New("trojan.server_name is required with tls_mode: selfsigned"))
		}
	case "files":
		if t.CertFile == "" || t.KeyFile == "" {
			errs = append(errs, errors.New("trojan.cert_file and trojan.key_file are required with tls_mode: files"))
		}
	default:
		errs = append(errs, fmt.Errorf("trojan.tls_mode: want selfsigned or files, got %q", t.TLSMode))
	}
	return errs
}

// assignPorts gives every tunnel a stable pair of loopback ports. Allocation
// follows sorted name order so it does not depend on the order tunnels appear
// in the file.
func (c *Config) assignPorts() {
	idx := make([]int, 0, len(c.Tunnels))
	for i := range c.Tunnels {
		if !c.Tunnels[i].NeedsContainer() {
			continue
		}
		idx = append(idx, i)
	}
	sort.Slice(idx, func(a, b int) bool { return c.Tunnels[idx[a]].Name < c.Tunnels[idx[b]].Name })

	next := c.PortBase
	for _, i := range idx {
		t := &c.Tunnels[i]
		if t.DataPort == 0 {
			t.DataPort = next
		}
		if t.ControlPort == 0 {
			t.ControlPort = next + 1
		}
		next += 2
	}
}

// AllocatePorts gives t the lowest free pair of loopback ports at or above
// base, leaving alone any it already has.
//
// A tunnel keeps its ports for as long as it exists: they are part of its
// container's configuration, so handing them out again by name order whenever
// the set changed would recreate -- and redial -- tunnels nobody touched.
func AllocatePorts(t *TunnelConfig, others []TunnelConfig, base int) {
	if !t.NeedsContainer() {
		return
	}
	used := map[int]bool{}
	for _, o := range others {
		if o.Name == t.Name {
			continue
		}
		for _, p := range []int{o.DataPort, o.ControlPort, o.VNCPort} {
			if p > 0 {
				used[p] = true
			}
		}
	}
	if t.VNCPort > 0 {
		used[t.VNCPort] = true
	}
	if t.DataPort != 0 && t.ControlPort != 0 {
		return
	}
	for p := base; p < 65535; p += 2 {
		if used[p] || used[p+1] {
			continue
		}
		if t.DataPort == 0 {
			t.DataPort = p
		}
		if t.ControlPort == 0 {
			t.ControlPort = p + 1
		}
		return
	}
}

// PortConflict names a port t would share with another tunnel, or 0.
func PortConflict(t TunnelConfig, others []TunnelConfig) int {
	if !t.NeedsContainer() {
		return 0
	}
	mine := map[int]bool{}
	for _, p := range []int{t.DataPort, t.ControlPort, t.VNCPort} {
		if p > 0 {
			mine[p] = true
		}
	}
	for _, o := range others {
		if o.Name == t.Name || !o.NeedsContainer() {
			continue
		}
		for _, p := range []int{o.DataPort, o.ControlPort, o.VNCPort} {
			if mine[p] {
				return p
			}
		}
	}
	return 0
}

// ResolvePassword returns the tunnel's password from whichever source is
// configured.
func (t TunnelConfig) ResolvePassword() (string, error) {
	if t.IsDirect() {
		return "", nil
	}
	switch {
	case t.PasswordEnv != "":
		v, ok := os.LookupEnv(t.PasswordEnv)
		if !ok {
			return "", fmt.Errorf("tunnel %q: environment variable %s is not set", t.Name, t.PasswordEnv)
		}
		return v, nil
	case t.PasswordFile != "":
		b, err := os.ReadFile(t.PasswordFile)
		if err != nil {
			return "", fmt.Errorf("tunnel %q: %w", t.Name, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	default:
		return t.Password, nil
	}
}

// ContainerName is the runtime name for this tunnel's container.
func (t TunnelConfig) ContainerName() string { return "vpngw-" + t.Name }

// NetworkName is the per-tunnel container network. Every tunnel gets its own
// so a compromised vendor client cannot reach another tunnel's container or
// the containers' shared default bridge.
func (t TunnelConfig) NetworkName() string { return "vpngw-net-" + t.Name }

// EnvFilePath is where the server writes this tunnel's credentials for the
// runtime to consume at container-create time.
func (t TunnelConfig) EnvFilePath(stateDir string) string {
	return filepath.Join(stateDir, "env", t.Name+".env")
}
