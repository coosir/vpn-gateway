# vpn-gateway

Run several corporate VPNs at once and split traffic between them by domain or
IP, without installing any of their desktop clients.

Each VPN connection runs as a container on a server you control — a home NAS
works well. The container holds the VPN's mess inside its own network
namespace and exposes only a SOCKS5 proxy and a status API. The client is a
single binary with one TUN interface and a routing engine, so nothing on your
laptop or phone fights over the default route.

**Setting it up: [docs/DEPLOY.md](docs/DEPLOY.md)** walks the whole path, from
nothing installed to a laptop splitting its traffic.

See [docs/DESIGN.md](docs/DESIGN.md) for why it is built this way, and
[docs/CONTRACT.md](docs/CONTRACT.md) for the interface a VPN image implements.

## Status

Phases 0 to 2 are complete and verified end to end. What works today:

- image contract v1, with authentication on both the data and control planes
- `vg-agent`: the in-container supervisor, SOCKS5 data plane with traffic
  accounting, HTTP control plane with an event stream
- providers: `direct` (direct server host network / LAN routing, no container);
  `trojan` (upstream Trojan proxy/VPN node forwarding, no container);
  `mock` (no VPN, for testing); `easyconnect` and `atrust` via
  zju-connect; `fortinet`, `globalprotect`, `pulse`, `f5`, `juniper`, `array`
  and `anyconnect` via OpenConnect; `inode`, `forticlient` (FortiClient managed
  by EMS) and a generic `vendor` tier for clients with no reimplementation
- `vpn-gateway-server`: container orchestration, per-tunnel supervision and
  restart backoff, the client-facing control API
- user authentication: optional server-side username & hashed password
  verification (`bcrypt`, `sha256`), password hashing tool (`vgctl hash-password`),
  and client credential enforcement
- the trojan listener: one TLS port for every tunnel, selected by which
  password the client sends, with self-signed certificates clients pin or a
  certificate you supply
- `vgctl`: emits the client bundle and verifies every tunnel end to end
- per-tunnel control: nothing dials by itself, and a tunnel that keeps
  failing stops rather than knocking
- `vpn-gateway`: the desktop client, usable on its own as an ordinary
  sing-box client: VLESS (with Reality), VMess, Trojan, Shadowsocks,
  Hysteria2, TUIC, AnyTLS, SOCKS and HTTP nodes, share links and Clash or
  Base64 subscriptions that update themselves, an auto group that follows
  the fastest node, real latency tests, and rule/global/direct modes with
  routing rules by domain, IP, geosite, geoip and process
- the enterprise gateway is a module of that client with a switch of its
  own: TUN interface or local proxy port, custom and auto-derived routing
  rules by domain and IP with enable/disable toggles, per-tunnel DNS, and
  failover. Its rules always win: gateway rules, then routing rules, then
  direct
- interactive login: a gateway asking for an SMS code, a TOTP token, a
  captcha or a single sign-on address raises a challenge that reaches the
  client and is answered there
- a local interface in Chinese and English: live tunnel state, rule editor
  with auto-rule visibility and toggles, a request viewer that shows which
  rule carried each recent connection, container logs, and login prompts
- a tray and native window around it for macOS (with background launchd
  helper service for TUN mode), Windows, and Linux

Not built yet: privilege separation on the client (it currently needs
elevation itself, see below). The iNode image is built from H3C's own
installer, which is not redistributed; it logs in without a desktop, but has
so far only been run against a stand-in gateway.

## The interface

Set `ui.enabled` and the client prints a link when it starts:

```
$ sudo vpn-gateway -config client.yaml run
interface: http://127.0.0.1:8645/?token=…
```

It shows which tunnels are up and what each one claims, edits routing rules
and applies them without a restart, reads container logs from the server, and
asks for verification codes when a gateway wants one.

Its request viewer lists recent connections the way a rule debugger does: the
destination, the rule that matched, the tunnel, node or direct path that
carried it, the traffic and how long it took. Recording is off until switched
on, entries stay in memory only, and the list can be cleared at any time.
Blocked traffic is listed too, so a rule that fires unexpectedly is visible
rather than merely missing.

It listens on loopback and needs the token. Loopback alone is not enough:
this interface can reroute traffic and answer authentication prompts, so any
other process on the machine must not be able to drive it just by connecting.

It is in Chinese by default, with English a click away in the top bar. Text
that comes from a VPN gateway is passed through untouched: restating a
gateway's own message in another language would be guessing at what it said.

### Tray and window

```sh
make desktop      # the binary
make app          # and a macOS .app bundle around it
```

Then open it. It takes no arguments: it installs the background service on
first run, takes the bundle your server issued, and connects when told to.
Nodes, subscriptions, proxy rules, the request log and the settings are in
the same window. The tunnels themselves — starting, stopping, their logs and
the rules that route into them — are run from the server's admin panel, not
from here.

It is built on [nsgo](https://github.com/nsgo-dev/nsgo) and drawn with native
controls, not a web page. nsgo loads the platform's libraries at run time, so
it builds without CGO or anything installed, and `make windows` cross-compiles
from anywhere. It needs Go 1.27.5 or later. The one web view left is the
single sign-on window, which has to read the cookie the identity provider
sets (WebView2 on Windows, WebKit on macOS, WebKitGTK on Linux).

The network itself is run by a background service, not by the application.
The first time it opens, the application asks to install that service, with
one administrator prompt; from then on the service starts with the computer
and the application is only its window and tray. Quitting the application
leaves the connection exactly as it was.

The tray shows which tunnels are up and goes to a broken ring the moment one
is not. On macOS it lives in the menu bar and takes no Dock slot; closing the
window leaves it running.

Its configuration lives in your own directory, not `/etc`, because it is
opened by whoever is sitting at the machine and has to be able to write what
it is told without being elevated first.

`vpn-gateway run` is still there for a machine that should connect without
anyone logging in, and reads the same configuration.

Pass `-url` when the client runs elevated and keeps its token somewhere your
desktop session cannot read.

The page is one file with no build step and reaches out to nothing. That is
deliberate: it is most needed when the tunnels are down, which is exactly when
there is no network to fetch a stylesheet or a font from.

## Which image for which VPN

| VPN | provider | image | needs |
|-----|----------|-------|-------|
| Server Host / LAN | `direct` | *(none)* | direct host network routing |
| Upstream Trojan Node | `trojan` | *(none)* | upstream Trojan server forwarding |
| Sangfor EasyConnect | `easyconnect` | `sangfor` | nothing |
| Sangfor aTrust | `atrust` | `sangfor` | nothing |
| Fortinet | `fortinet` | `openconnect` | `NET_ADMIN`, `/dev/net/tun` |
| GlobalProtect | `globalprotect` | `openconnect` | same |
| Pulse / F5 / Juniper / Array / AnyConnect | `pulse` `f5` `juniper` `array` `anyconnect` | `openconnect` | same |
| H3C iNode | `inode` | `inode` | H3C's installer, `NET_ADMIN`, `/dev/net/tun` |
| FortiClient managed by EMS (IPsec, SAML) | `forticlient` | `forticlient` | `NET_ADMIN`, `SYS_ADMIN`, `/dev/net/tun`, `seccomp=unconfined`, `apparmor=unconfined`, `vnc_port` |

`forticlient` is for a Fortinet VPN the endpoint is not configured for at
all: FortiClient registers with EMS (invitation code or address), someone signs
in on the page EMS opens, and EMS pushes the VPN. Fortinet's own client runs in
the container with its window on a virtual screen. The first sign-in, and any
SAML sign-in the VPN asks for, are done on that screen: an administrator opens
it from the tunnel's 「画面」 button on the admin page, in a browser tab (noVNC,
relayed by the server's own API). `vnc_port` is published on the server's
loopback only, since the screen has no password; the admin page is the only
way in. The registration and the
browser's session are kept in the tunnel's `/data`. A FortiGate SSL VPN with a
password is `fortinet` instead. The image is built only when someone asks
(`make push-forticlient`; `make fetch-forticlient` first keeps Fortinet's
package in `images/forticlient/packages/` so builds do not download it again).
It stands on `vg-forticlient-base` -- Debian, the desktop, the browser and the
libraries, with nothing of Fortinet's -- which is pushed by hand once, and
again only when `images/forticlient-base/` changes
(`make push-forticlient-base`). The FortiClient image goes only to a registry
that is not public: Fortinet's licence does not allow passing the client on.

The `openconnect` image covers seven protocols because OpenConnect does. They
are all reimplementations, so none of them needs a vendor's own client.

The capability and device are for the tun interface the client creates. Both
stay inside that container's own network namespace, which is exactly what
lets several of these run at once.

### Dialling

Tunnels wait to be told. Each one is connected and disconnected on its own
from the client, and the decision survives a server restart.

That is not a convenience. Every attempt is a full authentication against a
corporate gateway, and enough failures in a row is what locks an account. A
tunnel that fails stops after a few tries and waits, rather than knocking at a
gateway that is refusing it:

```yaml
    autostart: true     # dial when the server starts, for a tunnel with
                        # nothing to lock out
    manual: true        # never dial except when a person asks
    max_attempts: 3     # tries before it stops and waits (the default)
```

`manual` is for a gateway that asks for an SMS code or a captcha. Those cannot
be answered by a server: dialling one while nobody is watching parks the
tunnel at auth_required with a question nobody was asked. A manual tunnel
starts down after a restart, and stands down again the moment it stops being
up, so every dial is somebody pressing connect with a phone in their hand. A
session still up is adopted rather than stopped, because a restart must not
spend a code again.

Keeping such a session alive is worth configuring. An openconnect tunnel
reconnects with the session cookie it already holds, which asks the gateway
for nothing; `extra: {reconnect_timeout: "1800"}` is how long it keeps trying
before giving up and needing a fresh login. The default is five minutes.

Restarting the server does not redial. The containers are left running and
the next start adopts the sessions already dialled, so an upgrade or a
configuration change costs the moment the listener is unbound rather than a
fresh login at every gateway.

Clients keep their sessions too. A client signs in once and keeps the token
it is given instead of the password; the server keeps a hash of that token in
its database, so a restart signs nobody out. The session ends when somebody
logs out, when the password changes, or after 90 days unused, and then the
client says so and waits for a person rather than retrying. A client from
before this keeps working as it did: it sends the password it has saved, is
given a session that lives in memory, and signs in again after a restart.
`stop_containers_on_exit: true` asks for the
opposite, for a server whose stopping should leave nothing connected.

Rejected credentials stop it immediately, without using up the attempts. In
every case a reconnect from the client starts it again, so a corrected
password does not mean recreating anything.

Pressing connect on something already connected does nothing, and a burst of
requests -- two clients, or one impatient person -- comes to a single dial.

### Two-factor

Gateways ask for a one-time code in one of two shapes, and nothing in the
protocol distinguishes them, so the configuration says which:

```yaml
# The gateway prompts for the code separately.
extra: {totp_secret: "BASE32SEED"}

# The gateway has no second prompt: it wants the code joined onto the end of
# the password, so the field carries "yourpassword123456".
extra: {totp_secret: "BASE32SEED", totp_append: "true"}
```

Either way the code is computed for each attempt, so a reconnect an hour later
sends a current one, and a code with only a moment of its life left is held
back for the next one rather than spent on a login that would be rejected.

The seed can be written the way an authenticator app shows it — spaced,
lowercase, unpadded. `totp_digits`, `totp_period` and `totp_algorithm` are
there for a gateway that departs from six digits over thirty seconds with
SHA-1.

One-time codes depend on the clock: a server whose time has drifted more than
about half a period will have every code rejected, with nothing to say why.

## Logging in to a gateway that asks questions

Sangfor gateways commonly want a verification code. The container raises a
challenge, the server relays it, and the client asks:

```
$ vpn-gateway -config client.yaml auth
waiting for tunnels that need a verification code; press ctrl-c to stop

corp needs authentication: a code sent by SMS
  Enter the SMS verification code sent to your phone.
  Expires in 4m32s
  > 482915
tunnel corp: answer accepted
```

`run` does this too, so a tunnel that needs a code after reconnecting does not
need a second command. Answering happens on the server, so the session is
shared: every other device using that tunnel is unaffected.

Prompts are pushed over `GET /api/v1/events` rather than polled, because a
verification code is usually only valid for a minute or two.

## Running the client

```sh
# on the server
vgctl -config config.yaml client-config > client.json

# on the client, with client.json copied across
# and auth: {username: ..., password: ...} in client.yaml, which the first
# connection trades for a token and takes out of the file again
vpn-gateway -config client.yaml check     # validate
vpn-gateway -config client.yaml status    # what the server reports
vpn-gateway -config client.yaml config    # the generated sing-box config
sudo vpn-gateway -config client.yaml run  # bring up routing
```

Start with `proxy.enabled` and a local SOCKS5 port, which needs no
privileges, and switch to `tun` once the rules do what you expect.

Without a bundle the client is an ordinary proxy client; `bundle`,
`auth` and the gateway rules below only matter once there is one, and
`gateway_disabled: true` switches the gateway off without forgetting it.
The proxy side is configured the same way:

```yaml
mode: rule             # rule, global or direct; the gateway always comes first
selected_node: ""      # empty or "auto" for the fastest, "direct", or "node-<id>"
proxy_rules:           # matched after every gateway rule
  - ip_cidr: [10.0.0.0/8, 192.168.0.0/16]
    outbound: direct
  - geosite: [cn]
    outbound: direct
  - geosite: [geolocation-!cn]
    outbound: proxy    # proxy, auto, direct, block, or node-<id>
  - process_name: [Telegram.exe]
    outbound: proxy
dns:
  remote: https://1.1.1.1/dns-query  # resolves proxied names through the proxy
```

Geosite and geoip sets are downloaded beside the configuration. One that
cannot be fetched leaves its rules out rather than stopping the client, and is
tried again through the proxy once connected.

Rules are matched in order and explicit rules come before anything derived
from what a tunnel reports, so a specific choice always beats an inferred
one:

```yaml
auto_routes: true      # a tunnel's reported CIDRs become ip_cidr rules
auto_domains: true     # its search domains become domain_suffix rules
on_failure: direct     # or block, for tunnels carrying anything sensitive

rules:
  - {domain_suffix: [corp.example.com], tunnel: office}
  - {ip_cidr: [10.20.5.0/24], tunnel: direct}   # carve one subnet back out
  - {domain_keyword: [gitlab], tunnel: lab}
```

DNS follows routing automatically: a name routed to a tunnel is also resolved
through that tunnel's own resolver, over TCP unless the tunnel reports that it
can carry datagrams. Without that, intranet names fail to resolve while
everything looks correctly configured.

### Privileges

Creating a TUN interface and installing routes needs elevation on every
platform. From the command line the client does that itself, so `run` needs
`sudo` (or Administrator on Windows). `packaging/` has a systemd unit that
grants only `CAP_NET_ADMIN` rather than running as root.

An application opened from a launcher has no such option, so on macOS and
Windows it installs a background service, and that service is the only thing
that ever runs the client. On first launch the window asks for it: one
authorisation prompt copies the client into `/Library/PrivilegedHelperTools`
(or `Program Files` on Windows), registers it with launchd (or the Service
Control Manager) to run as root (SYSTEM) at boot, and starts it. Both use the
same configuration file, so nothing has to be set up twice.

The application never runs an engine of its own: it is the window and the
tray, and drives the service through the interface the service serves. There
is never a second engine to fight over the routing table, and nothing to hand
over. When the installed service is a different version from the
application, the window offers to update it; removing it is in the settings,
and leaves the configuration where it is.

The executable the service runs is copied somewhere only root can write. The
configuration is not: it stays in the home directory of whoever authorised the
install, because that is the person the service exists to serve and they can
already reroute this machine by definition.

Splitting the client into a small privileged helper and an unprivileged main
process is still the better shape, and this is not it: SMAppService wants a
signed bundle and an Apple developer identity this project does not have.

## Try it without any VPN credentials

The `mock` provider dials straight out and reports a synthetic network, so the
whole pipeline can be exercised on any machine with Docker.

```sh
make image-mock                        # builds 192.168.2.32:5000/vpn-gateway/vg-mock for this machine
cp config.example.yaml config.yaml     # the mock tunnel is enabled by default
./bin/vpn-gateway-server -config config.yaml -check
./bin/vpn-gateway-server -config config.yaml
```

In another shell:

```sh
TOKEN=$(cat /var/lib/vpn-gateway/api-token)
curl -sH "Authorization: Bearer $TOKEN" localhost:8642/api/v1/tunnels | jq
```

To send traffic through a tunnel directly, use its data port and secret:

```sh
SECRET=$(cat /var/lib/vpn-gateway/secrets/mock.secret)
curl --socks5-hostname "vpngw:$SECRET@127.0.0.1:21000" https://example.com/
```

## Connecting a client

The server carries every tunnel on one TLS port. A client picks a tunnel by
which trojan password it sends, so setting up a device means copying one
bundle:

```sh
vgctl -config config.yaml client-config > client.json   # for the desktop client
vgctl -config config.yaml outbounds                     # for a stock sing-box
vgctl -config config.yaml fingerprint                   # compare out of band
```

Check the whole path before configuring anything:

```sh
$ vgctl -config config.yaml verify
server vpn.example.dyndns.org:443 (sni vpn.example.dyndns.org)
  certificate is self-signed; clients pin 34:D8:53:...

  office     ok       tunnel=up   uptime=1m35s   egress=203.0.113.7
  lab        ok       tunnel=up   uptime=1m34s   egress=203.0.113.7

all 2 tunnels carried traffic
```

With `tls_mode: selfsigned` the client trusts exactly the server's
certificate. Verification is never disabled, so a certificate that does not
match is refused rather than silently accepted.

## Adding a real VPN

1. Check the server can run it: `./scripts/preflight.sh`
2. Build the image: `make image-sangfor`
3. Add a tunnel to `config.yaml`. Put the password in an environment variable
   or a `0600` file, never in the file itself.
4. `./bin/vpn-gateway-server -config config.yaml -check`, then start it.

Routes are the one thing worth stating by hand: `extra.routes` tells the
client which CIDRs belong to that tunnel, and `extra.dns` which resolver can
answer for its internal names.

## Adding a new VPN protocol

Implement `agent.Provider` under `internal/agent/providers/`, register it in
`init`, import it in `cmd/vg-agent/main.go`, and write a Dockerfile. If the
VPN client already serves a SOCKS5 proxy, `agent.Runner` does the process
supervision, readiness detection and dialing for you — see
`internal/agent/providers/sangfor`.

## Layout

```
pkg/contract/      the image contract: types and an HTTP client
internal/agent/    in-container agent, provider framework, both planes
internal/server/   config, container runtime driver, tunnel supervision, API
images/            one Dockerfile per VPN
cmd/               vg-agent, vpn-gateway-server
```

## Development

```sh
make test      # unit tests
make check     # build, vet and test

make images    # build the images for this machine, to try them out
make push      # build for x86 and ARM and publish them
```

Images are built here and published; the server only pulls. That is what lets
it run somewhere with no route to where these are assembled from. They go to
the self-hosted registry `192.168.2.32:5000/vpn-gateway/vg-*`, over plain HTTP:
list `192.168.2.32:5000` under `insecure-registries` in `/etc/docker/daemon.json`
on the build machine and the server (see docs/DEPLOY.md). The prefix and tag
are `REGISTRY` and `IMAGE_TAG`:

```sh
make push REGISTRY=registry.example.com/vpn-gateway/vg- IMAGE_TAG=2026-08-30
```
