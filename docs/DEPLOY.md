# Deploying vpn-gateway

This walks the whole path: nothing installed, to a laptop routing some
traffic through a corporate VPN and the rest straight out.

Work through it in order. Steps 1 to 5 use a tunnel that needs no credentials,
so the plumbing is proven before a real gateway is involved. That matters:
when something does not work later, you will know it is the VPN and not the
setup.

## What goes where

For this installation, deploy the server to SSH host `svr34`
(`192.168.2.34`). The admin page is at
`http://192.168.2.34:8642/admin/`, and the Trojan listener uses port `1443`.
The HTTP image registry stays on `svr12`, at
`192.168.2.32:5000/vpn-gateway/vg-*`; moving the server does not move the registry.
The existing public endpoints also stay the same: the API/admin site is
`https://vg-api.dev.helptimely.com/`, and Trojan uses
`vg.dev.helptimely.com:443`. The entry points remain on `svr12`: FRP forwards
Trojan to `192.168.2.34:1443`, and OpenResty forwards the API to
`192.168.2.34:8642`.

Before an upgrade or migration, back up `/etc/vpn-gateway/` and the complete
`/var/lib/vpn-gateway/` state directory. The database holds tunnels, users,
access rules and subscriptions; `secrets/` and `tls/` retain identities and
certificate pins; `wanted/` records dial requests; and `tunnels/` holds each
provider's saved sessions, device identities, EMS registration and browser
profile. Keep a newer, working destination tunnel's configuration and state
when merging a source that contains the same tunnel. Stop source supervisors
and containers at cutover so both hosts do not dial the same account.
Check that each provider can write its migrated state: the Sangfor image runs
as UID/GID `10001`, so its `client_data.json` must be writable by that user.
Saved authentication can be reused while the VPN gateway still accepts it;
an expired session or a required one-time code still needs a fresh sign-in.

| | Server (the NAS) | Client (laptop, desktop) |
|---|---|---|
| binaries | `vpn-gateway-server`, `vgctl` | `vpn-gateway` |
| needs | a container engine | nothing |
| runs | one container per tunnel, plus the TLS listener on 443 | one TUN interface and the routing engine |
| holds | every VPN credential | one password per tunnel, and nothing else |

The client never talks to a container. It reaches the server on one TLS port
and learns everything else from the control API.

## 0. Before anything

Run the preflight on the server. It checks the four things that are painful
to discover later.

```sh
sh scripts/preflight.sh
```

- **A container engine.** Docker or Podman.
- **CPU architecture.** `x86_64` runs everything. On `aarch64` the native
  providers are fine, but H3C's iNode client is x86-only and would need
  emulation.
- **Reachability.** If the check says your ISP uses CGNAT, port forwarding
  cannot work and you will need a reverse tunnel instead. Otherwise, forward
  TCP 443 to the server.
- **Upload bandwidth.** Every intranet request travels client → server → VPN
  gateway, so the server's upload speed is what a remote client feels.

You also want a name that follows the server's address: any dynamic DNS
service works. Everything below calls it `vpn.example.dyndns.org`.

> **Put this on a machine at home, not on a VPS.** A corporate VPN sees the
> login coming from wherever the server is. A datacenter address, and one that
> jumps countries from your usual one, is what triggers impossible-travel
> alerts and locked accounts. A residential connection raises none of that, and
> it is also closer to the gateways you are dialing.

## 1. Build and publish

Everything is built on your own machine and published to a registry. The
server only pulls: it never needs the sources, a Go toolchain, or a route to
wherever these are assembled from.

Images first. `make push` builds for both x86 and ARM and pushes one tag that
works on either, so it does not matter which the server is:

```sh
make push                          # 192.168.2.32:5000/vpn-gateway/vg-mock, -sangfor, ...
make push IMAGE_TAG=2026-08-30     # or pin a tag you can roll back to
```

Images go to the self-hosted registry `192.168.2.32:5000`, which serves plain
HTTP. Every engine that pushes to it or pulls from it -- your build machine and
the server -- has to allow that, in `/etc/docker/daemon.json` (then restart
Docker):

```json
{ "insecure-registries": ["192.168.2.32:5000"] }
```

With Podman it is `/etc/containers/registries.conf`:

```toml
[[registry]]
location = "192.168.2.32:5000"
insecure = true
```

The builder `make push` creates is told the same by itself. Publishing
somewhere else is a prefix:

```sh
make push REGISTRY=registry.example.com/vpn-gateway/vg-
```

Then the binaries, cross-compiled for whatever the server runs:

```sh
make dist                          # linux/amd64 by default
make dist DIST_ARCH=arm64          # for an ARM server

scp dist/linux-amd64/vpn-gateway-server \
    dist/linux-amd64/vgctl  server:/tmp/
```

On the server, that is the whole installation:

```sh
sudo install -m 0755 /tmp/vpn-gateway-server /tmp/vgctl /usr/local/bin/
```

The server fetches each image the first time it runs the tunnel that uses it,
so nothing has to be pulled by hand. `pull_policy: always` re-checks a tag
that moves, and falls back to the copy already on the machine when the
registry is unreachable, so an outage there cannot take down a tunnel that has
an image to run. `never` refuses to reach out at all, for a machine with no
route to the registry, and then the images have to be loaded another way:

```sh
# on your machine
docker save 192.168.2.32:5000/vpn-gateway/vg-sangfor:latest | gzip > sangfor.tgz
# on the server
gunzip -c sangfor.tgz | docker load
```

## 2. Configure

```sh
sudo mkdir -p /etc/vpn-gateway
scp config.example.yaml server:/tmp/            # from your machine
sudo cp /tmp/config.example.yaml /etc/vpn-gateway/config.yaml
sudo chmod 0600 /etc/vpn-gateway/config.yaml
```

```yaml
api_listen: 127.0.0.1:8642
state_dir: /var/lib/vpn-gateway
runtime: auto
port_base: 21000

trojan:
  listen: ":443"
  server_name: vpn.example.dyndns.org
  tls_mode: selfsigned

pull_policy: missing

# Optional: Require username & password authentication from clients
users:
  - username: alice
    password_hash: "$2a$10$LPi1PG0BPYrE3iCKop1L..XxmXyYJnEDxR6/DKG3nSbnj.XZRNsJK"

tunnels:
  - name: mock
    provider: mock
    image: 192.168.2.32:5000/vpn-gateway/vg-mock:latest
    server: mock.example
    username: tester
    extra:
      routes: "10.99.0.0/16"
      dns: "10.99.0.53"
```

### User authentication & dynamic user management

Clients must authenticate with a valid username and password before connecting.

You can manage users dynamically in real-time via `vgctl user` without restarting the server:

```sh
# List all registered users
vgctl -config /etc/vpn-gateway/config.yaml user list

# Add a new user
vgctl -config /etc/vpn-gateway/config.yaml user add alice "secure-password-123"

# Update a user password (immediately disconnects active sessions for this user)
vgctl -config /etc/vpn-gateway/config.yaml user passwd alice "new-secure-password"

# Delete a user (immediately terminates all active connections for this user)
vgctl -config /etc/vpn-gateway/config.yaml user delete alice
```

Initial users can also be placed in `config.yaml` or generated via `vgctl hash-password`.
When a user is deleted or their password is changed on the server, any active client connection for that user is automatically terminated and disconnected in real time.

Users can change their own password from the client, on its gateway page. Every
other device signed in to the account is signed out.

A client keeps the token it is issued on signing in, not the password. The
server stores only a hash of it, in `vpn-gateway.db`, and forgets it on logging
out, on a password change, and after 90 days unused.

### Alerts when a tunnel goes offline

To hear about it when a tunnel drops and is not coming back on its own, point
the server at a [Bark](https://github.com/Finb/Bark) device:

```yaml
alerts:
  bark_url: https://api.day.app/<device key>
  grace: 3m          # optional, the default
```

A trojan tunnel has no agent to report on it, so the server checks it itself:
every `probe.interval` (5m) it fetches `probe.url` through the node, and two
failures in a row mark it `error` with the reason, which the alerts below then
pick up. A tunnel whose clients are getting answers through it is not probed.
Point `probe_url` on a tunnel at a page inside the network it leads to for a
check that proves the way in rather than only the way out; it must answer with
a status below 400.

A manual tunnel whose session ended is reported immediately. Any other tunnel
that should be up is reported once it has been down longer than `grace`, which
leaves room for the agent's own redials; a drop that recovers in time sends
nothing. A tunnel somebody stopped is never reported. Each outage sends one
alert, and one more when the tunnel is back up.

`server_name` is baked into the certificate your clients will pin, so set it
now. Changing it later means re-pinning every device.

Check it before starting anything:

```sh
vpn-gateway-server -config /etc/vpn-gateway/config.yaml -check
```

`-check` also resolves every tunnel's credentials, so a `password_env` that
is not set is reported here rather than as a failed login against a real
account later. Nothing configured so far needs one; see [where the password
goes](#where-the-password-goes) in step 6 for how to set them.

## 3. Run it

```sh
scp packaging/systemd/vpn-gateway-server.service server:/tmp/   # from your machine
sudo cp /tmp/vpn-gateway-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-gateway-server
journalctl -u vpn-gateway-server -f
```

No systemd? Anything that keeps a process alive will do:

```sh
sudo vpn-gateway-server -config /etc/vpn-gateway/config.yaml
```

The unit is hardened, and the hardening is the most likely reason it will not
start on an unusual distribution. If it fails immediately, comment out the
block at the bottom of the unit and add the lines back one at a time. None of
it is needed for the server to work.

### The admin page

Tunnels and users are managed in a web page the server serves on its API
port: `http://127.0.0.1:8642/admin/` with the default `api_listen`. It shows
every tunnel's state as it changes, starts and stops them, shows their logs,
answers whatever a gateway asks for -- an SMS code, a captcha, a web sign-in
-- and adds, edits and deletes tunnels and users.

A change takes effect when it is saved. The listener routes to a new tunnel at
once, and an edited one is replaced in place without touching any other
tunnel's connections. Its container is recreated only when something it runs
with changed (server, credentials, `extra`, image), which for most gateways
means one more login; the name, ports and secrets stay the same.

Sign in with an administrator account, or with the API token in
`state_dir/api-token`. The page lives on the API port, which stays on
loopback, so reach it from your own machine through SSH:

```sh
ssh -L 8642:127.0.0.1:8642 server     # then open http://127.0.0.1:8642/admin/
```

**Where things are kept.** The first time it starts, the server copies the
tunnels from `config.yaml`, and the users from `users.json` (or from
`config.yaml`), into a SQLite database at `state_dir/vpn-gateway.db`. From
then on the database is what it runs. Tunnels left in `config.yaml` are no
longer read; the server says so in its log, and they can be deleted from the
file. Everything else in `config.yaml` -- listener, certificate, alerts,
probe -- stays in the file and still needs a restart to change. Passwords
typed into the page are stored in the database, which is created 0600;
`password_env` and `password_file` keep working for anyone who would rather
not. `vgctl` reads the same database.

**Who may use which tunnel.** Each user can be allowed every tunnel --
including ones added later -- or only those ticked in the user's dialog.
Administrators always have every tunnel. Users that existed before this was
configurable, and users added with `vgctl user add`, have every tunnel until
somebody limits them; a user created in the page starts with only what is
ticked. A tunnel a user may not use is left out of what their client is
shown, and the listener refuses it even to a client that kept its password.
Narrowing a user's access closes their connections to what was taken away at
once, and their client lists its tunnels again. Deleting a tunnel takes it out
of everyone's list.

**Web sign-in (SAML) from the page.** A gateway that signs in through an
identity provider ends with a cookie on the gateway's own website. A web page
cannot read another site's cookies, so the admin page uses a bookmarklet. Drag the
"VPN 网关回传" button on the page's 网页登录 tab to your bookmarks bar once.
Then, when a tunnel asks for a web sign-in: open the sign-in page from the
tunnel's card, sign in, and when it stops on the gateway's own site ("please
close this window"), click the bookmark. It reads that page's cookies and
brings them back to the admin page in the URL fragment, which no server ever
sees, and the page answers the tunnel. If the bookmark finds nothing, copy the
cookie's value from the browser's developer tools and paste it into the card.
A graphical (VNC) login is done in the tunnel's 画面, on the same page.

## 4. Prove the plumbing

```sh
sudo vgctl -config /etc/vpn-gateway/config.yaml -host 127.0.0.1 verify
```

`verify` fetches one URL through each tunnel and prints the address the
request came out of. The default is `https://api.ipify.org`, which is not
reachable from mainland China -- and a server on the near side of a domestic
VPN gateway is exactly where this tends to run. There every tunnel reports
`FAILED` with the same error, including ones that work, so name something
reachable instead:

```sh
sudo vgctl -config /etc/vpn-gateway/config.yaml -host 127.0.0.1 \
  -probe https://myip.ipip.net verify
```

Expected:

```
server 127.0.0.1:443 (sni vpn.example.dyndns.org)
  certificate is self-signed; clients pin 34:D8:53:…

  mock    ok    tunnel=up   uptime=12s   egress=203.0.113.9

all 1 tunnels carried traffic
```

`-host 127.0.0.1` connects locally while still presenting the real name, which
is what you want here: many home routers cannot reach their own public address
from inside.

If this fails, stop and fix it. Everything after this point assumes it works.

- **`no container runtime found`** — the engine is not installed, or the
  service cannot reach its socket.
- **`fetch 192.168.2.32:5000/vpn-gateway/vg-…: …`** — the server cannot reach the registry. Either
  publish somewhere it can, or set `pull_policy: never` and load the images
  with `docker save` and `docker load` as above.
- **`tunnel=unreachable`** — the container is not answering. Look at it with
  `vgctl -config … tunnels` for the port, then `docker logs vpngw-mock`.
- **the listener will not bind 443** — something else has it, or the unit lost
  `CAP_NET_BIND_SERVICE`.

## 5. Connect a client

On the server:

```sh
sudo vgctl -config /etc/vpn-gateway/config.yaml client-config > client.json
sudo vgctl -config /etc/vpn-gateway/config.yaml fingerprint
```

`client.json` contains one password per tunnel and the certificate to trust.
Treat it like a key: copy it over `scp`, not a chat window. Compare the
fingerprint against what the client reports the first time, so you would
notice something sitting in the middle.

On the client, build and install:

```sh
make build
sudo install -m 0755 bin/vpn-gateway /usr/local/bin/
sudo mkdir -p /etc/vpn-gateway
sudo cp client.json /etc/vpn-gateway/
sudo cp client.example.yaml /etc/vpn-gateway/client.yaml
```

Start with the proxy rather than the interface — it needs no privileges, so
the rules can be proven before anything touches the routing table:

```yaml
bundle: /etc/vpn-gateway/client.json
tun: {enabled: false}
proxy: {enabled: true, listen: 127.0.0.1:1080}
ui: {enabled: false}
auth: {username: alice, password: ...}
dns: {default: local}
on_failure: direct
auto_routes: true
auto_domains: true
rules: []
```

`auth` is for this command-line client; the desktop application has a login of
its own. The first connection trades it for a token, kept in
`gateway-session.json` beside the configuration, and removes it from the file.
With a server from before build 0098 it stays, because that server forgets its
sessions when it restarts.

`dns.default: local` uses the system resolver, which always works. A public
resolver over HTTPS keeps names outside every tunnel off the local network,
which is worth having — but several are unreachable from some countries, and
one that times out looks like the whole client is broken rather than like a
DNS problem. Change it once the rest is working.

```sh
vpn-gateway -config /etc/vpn-gateway/client.yaml check
vpn-gateway -config /etc/vpn-gateway/client.yaml run
```

It connects as it starts: the log says `connected`, and how many tunnels are
up. When a gateway wants a code it asks on that terminal. Run as a service it
has no terminal, and those questions are answered on the server's admin page.

For a tray icon and a window, build the desktop application on the client
machine:

```sh
make desktop      # the binary
make app          # and a macOS .app bundle around it
```

Then open it and follow the setup screen: it asks for the bundle from step 5
and connects when told to. It takes no arguments and needs no configuration
file prepared for it — it writes its own, in your user directory. A
`client.json` in the same folder as the application (on macOS, beside the
`.app`) is imported by itself when no gateway is set up yet, which leaves only
logging in.

It builds anywhere with Go 1.27.5 or later and cross-compiles. On Linux it
needs GTK 4 and WebKitGTK to run (`libgtk-4-1` and `libwebkitgtk-6.0-4` on
Debian), which it loads at start rather than links against.

Then switch `tun.enabled` to true and run it with `sudo` (or install the
client unit from `packaging/systemd/`, which grants `CAP_NET_ADMIN` instead of
running as root). At that point all traffic goes through the routing engine.

On macOS the application does this for you. The first time it opens it asks
to install the background service: one administrator password installs a
launchd daemon that runs the same configuration as root at boot, and starts
it. The service is the only engine; the application is its window and tray.
Switch `tun` on in the settings. The settings also show whether the service is
running and which version it is, and remove it again.

On Windows it is the same screen and the same idea, with one difference in
how it is built. What ships is a single `vpn-gateway-desktop.exe`, and the
service must not be that file: it runs as SYSTEM, and a window is not
something a service manager should be starting. So `make windows` builds
`vpn-gateway.exe` first and carries a compressed copy inside the application,
which writes it out to `%LOCALAPPDATA%\VPNGateway` and installs *that* as the
service. Both files are left in `dist/windows-amd64`; only the application
needs to be handed to anyone.

`ui.state_dir` is left out above: it holds the interface token and defaults to
where the platform keeps machine state -- `/var/lib/vpn-gateway` on Linux,
`/Library/Application Support/vpn-gateway` on macOS, `%ProgramData%\vpn-gateway`
on Windows. Earlier versions wrote the Linux path into every configuration,
which on Windows became `C:\var\lib\vpn-gateway`; that value is replaced on
load wherever it was never the right answer, and the old directory can be
deleted by hand.

Two things about macOS are worth knowing before changing `tun` by hand:
`tun.stack` has to stay `system` unless the client was built with
`-tags with_gvisor`, and `tun.name`, if set at all, has to look like `utun3`.

On Windows the default stack is `gvisor` (the Windows build includes it). If
TUN mode misbehaves next to a game accelerator or another VPN, the client's
settings page can also pin the outbound adapter to the real Ethernet or Wi-Fi
one, so another program's virtual adapter cannot take the client's own
connections.

### Publishing a new version of the client

On Windows and macOS the application looks once a day, as its window comes up, for a
newer version at the address in `cmd/vpn-gateway-desktop/updates.go`. 检查更新
beside the version in the window, in the settings and in the tray's menu looks
at once. It says what it found and waits:
nothing is downloaded until somebody presses 更新. It then checks the download
against the signature, puts it in its own place and restarts. The tunnels stay
up meanwhile; the background service is brought to the same version afterwards
with the usual 更新后台服务, which asks for an administrator.

```sh
make release                      # or: make release NOTES=notes.md
```

builds Windows and leaves two files in `dist/release/<build>/`. To publish for
macOS as well, run `make app` on a Mac first, from the same commit: it leaves a
signed zip in that directory, which `make release` adds to the manifest. Without
one, Macs are told they are up to date. Upload the executable and any zip first
and `nsgo-update.yaml` last, over the one already there: the
manifest is what announces the version, so everything it names has to be in
place by then. Any static HTTPS server will do. Keep `nsgo-update.yaml` from
being cached for long, and older executables can be deleted once nobody is
downloading them.

The manifest is signed with a key kept out of the repository, at
`~/.config/vpn-gateway-release/update.key` unless `UPDATE_KEY` names another.
Back it up. An installed copy accepts nothing signed with any other key, so
losing it means handing the next version to everybody by hand, as is the case
for every Windows copy from before build 0104 and every macOS one from before
0108, which cannot update themselves.

A copy in a directory its user cannot write to, such as `Program Files`, is
not replaced; it opens the download instead. So does a macOS copy still running
from where it was downloaded: move it to Applications first. `make app` signs ad
hoc unless `SIGN_ID` names a certificate, and an ad hoc copy that came through a
browser has to be allowed once in System Settings.

## 6. Add a real VPN

Now that the path is proven, add the gateway.

### Where the password goes

Not in `config.yaml`. A tunnel names *where to find* its password, and the
server reads it at the moment it creates the container:

```yaml
password_env:  CORP_PASSWORD              # an environment variable
password_file: /etc/vpn-gateway/corp.pw   # a file whose contents are the password
password:      hunter2                    # plain text, for a throwaway test only
```

Set at most one of the three. Two is rejected when the configuration is
checked rather than one of them silently winning:

```
tunnels["corp"]: set at most one of password, password_env, password_file
```

**With systemd** the unit already reads an environment file:

```ini
EnvironmentFile=-/etc/vpn-gateway/credentials.env
```

so the whole job is writing that file and restarting the service:

```sh
sudo tee /etc/vpn-gateway/credentials.env >/dev/null <<'EOF'
CORP_PASSWORD='…'
SCHOOL_EC_PASSWORD='…'
EOF
sudo chmod 0600 /etc/vpn-gateway/credentials.env
sudo systemctl restart vpn-gateway-server
```

Quote the values. That file is read by systemd, not by a shell, so `NAME=a b`
is a perfectly good password with a space in it — but the same line breaks
when *you* source the file to check something by hand, and `#` starts a
comment. Single quotes are understood by both, which is what makes one file
serve both purposes. Beyond that: one `NAME=value` per line, no `export`, and
no `$OTHER` to interpolate.

A password cannot contain a newline in any of the three forms. The container's
environment is written as a file parsed line by line, so the server refuses
rather than truncating the password and failing the login for a reason nobody
could guess. `-check` does not catch this one — it looks at the value, not at
the file that will carry it — so it surfaces as `VG_PASSWORD must not contain
a newline` the first time the tunnel is dialled.

The environment is read once, when the process starts. A changed password
therefore needs `systemctl restart`, not just a save.

**Without systemd**, put the variables into whatever starts the server, the
same way — an `Environment=` line, a wrapper script, your container manager's
env-file. The server reads its own process environment and nothing else; a
variable exported in your login shell is not visible to a running service.

**Checking it by hand.** `-check` resolves every credential, so it reports a
missing variable here rather than as a failed login against a real account
later. But it reads the environment *it* was given, and `sudo` clears the one
you had, so source the file inside the elevated shell:

```sh
sudo sh -c '
  set -a
  . /etc/vpn-gateway/credentials.env
  set +a
  exec vpn-gateway-server -config /etc/vpn-gateway/config.yaml -check
'
```

`tunnel "corp": environment variable CORP_PASSWORD is not set` from *that*
command means the service will not find it either. The same message from a
bare `vpn-gateway-server -check` usually just means the file was not sourced.

**A file instead of a variable.** `password_file` holds the password as its
entire contents; a trailing newline is trimmed, so `printf 'secret\n' | sudo
tee …` is fine. Keep it under `/etc/vpn-gateway/` at mode 0600: the unit sets
`ProtectHome=true`, so a file under `/home` or `/root` is invisible to the
service even though your shell can read it.

**Where it ends up.** Whichever form you use, the password is written to
`{state_dir}/env/<tunnel>.env` at mode 0600 and handed to the container engine
as an env-file. It never appears on a command line, so it is not in `ps`
output and not in `docker inspect`.

### The tunnel itself

Add it:

```yaml
  # Sangfor EasyConnect or aTrust. Change provider to atrust for the other.
  - name: corp
    provider: easyconnect
    image: 192.168.2.32:5000/vpn-gateway/vg-sangfor:latest
    server: vpn.corp.example
    username: alice
    password_env: CORP_PASSWORD
    extra:
      # State the intranet ranges: the client turns these into routing rules
      # by itself.
      routes: "10.20.0.0/16,172.16.0.0/12"
      dns: "10.20.0.53"
      search_domains: "corp.example"
```

For Fortinet and the rest of the OpenConnect family, the client creates a tun
interface inside its container, so that container needs two extra things:

```yaml
  - name: corp-forti
    provider: fortinet        # or globalprotect, pulse, f5, juniper, …
    image: 192.168.2.32:5000/vpn-gateway/vg-openconnect:latest
    server: vpn.corp.example
    username: alice
    password_env: CORP_PASSWORD
    cap_add: [NET_ADMIN]
    devices: ["/dev/net/tun"]
    extra:
      routes: "10.30.0.0/16"
      dns: "10.30.0.53"
      authgroup: "corp"       # the realm, if the login form has one
```

H3C iNode runs H3C's own client, which comes from a base image,
`192.168.2.32:5000/vpn-gateway/vg-inode-base`, built by hand from your copy of the installer. Put
the tarball in `images/inode-base/` (git ignores it there) and publish the
base once, and again only when the client changes:

```
make push-inode-base
```

`192.168.2.32:5000/vpn-gateway/vg-inode` adds the agent on top, so it needs no installer and is
published with the rest by `make push`. The server pulls it like any other
image. The client is x86_64 only, and so are both images.

The client's window never runs: the agent saves the connection the way the
window would, with the password encrypted as it expects, and the client's
service dials it by itself. That rules out a gateway that asks for a captcha
or an SMS code — the question would go to a window that is not there.

```yaml
  - name: corp-inode
    provider: inode
    image: 192.168.2.32:5000/vpn-gateway/vg-inode:latest
    server: vpn.corp.example      # or vpn.corp.example:4433
    username: alice
    password_env: CORP_INODE_PASSWORD
    cap_add: [NET_ADMIN]
    devices: ["/dev/net/tun"]
    extra:
      routes: "10.40.0.0/16"
      dns: "10.40.0.53"
      # domain: "staff"           # when the login form offers several
```

For accessing the server's own local area network (LAN), local subnets, or VPC intranet without running a container:

```yaml
  - name: server-lan
    provider: direct
    extra:
      routes: "192.168.1.0/24,10.0.0.0/8"
      dns: "192.168.1.1"
      search_domains: "lan.example"
```

Tunnels do not dial by themselves (except `direct` host tunnels, which are
available immediately). Start this one on the admin page, or set
`autostart: true` on it. Either way it stops after `max_attempts` failures
rather than knocking at a gateway that is refusing it, because enough failed
authentications in a row is what locks a corporate account.

A tunnel that has been connected once keeps that decision across a server
restart, so an upgrade brings back what was running. For a gateway that asks
for an SMS code or a captcha that is the wrong thing to do -- the server would
dial and then park at `auth_required`, holding a question nobody was asked.
Set `manual: true` on those:

```yaml
  - name: yanfeng
    provider: anyconnect
    image: 192.168.2.32:5000/vpn-gateway/vg-openconnect:latest
    manual: true            # only ever dials when a person asks
```

A manual tunnel starts down after a restart and stands down again as soon as
it stops being up, keeping the reason on the tunnel so the interface can say
why. Start it on the admin page, with a phone in hand: the code is asked for
there. It cannot be combined with `autostart`; the server refuses a configuration that sets both.

A session that is still up is adopted rather than stopped, so upgrading the
server does not cost another code.

### Keeping a session that cost an SMS

Only one path back asks the gateway for nothing: openconnect still holds the
session cookie and reconnects with it. Everything else -- the agent redialling
after the client exits, the server recreating an unresponsive container -- is a
fresh authentication, and on this kind of gateway that means somebody's phone.

So the window that matters is how long the client keeps trying with the cookie
it has. It is five minutes by default, which is generous for a password and
short for an SMS:

```yaml
    extra:
      reconnect_timeout: "1800"   # keep reconnecting with the same session
                                  # for half an hour before giving up
```

What ends a session anyway, in the order it is worth knowing:

| | what happens | costs a code |
|---|---|---|
| link drops, back within the window | openconnect reconnects with its cookie | no |
| link drops, longer than the window | openconnect exits; a manual tunnel waits | only when you ask |
| gateway rejects the cookie, or the session expires | openconnect exits at once | only when you ask |
| agent stops answering for 15s | the container is recreated | yes |
| server restarts, session still up | the container is adopted | no |
| `stop_containers_on_exit: true` | every container is torn down | yes |

Leave `stop_containers_on_exit` off on a server carrying one of these.

The reconnect window is not a retry loop against a dead session. A gateway
that rejects the cookie or ends the session says so, and the client exits
rather than spending the window on an answer it has already had
(`Cookie was rejected by server; exiting.`). The window only covers a link
that went away.

What follows an exit is a fresh authentication, so on a manual tunnel nothing
follows it: the agent parks and waits to be told, the same as the server does.
Both halves matter -- the server decides whether the container runs, the agent
inside it decides whether to dial again -- and manual has to hold in both or
the container quietly logs in without anybody asking.

Then:

```sh
sudo sh -c '
  set -a
  . /etc/vpn-gateway/credentials.env
  set +a
  exec vpn-gateway-server -config /etc/vpn-gateway/config.yaml -check
'
sudo systemctl restart vpn-gateway-server
sudo vgctl -config /etc/vpn-gateway/config.yaml -host 127.0.0.1 verify
```

### A gateway that signs you in through Microsoft (or any other IdP)

Some AnyConnect gateways have no password at all any more: the tunnel group
authenticates with SAML, so signing in means a browser, a corporate account
and whatever second factor that account is set up with -- a text message, a
phone call, an authenticator app.

Nothing extra is configured for this. The provider asks the gateway how it
wants to be signed into, and takes the sign-on path when the gateway offers
one:

```yaml
  - name: corp-sso
    provider: anyconnect
    image: 192.168.2.32:5000/vpn-gateway/vg-openconnect:latest
    server: vpn.corp.example
    username: alice@corp.example   # only used to label the stored session
    manual: true
    cap_add: [NET_ADMIN]
    devices: ["/dev/net/tun"]
```

Start it on the admin page and sign in from the tunnel's card there, with the
bookmark described under the admin page above: the gateway finishes by leaving
a cookie on its own website, which the bookmark brings back, and the tunnel
connects.

The sign-on happens in the browser on **your** machine while the tunnel is
built from the **server**. That is normally fine -- the gateway ties the two
together by a handle of its own, not by address -- but a conditional-access
policy that compares them can refuse it, and there is nothing this side can do
about that.

**The session is kept.** What the sign-on produces is written to the tunnel's
own directory on the server, which is mounted into the container and outlives
it, so recreating the container -- pulling a new image, `-check` changing the
configuration, the agent being restarted -- costs nothing. Dialling again
reuses it silently and nobody is asked for anything:

```yaml
    extra:
      sso_hours: "24"       # how long since a stored sign-on last worked to keep trying it
      sso_timeout: "300"    # seconds to wait for somebody to finish signing in
      sso: "off"            # never offer single sign-on for this tunnel
```

`sso_hours` errs long on purpose. Trying a session the gateway has since
dropped costs one failed dial and recovers by itself -- the stored session is
thrown away and the next attempt asks for a fresh sign-on. Throwing away one
that would still have worked costs somebody another text message.

The hours count from when the session was last seen working, not from the
sign-on: a tunnel running on it marks it as good when it comes up, every hour
while it stays up, and when it goes down. And stopping such a tunnel does not
log the session off -- openconnect is stopped with `SIGHUP`, not `SIGTERM`,
because SIGTERM tells it to log off and would cancel the very cookie the next
container is meant to reuse.

One thing worth knowing even if you never configure it: every `anyconnect`
dial now tells the gateway it is Cisco's own client. That is not decoration.
An ASA answers the XML login with **404** to a caller it does not recognise,
and openconnect reads that 404 as "no XML login here" and quietly falls back
to the legacy HTML form -- which on a SAML gateway still renders, still takes
a password, and rejects every one of them. What that looks like from the
outside is a password prompt that repeats forever. `extra.useragent` and
`extra.version_string` override it if a gateway ever wants something else.

**If the gateway wants a one-time code in the password field** rather than
asking for it separately — a common Fortinet arrangement, where you normally
type your password with the six digits on the end — set both:

```yaml
    extra:
      totp_secret: "BASE32SEED"
      totp_append: "true"
```

**If the gateway asks for a code** as a separate prompt, the tunnel sits in
`auth_required` until an administrator answers it on the admin page.

Answering happens on the server and the session persists, so your phone will
never see the prompt.

Re-issue `client.json` after adding a tunnel — it carries one password per
tunnel, and a new tunnel means a new password.

## 7. Route something through it

In the client interface, or in `client.yaml`:

```yaml
rules:
  - domain_suffix: [corp.example]
    tunnel: corp
  - ip_cidr: [10.20.0.0/16]
    tunnel: corp
```

### Rule Priority and Management
- **Custom Rules**: Your own rules appear at the top of the list and take highest priority.
- **Auto Rules**: When `auto_routes` or `auto_domains` is enabled, routes and search domains reported by active tunnels are automatically listed at the bottom (lower priority). They are marked with an `[Auto]` badge and are read-only (cannot be edited or deleted).
- **Enabling & Disabling Rules**: Any rule — custom or auto-derived — can be toggled between Enabled and Disabled via the interface or by setting `disabled: true` in `client.yaml`. Disabled rules are skipped during routing.

### Two tunnels that lead to the same addresses

Two networks are free to use the same private range, and a client can send
`10.11.12.2` to one tunnel or the other, never both. Give one of them a second
name for its range on the server:

```yaml
  - name: corp-b
    # ...
    extra:
      map: "10.211.12.0/24=10.11.12.0/24"   # virtual=real; comma-separate several
```

Now `10.211.12.2` goes to `corp-b`, whose agent dials `10.11.12.2` inside it,
while `10.11.12.2` stays with the other tunnel. The routes `corp-b` announces
carry the virtual range in place of the real one (a wider route such as
`10.0.0.0/8` keeps everything except it), so automatic rules sort this out by
themselves.

- Both sides must be the same size; the host part is kept.
- Any protocol works, RDP and SSH included, but only by address: a name that
  resolves to `10.11.12.2`, or a page that links to it, still means the other
  tunnel.
- Container tunnels only. Trojan and direct tunnels have no agent to rewrite
  anything, and `-check` says so.

Check where something actually goes:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://intranet.corp.example/
```

## When something does not work

**A tunnel never leaves `connecting`.** Read the container's own output:

```sh
vgctl -config /etc/vpn-gateway/config.yaml tunnels     # find it
docker logs --tail 50 vpngw-corp
```

**A tunnel fails at once with `environment variable … is not set`.** The
server process does not have the variable, whatever your shell has. Check that
the name in `password_env` matches the one in
`/etc/vpn-gateway/credentials.env` exactly, and that the service was restarted
after the file was written — the environment is only read at startup.
`systemctl show -p Environment vpn-gateway-server` shows what it actually got.

**A tunnel is rejected with a password you are sure is right.** If it contains
a space, a `#`, or a quote, look at how it is written in
`credentials.env`. Wrap it in single quotes.

**A tunnel keeps reconnecting.** It should not: after `max_attempts` failures
it stops and waits, and wrong credentials stop it at once. If you are watching
it retry, that is the few attempts it is allowed. Reconnect it on the
admin page once whatever was wrong has been dealt with.

**A tunnel says stopped and will not come up on its own.** That is the
default. Start it on the admin page, or set `autostart: true`.

**An intranet name does not resolve, but its address works.** The tunnel
reported no resolver. Set `extra.dns` to the VPN's own DNS server.

**Nothing resolves at all, through any tunnel or direct.** The client's own
resolver is unreachable. Set `dns.default: local` and try again.

**Everything works locally but not from outside.** Port 443 is not reaching
the server, or the dynamic DNS name is stale. `vgctl … -host <public name>
verify` from another network tells you which.

**A Fortinet gateway refuses the certificate.** Its certificate is not
publicly trusted. openconnect prints the fingerprint to use; put it in
`extra.servercert`.

**A Fortinet gateway rejects the client.** Some check the user agent. Try
`extra.useragent`, and `extra.authgroup` if the login page has a realm
dropdown.

**One-time codes are always rejected.** Either the wrong shape is configured —
`totp_append` for a gateway that prompts separately, or the reverse — or the
server's clock has drifted. A code is only valid for the period around the
time it was computed for, so more than about fifteen seconds of drift breaks
every one of them.

## What this does not do yet

- The client needs elevation itself to create a TUN interface. The systemd
  unit grants only `CAP_NET_ADMIN`; on macOS it runs as root.
- The iNode image has been checked against a stand-in gateway, not a real
  one: it dials, fails and retries as it should, but a successful login, and
  what the gateway says when it turns one down, are still to be seen. Built
  from the 2022 Linux client (`iNodeClient_Linux_X64.tar.gz`); another
  version may name or place things differently.

## Connection-only subscriptions (Surge / Clash Verge)

The server can issue separate, per-user subscriptions without changing the
native client's username/password login. Configure the public endpoints:

```yaml
subscriptions:
  base_url: https://subscriptions.example.com:8443
  server_address: vpn.example.com:443
```

`base_url` is an HTTPS origin with no path, query, fragment or credentials.
`server_address` is the reachable Trojan host and port, including any NAT
mapping. The proxy still uses the SNI and certificate configured under
`trojan`. Omit both subscription settings to disable subscriptions, including
connections from previously downloaded profiles.

Keep `api_listen` on loopback. Put a reverse proxy with a publicly trusted
certificate in front of **only `/sub/`**. Its listening port must differ from
the Trojan listener. For example, an nginx virtual host on port 8443:

```nginx
server {
    listen 8443 ssl;
    server_name subscriptions.example.com;
    ssl_certificate /etc/letsencrypt/live/subscriptions.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/subscriptions.example.com/privkey.pem;

    location ^~ /sub/ {
        access_log off;
        error_log /dev/null crit;
        proxy_pass http://127.0.0.1:8642;
        proxy_hide_header Cache-Control;
        add_header Cache-Control "no-store" always;
    }
    location / { return 404; }
}
```

Obtain and renew the certificate using the existing certificate management
process. Do not log subscription URLs, cache responses at a CDN/proxy, or send
links to an external subscription converter. The URL is a bearer credential.
The API serves HTTP behind the trusted TLS terminator; it does not trust
`Host` or forwarded headers to construct public links.

Open the existing private admin page, then **用户 → 订阅**. Generate a link for
a named device, copy the Surge or Clash URL, and import it as a remote profile
in the third-party client. Links are shown only when created; list responses
never expose download tokens or proxy passwords. Expiry defaults to 90 days
and must be within one year. Reset revokes the old grant before issuing a
new 90-day grant; if issuance fails, generate a new one from the dialog.

The profiles contain the user's authorized, enabled tunnels and a manual
select group. Traffic follows the selected tunnel; there is no automatic
DIRECT fallback. With no authorized nodes the group rejects traffic. These
are basic connection profiles: they do not export corporate DNS settings or
the native client's routing rules. Users needing split routing or internal
DNS should configure those in the third-party client. UDP is usable only
where the selected underlying tunnel supports it.

Subscriptions cannot log in to the API, view challenges/logs, answer MFA,
or start, stop or reconnect tunnels. An administrator must first make the
tunnel ready through the existing tools. Downloading a profile or attempting
a proxy connection does not initiate a VPN login.

Each grant has independent download and proxy credentials. Download tokens
are stored only as SHA-256 hashes. Grants survive server restarts, including
credentials cached by clients. Revocation invalidates the link and cached
nodes and closes their active connections. Permission changes apply to each
new connection and close disallowed connections. Password changes and user
deletion invalidate all of that user's grants; recreating an account under
the same username does not inherit them. Expiration rejects new downloads
and connections immediately and closes existing streams within one second.
Revoking a subscription does not log the native client out.

The existing boundary is maintained: users are authorized per tunnel, while
users of the same tunnel share its underlying VPN session/network. A user
can share a subscription; device labels identify grants, not physical devices.
Self-signed Trojan certificates are pinned in both output formats. Neither
format disables certificate verification. The HTTPS download endpoint still
needs a certificate trusted by the third-party client's profile downloader.

The administrator-only endpoints are:

- `GET /api/v1/users/{username}/subscriptions`: list metadata.
- `POST /api/v1/users/{username}/subscriptions`: issue a grant; JSON accepts
  `label` and optional RFC3339 `expires_at`, returning metadata and `links`.
- `DELETE /api/v1/users/{username}/subscriptions/{id}`: revoke a grant.

`GET /sub/{token}/clash` and `GET /sub/{token}/surge` accept only the download
token in the URL, not login cookies or API tokens. Removing a grant is final;
to roll back the feature, remove the subscription configuration and restart.
The additive SQLite migration leaves the existing users and tunnels intact.
