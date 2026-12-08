#!/bin/bash
# Run Fortinet's own FortiClient for the agent, on a desktop reachable over
# VNC, and report the VPN's state on standard output.
#
# FortiClient is managed here, not configured: the endpoint registers with
# EMS (an invitation code or the EMS address), someone signs in on the web
# page EMS sends them to, and EMS pushes the remote access VPN -- an IPsec
# tunnel with SAML, typically. The CLI refuses a SAML VPN login outright
# ("SAML authorization is not currently supported on CLI"), and EMS's own
# sign-in ends in a fabricagent:// link only the window can take. So the
# window runs, on a virtual screen, and a person finishes those steps there
# the way they would on a laptop. This script only watches `forticlient vpn
# status`; when FortiClient does not connect the VPN by itself -- after a
# restart, or after the FortiGate ends the session -- the agent presses
# Connect through FortiClient's own loopback service, and the browser goes
# through the SAML sign-in on the session it still holds.
#
# What it prints for the agent, one line each, besides FortiClient's VPN logs:
#
#   vg-forticlient: session bus <address> the desktop session's D-Bus, which a
#                                         connect request has to name
#   vg-forticlient: desktop ready         the screen is up and can be shown
#   vg-forticlient: vpn connected <name>  the tunnel is carrying traffic
#   vg-forticlient: vpn disconnected      it is not, or no longer
#
# Everything FortiClient keeps -- the EMS registration and the profiles it
# pushed, the browser's sign-in cookies, the keyring -- lives under
# /data/forticlient, which the server keeps per tunnel, so the invitation and
# the EMS sign-in happen once rather than on every start.
#
# Environment, from the agent:
#   VG_FCT_REGISTER  EMS address or invitation code to register with, if any
#   VG_FCT_EMS_PORT  EMS port, when registering by address (default 8013)
#   VG_FCT_VPN       the VPN to report on; empty means whichever is connected
#   VG_VNC_PORT      where the screen is served (default 5901)
set -u

FCT=/opt/forticlient
STATE=/data/forticlient
FILES=/opt/vpn-gateway/forticlient.files
VNC_PORT="${VG_VNC_PORT:-5901}"
POLL=5

say() { echo "vg-forticlient: $*"; }

if [ ! -x "$FCT/fctsched" ]; then
	echo "FortiClient is not installed in this image" >&2
	exit 1
fi

# --- state that has to outlive the container -------------------------------

mkdir -p "$STATE/var-lib" "$STATE/etc" "$STATE/opt" "$STATE/home"

# A directory FortiClient writes to is swapped for a link into /data. The
# first time, it starts from what the package installed.
persist() {
	local dir="$1" keep="$2"
	if [ -L "$dir" ]; then
		return
	fi
	if [ -z "$(ls -A "$keep" 2>/dev/null)" ] && [ -d "$dir" ]; then
		cp -a "$dir/." "$keep/"
	fi
	rm -rf "$dir"
	ln -s "$keep" "$dir"
}
persist /var/lib/forticlient "$STATE/var-lib"
persist /etc/forticlient "$STATE/etc"
chmod 600 "$STATE/var-lib/config.db" 2>/dev/null

# A few markers of the registration (.fct_ec_registered among them) are
# written into the install directory itself, which is far too large to keep.
# Anything at its top level that the package did not install is state: it is
# put back on start and copied out while running.
cp -a "$STATE/opt/." "$FCT/" 2>/dev/null
save_opt() {
	find "$FCT" -maxdepth 1 -type f | grep -vxF -f "$FILES" | while read -r f; do
		cp -a "$f" "$STATE/opt/" 2>/dev/null
	done
}

# EMS knows an endpoint partly by its machine id. A new one on every container
# would look like a new device each time.
if [ ! -s "$STATE/machine-id" ]; then
	dbus-uuidgen > "$STATE/machine-id"
fi
cp "$STATE/machine-id" /etc/machine-id
mkdir -p /var/lib/dbus
cp "$STATE/machine-id" /var/lib/dbus/machine-id

# The browser profile, with the identity provider's cookies, and the keyring.
export HOME="$STATE/home"
mkdir -p "$HOME/.config"
cat > "$HOME/.config/mimeapps.list" <<'EOF'
[Default Applications]
x-scheme-handler/fabricagent=forticlient-register.desktop
x-scheme-handler/http=firefox-esr.desktop
x-scheme-handler/https=firefox-esr.desktop
text/html=firefox-esr.desktop
EOF
export BROWSER=firefox-esr

# --- what is left of a previous run -----------------------------------------

pkill -9 -f "$FCT/" 2>/dev/null
pkill -9 -x Xvfb 2>/dev/null
pkill -9 -x x11vnc 2>/dev/null
pkill -9 -x openbox 2>/dev/null
pkill -9 -x tint2 2>/dev/null
pkill -9 -f firefox-esr 2>/dev/null
pkill -9 -x dbus-daemon 2>/dev/null
pkill -x tail 2>/dev/null
rm -f /tmp/.X1-lock /tmp/.X11-unix/X1 /run/dbus/pid
rm -rf /tmp/.forticlient /var/run/forticlient /run/user/0/forticlient

# --- the desktop --------------------------------------------------------------

# The scheduler asks for the system bus, the window and the keyring for a
# session bus.
mkdir -p /run/dbus
dbus-daemon --system --fork || { echo "the system bus did not start" >&2; exit 1; }

export DISPLAY=:1
# What a desktop login would set, and what fortitray and iked look for: the
# session's type and its runtime directory (iked reads the latter from
# fortitray's environment to find the session).
export XDG_SESSION_TYPE=x11 GDK_BACKEND=x11 XDG_CURRENT_DESKTOP=openbox
export XDG_RUNTIME_DIR=/run/user/0
# fortitray keeps its one-instance lock in $XDG_RUNTIME_DIR/forticlient,
# which fortitraylauncher makes on a laptop. Without it fortitray only says
# "Failed to create instance lock file [2]" and exits, again and again.
mkdir -p "$XDG_RUNTIME_DIR/forticlient" && chmod 700 "$XDG_RUNTIME_DIR" "$XDG_RUNTIME_DIR/forticlient"
# Without GLX: the image carries no Mesa drivers to back it.
Xvfb :1 -screen 0 1366x850x24 -nolisten tcp -extension GLX 2>&1 | sed -u 's/^/xvfb: /' &
for _ in $(seq 1 50); do
	[ -e /tmp/.X11-unix/X1 ] && break
	sleep 0.2
done
if [ ! -e /tmp/.X11-unix/X1 ]; then
	echo "the virtual screen did not start" >&2
	exit 1
fi

eval "$(dbus-launch --sh-syntax)"
export DBUS_SESSION_BUS_ADDRESS
say "session bus $DBUS_SESSION_BUS_ADDRESS"
# The CLI and the window keep saved credentials in the secret service, and
# fail without one. Nobody is there to type a keyring password, so it has a
# fixed one: the keyring only ever holds what this container saved.
echo -n vpn-gateway | gnome-keyring-daemon --replace --unlock --components=secrets >/dev/null 2>&1

openbox 2>&1 | sed -u 's/^/openbox: /' &
# A taskbar, with the tray fortitray's icon goes in.
tint2 >/dev/null 2>&1 &
# No password: the server publishes this port on its own loopback only.
x11vnc -display :1 -rfbport "$VNC_PORT" -forever -shared -nopw -quiet \
	-noxdamage >/dev/null 2>&1 &

# --- what the VPN will need from the container -------------------------------

# The IPsec VPN carries traffic through an XFRM interface, bind-mounts its own
# /etc/hosts and rewrites /etc/resolv.conf; when any of them fails it drops
# the tunnel with only "failed to configure routes and DNS". Say which one
# would, now, in words that point at the fix.
dev=$(ip -o route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
if ! err=$(ip link add vgxfrmprobe type xfrm dev "${dev:-eth0}" if_id 0x7fff 2>&1); then
	echo "warning: cannot create an XFRM interface ($err): the IPsec VPN will not connect;" \
		"on the server run: modprobe xfrm_interface (and add it to /etc/modules-load.d/)" >&2
else
	ip link del vgxfrmprobe 2>/dev/null
fi
# A full-tunnel VPN adds its default route with metric 0, as on a laptop,
# where the network's own default route has a metric of 100 or more. The
# container's has metric 0, so FortiClient's is refused ("File exists"), and
# FortiClient drops the tunnel. The container's moves aside to metric 100: it
# still carries everything until the VPN is up, and FortiClient adds its own
# host route to the FortiGate before taking over the default.
def=$(ip -4 route show default 2>/dev/null | grep -v ' metric ' | head -1)
if [ -n "$def" ]; then
	# shellcheck disable=SC2086 # the route's words are ip's arguments
	if ip route add $def metric 100 2>/dev/null; then
		ip route del $def metric 0 2>/dev/null || ip route del $def
	fi
fi
probe=$(mktemp)
if ! err=$(mount --bind "$probe" /etc/hosts 2>&1); then
	echo "warning: cannot bind-mount over /etc/hosts ($err): the IPsec VPN will not connect;" \
		"give the tunnel cap_add SYS_ADMIN and security_opt apparmor=unconfined" >&2
else
	umount /etc/hosts 2>/dev/null
fi
rm -f "$probe"
if ! touch /etc/resolv.conf 2>/dev/null; then
	echo "warning: /etc/resolv.conf cannot be written: the IPsec VPN's DNS will fail" >&2
fi

# --- FortiClient ----------------------------------------------------------------

# fctsched is what systemd would run; it starts the other daemons (iked, the
# VPN service, confighandler) itself.
mkdir -p /var/log/forticlient
"$FCT/fctsched" </dev/null >/dev/null 2>&1 &
sched=$!

# The CLI talks to the daemons, so it has to wait for them.
for _ in $(seq 1 60); do
	forticlient vpn status >/dev/null 2>&1 && break
	sleep 1
done

# Registration is done once per target. A registration already made in the
# window, or kept from an earlier container, is left alone.
if [ -n "${VG_FCT_REGISTER:-}" ] && [ "$(cat "$STATE/registered-to" 2>/dev/null)" != "$VG_FCT_REGISTER" ]; then
	args=(epctrl register "$VG_FCT_REGISTER")
	if [ -n "${VG_FCT_EMS_PORT:-}" ]; then
		args+=(-p "$VG_FCT_EMS_PORT")
	fi
	echo "registering with EMS"
	# An EMS that wants a sign-in prints its address here; the window,
	# which is already on screen, asks for it as well.
	if forticlient "${args[@]}" </dev/null 2>&1; then
		echo "$VG_FCT_REGISTER" > "$STATE/registered-to"
	fi
	save_opt
fi

# fortitray is FortiClient's agent in the desktop session. On a laptop
# fortitraylauncher starts it for each logind session, which a container does
# not have, so it is started here. It is more than an icon: the VPN's SAML
# sign-in is handed to the session through it (FCT_VPN_SAML_RESPONSE), and
# iked finds the session -- its bus, its runtime directory -- by finding
# fortitray. Without it, connecting a SAML VPN waits forever for a browser
# that never opens. It needs the daemons up, so it is retried until they are.
(
	while kill -0 "$sched" 2>/dev/null; do
		"$FCT/fortitray" </dev/null 2>&1 | grep --line-buffered -v -e '^$' | sed -u 's/^/fortitray: /'
		sleep 5
	done
) &
tray=$!

# The window, as long as the container lives: closing it on the screen must
# not leave nothing to sign in with. As root, Chromium needs --no-sandbox.
# What it says goes to the agent's log: a window that never appears leaves
# nothing else to go on. The desktop's right-click menu opens it, Firefox or a
# terminal again by hand.
(
	while kill -0 "$sched" 2>/dev/null; do
		echo "starting the FortiClient window"
		"$FCT/gui/FortiClient" --no-sandbox --disable-dev-shm-usage --disable-gpu </dev/null 2>&1 |
			grep --line-buffered -v -e '^$' | sed -u 's/^/forticlient-gui: /'
		echo "the FortiClient window exited"
		sleep 5
	done
) &
gui=$!

# FortiClient's own account of the tunnels, for whoever reads the agent's log.
tail -q -n 0 -F /var/log/forticlient/ipsecvpn.log /var/log/forticlient/sslvpn.log 2>/dev/null &
tailer=$!

say "desktop ready"

stop() {
	forticlient vpn disconnect >/dev/null 2>&1
	save_opt
	kill "$gui" "$tray" "$tailer" 2>/dev/null
	pkill -f "$FCT/gui/FortiClient" 2>/dev/null
	pkill -x fortitray 2>/dev/null
	kill "$sched" 2>/dev/null
	exit 0
}
trap stop TERM INT

# --- the VPN's state --------------------------------------------------------------

# `forticlient vpn status` prints, among other things, "VPN name: <name>" and
# "Status: Connected" or "Status: Disconnected".
state=
tick=0
while kill -0 "$sched" 2>/dev/null; do
	out=$(forticlient vpn status 2>/dev/null </dev/null)
	name=$(printf '%s\n' "$out" | sed -n 's/^[[:space:]]*VPN name:[[:space:]]*//Ip' | head -1)
	now=disconnected
	if printf '%s\n' "$out" | grep -qiE '^[[:space:]]*status:[[:space:]]*connected[[:space:]]*$'; then
		if [ -z "${VG_FCT_VPN:-}" ] || [ "$name" = "$VG_FCT_VPN" ]; then
			now="connected $name"
		fi
	elif ip -o link show up 2>/dev/null | grep -q ': fctipsec'; then
		# An IPsec VPN the CLI does not report as connected (an EMS-pushed
		# SAML one, for one) still shows by its interface: FortiClient adds
		# fctipsec<id> as it brings the tunnel up, and
		# removes it when the tunnel goes. Only one IPsec VPN is up at a time.
		now="connected ${name:-${VG_FCT_VPN:-}}"
		now=${now% }
	fi
	if [ "$now" != "$state" ]; then
		say "vpn $now"
		state=$now
	fi
	tick=$((tick + 1))
	if [ $((tick % 6)) -eq 0 ]; then
		save_opt
	fi
	# Short, because a trap waits for the sleep in front of it.
	for _ in $(seq 1 "$POLL"); do sleep 1; done
done

echo "FortiClient's scheduler exited" >&2
save_opt
exit 1
