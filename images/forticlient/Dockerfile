# Fortinet FortiClient managed by EMS, by running Fortinet's own Linux client
# inside the container.
#
# This is for a VPN that is not configured at all on the endpoint: FortiClient
# registers with EMS through an invitation code, someone signs in on the web
# page EMS sends them to, and EMS pushes the remote access VPN -- usually
# IPsec with SAML. Nothing reimplements EMS, and FortiClient's CLI refuses a
# SAML VPN login, so the full client runs with its window on a virtual screen
# that is reachable over VNC. A person does the sign-ins there; the agent
# watches the VPN's state and carries traffic once it is connected.
#
# A FortiGate SSL VPN with a password needs none of this: provider fortinet,
# image openconnect.
#
# The client is Fortinet's .deb, pinned by version and SHA-256. It is taken
# from images/forticlient/packages/ when it is there (make fetch-forticlient puts it
# there, once), and downloaded from Fortinet's repository otherwise. Either
# way it is fetched in a stage of its own, so changing anything else in the
# image never downloads it again, and it is mounted into the install rather
# than copied, so the 170MB package does not stay in a layer. A new client is
# a new FORTICLIENT_VERSION and FORTICLIENT_SHA256 (make fetch-forticlient
# prints the latest's). Fortinet's repository only keeps the latest build, so
# a local copy is also what keeps an older pin buildable.
#
# Build from the repository root (x86_64 only):
#   make fetch-forticlient     optional: keep the .deb locally
#   make image-forticlient
#   make push-forticlient
#
# The container needs NET_ADMIN and /dev/net/tun for the tunnel, and the
# default seccomp profile relaxed (security_opt: seccomp=unconfined), because
# FortiClient uses the kernel keyring.

ARG FORTICLIENT_SERIES=7.4
ARG FORTICLIENT_VERSION=7.4.9.1939
ARG FORTICLIENT_SHA256=d871eefd5d2d9de825559ec1762bee4a967e32fe39b8529b0897f1bb1cd7d7ea

FROM golang:1.26-alpine AS agent
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pkg ./pkg
COPY internal ./internal
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vg-agent ./cmd/vg-agent

# The package, on its own: this stage's cache depends only on the version, the
# checksum and what is in images/forticlient/packages/ (a README, and the .deb
# when it has been kept locally).
FROM alpine:3.22 AS forticlient-deb
ARG FORTICLIENT_SERIES
ARG FORTICLIENT_VERSION
ARG FORTICLIENT_SHA256
COPY images/forticlient/packages/ /in/
RUN set -e; \
    deb="forticlient_${FORTICLIENT_VERSION}_amd64.deb"; \
    mkdir /deb; \
    if [ -f "/in/$deb" ]; then \
      echo "using the local $deb"; mv "/in/$deb" /deb/forticlient.deb; \
    else \
      echo "downloading $deb from Fortinet"; \
      wget -q -O /deb/forticlient.deb \
        "https://repo.fortinet.com/repo/forticlient/${FORTICLIENT_SERIES}/ubuntu22/pool/non-free/f/forticlient/$deb"; \
    fi; \
    echo "${FORTICLIENT_SHA256}  /deb/forticlient.deb" | sha256sum -c -; \
    rm -rf /in

# Debian rather than the Ubuntu the package is built for: Ubuntu 22.04 only
# has Firefox as a snap, which cannot run in a container, and a browser is
# what EMS's sign-in opens. The package's dependencies are all in bookworm.
FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive

# Everything but FortiClient, in a layer that does not change with it:
#   xvfb, openbox, x11vnc   the screen, a window manager, and VNC to reach it
#   firefox-esr, xdg-utils  the browser EMS's sign-in opens
#   dbus-x11, gnome-keyring the session bus and the secret service the client
#                           saves credentials in
#   fonts-wqy-microhei      so a Chinese sign-in page is not boxes
#   libgbm1 ... libcups2    what the window (Electron) links but the package
#                           does not declare; without them it never appears
#   desktop-file-utils, acl, iptables, libnss3-tools, libudev1, libsecret-1-0,
#   libayatana-appindicator3-1, libxss1, libxtst6
#                           the rest of what the package depends on
#   tint2                   a taskbar: launchers, the open windows, and the
#                           tray fortitray's icon sits in
#   xterm                   a shell on the screen, from the desktop's menu
#   iproute2, procps, tini  the usual; tini because the daemons fork
#
# Mesa's drivers and the LLVM and Z3 they link (~150MB) go in the same layer,
# so the space is really saved. Xvfb depends on them, but nothing here draws
# in 3D: the screen runs without GLX, the window with --disable-gpu, and
# Firefox falls back to software rendering by itself.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      xvfb openbox x11vnc firefox-esr xdg-utils \
      dbus dbus-x11 gnome-keyring libsecret-1-0 \
      fonts-wqy-microhei iproute2 procps tini \
      libgbm1 libdrm2 libxkbcommon0 libasound2 libatspi2.0-0 libcups2 \
      libnss3 libxss1 libxtst6 xterm tint2 libnotify4 \
      desktop-file-utils acl iptables libnss3-tools libudev1 \
      libayatana-appindicator3-1 \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/lib/x86_64-linux-gnu/dri \
      /usr/lib/x86_64-linux-gnu/libLLVM* \
      /usr/lib/x86_64-linux-gnu/libgallium* \
      /usr/lib/x86_64-linux-gnu/libz3.so*

# FortiClient itself, from the stage above. The package is mounted, not
# copied, so it is not kept in a layer; its dependencies are already here, so
# this normally downloads nothing else. Then:
#   - the GUI's language packs but English and Simplified Chinese (~34MB);
#   - the window started without the sandbox and the GPU, as root needs;
#   - Fortitray's autostart entry removed: the start script runs fortitray
#     itself, since fortitraylauncher only finds sessions through logind;
#   - the list of what the package put in /opt/forticlient, which the start
#     script uses to tell FortiClient's state from its files.
RUN --mount=type=bind,from=forticlient-deb,source=/deb,target=/deb \
    apt-get update \
 && apt-get install -y --no-install-recommends /deb/forticlient.deb \
 && rm -rf /var/lib/apt/lists/* \
 && test -x /opt/forticlient/fctsched \
 && ln -sf /opt/forticlient/forticlient-cli /usr/bin/forticlient \
 && sed -i 's#^Exec=/opt/forticlient/gui/FortiClient#Exec=/opt/forticlient/gui/FortiClient --no-sandbox --disable-dev-shm-usage --disable-gpu#' \
      /usr/share/applications/forticlient*.desktop \
 && rm -f /etc/xdg/autostart/Fortitray.desktop \
 && mkdir -p /opt/vpn-gateway \
 && find /opt/forticlient -maxdepth 1 -type f > /opt/vpn-gateway/forticlient.files \
 && find /opt/forticlient/gui/locales -name '*.pak' ! -name en-US.pak ! -name zh-CN.pak -delete \
 && test -f /opt/forticlient/gui/locales/en-US.pak \
 && if ldd /opt/forticlient/gui/FortiClient /opt/forticlient/fctsched /opt/forticlient/iked \
          /opt/forticlient/forticlient-cli /opt/forticlient/fortitray \
          /usr/bin/Xvfb /usr/bin/x11vnc /usr/bin/tint2 | grep 'not found'; then \
      echo "a library FortiClient or the screen needs is missing" >&2; exit 1; fi
COPY images/forticlient/menu.xml /etc/xdg/openbox/menu.xml
COPY images/forticlient/tint2rc /etc/xdg/tint2/tint2rc

COPY --from=agent /out/vg-agent /usr/local/bin/vg-agent
COPY images/forticlient/start-forticlient.sh /opt/vpn-gateway/start-forticlient.sh
RUN chmod +x /opt/vpn-gateway/start-forticlient.sh

LABEL io.vpn-gateway.contract="1" \
      io.vpn-gateway.provider="forticlient" \
      io.vpn-gateway.capabilities="tcp,routes,dns,vnc"

EXPOSE 1080 1081 5901
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/vg-agent"]
