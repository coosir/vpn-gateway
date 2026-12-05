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
# The client comes from Fortinet's own package repository at build time, so
# no installer has to be supplied. FORTICLIENT_VERSION is pinned: the repository
# only carries the latest build, so a new one fails this build loudly rather
# than changing the client underneath a working tunnel.
#
# Build from the repository root (x86_64 only):
#   make image-forticlient
#   make push-forticlient
#
# The container needs NET_ADMIN and /dev/net/tun for the tunnel, and the
# default seccomp profile relaxed (security_opt: seccomp=unconfined), because
# FortiClient uses the kernel keyring.

ARG FORTICLIENT_SERIES=7.4
ARG FORTICLIENT_VERSION=7.4.9.1939

FROM golang:1.26-alpine AS agent
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pkg ./pkg
COPY internal ./internal
COPY cmd ./cmd
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/vg-agent ./cmd/vg-agent

# Debian rather than the Ubuntu the package is built for: Ubuntu 22.04 only
# has Firefox as a snap, which cannot run in a container, and a browser is
# what EMS's sign-in opens. The package's dependencies are all in bookworm.
FROM debian:bookworm-slim

ARG FORTICLIENT_SERIES
ARG FORTICLIENT_VERSION
ARG DEBIAN_FRONTEND=noninteractive

# The repository is added with its signing key, so the package is verified.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
 && curl -fsSL "https://repo.fortinet.com/repo/forticlient/${FORTICLIENT_SERIES}/ubuntu22/DEB-GPG-KEY" \
      | gpg --dearmor -o /usr/share/keyrings/repo.fortinet.com.gpg \
 && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/repo.fortinet.com.gpg] https://repo.fortinet.com/repo/forticlient/${FORTICLIENT_SERIES}/ubuntu22/ stable non-free" \
      > /etc/apt/sources.list.d/forticlient.list \
 && apt-get purge -y gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

# What runs besides FortiClient:
#   xvfb, openbox, x11vnc   the screen, a window manager, and VNC to reach it
#   firefox-esr, xdg-utils  the browser EMS's sign-in opens
#   dbus-x11, gnome-keyring the session bus and the secret service the client
#                           saves credentials in
#   fonts-wqy-microhei      so a Chinese sign-in page is not boxes
#   libgbm1 ... libcups2    what the window (Electron) links but the package
#                           does not declare; without them it never appears
#   xterm                   a shell on the screen, from the desktop's menu
#   iproute2, procps, tini  the usual; tini because the daemons fork
#
# Then, in the same layer so the space is really saved:
#   - the GUI's language packs but English and Simplified Chinese (~34MB);
#   - Mesa's drivers and the LLVM and Z3 they link (~150MB). Xvfb depends on
#     them, but nothing here draws in 3D: the screen runs without GLX, the
#     window with --disable-gpu, and Firefox falls back to software rendering
#     by itself.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      "forticlient=${FORTICLIENT_VERSION}" \
      xvfb openbox x11vnc firefox-esr xdg-utils \
      dbus dbus-x11 gnome-keyring libsecret-1-0 \
      fonts-wqy-microhei iproute2 procps tini \
      libgbm1 libdrm2 libxkbcommon0 libasound2 libatspi2.0-0 libcups2 \
      libnss3 libxss1 libxtst6 xterm \
 && rm -rf /var/lib/apt/lists/* \
 && test -x /opt/forticlient/fctsched \
 && ln -sf /opt/forticlient/forticlient-cli /usr/bin/forticlient \
 && sed -i 's#^Exec=/opt/forticlient/gui/FortiClient#Exec=/opt/forticlient/gui/FortiClient --no-sandbox --disable-dev-shm-usage --disable-gpu#' \
      /usr/share/applications/forticlient*.desktop \
 && rm -f /etc/xdg/autostart/Fortitray.desktop \
 && mkdir -p /opt/vpn-gateway \
 && find /opt/forticlient -maxdepth 1 -type f > /opt/vpn-gateway/forticlient.files \
 && find /opt/forticlient/gui/locales -name '*.pak' ! -name en-US.pak ! -name zh-CN.pak -delete \
 && rm -rf /usr/lib/x86_64-linux-gnu/dri \
      /usr/lib/x86_64-linux-gnu/libLLVM* \
      /usr/lib/x86_64-linux-gnu/libgallium* \
      /usr/lib/x86_64-linux-gnu/libz3.so* \
 && test -f /opt/forticlient/gui/locales/en-US.pak \
 && if ldd /opt/forticlient/gui/FortiClient /opt/forticlient/fctsched /opt/forticlient/iked \
          /opt/forticlient/forticlient-cli /usr/bin/Xvfb /usr/bin/x11vnc | grep 'not found'; then \
      echo "a library FortiClient or the screen needs is missing" >&2; exit 1; fi
COPY images/forticlient/menu.xml /etc/xdg/openbox/menu.xml

COPY --from=agent /out/vg-agent /usr/local/bin/vg-agent
COPY images/forticlient/start-forticlient.sh /opt/vpn-gateway/start-forticlient.sh
RUN chmod +x /opt/vpn-gateway/start-forticlient.sh

LABEL io.vpn-gateway.contract="1" \
      io.vpn-gateway.provider="forticlient" \
      io.vpn-gateway.capabilities="tcp,routes,dns,vnc"

EXPOSE 1080 1081 5901
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/vg-agent"]
