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
# The image stands on vg-forticlient-base (images/forticlient-base): Debian,
# the desktop, the browser and every library the client needs, built and
# pushed once by hand. This build only adds FortiClient, the desktop's
# settings and the agent, and downloads nothing from Debian.
#
# Build from the repository root (x86_64 only):
#   make push-forticlient-base once, and when the base changes
#   make fetch-forticlient     optional: keep the .deb locally
#   make image-forticlient
#   make push-forticlient
#
# The container needs NET_ADMIN and /dev/net/tun for the tunnel; SYS_ADMIN and
# AppArmor's default profile off (apparmor=unconfined), because the VPN
# bind-mounts its own /etc/hosts; and the default seccomp profile relaxed
# (seccomp=unconfined), because FortiClient uses the kernel keyring. The
# server's kernel needs IPsec's XFRM interfaces (module xfrm_interface).

# The base: Debian with the desktop, the browser and FortiClient's libraries
# (images/forticlient-base).
ARG BASE=192.168.2.32:5000/vpn-gateway/vg-forticlient-base:latest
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

# Everything but FortiClient and the agent -- the desktop, the browser and the
# libraries -- is in the base, built and pushed by hand (make
# push-forticlient-base), so this build installs nothing from Debian.
FROM ${BASE}

# FortiClient itself, from the stage above. The package is mounted, not
# copied, so it is not kept in a layer, and installed with dpkg: the base has
# its dependencies, so there is nothing to download. A client that needs one
# the base lacks fails here, and the package goes into the base. Then:
#   - the GUI's language packs but English and Simplified Chinese (~34MB);
#   - the window started without the sandbox and the GPU, as root needs;
#   - Fortitray's autostart entry removed: the start script runs fortitray
#     itself, since fortitraylauncher only finds sessions through logind;
#   - the list of what the package put in /opt/forticlient, which the start
#     script uses to tell FortiClient's state from its files.
RUN --mount=type=bind,from=forticlient-deb,source=/deb,target=/deb \
    { dpkg -i /deb/forticlient.deb \
      || { echo "FortiClient needs a package the base does not have (see above): add it to images/forticlient-base/Dockerfile and make push-forticlient-base" >&2; exit 1; }; } \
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
          /opt/forticlient/forticlient-cli /opt/forticlient/fortitray | grep 'not found'; then \
      echo "a library FortiClient needs is missing: add its package to images/forticlient-base/Dockerfile" >&2; exit 1; fi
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
