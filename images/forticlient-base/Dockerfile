# The base of the FortiClient image: Debian and everything FortiClient, its
# window and the desktop around it need -- but not FortiClient itself, and no
# agent. It is the slow part of the build (a desktop, a browser, a few
# hundred MB of packages), and it changes rarely, so it is built and pushed
# by hand, once, and vg-forticlient is built on it:
#
#   make push-forticlient-base
#
# Nothing of Fortinet's is in it. A new FortiClient, a new agent or a change
# to the desktop's settings only rebuilds vg-forticlient, which installs the
# client from its .deb without downloading anything. When a new FortiClient
# needs a library this does not have, that build says so, and this one gets
# the package added. x86_64 only, as the client is.
#
# Debian rather than the Ubuntu the client is built for: Ubuntu 22.04 only
# has Firefox as a snap, which cannot run in a container, and a browser is
# what EMS's sign-in opens. The client's dependencies are all in bookworm.
FROM debian:bookworm-slim

ARG DEBIAN_FRONTEND=noninteractive

#   xvfb, openbox, x11vnc   the screen, a window manager, and VNC to reach it
#   tint2                   a taskbar: launchers, the open windows, and the
#                           tray fortitray's icon sits in
#   xterm                   a shell on the screen, from the desktop's menu
#   firefox-esr, xdg-utils  the browser EMS's sign-in opens
#   dbus-x11, gnome-keyring the session bus and the secret service the client
#                           saves credentials in
#   fonts-wqy-microhei      so a Chinese sign-in page is not boxes
#   libgbm1 ... libcups2    what the window (Electron) links but the client's
#                           package does not declare; without them it never
#                           appears
#   desktop-file-utils, acl, iptables, libnss3-tools, libudev1, libsecret-1-0,
#   libayatana-appindicator3-1, libxss1, libxtst6, libnotify4
#                           the rest of what the client's package depends on
#   iproute2, procps, tini  the usual; tini because the daemons fork
#
# Mesa's drivers and the LLVM and Z3 they link (~150MB) go in the same layer,
# so the space is really saved. Xvfb depends on them, but nothing here draws
# in 3D: the screen runs without GLX, the window with --disable-gpu, and
# Firefox falls back to software rendering by itself.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      xvfb openbox x11vnc tint2 xterm firefox-esr xdg-utils \
      dbus dbus-x11 gnome-keyring libsecret-1-0 \
      fonts-wqy-microhei iproute2 procps tini \
      libgbm1 libdrm2 libxkbcommon0 libasound2 libatspi2.0-0 libcups2 \
      libnss3 libxss1 libxtst6 libnotify4 \
      desktop-file-utils acl iptables libnss3-tools libudev1 \
      libayatana-appindicator3-1 \
 && rm -rf /var/lib/apt/lists/* \
 && rm -rf /usr/lib/x86_64-linux-gnu/dri \
      /usr/lib/x86_64-linux-gnu/libLLVM* \
      /usr/lib/x86_64-linux-gnu/libgallium* \
      /usr/lib/x86_64-linux-gnu/libz3.so* \
 && if ldd /usr/bin/Xvfb /usr/bin/x11vnc /usr/bin/tint2 | grep 'not found'; then \
      echo "a library the screen needs is missing" >&2; exit 1; fi

LABEL io.vpn-gateway.base="forticlient"
