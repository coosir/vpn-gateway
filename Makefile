GO      ?= go
BIN     := bin
LDFLAGS := -s -w

# Cross-compilation target for `make dist`. A NAS is usually linux/amd64;
# set GOARCH=arm64 for an ARM one.
DIST_OS   ?= linux
DIST_ARCH ?= amd64
DIST      := dist/$(DIST_OS)-$(DIST_ARCH)

.PHONY: all build test vet check check-desktop clean dist windows release desktop app images push builder image-inode push-inode image-inode-base push-inode-base mirror-inode-base image-forticlient push-forticlient fetch-forticlient image-forticlient-base push-forticlient-base

all: build

build:
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN)/vpn-gateway-server ./cmd/vpn-gateway-server
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN)/vg-agent ./cmd/vg-agent
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN)/vgctl ./cmd/vgctl
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN)/vpn-gateway ./cmd/vpn-gateway

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

check: build vet test

# The desktop shell is excluded from the default build, so check it too where
# its libraries are present.
check-desktop:
	$(DESKTOP_ENV) $(GO) vet -tags "desktop $(NSGO_TRIM)" ./cmd/vpn-gateway-desktop
	$(DESKTOP_ENV) $(GO) test -tags "desktop $(NSGO_TRIM)" ./cmd/vpn-gateway-desktop

# --- binaries -------------------------------------------------------------

# Cross-compilation target for `make dist`. A NAS is usually linux/amd64;
# set DIST_ARCH=arm64 for an ARM one.
DIST_OS   ?= linux
DIST_ARCH ?= amd64
DIST      := dist/$(DIST_OS)-$(DIST_ARCH)

# The server's binaries, built for whatever the server runs. Pure Go, so they
# cross-compile from anywhere; the images are published separately and the
# server needs nothing else.
dist:
	@mkdir -p $(DIST)
	GOOS=$(DIST_OS) GOARCH=$(DIST_ARCH) CGO_ENABLED=0 \
		$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/vpn-gateway-server ./cmd/vpn-gateway-server
	GOOS=$(DIST_OS) GOARCH=$(DIST_ARCH) CGO_ENABLED=0 \
		$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/vgctl ./cmd/vgctl
	GOOS=$(DIST_OS) GOARCH=$(DIST_ARCH) CGO_ENABLED=0 \
		$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST)/vpn-gateway ./cmd/vpn-gateway
	@echo "built for $(DIST_OS)/$(DIST_ARCH) in $(DIST)"

# The minimum macOS the desktop shell is built for. 12.0 because sing-box's TLS
# verification calls SecTrustCopyCertificateChain, which macOS 11 does not
# have.
MACOS_MIN ?= 12.0
DESKTOP_ENV := MACOSX_DEPLOYMENT_TARGET=$(MACOS_MIN) \
	CGO_CFLAGS=-mmacosx-version-min=$(MACOS_MIN) \
	CGO_LDFLAGS=-mmacosx-version-min=$(MACOS_MIN)

# The desktop shell is drawn with nsgo, which `nsgo build` would normally
# give its identity from an nsgo.yaml. The ordinary go build used here passes
# the same thing to the linker instead. The ID is what one-instance-per-user
# is keyed on, so it does not change between versions; release marks this as
# a shipped build rather than a development one.
NSGO        := github.com/nsgo-dev/nsgo/core
NSGO_FLAGS  := -X $(NSGO).appID=org.vpn-gateway.desktop -X $(NSGO).appName=vpn-gateway \
	-X $(NSGO).appVersion=$(shell sed -n 's/^[[:space:]]*Version = "\(.*\)"/\1/p' internal/version/version.go) \
	-X $(NSGO).appBuild=$(shell sed -n 's/^[[:space:]]*Build = "\(.*\)"/\1/p' internal/version/version.go) \
	-X $(NSGO).appRelease=1

# The parts of nsgo the window does not use, left out of it. `nsgo build` adds
# these after looking for uses of each in the app; the ordinary go build has to
# be told. Using one of them -- a shader, a Tailwind class, a web view --
# means taking its tag out here first. The tests are run with them too.
NSGO_TRIM := nsgo_noselectionformat nsgo_notailwind nsgo_nocustomcursor \
	nsgo_noshader nsgo_noscancode nsgo_noauthsession nsgo_nospeak nsgo_nowebview

# The tray and window. nsgo draws natively and loads the platform's libraries
# at run time (AppKit on macOS, GTK 4 on Linux), so nothing has to be
# installed to build it, and GOOS=windows works from anywhere. It is behind a
# build tag so a headless server still builds everything else.
desktop:
	$(DESKTOP_ENV) $(GO) build -tags "desktop nsgo_release $(NSGO_TRIM)" -trimpath -ldflags="$(LDFLAGS) $(NSGO_FLAGS)" \
		-o $(BIN)/vpn-gateway-desktop ./cmd/vpn-gateway-desktop

# A macOS application bundle, so the shell can be launched from Finder and
# added to Login Items. Everything in it is generated, including the icon:
# there is no image checked in, only the code that draws one.
#
# The command line client goes in beside the shell. It is what the background
# service runs, and the application installs that service itself: a bundle that
# could not do so without something else already on the machine would be one
# where TUN mode depends on having built this repository.
#
# It is a host artifact, so it does not live under the cross-compilation
# directory.
#
# An installed copy updates itself only to a bundle that names a newer build
# and whose signature verifies, so the plist is given this one's and the bundle
# is signed. SIGN_ID is the certificate, "-" for none (ad hoc). The zip is what
# `make release` publishes.
SIGN_ID ?= -
MAC_ARCH = $(if $(filter arm64,$(shell $(GO) env GOARCH)),arm64,x64)
MAC_ZIP  = $(RELEASE_DIR)/vpn-gateway-$(VERSION)-$(BUILD)-macos-$(1).zip
APPDIR := dist/$(shell $(GO) env GOOS)-$(shell $(GO) env GOARCH)
APP    := $(APPDIR)/vpn-gateway.app

app: desktop
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BIN)/vpn-gateway ./cmd/vpn-gateway
	@rm -rf "$(APP)" "$(APPDIR)/icon.iconset"
	@mkdir -p "$(APP)/Contents/MacOS" "$(APP)/Contents/Resources"
	@test -n "$(BUILD)" || { echo "no build number in internal/version/version.go" >&2; exit 1; }
	sed -e 's/@VERSION@/$(VERSION:v%=%)/' -e 's/@BUILD@/$(BUILD)/' packaging/macos/Info.plist > "$(APP)/Contents/Info.plist"
	cp $(BIN)/vpn-gateway-desktop "$(APP)/Contents/MacOS/vpn-gateway-desktop"
	cp $(BIN)/vpn-gateway "$(APP)/Contents/MacOS/vpn-gateway"
	$(BIN)/vpn-gateway-desktop -write-iconset "$(APPDIR)/icon.iconset"
	iconutil -c icns "$(APPDIR)/icon.iconset" -o "$(APP)/Contents/Resources/icon.icns"
	@rm -rf "$(APPDIR)/icon.iconset"
	xattr -cr "$(APP)"
	codesign --force --sign "$(SIGN_ID)" "$(APP)/Contents/MacOS/vpn-gateway"
	codesign --force --sign "$(SIGN_ID)" "$(APP)"
	codesign --verify --deep --strict "$(APP)"
	@mkdir -p $(RELEASE_DIR)
	ditto -c -k --norsrc --keepParent "$(APP)" $(call MAC_ZIP,$(MAC_ARCH))
	@echo "built $(APP) and $(call MAC_ZIP,$(MAC_ARCH))"

# Build the Windows application and the client it installs as its service.
#
# What ships is one file. The service must not be the application -- it runs as
# SYSTEM, and a window is not something a service manager should be starting --
# so the client executable is built first and carried inside the application,
# compressed, to be written out when the service is installed. That is what the
# packed tag switches on; without it the application looks for the client
# beside itself instead, which is what a build tree and the macOS bundle have.
PACKED := internal/clientbin/client.bin

# with_gvisor builds in the gvisor TUN stack, which is the Windows default:
# the system stack hands traffic to Windows' own TCP/IP, where other programs
# that hook it (game accelerators, other VPNs) got in the way.
windows:
	@mkdir -p dist/windows-amd64
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
		$(GO) build -tags with_gvisor -trimpath -ldflags="$(LDFLAGS)" \
		-o dist/windows-amd64/vpn-gateway.exe ./cmd/vpn-gateway
	@set -e; \
	trap 'rm -f $(PACKED)' EXIT; \
	gzip -9 -c dist/windows-amd64/vpn-gateway.exe > $(PACKED); \
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
		$(GO) build -tags "desktop packed with_gvisor nsgo_release $(NSGO_TRIM)" -trimpath -ldflags="$(LDFLAGS) $(NSGO_FLAGS) -H=windowsgui" \
		-o dist/windows-amd64/vpn-gateway-desktop.exe ./cmd/vpn-gateway-desktop
	@echo "built dist/windows-amd64/vpn-gateway-desktop.exe (carries vpn-gateway.exe) and vpn-gateway.exe"

# What the application updates itself from: `make release` builds Windows and
# leaves the two files to put at UPDATE_URL in a directory of the build's own,
# dist/release/<build>/. The executable goes up first and nsgo-update.yaml
# last. The zips `make app` left there for the same build, on a Mac, are
# published with it. NOTES names a Markdown file saying what changed. The key is
# kept out of the repository; losing it means every installed copy has to be
# replaced by hand.
UPDATE_URL  := $(shell sed -n 's|.*updateFeed = "\(.*\)/nsgo-update.yaml"|\1|p' cmd/vpn-gateway-desktop/updates.go)
UPDATE_PUB  := $(shell sed -n 's|.*updateKey  = "\(.*\)"|\1|p' cmd/vpn-gateway-desktop/updates.go)
UPDATE_KEY  ?= $(HOME)/.config/vpn-gateway-release/update.key
VERSION     := $(shell sed -n 's/^[[:space:]]*Version = "\(.*\)"/\1/p' internal/version/version.go)
BUILD       := $(shell sed -n 's/^[[:space:]]*Build = "\(.*\)"/\1/p' internal/version/version.go)
RELEASE_DIR := dist/release/$(BUILD)
RELEASE_EXE := vpn-gateway-desktop-$(VERSION)-$(BUILD).exe
NOTES       ?=

release: windows
	@test -s "$(UPDATE_KEY)" || { echo "no signing key at $(UPDATE_KEY); set UPDATE_KEY" >&2; exit 1; }
	@mkdir -p $(RELEASE_DIR)
	cp dist/windows-amd64/vpn-gateway-desktop.exe $(RELEASE_DIR)/$(RELEASE_EXE)
	@set -e; mac=; \
	if [ -f $(call MAC_ZIP,x64) ]; then mac="$$mac macos_x64:zip=$(call MAC_ZIP,x64)"; fi; \
	if [ -f $(call MAC_ZIP,arm64) ]; then mac="$$mac macos_arm64:zip=$(call MAC_ZIP,arm64)"; fi; \
	NSGO_UPDATES_KEY="$$(cat "$(UPDATE_KEY)")" \
		$(GO) run github.com/nsgo-dev/nsgo/cmd/nsgo@$$($(GO) list -m -f '{{.Version}}' github.com/nsgo-dev/nsgo) \
		sign updates -o $(RELEASE_DIR)/nsgo-update.yaml -name vpn-gateway \
		-version "$(VERSION) build($(BUILD))" -build-number $(BUILD) \
		$(if $(NOTES),-release-notes "$(NOTES)") windows_x64:exe=$(RELEASE_DIR)/$(RELEASE_EXE) $$mac
	@# Signed with another key, the installed copies would refuse it.
	@id=$$(printf %s '$(UPDATE_PUB)' | base64 -d | sha256sum | cut -c1-16); \
		grep -Eq "key: \"?$$id" $(RELEASE_DIR)/nsgo-update.yaml || \
		{ echo "$(UPDATE_KEY) is not the key the application trusts; do not upload this" >&2; exit 1; }
	@echo "upload from $(RELEASE_DIR)/ to $(UPDATE_URL)/: $(notdir $(RELEASE_EXE) $(wildcard $(RELEASE_DIR)/*.zip)) first, then nsgo-update.yaml"

# --- images ---------------------------------------------------------------
#
# Images are built here and pushed to a registry; the server pulls them. It
# never builds anything, which is what lets it run somewhere that cannot reach
# the sources these are assembled from.
#
# REGISTRY is the prefix everything is published under: the self-hosted
# registry, which serves plain HTTP. IMAGE_TAG moves with each release; a
# server pulls whatever the tag points at.
#
# Plain HTTP has to be allowed wherever the registry is used: the builder
# below is created with that allowed for REGISTRY_HOST, and the engine on this
# machine (for --load builds and mirror-inode-base) and on the server (to
# pull) needs it in /etc/docker/daemon.json:
#   { "insecure-registries": ["192.168.2.32:5000"] }
REGISTRY      ?= 192.168.2.32:5000/vpn-gateway/vg-
REGISTRY_HOST := $(firstword $(subst /, ,$(REGISTRY)))
IMAGE_TAG     ?= latest

# Both architectures, so the same tag works on an x86 server and an ARM one.
# Drop to one to halve the build time: PLATFORMS=linux/amd64
PLATFORMS ?= linux/amd64,linux/arm64

# Building for more than one platform needs a builder that is not the default
# one: the docker driver cannot do it. This creates a container-backed builder
# once and reuses it. Its BuildKit is told that REGISTRY_HOST speaks plain
# HTTP, for pushing and for pulling vg-inode-base; a builder made before that
# (the old "vpn-gateway") does not know, hence the new name.
BUILDER ?= vpn-gateway-http

# Everything the server pulls. inode is among them; its base, which carries
# H3C's client, is built by hand -- see push-inode-base below.
PUBLISHED := mock sangfor openconnect inode

# Build for this machine only and keep the result loadable, for trying an
# image out before publishing it. buildx cannot load a multi-platform result
# into the engine, so this one is deliberately single-platform.
images: $(addprefix image-,$(PUBLISHED))

image-%:
	docker buildx build --load \
		-f images/$*/Dockerfile \
		-t $(REGISTRY)$*:$(IMAGE_TAG) .

# Create the multi-platform builder if it is not there yet.
builder:
	@mkdir -p $(BIN)
	@printf '[registry."%s"]\n  http = true\n  insecure = true\n' $(REGISTRY_HOST) > $(BIN)/buildkitd.toml
	@docker buildx inspect $(BUILDER) >/dev/null 2>&1 || \
		docker buildx create --name $(BUILDER) --driver docker-container \
			--buildkitd-config $(BIN)/buildkitd.toml >/dev/null
	@docker buildx inspect $(BUILDER) --bootstrap >/dev/null

# Build for every platform and publish. This is the one the server consumes.
push: builder $(addprefix push-,$(PUBLISHED))
	@echo
	@echo "published:"
	@$(foreach n,$(PUBLISHED),echo "  $(REGISTRY)$(n):$(IMAGE_TAG)";)

push-%: builder
	docker buildx build --push --builder $(BUILDER) \
		--platform $(PLATFORMS) \
		-f images/$*/Dockerfile \
		-t $(REGISTRY)$*:$(IMAGE_TAG) .

# iNode stands on a base image that carries H3C's client: vg-inode-base,
# built by hand from your own copy of the installer, and only when the client
# or its system packages change. A tarball dropped into images/inode-base/ is
# found by itself (git ignores it there); otherwise name it:
#   make push-inode-base INODE_INSTALLER=path/to/iNodeClient_Linux_X64.tar.gz
#
# vg-inode itself only adds the agent, so it is built and published with the
# rest. The client is x86_64 only, so both are, whatever PLATFORMS says.
INODE_INSTALLER ?= $(firstword $(wildcard images/inode-base/*.tar.gz))
INODE_BASE      := $(REGISTRY)inode-base:$(IMAGE_TAG)

image-inode:
	docker buildx build --load --platform linux/amd64 \
		-f images/inode/Dockerfile \
		--build-arg BASE=$(INODE_BASE) \
		-t $(REGISTRY)inode:$(IMAGE_TAG) .

push-inode: builder
	docker buildx build --push --builder $(BUILDER) \
		--platform linux/amd64 \
		-f images/inode/Dockerfile \
		--build-arg BASE=$(INODE_BASE) \
		-t $(REGISTRY)inode:$(IMAGE_TAG) .

image-inode-base:
	@test -n "$(INODE_INSTALLER)" || { echo "set INODE_INSTALLER to H3C's installer"; exit 1; }
	docker buildx build --load --platform linux/amd64 \
		-f images/inode-base/Dockerfile \
		--build-arg INODE_INSTALLER=$(INODE_INSTALLER) \
		-t $(INODE_BASE) .

# The base was published to Docker Hub before the registry moved. This copies
# that one over instead of building it again from the installer.
OLD_INODE_BASE ?= coosir/vg-inode-base:latest
mirror-inode-base:
	docker pull --platform linux/amd64 $(OLD_INODE_BASE)
	docker tag $(OLD_INODE_BASE) $(INODE_BASE)
	docker push $(INODE_BASE)

push-inode-base: builder
	@test -n "$(INODE_INSTALLER)" || { echo "set INODE_INSTALLER to H3C's installer"; exit 1; }
	docker buildx build --push --builder $(BUILDER) \
		--platform linux/amd64 \
		-f images/inode-base/Dockerfile \
		--build-arg INODE_INSTALLER=$(INODE_INSTALLER) \
		-t $(INODE_BASE) .

# FortiClient, managed by EMS: Fortinet's own client. Its .deb is pinned in the
# Dockerfile by version and SHA-256 and downloaded from Fortinet's repository
# in a build stage of its own; make fetch-forticlient keeps it in
# images/forticlient/packages/ instead, so no build -- with either builder, or
# after a cache prune -- downloads it again. It is not among PUBLISHED: the
# image carries Fortinet's client, which its licence does not let anyone pass
# on, so it is built and pushed only when asked for, and only to a registry
# that is not public. The client is x86_64 only here, and so is this.
FCT_DOCKERFILE := images/forticlient/Dockerfile
FCT_SERIES     := $(shell sed -n 's/^ARG FORTICLIENT_SERIES=//p' $(FCT_DOCKERFILE))
FCT_VERSION    := $(shell sed -n 's/^ARG FORTICLIENT_VERSION=//p' $(FCT_DOCKERFILE))
FCT_SHA256     := $(shell sed -n 's/^ARG FORTICLIENT_SHA256=//p' $(FCT_DOCKERFILE))
FCT_REPO       := https://repo.fortinet.com/repo/forticlient/$(FCT_SERIES)/ubuntu22
FCT_DEB        := images/forticlient/packages/forticlient_$(FCT_VERSION)_amd64.deb
FCT_BASE       := $(REGISTRY)forticlient-base:$(IMAGE_TAG)

fetch-forticlient: $(FCT_DEB)

$(FCT_DEB):
	@echo "downloading FortiClient $(FCT_VERSION)"
	curl -fL --retry 3 -o $@.part $(FCT_REPO)/pool/non-free/f/forticlient/$(notdir $@) || { \
		rm -f $@.part; \
		echo "not in Fortinet's repository any more; the latest is:"; \
		curl -fsSL $(FCT_REPO)/dists/stable/non-free/binary-amd64/Packages.gz | gunzip | \
			grep -E '^(Version|SHA256):'; \
		exit 1; }
	echo "$(FCT_SHA256)  $@.part" | sha256sum -c -
	mv $@.part $@

image-forticlient:
	docker buildx build --load --platform linux/amd64 \
		-f images/forticlient/Dockerfile \
		--build-arg BASE=$(FCT_BASE) \
		-t $(REGISTRY)forticlient:$(IMAGE_TAG) .

push-forticlient: builder
	docker buildx build --push --builder $(BUILDER) \
		--platform linux/amd64 \
		-f images/forticlient/Dockerfile \
		--build-arg BASE=$(FCT_BASE) \
		-t $(REGISTRY)forticlient:$(IMAGE_TAG) .

# vg-forticlient stands on vg-forticlient-base: Debian, the desktop, the
# browser and the libraries FortiClient needs -- the slow, rarely changing
# part, with nothing of Fortinet's in it. It is pushed by hand, once and when
# images/forticlient-base/ changes; push-forticlient then only adds the
# client, the desktop's settings and the agent.
image-forticlient-base:
	docker buildx build --load --platform linux/amd64 \
		-f images/forticlient-base/Dockerfile \
		-t $(FCT_BASE) .

push-forticlient-base: builder
	docker buildx build --push --builder $(BUILDER) \
		--platform linux/amd64 \
		-f images/forticlient-base/Dockerfile \
		-t $(FCT_BASE) .

clean:
	rm -rf $(BIN) dist $(PACKED)
