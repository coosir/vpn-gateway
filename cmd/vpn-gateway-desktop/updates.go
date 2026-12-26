//go:build desktop

package main

import (
	"net/http"
	"runtime"
	"strconv"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/updater"
	"github.com/nsgo-dev/nsgo/updater/updatehttp"

	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// Where new versions of the application are published, and the public half of
// the key they are signed with. `make release` makes the files that go there
// and holds the other half. Changing the key strands every copy already
// installed: it takes nothing signed by another.
const (
	updateFeed = "https://file.dev.helptimely.com/soft/update/vpn-gateway/nsgo-update.yaml"
	updateKey  = "Z8Iio9VbiOYZZUv89ArDZyQ+MIwhEV01boiowp3ynxg="
)

// updateConfig has the application look for a new version once a day, as its
// window comes up. What it finds it offers; nothing is downloaded before
// somebody says so.
func updateConfig() updater.Config {
	return updater.Config{
		// Builds share a version number, so what people are shown names both.
		Version:  version.Full(),
		Build:    version.Build,
		Feed:     updateFeed,
		Keys:     []string{updateKey},
		Schedule: &updater.Schedule{Checks: true},
	}
}

// configureUpdates is for the systems releases are published for.
func configureUpdates() error {
	if !updatesPublished {
		return nil
	}
	if runtime.GOOS == "darwin" {
		// nsgo 0.7.0 readies the system's HTTP client on macOS only for
		// images, sounds and the like, none of which are used here: without
		// one of its own every check fails with "no HTTP client". No timeout,
		// which would bound the whole download; the updater has its own.
		updatehttp.Use(&http.Client{})
	}
	return updater.Configure(updateConfig())
}

const updatesPublished = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// updatesItself reports whether this copy can look for a newer version.
func updatesItself(cx *core.Scope) bool {
	m := updater.Status(cx).Capability.Managed
	return m == updater.ManagedSelf || m == updater.ManagedPage
}

// updating reports whether an update is on its way in.
func updating(cx *core.Scope) bool {
	p := updater.Status(cx).Phase
	return p == updater.PhaseDownloading || p == updater.PhaseInstalling
}

// updateLink sits beside the version under the rail, on every pane: it looks
// for a newer version, and says so when one is known.
func updateLink(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	text := func() string {
		s := updater.Status(cx)
		switch {
		case s.Phase == updater.PhaseDownloading:
			return strconv.Itoa(int(s.Fraction()*100)) + "%"
		case s.Phase == updater.PhaseInstalling:
			return t("update.installingShort")
		case s.Available.Version != "":
			return t("update.new")
		}
		return t("update.check")
	}
	return core.Show{When: func() bool { return updatesItself(cx) }, Then: func(cx *core.Scope) core.Node {
		return core.View{
			Role: core.RoleButton, LabelFunc: text, TestID: "rail-update",
			Disabled:  func() bool { return updating(cx) },
			Focusable: func() bool { return !updating(cx) },
			OnPress: func(core.PressEvent) {
				if !updating(cx) {
					updater.Check(k.app)
				}
			},
			StyleFunc: func() core.Style {
				p := pal(cx)
				return core.Style{Padding: core.Edges{Top: 3, Bottom: 3, Left: 6, Right: 6}, CornerRadius: 4, Cursor: core.CursorPointer,
					Active: &core.Style{Background: p.pressed}, FocusVisible: focusRing(p)}
			},
			Children: []core.Node{label(cx, text, func(p palette) core.Style {
				return core.Style{FontSize: 11, FontWeight: core.FontWeightMedium, Color: p.accent}
			})},
		}
	}}
}

// updateCard says which version this is and what is known of a newer one. It
// shows only in a copy that updates itself.
func updateCard(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	status := func() updater.State { return updater.Status(cx) }
	return core.Show{
		When: func() bool { return updatesItself(cx) },
		Then: func(cx *core.Scope) core.Node {
			return core.View{
				StyleFunc: func() core.Style {
					s := cardStyle(pal(cx))
					s.Gap = 6
					return s
				},
				Children: []core.Node{
					cardTitle(cx, func() string { return t("update.title") }),
					label(cx, func() string {
						s := status()
						switch {
						case s.Phase == updater.PhaseDownloading:
							return t("update.downloading", int(s.Fraction()*100))
						case s.Phase == updater.PhaseInstalling:
							return t("update.installing")
						case s.Available.Version != "":
							return t("update.available", s.Available.Version, version.Full())
						}
						return t("update.current", version.Full())
					}, dimText(12)),
					wrapRow(8, act{TestID: "update-check", Text: func() string {
						if status().Available.Version != "" {
							return t("update.get")
						}
						return t("update.check")
					}, Disabled: func() bool { return updating(cx) }, OnPress: func() { updater.Check(k.app) }}),
				},
			}
		},
	}
}
