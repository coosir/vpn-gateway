//go:build desktop

package main

import (
	"runtime"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/updater"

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

// configureUpdates is for Windows alone, the one system releases are
// published for.
func configureUpdates() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return updater.Configure(updateConfig())
}

// updateCard says which version this is and what is known of a newer one. It
// shows only in a copy that updates itself.
func updateCard(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	status := func() updater.State { return updater.Status(cx) }
	busy := func() bool {
		p := status().Phase
		return p == updater.PhaseDownloading || p == updater.PhaseInstalling
	}
	return core.Show{
		When: func() bool {
			m := status().Capability.Managed
			return m == updater.ManagedSelf || m == updater.ManagedPage
		},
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
					}, Disabled: busy, OnPress: func() { updater.Check(k.app) }}),
				},
			}
		},
	}
}
