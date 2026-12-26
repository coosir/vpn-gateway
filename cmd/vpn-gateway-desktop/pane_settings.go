//go:build desktop

package main

import (
	"context"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// settingsPane is the client's settings: how traffic is
// captured, TUN's advanced settings, the proxy port, what happens when a
// tunnel is down, DNS and the rules tunnels hand down, saved together, with
// the background service above them.
func settingsPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	c := func() clientView { return k.st().Client }
	n := core.NewSignal(cx, note{})
	saving := core.NewSignal(cx, false)

	tun := draftOfSaved(cx, func() bool { return c().TUN })
	stack := draftOfSaved(cx, func() string { return c().TUNStack })
	mtu := draftOfSaved(cx, func() string {
		if v := c().TUNMTU; v > 0 {
			return strconv.FormatUint(uint64(v), 10)
		}
		return ""
	})
	iface := draftOfSaved(cx, func() string { return c().TUNOutboundInterface })
	strict := draftOfSaved(cx, func() bool { return c().TUNStrictRoute })
	listen := draftOfSaved(cx, func() string { return c().ProxyListen })
	dns := draftOfSaved(cx, func() string { return c().DNSDefault })
	onFail := draftOfSaved(cx, func() string {
		if v := c().OnFailure; v != "" {
			return v
		}
		return client.TargetDirect
	})
	autoRoutes := draftOfSaved(cx, func() bool { return c().AutoRoutes })
	autoDomains := draftOfSaved(cx, func() bool { return c().AutoDomains })

	// The adapters the outbound connection can be pinned to, asked for once
	// when the pane opens.
	ifaces := core.NewSignalFunc(cx, []networkInterface(nil), func(a, b []networkInterface) bool { return false })
	go func() {
		_, a := k.conn.current()
		if a == nil {
			return
		}
		if got, err := a.Interfaces(context.Background()); err == nil {
			k.app.Post(func() { ifaces.Set(got) })
		}
	}()

	save := func() {
		on := tun.GetUntracked()
		st, sr, ifc := stack.GetUntracked(), strict.GetUntracked(), iface.GetUntracked()
		tp := tunPatch{Enabled: &on, Stack: &st, StrictRoute: &sr, OutboundInterface: &ifc}
		if v, err := strconv.ParseUint(strings.TrimSpace(mtu.GetUntracked()), 10, 32); err == nil && v > 0 {
			m := uint32(v)
			tp.MTU = &m
		}
		l := strings.TrimSpace(listen.GetUntracked())
		if l == "" {
			l = "127.0.0.1:1080"
		}
		d := strings.TrimSpace(dns.GetUntracked())
		if d == "" {
			d = "local"
		}
		of, ar, ad := onFail.GetUntracked(), autoRoutes.GetUntracked(), autoDomains.GetUntracked()
		patch := settingsPatch{TUN: &tp, Proxy: &client.ProxyConfig{Enabled: !on, Listen: l}, DNSDefault: &d,
			OnFailure: &of, AutoRoutes: &ar, AutoDomains: &ad}
		k.run(saving, n, t("settings.saved"), func(ctx context.Context, a *api) error { return a.SetSettings(ctx, patch) })
	}

	ingressCard := func(value bool, titleKey, hintKey, testID string) core.Node {
		chosen := func() bool { return tun.Get() == value }
		return core.View{
			Role: core.RoleRadio, Checked: chosen, LabelFunc: func() string { return t(titleKey) }, TestID: testID,
			Focusable: func() bool { return true },
			OnPress:   func(core.PressEvent) { tun.Set(value) },
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := cardStyle(p)
				s.Direction, s.AlignItems, s.Gap, s.Cursor = core.Row, core.AlignStart, 10, core.CursorPointer
				if chosen() {
					s.BorderColor = p.accent
					s.Shadows = []core.BoxShadow{core.Ring(1, p.accent)}
				}
				return s
			},
			Children: []core.Node{
				radioDot(cx, chosen),
				core.View{Style: core.Style{Gap: 2, FlexShrink: core.Shrink(1)}, Children: []core.Node{
					label(cx, func() string { return t(titleKey) }, inkText(13.5, core.FontWeightSemibold)),
					label(cx, func() string { return t(hintKey) }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.dim} }),
				}},
			},
		}
	}

	stackOptions := func() []ui.Option[string] {
		def := c().TUNStackDefault
		if def == "" {
			def = "system"
		}
		opts := []ui.Option[string]{opt("", t("settings.tunStackDefault", def)), opt("system", "system")}
		// A build without gvisor cannot run gvisor or mixed; offering them
		// would only lead to a save that is refused.
		if c().TUNGVisor {
			opts = append(opts, opt("gvisor", "gvisor"), opt("mixed", "mixed"))
		}
		return opts
	}
	ifaceOptions := func() []ui.Option[string] {
		opts := []ui.Option[string]{opt("", t("settings.tunIfaceAuto"))}
		seen := map[string]bool{}
		for _, i := range ifaces.Get() {
			seen[i.Name] = true
			opts = append(opts, opt(i.Name, i.Name+" ("+strings.Join(i.Addresses, ", ")+")"))
		}
		if cur := iface.Get(); cur != "" && !seen[cur] {
			opts = append(opts, opt(cur, cur))
		}
		return opts
	}
	small := func(key string, control core.Node) core.Node {
		return column(4, label(cx, func() string { return t(key) }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.dim} }), control)
	}

	advanced := core.Show{When: tun.Get, Then: func(cx *core.Scope) core.Node {
		return formField(cx, func() string { return t("settings.tunAdvanced") }, func() string { return t("settings.tunAdvanced.b") },
			core.View{Style: core.Style{Display: core.DisplayGrid, GridTemplateColumns: "1fr 1fr", Gap: 10}, Children: []core.Node{
				small("settings.tunStack", choice(cx, stackOptions, stack.Get, stack.Set, 0, "settings-stack", func() string { return t("settings.tunStack") })),
				small("settings.tunMTU", field{Value: mtu.Get, OnChange: mtu.Set, Placeholder: fixed("1400"), TestID: "settings-mtu",
					Label: func() string { return t("settings.tunMTU") }}),
				small("settings.tunIface", choice(cx, ifaceOptions, iface.Get, iface.Set, 0, "settings-iface", func() string { return t("settings.tunIface") })),
				core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8, AlignSelf: core.AlignEnd, Padding: core.Edges{Bottom: 8}},
					Children: []core.Node{
						checkbox(cx, strict.Get, strict.Set, "settings-strict", func() string { return t("settings.tunStrict") }),
						label(cx, func() string { return t("settings.tunStrict") }, inkText(12.5, core.FontWeightNormal)),
					}},
			}})
	}}

	return []core.Node{
		paneHeader(cx, func() string { return t("settings.title") }, func() string { return t("settings.sub") }),
		serviceCard(cx, k),
		updateCard(cx, k),
		formField(cx, func() string { return t("settings.ingress") }, nil,
			core.View{Style: core.Style{Display: core.DisplayGrid, GridTemplateColumns: "1fr 1fr", Gap: 10}, Children: []core.Node{
				ingressCard(true, "settings.tun", "settings.tun.b", "settings-tun"),
				ingressCard(false, "settings.proxy", "settings.proxy.b", "settings-proxy"),
			}}),
		advanced,
		formField(cx, func() string { return t("settings.proxyListen") }, nil,
			field{Value: listen.Get, OnChange: listen.Set, Placeholder: fixed("127.0.0.1:1080"), TestID: "settings-listen",
				Label: func() string { return t("settings.proxyListen") }}),
		formField(cx, func() string { return t("settings.onfail") }, func() string { return t("settings.onfail.b") },
			choice(cx, func() []ui.Option[string] {
				return []ui.Option[string]{opt(client.TargetDirect, t("t.direct")), opt(client.TargetBlock, t("t.block"))}
			}, onFail.Get, onFail.Set, 0, "settings-onfailure", func() string { return t("settings.onfail") })),
		formField(cx, func() string { return t("settings.dns") }, func() string { return t("settings.dns.b") },
			field{Value: dns.Get, OnChange: dns.Set, Placeholder: fixed("local"), TestID: "settings-dns",
				Label: func() string { return t("settings.dns") }}),
		formField(cx, nil, nil, column(8,
			checkRow(cx, func() string { return t("settings.autoroutes") }, func() string { return t("settings.autoroutesHint") },
				onOff{Checked: autoRoutes.Get, OnChange: autoRoutes.Set, TestID: "settings-autoroutes", Label: func() string { return t("settings.autoroutes") }}),
			checkRow(cx, func() string { return t("settings.autodomains") }, func() string { return t("settings.autodomainsHint") },
				onOff{Checked: autoDomains.Get, OnChange: autoDomains.Set, TestID: "settings-autodomains", Label: func() string { return t("settings.autodomains") }}),
		)),
		wrapRow(8,
			act{TestID: "settings-save", Kind: btnPrimary, Text: func() string { return t("settings.save") }, Disabled: saving.Get, OnPress: save},
			noteView(cx, n),
		),
	}
}

// serviceCard is the background service's card on the settings pane.
func serviceCard(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	svc := func() serviceInfo { return k.state.Get().Service }
	busy := func() action { return k.state.Get().Busy }
	confirming := core.NewSignal(cx, false)
	return core.View{Children: []core.Node{
		core.View{
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := cardStyle(p)
				s.Gap = 6
				return s
			},
			Children: []core.Node{
				cardTitle(cx, func() string { return t("service.title") }),
				row(4,
					label(cx, func() string { return t("service.state") + ": " }, inkText(12.5, core.FontWeightNormal)),
					label(cx, func() string {
						if svc().Outdated {
							return t("service.outdatedBadge")
						}
						return t("service.runningShort")
					}, inkText(12.5, core.FontWeightSemibold)),
				),
				label(cx, func() string {
					v := k.st().Version
					if v == "" {
						v = svc().Version
					}
					return t("service.versions", v, version.Full()) + "\n" + t("service.configFile", k.conn.configPath)
				}, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.dim} }),
				wrapRow(8,
					act{TestID: "service-reinstall", Kind: btnPrimary, Text: func() string {
						if busy() == actionUpgrade {
							return t("service.updatingShort")
						}
						return t("service.update")
					}, Disabled: func() bool { return busy() != actionNone || !svc().Supported }, OnPress: func() { go k.conn.perform(actionUpgrade) }},
					act{TestID: "service-uninstall", Kind: btnDanger, Text: func() string {
						if busy() == actionUninstall {
							return t("service.uninstallingShort")
						}
						return t("service.uninstall")
					}, Disabled: func() bool { return busy() != actionNone || !svc().Supported }, OnPress: func() { confirming.Set(true) }},
				),
			},
		},
		uninstallConfirm(cx, k, confirming),
	}}
}

// radioDot is a radio button's circle.
func radioDot(cx *core.Scope, on func() bool) core.Node {
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Width: core.Pt(14), Height: core.Pt(14), CornerRadius: 7, BorderWidth: 1, BorderColor: p.hairFirm,
				Background: p.surface, Margin: core.Edges{Top: 2}, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, FlexShrink: core.Shrink(0)}
			if on() {
				s.BorderColor, s.BorderWidth = p.accent, 4
			}
			return s
		},
	}
}

// checkbox is a small check box.
func checkbox(cx *core.Scope, checked func() bool, onChange func(bool), testID string, name func() string) core.Node {
	return core.View{
		Role: core.RoleCheckbox, Checked: checked, LabelFunc: name, TestID: testID, Focusable: func() bool { return true },
		OnPress: func(core.PressEvent) { onChange(!checked()) },
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Width: core.Pt(15), Height: core.Pt(15), CornerRadius: 3, BorderWidth: 1, BorderColor: p.hairFirm,
				Background: p.surface, AlignItems: core.AlignCenter, JustifyContent: core.JustifyCenter, Cursor: core.CursorPointer, FocusVisible: focusRing(p)}
			if checked() {
				s.Background, s.BorderColor = p.accent, p.accent
			}
			return s
		},
		Children: []core.Node{core.Show{When: checked, Then: func(cx *core.Scope) core.Node {
			return label(cx, fixed("✓"), func(p palette) core.Style {
				return core.Style{FontSize: 11, FontWeight: core.FontWeightBold, Color: p.onAccent, LineHeight: 13}
			})
		}}},
	}
}

// clientView is the part of the service's state the settings edit.
type clientView = vgui.ClientView
