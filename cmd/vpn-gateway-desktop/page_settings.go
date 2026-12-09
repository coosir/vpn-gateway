//go:build desktop

package main

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/internal/version"
)

// settingsPage is how traffic enters the client -- the TUN interface and the
// local proxy -- its DNS, and the background service itself.
func settingsPage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	c := func() vgui.ClientView { return k.st().Client }
	set := func(busy *core.Signal[bool], p settingsPatch) {
		k.run(busy, t("saved"), func(ctx context.Context, a *api) error { return a.SetSettings(ctx, p) })
	}
	tunBusy := core.NewSignal(cx, false)
	proxyBusy := core.NewSignal(cx, false)
	dnsBusy := core.NewSignal(cx, false)

	// The interfaces traffic can leave by, asked for once when the page
	// opens: they change when a cable does, not while somebody reads this.
	ifaces := core.NewSignalFunc(cx, []networkInterface(nil), func(a, b []networkInterface) bool { return false })
	go func() {
		_, a := k.conn.current()
		if a == nil {
			return
		}
		if got, err := a.Interfaces(context.Background()); err == nil {
			cx.Post(func() { ifaces.Set(got) })
		}
	}()

	// Text fields are drafts that follow what is saved, and only when that
	// changes, so a state arriving while somebody types keeps the typing.
	draft := func(saved func() string) *core.Signal[string] {
		s := core.NewSignal(cx, "")
		m := core.NewMemo(cx, saved)
		cx.Effect(func() { s.Set(m.Get()) })
		return s
	}
	mtu := draft(func() string {
		if v := c().TUNMTU; v > 0 {
			return strconv.FormatUint(uint64(v), 10)
		}
		return ""
	})
	listen := draft(func() string { return c().ProxyListen })
	dnsDefault := draft(func() string { return c().DNSDefault })
	dnsRemote := draft(func() string { return c().DNSRemote })

	stackOptions := func() []ui.Option[string] {
		def := c().TUNStackDefault
		opts := []ui.Option[string]{{Value: "", Label: t("settings.tun.stack.default", def)}, {Value: "system", Label: "system"}}
		if c().TUNGVisor {
			opts = append(opts, ui.Option[string]{Value: "gvisor", Label: "gvisor"}, ui.Option[string]{Value: "mixed", Label: "mixed"})
		}
		return opts
	}
	ifaceOptions := func() []ui.Option[string] {
		opts := []ui.Option[string]{{Value: "", Label: t("settings.tun.iface.auto")}}
		seen := map[string]bool{}
		for _, n := range ifaces.Get() {
			seen[n.Name] = true
			label := n.Name
			if len(n.Addresses) > 0 {
				label += " (" + strings.Join(n.Addresses, ", ") + ")"
			}
			opts = append(opts, ui.Option[string]{Value: n.Name, Label: label})
		}
		// One chosen before and gone since is still the setting.
		if cur := c().TUNOutboundInterface; cur != "" && !seen[cur] {
			opts = append(opts, ui.Option[string]{Value: cur, Label: cur})
		}
		return opts
	}

	tun := ui.FormSection{
		TitleFunc:  func() string { return t("settings.tun") },
		FooterFunc: func() string { return t("settings.tun.footer") },
		Children: []core.Node{
			ui.FormRow{
				Title: t("settings.tun"), Detail: t("settings.tun.detail"),
				Control: ui.Switch{Label: t("settings.tun"), TestID: "settings-tun",
					Checked: func() bool { return c().TUN }, Disabled: tunBusy.Get,
					OnChange: func(on bool) { set(tunBusy, settingsPatch{TUN: &tunPatch{Enabled: &on}}) }},
			},
			ui.FormRow{
				Title: t("settings.tun.strict"), Detail: t("settings.tun.strict.detail"),
				Control: ui.Switch{Label: t("settings.tun.strict"), TestID: "settings-strict",
					Checked: func() bool { return c().TUNStrictRoute }, Disabled: tunBusy.Get,
					OnChange: func(on bool) { set(tunBusy, settingsPatch{TUN: &tunPatch{StrictRoute: &on}}) }},
			},
			ui.FormRow{
				Title: t("settings.tun.stack"),
				Control: ui.Select[string]{Label: t("settings.tun.stack"), TestID: "settings-stack",
					OptionsFunc: stackOptions, Value: func() string { return c().TUNStack },
					OnChange: func(v string) { set(tunBusy, settingsPatch{TUN: &tunPatch{Stack: &v}}) },
					Style:    core.Style{Width: core.Pt(170)}},
			},
			ui.FormRow{
				Title: t("settings.tun.iface"), Detail: t("settings.tun.iface.detail"),
				Control: ui.Select[string]{Label: t("settings.tun.iface"), TestID: "settings-iface",
					OptionsFunc: ifaceOptions, Value: func() string { return c().TUNOutboundInterface },
					OnChange: func(v string) { set(tunBusy, settingsPatch{TUN: &tunPatch{OutboundInterface: &v}}) },
					Style:    core.Style{Width: core.Pt(220)}},
			},
			ui.FormRow{
				Title: t("settings.tun.mtu"),
				Control: row(8,
					ui.Input{Value: mtu.Get, OnChange: mtu.Set, Placeholder: "9000", Label: t("settings.tun.mtu"),
						TestID: "settings-mtu", Style: core.Style{Width: core.Pt(90)}},
					ui.Button{Text: t("save"), Variant: ui.ButtonOutline, Size: ui.SizeSmall, Busy: tunBusy.Get,
						OnPress: func() {
							v, err := parseMTU(mtu.GetUntracked())
							if err != nil {
								k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: t("error.title"), Description: err.Error()})
								return
							}
							set(tunBusy, settingsPatch{TUN: &tunPatch{MTU: &v}})
						}},
				),
			},
		},
	}

	proxy := ui.FormSection{
		TitleFunc:  func() string { return t("settings.proxy") },
		FooterFunc: func() string { return t("settings.proxy.footer") },
		Children: []core.Node{
			ui.FormRow{
				Title: t("settings.proxy"), Detail: t("settings.proxy.detail"),
				Control: ui.Switch{Label: t("settings.proxy"), TestID: "settings-proxy",
					Checked: func() bool { return c().Proxy }, Disabled: proxyBusy.Get,
					OnChange: func(on bool) {
						set(proxyBusy, settingsPatch{Proxy: &client.ProxyConfig{Enabled: on, Listen: strings.TrimSpace(listen.GetUntracked())}})
					}},
			},
			ui.FormRow{
				Title: t("settings.proxy.listen"),
				Control: row(8,
					ui.Input{Value: listen.Get, OnChange: listen.Set, Placeholder: "127.0.0.1:7890",
						Label: t("settings.proxy.listen"), TestID: "settings-listen", Style: core.Style{Width: core.Pt(160)}},
					ui.Button{Text: t("save"), Variant: ui.ButtonOutline, Size: ui.SizeSmall, Busy: proxyBusy.Get,
						OnPress: func() {
							set(proxyBusy, settingsPatch{Proxy: &client.ProxyConfig{Enabled: c().Proxy, Listen: strings.TrimSpace(listen.GetUntracked())}})
						}},
				),
			},
		},
	}

	dns := ui.FormSection{
		TitleFunc:  func() string { return t("settings.dns") },
		FooterFunc: func() string { return t("settings.dns.footer") },
		Children: []core.Node{
			core.View{Style: core.Style{Padding: core.All(12), Gap: 8}, Children: []core.Node{
				mutedOf(cx, 12, func() string { return t("settings.dns.default") }),
				ui.Input{Value: dnsDefault.Get, OnChange: dnsDefault.Set, Placeholder: "https://223.5.5.5/dns-query",
					Label: t("settings.dns.default"), TestID: "settings-dns-default"},
				mutedOf(cx, 12, func() string { return t("settings.dns.remote") }),
				ui.Input{Value: dnsRemote.Get, OnChange: dnsRemote.Set, Placeholder: "https://1.1.1.1/dns-query",
					Label: t("settings.dns.remote"), TestID: "settings-dns-remote"},
				row(8, spacer(), ui.Button{TestID: "settings-dns-save", Text: t("save"), Variant: ui.ButtonPrimary, Busy: dnsBusy.Get,
					OnPress: func() {
						d, r := strings.TrimSpace(dnsDefault.GetUntracked()), strings.TrimSpace(dnsRemote.GetUntracked())
						set(dnsBusy, settingsPatch{DNSDefault: &d, DNSRemote: &r})
					}}),
			}},
		},
	}

	return page(tun, proxy, dns, serviceSection(cx, k))
}

// parseMTU reads an MTU; empty is the default.
func parseMTU(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v < 576 || v > 65535 {
		return 0, fmt.Errorf("%q is not an MTU between 576 and 65535", s)
	}
	return uint32(v), nil
}

// serviceSection says which service the window drives, and removes it.
func serviceSection(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	confirming := core.NewSignal(cx, false)
	busy := func() bool { return k.state.Get().Busy != actionNone }
	return core.View{Children: []core.Node{
		ui.FormSection{
			TitleFunc:  func() string { return t("settings.service") },
			FooterFunc: func() string { return t("settings.service.footer") },
			Children: []core.Node{
				ui.FormRow{Title: t("settings.service.version"), Value: func() string {
					if v := k.st().Version; v != "" {
						return v
					}
					return k.state.Get().Service.Version
				}},
				ui.FormRow{Title: t("settings.service.app"), Value: func() string { return version.Full() }},
				ui.FormRow{Title: t("settings.service.config"), Value: func() string { return k.conn.configPath }},
				ui.FormRow{
					Title: t("settings.service.reinstall"), Detail: t("settings.service.reinstall.detail"),
					Control: ui.Button{Text: t("settings.service.reinstall.button"), Variant: ui.ButtonOutline, Size: ui.SizeSmall,
						Busy:     func() bool { return k.state.Get().Busy == actionUpgrade },
						Disabled: busy,
						OnPress:  func() { go k.conn.perform(actionUpgrade) }},
				},
				ui.FormRow{
					Title: t("settings.service.uninstall"), Detail: t("settings.service.uninstall.detail"),
					Control: ui.Button{TestID: "service-uninstall", Text: t("settings.service.uninstall.button"),
						Variant: ui.ButtonDanger, Size: ui.SizeSmall,
						Busy:     func() bool { return k.state.Get().Busy == actionUninstall },
						Disabled: busy,
						OnPress:  func() { confirming.Set(true) }},
				},
			},
		},
		ui.Dialog{
			Open:        confirming.Get,
			OnClose:     func() { confirming.Set(false) },
			Title:       t("settings.service.uninstall.confirm"),
			Description: t("settings.service.uninstall.confirm.detail"),
			TestID:      "uninstall-confirm",
			Footer: []core.Node{
				ui.Button{Text: t("cancel"), Variant: ui.ButtonOutline, OnPress: func() { confirming.Set(false) }},
				ui.Button{TestID: "uninstall-confirm-yes", Text: t("settings.service.uninstall.button"), Variant: ui.ButtonDanger,
					OnPress: func() {
						confirming.Set(false)
						go k.conn.perform(actionUninstall)
					}},
			},
		},
	}}
}
