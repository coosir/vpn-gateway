//go:build desktop

package main

import (
	"context"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// homePage is the connection at a glance: whether it is up, how traffic is
// routed, which node carries it, and the enterprise gateway.
func homePage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	colors := ui.ColorsOf(cx)
	toggling := core.NewSignal(cx, false)
	switching := core.NewSignal(cx, false)
	moding := core.NewSignal(cx, false)

	phase := func() client.Phase { return k.st().Session.Phase }
	connected := func() bool { return phase() == client.PhaseConnected }

	status := ui.FormSection{Children: []core.Node{
		core.View{Style: core.Style{Padding: core.All(16), Gap: 6}, Children: []core.Node{
			row(12,
				ui.Badge{
					TextFunc: func() string { return phaseText(t, phase()) },
					VariantFunc: func() ui.BadgeVariant {
						switch phase() {
						case client.PhaseConnected:
							return ui.BadgeSuccess
						case client.PhaseFailed:
							return ui.BadgeDanger
						}
						return ui.BadgeNeutral
					},
					TestID: "home-phase",
				},
				grow(mutedOf(cx, 13, func() string {
					s := k.st().Session
					if s.ServerName != "" {
						return s.ServerName
					}
					return s.Server
				})),
				ui.Button{
					TestID: "home-toggle",
					TextFunc: func() string {
						if connected() {
							return t("disconnect")
						}
						return t("connect")
					},
					Variant: ui.ButtonPrimary,
					Busy:    func() bool { return toggling.Get() || phase() == client.PhaseConnecting },
					OnPress: func() {
						if connected() {
							k.run(toggling, "", func(ctx context.Context, a *api) error { return a.Disconnect(ctx) })
							return
						}
						k.run(toggling, "", func(ctx context.Context, a *api) error { return a.Connect(ctx) })
					},
				},
			),
			ui.Textf(func() string { return k.st().Session.LastError }, 13, core.FontWeightNormal, colors.Danger),
		}},
	}}

	mode := ui.FormSection{TitleFunc: func() string { return t("home.mode") }, Children: []core.Node{
		core.View{Style: core.Style{Padding: core.All(12), Gap: 8}, Children: []core.Node{
			ui.Tabs[string]{
				TestID: "home-mode",
				Equal:  true,
				Options: []ui.Option[string]{
					{Value: client.ModeRule, Label: t("mode.rule"), TestID: "mode-rule"},
					{Value: client.ModeGlobal, Label: t("mode.global"), TestID: "mode-global"},
					{Value: client.ModeDirect, Label: t("mode.direct"), TestID: "mode-direct"},
				},
				Value: func() string { return k.st().Mode },
				OnChange: func(m string) {
					k.run(moding, "", func(ctx context.Context, a *api) error { return a.SetMode(ctx, m) })
				},
				Label: t("home.mode"),
			},
			mutedOf(cx, 12, func() string { return t("mode." + k.st().Mode + ".detail") }),
		}},
	}}

	proxy := ui.FormSection{TitleFunc: func() string { return t("home.proxy") }, Children: []core.Node{
		ui.FormRow{
			TitleFunc: func() string {
				st := k.st()
				return nodeLabel(t, st, st.SelectedNode)
			},
			DetailFunc: func() string {
				st := k.st()
				// What the group is actually sending through, which differs
				// from the choice when it is automatic.
				if st.ProxyNow != "" && (st.SelectedNode == "" || st.SelectedNode == client.TargetAuto) {
					return t("home.proxy.now", nodeLabel(t, st, st.ProxyNow))
				}
				return ""
			},
			Control: ui.Button{Text: t("home.proxy.change"), Variant: ui.ButtonOutline, Size: ui.SizeSmall,
				OnPress: func() { k.page.Set(pageNodes) }},
		},
	}}

	gateway := ui.FormSection{TitleFunc: func() string { return t("home.gateway") }, Children: []core.Node{
		core.Show{
			When: func() bool { return k.st().Session.Gateway.Configured },
			Then: func(cx *core.Scope) core.Node {
				return ui.FormRow{
					TitleFunc: func() string { return gatewayText(t, k.st().Session.Gateway) },
					DetailFunc: func() string {
						st := k.st()
						if st.Session.Gateway.LastError != "" {
							return st.Session.Gateway.LastError
						}
						up, wanted := 0, 0
						for _, tn := range st.Tunnels {
							if tn.Wanted {
								wanted++
								if tn.Up {
									up++
								}
							}
						}
						if wanted == 0 {
							return ""
						}
						return t("status.up", up, wanted)
					},
					Control: ui.Switch{
						TestID:   "home-gateway",
						Label:    t("home.gateway"),
						Checked:  func() bool { return k.st().Session.Gateway.Enabled },
						Disabled: switching.Get,
						OnChange: func(on bool) {
							k.run(switching, "", func(ctx context.Context, a *api) error { return a.SetGateway(ctx, on) })
						},
					},
				}
			},
			Else: func(cx *core.Scope) core.Node {
				return ui.FormRow{
					Title:  t("gateway.unconfigured"),
					Detail: t("home.gateway.import"),
					Control: ui.Button{Text: t("home.gateway.setup"), Variant: ui.ButtonOutline, Size: ui.SizeSmall,
						OnPress: func() { k.page.Set(pageGateway) }},
				}
			},
		},
	}}

	ingress := ui.FormSection{TitleFunc: func() string { return t("home.ingress") }, Children: []core.Node{
		ui.FormRow{
			Title: t("settings.tun"),
			Value: func() string { return onOff(t, k.st().Client.TUN) },
		},
		ui.FormRow{
			Title: t("settings.proxy"),
			Value: func() string {
				c := k.st().Client
				if !c.Proxy {
					return onOff(t, false)
				}
				return c.ProxyListen
			},
		},
	}}

	return page(status, mode, proxy, gateway, ingress)
}

// onOff says whether something is on.
func onOff(t func(string, ...any) string, on bool) string {
	if on {
		return t("on")
	}
	return t("off")
}
