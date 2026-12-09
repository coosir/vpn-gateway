//go:build desktop

package main

import (
	"context"
	"io"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// gatewayPage connects this client to the enterprise gateway: the bundle the
// server issued, the account it signs in with, and what happens to traffic
// for a tunnel that is down. The tunnels themselves are run from the
// server's admin panel.
func gatewayPage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	colors := ui.ColorsOf(cx)
	switching := core.NewSignal(cx, false)
	importing := core.NewSignal(cx, false)
	saving := core.NewSignal(cx, false)
	pasted := core.NewSignal(cx, "")

	importBundle := func(raw []byte) {
		k.run(importing, t("gateway.imported"), func(ctx context.Context, a *api) error {
			if err := a.ImportBundle(ctx, raw); err != nil {
				return err
			}
			k.app.Post(func() { pasted.Set("") })
			return nil
		})
	}
	pick := func() {
		cx.PickFiles(core.PickFilesOptions{Types: []string{"json"}, TypesName: t("gateway.bundle.type"),
			Title: t("gateway.bundle.pick")}, func(files []core.File, err error) {
			if err != nil {
				k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: t("error.title"), Description: err.Error()})
				return
			}
			if len(files) == 0 {
				return
			}
			f := files[0]
			// Reading is disk work, so it happens off the graph goroutine,
			// and the import after it is a request.
			go func() {
				r, err := f.Open()
				var raw []byte
				if err == nil {
					raw, err = io.ReadAll(io.LimitReader(r, 4<<20))
					r.Close()
				}
				k.app.Post(func() {
					if err != nil {
						k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: t("error.title"), Description: err.Error()})
						return
					}
					importBundle(raw)
				})
			}()
		})
	}

	status := ui.FormSection{TitleFunc: func() string { return t("gateway.status") }, Children: []core.Node{
		ui.FormRow{
			TitleFunc: func() string { return gatewayText(t, k.st().Session.Gateway) },
			DetailFunc: func() string {
				s := k.st().Session
				if s.Gateway.LastError != "" {
					return s.Gateway.LastError
				}
				if s.ServerName != "" {
					return s.ServerName
				}
				return s.Server
			},
			Control: core.Show{
				When: func() bool { return k.st().Session.Gateway.Configured },
				Then: func(cx *core.Scope) core.Node {
					return ui.Switch{
						TestID:   "gateway-enabled",
						Label:    t("home.gateway"),
						Checked:  func() bool { return k.st().Session.Gateway.Enabled },
						Disabled: switching.Get,
						OnChange: func(on bool) {
							k.run(switching, "", func(ctx context.Context, a *api) error { return a.SetGateway(ctx, on) })
						},
					}
				},
			},
		},
		// Which tunnels are up, as information: starting and stopping them
		// is the admin panel's.
		core.Each(func() []tunnelLine { return snapshotOf(*k.state.Get()).Tunnels },
			func(l tunnelLine) string { return l.Name },
			func(cx *core.Scope, item func() tunnelLine, _ func() int) core.Node {
				return ui.FormRow{
					TitleFunc: func() string { return item().Name },
					Value: func() string {
						l := item()
						switch {
						case !l.Wanted:
							return t("tunnel.off")
						case l.Up:
							return t("tunnel.up")
						}
						return t("tunnel.down")
					},
				}
			}),
	}}

	bundle := ui.FormSection{
		TitleFunc:  func() string { return t("gateway.bundle") },
		FooterFunc: func() string { return t("gateway.bundle.footer") },
		Children: []core.Node{
			core.View{Style: core.Style{Padding: core.All(12), Gap: 8}, Children: []core.Node{
				ui.Input{Value: pasted.Get, OnChange: pasted.Set, Multiline: true,
					Placeholder: `{"version": 1, "server": …}`, Label: t("gateway.bundle.paste"),
					TestID: "bundle-text", Style: core.Style{Height: core.Pt(96)}},
				row(8,
					ui.Button{TestID: "bundle-pick", Text: t("gateway.bundle.pick"), Variant: ui.ButtonOutline,
						Icon: lucide.Upload, Disabled: importing.Get, OnPress: pick},
					spacer(),
					ui.Button{TestID: "bundle-import", Text: t("gateway.bundle.import"), Variant: ui.ButtonPrimary,
						Busy:     importing.Get,
						Disabled: func() bool { return strings.TrimSpace(pasted.Get()) == "" },
						OnPress:  func() { importBundle([]byte(strings.TrimSpace(pasted.GetUntracked()))) }},
				),
			}},
		},
	}

	// The account is edited as a draft and saved together: a username saved
	// before its password is a sign-in that fails in between.
	user := core.NewSignal(cx, "")
	pass := core.NewSignal(cx, "")
	// The fields follow what is saved, and only when that changes: the
	// service's state arrives every time a tunnel moves, and resetting the
	// fields each time would wipe what somebody is typing.
	savedUser := core.NewMemo(cx, func() string { return k.st().Client.Username })
	savedPass := core.NewMemo(cx, func() string { return k.st().Client.Password })
	cx.Effect(func() { user.Set(savedUser.Get()) })
	cx.Effect(func() { pass.Set(savedPass.Get()) })
	account := ui.FormSection{
		TitleFunc:  func() string { return t("gateway.account") },
		FooterFunc: func() string { return t("gateway.account.footer") },
		Children: []core.Node{
			core.View{Style: core.Style{Padding: core.All(12), Gap: 8}, Children: []core.Node{
				ui.Input{Value: user.Get, OnChange: user.Set, Placeholder: t("gateway.username"),
					Label: t("gateway.username"), TestID: "gateway-username"},
				ui.Input{Value: pass.Get, OnChange: pass.Set, Masked: true, Placeholder: t("gateway.password"),
					Label: t("gateway.password"), TestID: "gateway-password"},
				row(8, spacer(), ui.Button{TestID: "gateway-account-save", Text: t("save"), Variant: ui.ButtonPrimary,
					Busy: saving.Get,
					OnPress: func() {
						u, p := strings.TrimSpace(user.GetUntracked()), pass.GetUntracked()
						k.run(saving, t("saved"), func(ctx context.Context, a *api) error {
							return a.SetSettings(ctx, settingsPatch{Username: &u, Password: &p})
						})
					}}),
			}},
		},
	}

	set := func(p settingsPatch) {
		k.run(nil, "", func(ctx context.Context, a *api) error { return a.SetSettings(ctx, p) })
	}
	options := ui.FormSection{TitleFunc: func() string { return t("gateway.options") }, Children: []core.Node{
		ui.FormRow{
			Title: t("gateway.onfailure"), Detail: t("gateway.onfailure.detail"),
			Control: ui.Select[string]{
				Label:  t("gateway.onfailure"),
				TestID: "gateway-onfailure",
				Options: []ui.Option[string]{
					{Value: client.TargetDirect, Label: t("node.direct")},
					{Value: client.TargetBlock, Label: t("node.block")},
				},
				Value:    func() string { return k.st().Client.OnFailure },
				OnChange: func(v string) { set(settingsPatch{OnFailure: &v}) },
				Style:    core.Style{Width: core.Pt(120)},
			},
		},
		ui.FormRow{
			Title: t("gateway.autoroutes"), Detail: t("gateway.autoroutes.detail"),
			Control: ui.Switch{Label: t("gateway.autoroutes"), TestID: "gateway-autoroutes",
				Checked:  func() bool { return k.st().Client.AutoRoutes },
				OnChange: func(on bool) { set(settingsPatch{AutoRoutes: &on}) }},
		},
		ui.FormRow{
			Title: t("gateway.autodomains"), Detail: t("gateway.autodomains.detail"),
			Control: ui.Switch{Label: t("gateway.autodomains"), TestID: "gateway-autodomains",
				Checked:  func() bool { return k.st().Client.AutoDomains },
				OnChange: func(on bool) { set(settingsPatch{AutoDomains: &on}) }},
		},
	}}

	errLine := ui.Textf(func() string { return k.st().Session.LastError }, 13, core.FontWeightNormal, colors.Danger)
	return page(status, errLine, bundle, account, options)
}
