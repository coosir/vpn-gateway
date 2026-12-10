//go:build desktop

package main

import (
	"context"
	"io"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// gatewayPane is the web interface's gateway: its switch and facts, its
// settings, and importing the bundle the server issued.
func gatewayPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	switching := core.NewSignal(cx, false)
	configured := func() bool { return k.st().Session.Gateway.Configured }

	return []core.Node{
		paneHeader(cx, func() string { return t("gw.title") }, func() string { return t("gw.sub") }),
		gatewayCard(cx, k, switching, false),
		core.Show{When: configured, Then: func(cx *core.Scope) core.Node { return gatewaySettings(cx, k) }},
		bundleImport(cx, k),
	}
}

// draftOfSaved is a field's text that follows what is saved, and only when
// that changes: the service's state arrives every time a tunnel moves, and
// resetting the field each time would wipe what somebody is typing.
func draftOfSaved[T comparable](cx *core.Scope, saved func() T) *core.Signal[T] {
	var zero T
	s := core.NewSignal(cx, zero)
	m := core.NewMemo(cx, saved)
	cx.Effect(func() { s.Set(m.Get()) })
	return s
}

func gatewaySettings(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	n := core.NewSignal(cx, note{})
	saving := core.NewSignal(cx, false)
	user := draftOfSaved(cx, func() string { return k.st().Client.Username })
	pass := draftOfSaved(cx, func() string { return k.st().Client.Password })
	onFail := draftOfSaved(cx, func() string {
		if v := k.st().Client.OnFailure; v != "" {
			return v
		}
		return client.TargetDirect
	})
	autoRoutes := draftOfSaved(cx, func() bool { return k.st().Client.AutoRoutes })
	autoDomains := draftOfSaved(cx, func() bool { return k.st().Client.AutoDomains })

	save := func() {
		u, p := strings.TrimSpace(user.GetUntracked()), strings.TrimSpace(pass.GetUntracked())
		f, r, d := onFail.GetUntracked(), autoRoutes.GetUntracked(), autoDomains.GetUntracked()
		k.run(saving, n, t("gw.saved"), func(ctx context.Context, a *api) error {
			return a.SetSettings(ctx, settingsPatch{Username: &u, Password: &p, OnFailure: &f, AutoRoutes: &r, AutoDomains: &d})
		})
	}

	return card(cx, column(18,
		cardTitle(cx, func() string { return t("gw.settingsTitle") }),
		formField(cx, func() string { return t("settings.auth") }, func() string { return t("settings.auth.b") },
			row(10,
				field{Value: user.Get, OnChange: user.Set, Placeholder: func() string { return t("auth.username") },
					Label: func() string { return t("auth.username") }, TestID: "gateway-username"},
				field{Value: pass.Get, OnChange: pass.Set, Masked: true, Placeholder: func() string { return t("auth.password") },
					Label: func() string { return t("auth.password") }, TestID: "gateway-password"},
			)),
		formField(cx, func() string { return t("settings.onfail") }, func() string { return t("settings.onfail.b") },
			choice(cx, func() []ui.Option[string] {
				return []ui.Option[string]{opt(client.TargetDirect, t("t.direct")), opt(client.TargetBlock, t("t.block"))}
			}, onFail.Get, onFail.Set, 0, "gateway-onfailure", func() string { return t("settings.onfail") })),
		column(8,
			checkRow(cx, func() string { return t("settings.autoroutes") }, func() string { return t("settings.autoroutesHint") },
				onOff{Checked: autoRoutes.Get, OnChange: autoRoutes.Set, TestID: "gateway-autoroutes", Label: func() string { return t("settings.autoroutes") }}),
			checkRow(cx, func() string { return t("settings.autodomains") }, func() string { return t("settings.autodomainsHint") },
				onOff{Checked: autoDomains.Get, OnChange: autoDomains.Set, TestID: "gateway-autodomains", Label: func() string { return t("settings.autodomains") }}),
		),
		wrapRow(8,
			act{TestID: "gateway-save", Kind: btnPrimary, Text: func() string { return t("settings.save") }, Disabled: saving.Get, OnPress: save},
			noteView(cx, n),
		),
	))
}

// bundleImport takes the bundle the server issued: from a file or pasted,
// with the account to sign in with when there is no gateway yet. Tucked away
// once there is one.
func bundleImport(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	configured := func() bool { return k.st().Session.Gateway.Configured }
	open := core.NewSignal(cx, !k.state.GetUntracked().State.Session.Gateway.Configured)
	cx.Effect(func() {
		if !configured() {
			open.Set(true)
		}
	})
	n := core.NewSignal(cx, note{})
	importing := core.NewSignal(cx, false)
	text := core.NewSignal(cx, "")
	user := core.NewSignal(cx, "")
	pass := core.NewSignal(cx, "")

	pick := func() {
		cx.PickFiles(core.PickFilesOptions{Types: []string{"json"}, TypesName: "client.json", Title: t("setup.pick")},
			func(files []core.File, err error) {
				if err != nil {
					n.Set(note{Text: err.Error(), Kind: "bad"})
					return
				}
				if len(files) == 0 {
					return
				}
				f := files[0]
				// Reading is disk work, off the graph goroutine.
				go func() {
					r, err := f.Open()
					var raw []byte
					if err == nil {
						raw, err = io.ReadAll(io.LimitReader(r, 4<<20))
						r.Close()
					}
					k.app.Post(func() {
						if err != nil {
							n.Set(note{Text: err.Error(), Kind: "bad"})
							return
						}
						text.Set(string(raw))
					})
				}()
			})
	}
	save := func() {
		raw := strings.TrimSpace(text.GetUntracked())
		if raw == "" {
			n.Set(note{Text: t("setup.empty"), Kind: "bad"})
			return
		}
		u, p := strings.TrimSpace(user.GetUntracked()), strings.TrimSpace(pass.GetUntracked())
		k.run(importing, n, t("setup.done"), func(ctx context.Context, a *api) error {
			if err := a.ImportBundle(ctx, []byte(raw)); err != nil {
				return err
			}
			if u != "" || p != "" {
				if err := a.SetSettings(ctx, settingsPatch{Username: &u, Password: &p}); err != nil {
					return err
				}
			}
			k.app.Post(func() {
				text.Set("")
				user.Set("")
				pass.Set("")
				open.Set(false)
			})
			return nil
		})
	}

	step := func(title, body string, children ...core.Node) core.Node {
		return column(6, append([]core.Node{
			label(cx, func() string { return t(title) }, inkText(13, core.FontWeightSemibold)),
			label(cx, func() string { return t(body) }, dimText(12)),
		}, children...)...)
	}

	return card(cx, column(14,
		core.View{
			Role: core.RoleButton, TestID: "bundle-toggle", Focusable: func() bool { return true },
			Expanded: open.Get,
			OnPress:  func(core.PressEvent) { open.Set(!open.GetUntracked()) },
			Style:    core.Style{Cursor: core.CursorPointer},
			Children: []core.Node{cardTitle(cx, func() string {
				mark := "▸ "
				if open.Get() {
					mark = "▾ "
				}
				return mark + t("setup.title")
			})},
		},
		core.Show{When: open.Get, Then: func(cx *core.Scope) core.Node {
			return column(16,
				label(cx, func() string { return t("setup.sub") }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.dim} }),
				step("setup.s1.t", "setup.s1.b", core.View{
					StyleFunc: func() core.Style {
						p := pal(cx)
						return core.Style{Background: p.bg, BorderWidth: 1, BorderColor: p.hair, Padding: core.All(10), CornerRadius: radius}
					},
					Children: []core.Node{core.Text{ContentFunc: func() string { return t("setup.command") }, Selectable: core.SelectableOn,
						StyleFunc: func() core.Style { return core.Style{FontFamily: mono, FontSize: 12, Color: pal(cx).ink} }}},
				}),
				step("setup.s2.t", "setup.s2.b",
					row(12,
						act{TestID: "bundle-pick", Text: func() string { return t("setup.pick") }, OnPress: pick},
						label(cx, func() string { return t("setup.or") }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.faint} }),
					),
					field{Value: text.Get, OnChange: text.Set, Multiline: true, Rows: 6, Mono: true, TestID: "bundle-text",
						Placeholder: func() string { return t("setup.paste") }, Label: func() string { return t("setup.s2.t") }},
				),
				core.Show{When: func() bool { return !configured() }, Then: func(cx *core.Scope) core.Node {
					return step("setup.s3.t", "setup.s3.b", row(10,
						field{Value: user.Get, OnChange: user.Set, Placeholder: func() string { return t("auth.username") },
							Label: func() string { return t("auth.username") }, TestID: "bundle-user"},
						field{Value: pass.Get, OnChange: pass.Set, Masked: true, Placeholder: func() string { return t("auth.password") },
							Label: func() string { return t("auth.password") }, TestID: "bundle-pass"},
					))
				}},
				wrapRow(8,
					act{TestID: "bundle-import", Kind: btnPrimary, Text: func() string { return t("setup.save") }, Disabled: importing.Get, OnPress: save},
					noteView(cx, n),
				),
			)
		}},
	))
}
