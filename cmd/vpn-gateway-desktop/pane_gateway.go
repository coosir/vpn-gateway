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

// gatewayPane is everything about the enterprise gateway in one place: its
// switch, the server and who is signed in to it, importing the bundle the
// server issued, and what its tunnels carry.
func gatewayPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	switching := core.NewSignal(cx, false)
	configured := func() bool { return k.st().Session.Gateway.Configured }

	return []core.Node{
		paneHeader(cx, func() string { return t("gw.title") }, func() string { return t("gw.sub") }),
		gatewayCard(cx, k, switching, false),
		gatewayAccount(cx, k),
		bundleImport(cx, k),
		core.Show{When: configured, Then: func(cx *core.Scope) core.Node { return gatewayRouting(cx, k) }},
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

// gatewayAccount is where the gateway is and who is signed in to it: a form
// to sign in with while nobody is, and otherwise changing the password and
// signing out.
func gatewayAccount(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	gw := func() client.GatewayStatus { return k.st().Session.Gateway }
	signedIn := core.NewMemo(cx, func() bool { return gw().SignedIn })
	n := core.NewSignal(cx, note{})
	busy := core.NewSignal(cx, false)
	changing := core.NewSignal(cx, false)
	address := draftOfSaved(cx, func() string { return gw().APIURL })
	user, pass := core.NewSignal(cx, ""), core.NewSignal(cx, "")
	current, next, again := core.NewSignal(cx, ""), core.NewSignal(cx, ""), core.NewSignal(cx, "")

	// Passwords do not stay in the window once they have been used.
	forget := func() {
		for _, s := range []*core.Signal[string]{pass, current, next, again} {
			s.Set("")
		}
		changing.Set(false)
	}
	do := func(done string, fn func(ctx context.Context, a *api) error) {
		k.run(busy, n, done, func(ctx context.Context, a *api) error {
			err := fn(ctx, a)
			if err == nil {
				k.app.Post(forget)
			}
			return err
		})
	}
	signIn := func() {
		at, u, p := strings.TrimSpace(address.GetUntracked()), strings.TrimSpace(user.GetUntracked()), pass.GetUntracked()
		do(t("gw.signedIn"), func(ctx context.Context, a *api) error { return a.SignIn(ctx, at, u, p) })
	}
	change := func() {
		c, p := current.GetUntracked(), next.GetUntracked()
		switch {
		case c == "" || p == "":
			n.Set(note{Text: t("gw.passEmpty"), Kind: "bad"})
			return
		case p != again.GetUntracked():
			n.Set(note{Text: t("gw.passMismatch"), Kind: "bad"})
			return
		}
		do(t("gw.passChanged"), func(ctx context.Context, a *api) error { return a.ChangePassword(ctx, c, p) })
	}

	input := func(s *core.Signal[string], name, placeholder, id string, masked bool, submit func()) core.Node {
		return field{Value: s.Get, OnChange: s.Set, OnSubmit: func(string) { submit() }, Masked: masked, TestID: id,
			Placeholder: func() string { return t(placeholder) }, Label: func() string { return t(name) }}
	}
	fact := func(name string, value func() string) core.Node {
		return row(0,
			label(cx, func() string { return t(name) + ": " }, dimText(12.5)),
			label(cx, value, inkText(12.5, core.FontWeightSemibold)),
		)
	}

	return card(cx, column(16,
		cardTitle(cx, func() string { return t("gw.account") }),
		core.Show{When: signedIn.Get,
			Then: func(cx *core.Scope) core.Node {
				return column(16,
					wrapRow(18,
						fact("gw.address", func() string { return gw().APIURL }),
						fact("gw.user", func() string {
							if u := gw().Username; u != "" {
								return u
							}
							return t("gw.signedIn")
						}),
					),
					core.Show{When: changing.Get,
						Then: func(cx *core.Scope) core.Node {
							return column(16,
								formField(cx, nil, func() string { return t("gw.passHint") }, column(10,
									input(current, "gw.curPass", "gw.curPass", "gateway-pass-current", true, change),
									input(next, "gw.newPass", "gw.newPass", "gateway-pass-new", true, change),
									input(again, "gw.newPass2", "gw.newPass2", "gateway-pass-again", true, change),
								)),
								wrapRow(8,
									act{TestID: "gateway-pass-save", Kind: btnPrimary, Text: func() string { return t("gw.passSave") }, Disabled: busy.Get, OnPress: change},
									act{TestID: "gateway-pass-cancel", Kind: btnQuiet, Text: func() string { return t("nodes.cancel") },
										OnPress: func() { forget(); n.Set(note{}) }},
									noteView(cx, n),
								),
							)
						},
						Else: func(cx *core.Scope) core.Node {
							return wrapRow(8,
								act{TestID: "gateway-pass-open", Text: func() string { return t("gw.changePassword") },
									OnPress: func() { n.Set(note{}); changing.Set(true) }},
								act{TestID: "gateway-signout", Text: func() string { return t("gw.signOut") }, Disabled: busy.Get, OnPress: func() {
									do(t("gw.signedOutDone"), func(ctx context.Context, a *api) error { return a.SignOut(ctx) })
								}},
								noteView(cx, n),
							)
						},
					},
				)
			},
			Else: func(cx *core.Scope) core.Node {
				return column(16,
					formField(cx, func() string { return t("gw.address") }, nil,
						input(address, "gw.address", "gw.addressPh", "gateway-address", false, signIn)),
					formField(cx, func() string { return t("gw.user") }, func() string { return t("gw.signInHint") }, row(10,
						input(user, "auth.username", "auth.username", "gateway-username", false, signIn),
						input(pass, "auth.password", "auth.password", "gateway-password", true, signIn),
					)),
					wrapRow(8,
						act{TestID: "gateway-signin", Kind: btnPrimary, Text: func() string { return t("gw.signIn") }, Disabled: busy.Get, OnPress: signIn},
						noteView(cx, n),
					),
				)
			},
		},
	))
}

func gatewayRouting(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	n := core.NewSignal(cx, note{})
	saving := core.NewSignal(cx, false)
	onFail := draftOfSaved(cx, func() string {
		if v := k.st().Client.OnFailure; v != "" {
			return v
		}
		return client.TargetDirect
	})
	autoRoutes := draftOfSaved(cx, func() bool { return k.st().Client.AutoRoutes })
	autoDomains := draftOfSaved(cx, func() bool { return k.st().Client.AutoDomains })

	save := func() {
		f, r, d := onFail.GetUntracked(), autoRoutes.GetUntracked(), autoDomains.GetUntracked()
		k.run(saving, n, t("gw.saved"), func(ctx context.Context, a *api) error {
			return a.SetSettings(ctx, settingsPatch{OnFailure: &f, AutoRoutes: &r, AutoDomains: &d})
		})
	}

	return card(cx, column(18,
		cardTitle(cx, func() string { return t("gw.settingsTitle") }),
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

// bundleImport takes the bundle the server issued: from the file beside the
// application, one picked, or pasted. Tucked away once there is a gateway.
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
	found := core.NewSignal(cx, "")
	dirs := k.conn.bundleDirs
	go func() {
		path := findBundle(dirs)
		cx.Post(func() { found.Set(path) })
	}()

	// take imports what read returns. Reading is disk work, so it happens off
	// the graph goroutine along with the request.
	take := func(read func() ([]byte, error)) {
		k.run(importing, n, t("setup.done"), func(ctx context.Context, a *api) error {
			raw, err := read()
			if err == nil {
				err = a.ImportBundle(ctx, raw)
			}
			if err == nil {
				k.app.Post(func() { text.Set("") })
			}
			return err
		})
	}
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
				take(func() ([]byte, error) {
					return readBundle(func() (io.ReadCloser, error) { return f.Open() })
				})
			})
	}
	save := func() {
		raw := strings.TrimSpace(text.GetUntracked())
		if raw == "" {
			n.Set(note{Text: t("setup.empty"), Kind: "bad"})
			return
		}
		take(func() ([]byte, error) { return []byte(raw), nil })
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
				label(cx, func() string { return t("setup.beside") }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.dim} }),
				core.Show{When: func() bool { return found.Get() != "" && configured() }, Then: func(cx *core.Scope) core.Node {
					return wrapRow(10,
						label(cx, func() string { return t("setup.found", found.Get()) }, inkText(12.5, core.FontWeightMedium)),
						act{TestID: "bundle-beside", Text: func() string { return t("setup.foundUse") }, Disabled: importing.Get, OnPress: func() {
							path := found.GetUntracked()
							take(func() ([]byte, error) { return readBundle(openPath(path)) })
						}},
					)
				}},
				step("setup.s1.t", "setup.s1.b", core.View{
					StyleFunc: func() core.Style {
						p := pal(cx)
						return core.Style{Background: p.inset, Padding: core.All(10), CornerRadius: radius}
					},
					Children: []core.Node{core.Text{ContentFunc: func() string { return t("setup.command") }, Selectable: core.SelectableOn,
						StyleFunc: func() core.Style { return core.Style{FontFamily: mono, FontSize: 12, Color: pal(cx).ink} }}},
				}),
				step("setup.s2.t", "setup.s2.b",
					row(12,
						act{TestID: "bundle-pick", Kind: btnPrimary, Text: func() string { return t("setup.pick") }, Disabled: importing.Get, OnPress: pick},
						label(cx, func() string { return t("setup.or") }, func(p palette) core.Style { return core.Style{FontSize: 11.5, Color: p.faint} }),
					),
					field{Value: text.Get, OnChange: text.Set, Multiline: true, Rows: 6, Mono: true, TestID: "bundle-text",
						Placeholder: func() string { return t("setup.paste") }, Label: func() string { return t("setup.s2.t") }},
				),
				wrapRow(8,
					act{TestID: "bundle-import", Text: func() string { return t("setup.save") }, Disabled: importing.Get, OnPress: save},
					noteView(cx, n),
				),
			)
		}},
	))
}
