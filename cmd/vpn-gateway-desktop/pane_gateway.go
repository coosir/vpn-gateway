//go:build desktop

package main

import (
	"context"
	"io"
	"strings"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// gatewayPane is importing the client.json the server issued, which says where
// the gateway is, who is signed in to it, and what the client runs for it.
func gatewayPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	return []core.Node{
		paneHeader(cx, func() string { return t("gw.title") }, func() string { return t("gw.sub") }),
		core.Show{When: func() bool { return k.st().Session.Gateway.Configured }, Then: func(cx *core.Scope) core.Node {
			return gatewayAccount(cx, k)
		}},
		bundleImport(cx, k),
		core.Show{When: func() bool { return k.st().Session.Gateway.Configured }, Then: func(cx *core.Scope) core.Node {
			return runningConfig(cx, k)
		}},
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
		u, p := strings.TrimSpace(user.GetUntracked()), pass.GetUntracked()
		do(t("gw.signedIn"), func(ctx context.Context, a *api) error { return a.SignIn(ctx, u, p) })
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
									act{TestID: "gateway-pass-cancel", Kind: btnQuiet, Text: func() string { return t("cancel") },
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
					fact("gw.address", func() string { return gw().APIURL }),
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

// bundleImport takes the client.json the server issued, picked or pasted.
// Tucked away once there is a gateway.
func bundleImport(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	configured := core.NewMemo(cx, func() bool { return k.st().Session.Gateway.Configured })
	open := core.NewSignal(cx, false)
	cx.Effect(func() { open.Set(!configured.Get()) })
	n := core.NewSignal(cx, note{})
	importing := core.NewSignal(cx, false)
	text := core.NewSignal(cx, "")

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

	return foldCard(cx, open, "bundle-toggle", func() string { return t("setup.title") }, func(cx *core.Scope) core.Node {
		return column(10,
			field{Value: text.Get, OnChange: text.Set, Multiline: true, Rows: 6, Mono: true, TestID: "bundle-text",
				Placeholder: func() string { return t("setup.paste") }, Label: func() string { return t("setup.paste") }},
			wrapRow(8,
				act{TestID: "bundle-pick", Kind: btnPrimary, Text: func() string { return t("setup.pick") }, Disabled: importing.Get, OnPress: pick},
				act{TestID: "bundle-import", Text: func() string { return t("setup.save") }, Disabled: importing.Get, OnPress: save},
				noteView(cx, n),
			),
		)
	})
}

// foldCard is a card that is a heading until it is opened.
func foldCard(cx *core.Scope, open *core.Signal[bool], testID string, title func() string, body func(cx *core.Scope) core.Node) core.Node {
	return card(cx, column(14,
		core.View{
			Role: core.RoleButton, TestID: testID, Focusable: func() bool { return true },
			Expanded: open.Get,
			OnPress:  func(core.PressEvent) { open.Set(!open.GetUntracked()) },
			Style:    core.Style{Cursor: core.CursorPointer},
			Children: []core.Node{cardTitle(cx, func() string {
				if open.Get() {
					return "▾ " + title()
				}
				return "▸ " + title()
			})},
		},
		core.Show{When: open.Get, Then: body},
	))
}
