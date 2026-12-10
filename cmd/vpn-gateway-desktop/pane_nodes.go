//go:build desktop

package main

import (
	"context"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// nodesPane is the web interface's nodes and subscriptions.
func nodesPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	n := core.NewSignal(cx, note{})
	pinging := core.NewSignal(cx, false)
	updatingAll := core.NewSignal(cx, false)

	// The node and subscription being edited: nil is none open, and an
	// empty ID is a new one.
	editingNode := core.NewSignalFunc(cx, (*client.CustomNode)(nil), func(a, b *client.CustomNode) bool { return a == b })
	editingSub := core.NewSignalFunc(cx, (*client.Subscription)(nil), func(a, b *client.Subscription) bool { return a == b })
	confirmDelete := core.NewSignalFunc(cx, (*pendingDelete)(nil), func(a, b *pendingDelete) bool { return a == b })

	selectProxy := func(id string) {
		k.run(nil, n, "", func(ctx context.Context, a *api) error { return a.SelectNode(ctx, id) })
		n.Set(note{})
	}
	ping := func(id string, busy *core.Signal[bool]) {
		if busy.GetUntracked() {
			return
		}
		busy.Set(true)
		go func() {
			_, a := k.conn.current()
			var got map[string]int
			err := errNoService
			if a != nil {
				got, err = a.Ping(context.Background(), id)
			}
			k.app.Post(func() {
				busy.Set(false)
				if err != nil {
					n.Set(note{Text: err.Error(), Kind: "bad"})
					return
				}
				next := map[string]int{}
				for id, ms := range k.latency.GetUntracked() {
					next[id] = ms
				}
				for id, ms := range got {
					next[id] = ms
				}
				k.latency.Set(next)
			})
		}()
	}

	sel := func() string { return k.st().SelectedNode }
	chip := func(id, textKey string, active func() bool) core.Node {
		return core.View{
			Role: core.RoleRadio, Checked: active, LabelFunc: func() string { return t(textKey) }, TestID: "pick-" + id,
			Focusable: func() bool { return true },
			OnPress:   func(core.PressEvent) { selectProxy(id) },
			StyleFunc: func() core.Style {
				p := pal(cx)
				s := core.Style{Padding: core.Edges{Top: 4, Bottom: 4, Left: 12, Right: 12}, CornerRadius: 999,
					BorderWidth: 1, BorderColor: p.hair, Background: p.bg, Cursor: core.CursorPointer,
					Hover: &core.Style{BorderColor: p.primaryBorder}}
				if active() {
					s.Background, s.BorderColor = p.primaryBg, p.primaryBorder
				}
				return s
			},
			Children: []core.Node{label(cx, func() string { return t(textKey) }, func(p palette) core.Style {
				s := core.Style{FontSize: 12, Color: p.ink}
				if active() {
					s.Color, s.FontWeight = p.primary, core.FontWeightSemibold
				}
				return s
			})},
		}
	}
	nodes := func() []vgui.NodeView { return k.st().AllNodes }
	autoActive := func() bool {
		s := sel()
		return len(nodes()) > 0 && s != client.TargetDirect && !strings.HasPrefix(s, "node-")
	}
	directActive := func() bool { return len(nodes()) == 0 || sel() == client.TargetDirect }

	toolbar := wrapRow(8,
		act{TestID: "nodes-add", Kind: btnPrimary, Text: func() string { return t("nodes.addNode") },
			OnPress: func() { editingNode.Set(&client.CustomNode{}) }},
		act{TestID: "subs-add", Text: func() string { return t("nodes.addSub") },
			OnPress: func() { editingSub.Set(&client.Subscription{AutoUpdate: true}) }},
		act{TestID: "nodes-ping", Text: func() string {
			if pinging.Get() {
				return t("nodes.testing")
			}
			return t("nodes.pingAll")
		}, Disabled: pinging.Get, OnPress: func() { ping("", pinging) }},
		act{Text: func() string { return t("nodes.updateAllSubs") }, Disabled: func() bool {
			return updatingAll.Get() || len(k.st().Subscriptions) == 0
		}, OnPress: func() {
			subs := k.st().Subscriptions
			k.run(updatingAll, n, t("nodes.updated"), func(ctx context.Context, a *api) error {
				for _, s := range subs {
					if err := a.UpdateSubscription(ctx, s.ID); err != nil {
						return err
					}
				}
				return nil
			})
		}},
		noteView(cx, n),
	)

	subsList := core.Show{
		When: func() bool { return len(k.st().Subscriptions) == 0 },
		Then: func(cx *core.Scope) core.Node { return emptyState(cx, func() string { return t("nodes.emptySubs") }) },
		Else: func(cx *core.Scope) core.Node {
			return core.View{Style: core.Style{Gap: 12}, Children: []core.Node{
				core.Each(func() []client.Subscription { return k.st().Subscriptions },
					func(s client.Subscription) string { return s.ID },
					func(cx *core.Scope, item func() client.Subscription, _ func() int) core.Node {
						return subCard(cx, k, n, item, editingSub, confirmDelete)
					}),
			}}
		},
	}

	// The node list's own controls, kept while the pane is open.
	source := core.NewSignal(cx, "")
	order := core.NewSignal(cx, "")
	filter := core.NewSignal(cx, "")
	shown := func() []vgui.NodeView {
		all := nodes()
		src, q := source.Get(), strings.ToLower(strings.TrimSpace(filter.Get()))
		out := make([]vgui.NodeView, 0, len(all))
		for _, nd := range all {
			if src == "custom" && nd.SubscriptionID != "" {
				continue
			}
			if src != "" && src != "custom" && nd.SubscriptionID != src {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(nd.Name+" "+nd.Server+" "+nd.Type), q) {
				continue
			}
			out = append(out, nd)
		}
		switch order.Get() {
		case "name":
			sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		case "latency":
			lat := k.latency.Get()
			key := func(nd vgui.NodeView) int {
				v, ok := lat[nd.ID]
				switch {
				case !ok:
					return 1e9
				case v < 0:
					return 1e8
				}
				return v
			}
			sort.SliceStable(out, func(i, j int) bool { return key(out[i]) < key(out[j]) })
		}
		return out
	}
	sources := func() []ui.Option[string] {
		opts := []ui.Option[string]{opt("", t("nodes.allSources")), opt("custom", t("nodes.customSource"))}
		for _, s := range k.st().Subscriptions {
			opts = append(opts, opt(s.ID, s.Name))
		}
		return opts
	}
	orders := func() []ui.Option[string] {
		return []ui.Option[string]{opt("", t("nodes.sortDefault")), opt("latency", t("nodes.sortLatency")), opt("name", t("nodes.sortName"))}
	}

	nodeHeader := wrapRow(10,
		sectionLabel(cx, func() string { return t("nodes.nodesTitle") }),
		spacer(),
		choice(cx, sources, source.Get, source.Set, 180, "nodes-source", func() string { return t("nodes.allSources") }),
		choice(cx, orders, order.Get, order.Set, 130, "nodes-sort", func() string { return t("nodes.sortDefault") }),
		field{Value: filter.Get, OnChange: filter.Set, Placeholder: func() string { return t("nodes.filter") }, Width: 180,
			Label: func() string { return t("nodes.filter") }, TestID: "nodes-filter"},
	)

	grid := core.Show{
		When: func() bool { return len(shown()) == 0 },
		Then: func(cx *core.Scope) core.Node { return emptyState(cx, func() string { return t("nodes.emptyNodes") }) },
		Else: func(cx *core.Scope) core.Node {
			return core.View{Style: core.Style{Display: core.DisplayGrid, GridTemplateColumns: "repeat(auto-fill, minmax(230px, 1fr))", Gap: 10},
				Children: []core.Node{core.Each(shown, func(nd vgui.NodeView) string { return nd.ID },
					func(cx *core.Scope, item func() vgui.NodeView, _ func() int) core.Node {
						return nodeTile(cx, k, item, selectProxy, ping, editingNode, confirmDelete)
					})}}
		},
	}

	return []core.Node{
		paneHeader(cx, func() string { return t("nodes.title") }, func() string { return t("nodes.sub") }),
		pickBar(cx, k, false,
			chip(client.TargetAuto, "nodes.pickAuto", autoActive),
			chip(client.TargetDirect, "nodes.pickDirect", directActive)),
		toolbar,
		column(10, sectionLabel(cx, func() string { return t("nodes.subsTitle") }), subsList),
		column(10, nodeHeader, grid),
		nodeModal(cx, k, n, editingNode),
		subModal(cx, k, n, editingSub),
		deleteModal(cx, k, n, confirmDelete),
	}
}

// pendingDelete is a node or subscription waiting for its delete to be
// confirmed, as the web interface's confirm().
type pendingDelete struct {
	name string
	do   func(ctx context.Context, a *api) error
}

// subCard is the web interface's .sub-card.
func subCard(cx *core.Scope, k *ctl, n *core.Signal[note], item func() client.Subscription,
	editing *core.Signal[*client.Subscription], confirm *core.Signal[*pendingDelete]) core.Node {
	t := k.t
	updating := core.NewSignal(cx, false)
	usage := func() *client.SubscriptionUsage { return item().Usage }
	return core.View{
		StyleFunc: func() core.Style {
			p := pal(cx)
			return core.Style{Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
				Padding: core.Edges{Top: 14, Bottom: 14, Left: 16, Right: 16}, Shadows: shadowSm(p), Gap: 6}
		},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
				label(cx, func() string { return item().Name }, inkText(13.5, core.FontWeightSemibold)),
				badge(cx, func() string { return t("nodes.nodeCount", len(item().Nodes)) }, fixed(tagPrimary), false),
				core.Show{When: func() bool { return item().AutoUpdate }, Then: func(cx *core.Scope) core.Node {
					return badge(cx, func() string { return t("nodes.autoUpdate") }, fixed(tagPlain), false)
				}},
				spacer(),
				act{Text: func() string { return t("nodes.update") }, Disabled: updating.Get, OnPress: func() {
					id := item().ID
					k.run(updating, n, t("nodes.updated"), func(ctx context.Context, a *api) error { return a.UpdateSubscription(ctx, id) })
					n.Set(note{Text: t("nodes.updating")})
				}},
				act{Kind: btnQuiet, Text: func() string { return t("nodes.edit") }, OnPress: func() { s := item(); editing.Set(&s) }},
				act{Kind: btnQuiet, Text: func() string { return t("nodes.delete") }, OnPress: func() {
					s := item()
					confirm.Set(&pendingDelete{name: s.Name, do: func(ctx context.Context, a *api) error { return a.DeleteSubscription(ctx, s.ID) }})
				}},
			}},
			label(cx, func() string { return item().URL }, monoText(11.5, func(p palette) core.Color { return p.dim })),
			label(cx, func() string {
				at, err := time.Parse(time.RFC3339, item().UpdatedAt)
				if err != nil {
					return t("nodes.neverUpdated")
				}
				return t("nodes.lastUpdated", at.Local().Format("2006-01-02 15:04:05"))
			}, func(p palette) core.Style { return core.Style{FontSize: 11, Color: p.faint} }),
			core.Show{When: func() bool { return usage() != nil }, Then: func(cx *core.Scope) core.Node {
				used := func() int64 { u := usage(); return u.Upload + u.Download }
				pct := func() float32 {
					u := usage()
					if u.Total <= 0 {
						return 0
					}
					return min(100, float32(used())*100/float32(u.Total))
				}
				return column(4,
					core.Show{When: func() bool { return usage().Total > 0 }, Then: func(cx *core.Scope) core.Node {
						return core.View{StyleFunc: func() core.Style {
							return core.Style{Height: core.Pt(6), CornerRadius: 3, Background: pal(cx).hair, Overflow: core.Hidden}
						}, Children: []core.Node{core.View{StyleFunc: func() core.Style {
							p := pal(cx)
							c := p.primary
							switch {
							case pct() >= 100:
								c = p.down
							case pct() >= 85:
								c = p.amber
							}
							return core.Style{Height: core.Pct(100), Width: core.Pct(pct()), Background: c}
						}}}}
					}},
					wrapRow(12,
						label(cx, func() string {
							total := t("nodes.unlimited")
							if u := usage(); u.Total > 0 {
								total = formatBytes(u.Total)
							}
							return t("nodes.used", formatBytes(used()), total)
						}, dimText(11)),
						core.Show{When: func() bool { return usage().Expire > 0 }, Then: func(cx *core.Scope) core.Node {
							return label(cx, func() string {
								return t("nodes.expires", time.Unix(usage().Expire, 0).Format("2006-01-02"))
							}, dimText(11))
						}},
					),
				)
			}},
		},
	}
}

// nodeTile is the web interface's .node-tile.
func nodeTile(cx *core.Scope, k *ctl, item func() vgui.NodeView, selectProxy func(string), ping func(string, *core.Signal[bool]),
	editing *core.Signal[*client.CustomNode], confirm *core.Signal[*pendingDelete]) core.Node {
	t := k.t
	pinging := core.NewSignal(cx, false)
	picked := func() bool { return k.st().SelectedNode == "node-"+item().ID }
	active := func() bool {
		if picked() {
			return true
		}
		sel := k.st().SelectedNode
		an, ok := activeNode(k.st())
		return ok && an.ID == item().ID && !strings.HasPrefix(sel, "node-") && sel != client.TargetDirect
	}
	unsupported := func() bool { return item().Unsupported != "" }
	lat := func() (int, bool) { v, ok := k.latency.Get()[item().ID]; return v, ok }

	return core.View{
		Role: core.RoleRadio, Checked: picked, LabelFunc: func() string { return item().Name }, TestID: "node-" + item().ID,
		Disabled:  unsupported,
		Focusable: func() bool { return !unsupported() },
		OnPress: func(core.PressEvent) {
			if !unsupported() {
				selectProxy(item().ID)
			}
		},
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
				Padding: core.Edges{Top: 10, Bottom: 10, Left: 12, Right: 12}, Gap: 6, Shadows: shadowSm(p), MinWidth: core.Pt(0),
				Cursor: core.CursorPointer, Hover: &core.Style{BorderColor: p.hairFirm}}
			if active() {
				s.BorderColor = p.primary
				s.Shadows = []core.BoxShadow{{Spread: 3, Color: core.RGBA(0x2080f0, 0.18)}}
				s.Hover = nil
			}
			if unsupported() {
				s.Opacity, s.Cursor = core.Alpha(0.55), core.CursorNotAllowed
			}
			return s
		},
		Children: []core.Node{
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6, MinWidth: core.Pt(0)}, Children: []core.Node{
				growing(oneLine(label(cx, func() string { return item().Name }, inkText(12.5, core.FontWeightSemibold)))),
				badge(cx, func() string {
					typ := item().Type
					if typ == "" {
						typ = "trojan"
					}
					return strings.ToUpper(typ)
				}, fixed(tagPlain), false),
			}},
			oneLine(label(cx, func() string { return item().Server + ":" + strconv.Itoa(item().Port) },
				monoText(11, func(p palette) core.Color { return p.dim }))),
			core.Show{When: unsupported, Then: func(cx *core.Scope) core.Node {
				return label(cx, func() string { return t("nodes.unsupported") + ": " + item().Unsupported },
					func(p palette) core.Style { return core.Style{FontSize: 11, Color: p.amber} })
			}},
			core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6, MinHeight: core.Pt(22)}, Children: []core.Node{
				core.Show{When: func() bool { _, ok := lat(); return ok }, Then: func(cx *core.Scope) core.Node {
					return badge(cx, func() string { v, _ := lat(); return latencyText(t, v) },
						func() string { v, _ := lat(); return latencyKind(v) }, true)
				}},
				core.Show{When: picked, Then: func(cx *core.Scope) core.Node {
					return badge(cx, func() string { return t("nodes.active") }, fixed(tagLive), false)
				}},
				spacer(),
				act{Kind: btnQuiet, Small: true, Text: func() string {
					if pinging.Get() {
						return "…"
					}
					return t("nodes.ping")
				}, Disabled: pinging.Get, OnPress: func() { ping(item().ID, pinging) }},
				core.Show{When: func() bool { return item().SubscriptionID == "" }, Then: func(cx *core.Scope) core.Node {
					return row(0,
						act{Kind: btnQuiet, Small: true, Text: func() string { return t("nodes.edit") },
							OnPress: func() { nd := item().CustomNode; editing.Set(&nd) }},
						act{Kind: btnQuiet, Small: true, Text: func() string { return t("nodes.delete") }, OnPress: func() {
							nd := item()
							confirm.Set(&pendingDelete{name: nd.Name, do: func(ctx context.Context, a *api) error { return a.DeleteNode(ctx, nd.ID) }})
						}},
					)
				}},
			}},
		},
	}
}

// nodeModal adds nodes from share links or the form, or edits one added by
// hand.
func nodeModal(cx *core.Scope, k *ctl, pane *core.Signal[note], editing *core.Signal[*client.CustomNode]) core.Node {
	t := k.t
	return modal(cx, func() bool { return editing.Get() != nil }, 620, "node-modal", func(cx *core.Scope) []core.Node {
		start := editing.GetUntracked()
		isEdit := start.ID != ""
		vals := core.NewSignalFunc(cx, valuesOfNode(func() *client.CustomNode {
			if isEdit {
				return start
			}
			return nil
		}()), func(a, b formValues) bool { return false })
		links := core.NewSignal(cx, "")
		errNote := core.NewSignal(cx, note{})
		saving := core.NewSignal(cx, false)
		before := len(k.state.GetUntracked().State.AllNodes)
		save := func() {
			raw := strings.TrimSpace(links.GetUntracked())
			node := nodeOfValues(vals.GetUntracked())
			k.run(saving, errNote, "", func(ctx context.Context, a *api) error {
				var err error
				switch {
				case isEdit:
					err = a.EditNode(ctx, start.ID, node)
				case raw != "":
					err = a.AddNode(ctx, raw)
				default:
					err = a.AddNodeFields(ctx, node)
				}
				if err != nil {
					return err
				}
				st, _ := a.State(ctx)
				k.app.Post(func() {
					editing.Set(nil)
					if !isEdit {
						pane.Set(note{Text: t("nodes.added", len(st.AllNodes)-before), Kind: "good"})
					}
				})
				return nil
			})
		}
		title := "nodes.modalAddNode"
		if isEdit {
			title = "nodes.modalEditNode"
		}
		children := []core.Node{modalTitle(cx, func() string { return t(title) })}
		if !isEdit {
			children = append(children, column(4,
				smallLabel(cx, func() string { return t("nodes.pasteLink") }),
				field{Value: links.Get, OnChange: links.Set, Multiline: true, Rows: 3, Mono: true, AutoFocus: true,
					Placeholder: fixed("vless://…  vmess://…  ss://…  trojan://…  hy2://…  tuic://…"),
					Label:       func() string { return t("nodes.pasteLink") }, TestID: "node-links"},
				core.View{Style: core.Style{AlignItems: core.AlignCenter, Padding: core.Edges{Top: 4}}, Children: []core.Node{
					label(cx, func() string { return t("nodes.orManual") }, func(p palette) core.Style { return core.Style{FontSize: 11, Color: p.faint} }),
				}},
			))
		}
		children = append(children,
			nodeForm(cx, t, vals),
			row(8,
				growing(noteView(cx, errNote)),
				act{Kind: btnQuiet, Text: func() string { return t("nodes.cancel") }, OnPress: func() { editing.Set(nil) }},
				act{TestID: "node-save", Kind: btnPrimary, Text: func() string { return t("nodes.save") }, Disabled: saving.Get, OnPress: save},
			),
		)
		return children
	})
}

// subModal adds a subscription or edits one.
func subModal(cx *core.Scope, k *ctl, pane *core.Signal[note], editing *core.Signal[*client.Subscription]) core.Node {
	t := k.t
	return modal(cx, func() bool { return editing.Get() != nil }, 480, "sub-modal", func(cx *core.Scope) []core.Node {
		start := editing.GetUntracked()
		isEdit := start.ID != ""
		link := core.NewSignal(cx, start.URL)
		name := core.NewSignal(cx, start.Name)
		auto := core.NewSignal(cx, start.AutoUpdate)
		hours := ""
		if start.UpdateHours > 0 {
			hours = strconv.Itoa(start.UpdateHours)
		}
		every := core.NewSignal(cx, hours)
		errNote := core.NewSignal(cx, note{})
		saving := core.NewSignal(cx, false)
		save := func() {
			h, _ := strconv.Atoi(strings.TrimSpace(every.GetUntracked()))
			req := subscriptionRequest{Name: strings.TrimSpace(name.GetUntracked()), URL: strings.TrimSpace(link.GetUntracked()),
				AutoUpdate: auto.GetUntracked(), UpdateHours: h}
			if req.URL == "" {
				errNote.Set(note{Text: t("nodes.subURL"), Kind: "bad"})
				return
			}
			if !isEdit {
				pane.Set(note{Text: t("nodes.updating")})
			}
			k.run(saving, errNote, "", func(ctx context.Context, a *api) error {
				var err error
				if isEdit {
					err = a.EditSubscription(ctx, start.ID, req)
				} else {
					err = a.AddSubscription(ctx, req)
				}
				k.app.Post(func() {
					pane.Set(note{})
					if err == nil {
						editing.Set(nil)
					}
				})
				return err
			})
		}
		title := "nodes.modalAddSub"
		if isEdit {
			title = "nodes.modalEditSub"
		}
		return []core.Node{
			modalTitle(cx, func() string { return t(title) }),
			column(4, smallLabel(cx, func() string { return t("nodes.subURL") }),
				field{Value: link.Get, OnChange: link.Set, Mono: true, AutoFocus: true, TestID: "sub-url",
					Placeholder: fixed("https://example.com/api/v1/client/subscribe?token=…"), Label: func() string { return t("nodes.subURL") }}),
			column(4, smallLabel(cx, func() string { return t("nodes.subName") }),
				field{Value: name.Get, OnChange: name.Set, TestID: "sub-name",
					Placeholder: func() string { return t("nodes.subNamePh") }, Label: func() string { return t("nodes.subName") }}),
			checkRow(cx, func() string { return t("nodes.autoUpdate") }, func() string { return t("nodes.autoUpdateHint") },
				onOff{Checked: auto.Get, OnChange: auto.Set, Label: func() string { return t("nodes.autoUpdate") }, TestID: "sub-auto"}),
			column(4, smallLabel(cx, func() string { return t("nodes.updateHours") }),
				field{Value: every.Get, OnChange: every.Set, Placeholder: fixed("24"), TestID: "sub-hours",
					Label: func() string { return t("nodes.updateHours") }}),
			row(8,
				growing(noteView(cx, errNote)),
				act{Kind: btnQuiet, Text: func() string { return t("nodes.cancel") }, OnPress: func() { editing.Set(nil) }},
				act{TestID: "sub-save", Kind: btnPrimary, Text: func() string { return t("nodes.save") }, Disabled: saving.Get, OnPress: save},
			),
		}
	})
}

// deleteModal confirms a delete.
func deleteModal(cx *core.Scope, k *ctl, pane *core.Signal[note], pending *core.Signal[*pendingDelete]) core.Node {
	t := k.t
	return modal(cx, func() bool { return pending.Get() != nil }, 420, "delete-confirm", func(cx *core.Scope) []core.Node {
		p := pending.GetUntracked()
		return []core.Node{
			modalTitle(cx, func() string { return t("nodes.deleteConfirm", p.name) }),
			row(8, spacer(),
				act{Kind: btnQuiet, Text: func() string { return t("nodes.cancel") }, OnPress: func() { pending.Set(nil) }},
				act{TestID: "delete-confirm-yes", Kind: btnDanger, Text: func() string { return t("nodes.delete") }, OnPress: func() {
					pending.Set(nil)
					k.run(nil, pane, "", p.do)
				}},
			),
		}
	})
}
