//go:build desktop

package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// nodesPage is where the proxy group's node is chosen, and where nodes come
// from: share links added one at a time, and subscriptions.
func nodesPage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	pinging := core.NewSignal(cx, false)
	// Latencies are kept here rather than in the service's state: a test is
	// something this window asked for, and its answer is this window's.
	latency := core.NewSignalFunc(cx, map[string]int(nil), func(a, b map[string]int) bool { return false })
	addingNode := core.NewSignal(cx, false)
	addingSub := core.NewSignal(cx, false)

	selected := func() string {
		sel := k.st().SelectedNode
		if sel == "" {
			return client.TargetAuto
		}
		return sel
	}
	choose := func(id string) {
		k.run(nil, "", func(ctx context.Context, a *api) error { return a.SelectNode(ctx, id) })
	}

	ping := func() {
		if pinging.GetUntracked() {
			return
		}
		pinging.Set(true)
		go func() {
			_, a := k.conn.current()
			var got map[string]int
			err := errNoService
			if a != nil {
				got, err = a.Ping(context.Background(), "")
			}
			k.app.Post(func() {
				pinging.Set(false)
				if err != nil {
					k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: t("error.title"), Description: err.Error()})
					return
				}
				latency.Set(got)
			})
		}()
	}

	choice := func(id, title, detail string) ui.FormRow {
		return ui.FormRow{
			Title: title, Detail: detail,
			Role:    core.RoleRadio,
			Checked: func() bool { return selected() == id },
			OnPress: func() { choose(id) },
			TestID:  "pick-" + id,
		}
	}

	subName := func(id string) string {
		for _, s := range k.st().Subscriptions {
			if s.ID == id {
				return s.Name
			}
		}
		return ""
	}

	nodes := ui.FormSection{
		TitleFunc: func() string { return t("nodes.title", len(k.st().AllNodes)) },
		FooterFunc: func() string {
			if len(k.st().AllNodes) == 0 {
				return t("nodes.empty")
			}
			return ""
		},
		Children: []core.Node{
			choice(client.TargetAuto, t("node.auto"), t("node.auto.detail")),
			choice(client.TargetDirect, t("node.direct"), t("node.direct.detail")),
			core.Each(func() []vgui.NodeView { return k.st().AllNodes },
				func(n vgui.NodeView) string { return n.ID },
				func(cx *core.Scope, item func() vgui.NodeView, _ func() int) core.Node {
					return ui.FormRow{
						TitleFunc: func() string { return item().Name },
						DetailFunc: func() string {
							n := item()
							if n.Unsupported != "" {
								return t("nodes.unsupported") + ": " + n.Unsupported
							}
							parts := []string{strings.ToUpper(n.EffectiveType()), fmt.Sprintf("%s:%d", n.Server, n.Port)}
							if s := subName(n.SubscriptionID); s != "" {
								parts = append(parts, s)
							}
							return strings.Join(parts, " · ")
						},
						Value: func() string {
							ms, ok := latency.Get()[item().ID]
							return latencyText(t, ms, ok)
						},
						Role:     core.RoleRadio,
						Checked:  func() bool { return selected() == item().OutboundTag() },
						Disabled: func() bool { return item().Unsupported != "" },
						OnPress:  func() { choose(item().ID) },
						Control: core.Show{
							// Only nodes added by hand are this window's to
							// remove; a subscription's come and go with it.
							When: func() bool { return item().SubscriptionID == "" },
							Then: func(cx *core.Scope) core.Node {
								return ui.IconButton{
									Icon:    lucide.Trash,
									Label:   t("nodes.delete"),
									Variant: ui.IconButtonGhost,
									OnPress: func() {
										id := item().ID
										k.run(nil, "", func(ctx context.Context, a *api) error { return a.DeleteNode(ctx, id) })
									},
								}
							},
						},
						TestID: "node-" + item().ID,
					}
				}),
		},
	}

	subs := ui.FormSection{
		TitleFunc: func() string { return t("subs.title") },
		FooterFunc: func() string {
			if len(k.st().Subscriptions) == 0 {
				return t("subs.empty")
			}
			return ""
		},
		Children: []core.Node{
			core.Each(func() []client.Subscription { return k.st().Subscriptions },
				func(s client.Subscription) string { return s.ID },
				func(cx *core.Scope, item func() client.Subscription, _ func() int) core.Node {
					updating := core.NewSignal(cx, false)
					return ui.FormRow{
						TitleFunc:  func() string { return item().Name },
						DetailFunc: func() string { return subscriptionDetail(t, item(), time.Now()) },
						Control: row(4,
							ui.IconButton{
								Icon: lucide.RefreshCw, Label: t("subs.update"), Variant: ui.IconButtonGhost,
								Disabled: updating.Get,
								OnPress: func() {
									id := item().ID
									k.run(updating, t("subs.updated"), func(ctx context.Context, a *api) error {
										return a.UpdateSubscription(ctx, id)
									})
								},
							},
							ui.IconButton{
								Icon: lucide.Trash, Label: t("subs.delete"), Variant: ui.IconButtonGhost,
								OnPress: func() {
									id := item().ID
									k.run(nil, "", func(ctx context.Context, a *api) error { return a.DeleteSubscription(ctx, id) })
								},
							},
						),
					}
				}),
		},
	}

	actions := row(8,
		ui.Button{TestID: "nodes-ping", Text: t("nodes.ping"), Variant: ui.ButtonOutline, Icon: lucide.Zap,
			Busy: pinging.Get, OnPress: ping},
		spacer(),
		ui.Button{TestID: "nodes-add", Text: t("nodes.add"), Variant: ui.ButtonOutline, Icon: lucide.Plus,
			OnPress: func() { addingNode.Set(true) }},
		ui.Button{TestID: "subs-add", Text: t("subs.add"), Variant: ui.ButtonOutline, Icon: lucide.Plus,
			OnPress: func() { addingSub.Set(true) }},
	)

	return core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
		page(actions, nodes, subs),
		addNodeDialog(cx, k, addingNode),
		addSubscriptionDialog(cx, k, addingSub),
	}}
}

// subscriptionDetail says how many nodes a subscription has, when it was
// last fetched, and what is left of its traffic.
func subscriptionDetail(t func(string, ...any) string, s client.Subscription, now time.Time) string {
	parts := []string{t("subs.nodes", len(s.Nodes))}
	if at, err := time.Parse(time.RFC3339, s.UpdatedAt); err == nil {
		parts = append(parts, t("subs.fetched", since(t, at, now)))
	}
	if u := s.Usage; u != nil && u.Total > 0 {
		parts = append(parts, t("subs.usage", bytesText(u.Upload+u.Download), bytesText(u.Total)))
		if u.Expire > 0 {
			parts = append(parts, t("subs.expires", time.Unix(u.Expire, 0).Format("2006-01-02")))
		}
	}
	return strings.Join(parts, " · ")
}

// addNodeDialog takes a share link and adds the node it describes.
func addNodeDialog(cx *core.Scope, k *ctl, open *core.Signal[bool]) core.Node {
	t := k.t
	link := core.NewSignal(cx, "")
	busy := core.NewSignal(cx, false)
	submit := func() {
		value := strings.TrimSpace(link.GetUntracked())
		if value == "" {
			return
		}
		k.run(busy, t("nodes.added"), func(ctx context.Context, a *api) error {
			if err := a.AddNode(ctx, value); err != nil {
				return err
			}
			k.app.Post(func() { link.Set(""); open.Set(false) })
			return nil
		})
	}
	return ui.Dialog{
		Open:        open.Get,
		OnClose:     func() { open.Set(false) },
		Title:       t("nodes.add"),
		Description: t("nodes.add.detail"),
		TestID:      "add-node",
		OnConfirm:   submit,
		Children: []core.Node{
			ui.Input{Value: link.Get, OnChange: link.Set, OnSubmit: func(string) { submit() },
				Placeholder: "ss:// vmess:// vless:// trojan:// hysteria2:// …", AutoFocus: true,
				Label: t("nodes.add"), TestID: "add-node-link"},
		},
		Footer: []core.Node{
			ui.Button{Text: t("cancel"), Variant: ui.ButtonOutline, OnPress: func() { open.Set(false) }},
			ui.Button{TestID: "add-node-submit", Text: t("add"), Variant: ui.ButtonPrimary, Busy: busy.Get,
				Disabled: func() bool { return strings.TrimSpace(link.Get()) == "" }, OnPress: submit},
		},
	}
}

// addSubscriptionDialog takes a subscription address and fetches it.
func addSubscriptionDialog(cx *core.Scope, k *ctl, open *core.Signal[bool]) core.Node {
	t := k.t
	name := core.NewSignal(cx, "")
	link := core.NewSignal(cx, "")
	busy := core.NewSignal(cx, false)
	submit := func() {
		n, u := strings.TrimSpace(name.GetUntracked()), strings.TrimSpace(link.GetUntracked())
		if u == "" {
			return
		}
		k.run(busy, t("subs.added"), func(ctx context.Context, a *api) error {
			if err := a.AddSubscription(ctx, n, u); err != nil {
				return err
			}
			k.app.Post(func() { name.Set(""); link.Set(""); open.Set(false) })
			return nil
		})
	}
	return ui.Dialog{
		Open:        open.Get,
		OnClose:     func() { open.Set(false) },
		Title:       t("subs.add"),
		Description: t("subs.add.detail"),
		TestID:      "add-sub",
		OnConfirm:   submit,
		Children: []core.Node{
			ui.Input{Value: link.Get, OnChange: link.Set, Placeholder: "https://…", AutoFocus: true,
				Label: t("subs.url"), TestID: "add-sub-url"},
			ui.Input{Value: name.Get, OnChange: name.Set, OnSubmit: func(string) { submit() },
				Placeholder: t("subs.name.placeholder"), Label: t("subs.name"), TestID: "add-sub-name"},
		},
		Footer: []core.Node{
			ui.Button{Text: t("cancel"), Variant: ui.ButtonOutline, OnPress: func() { open.Set(false) }},
			ui.Button{TestID: "add-sub-submit", Text: t("add"), Variant: ui.ButtonPrimary, Busy: busy.Get,
				Disabled: func() bool { return strings.TrimSpace(link.Get()) == "" }, OnPress: submit},
		},
	}
}
