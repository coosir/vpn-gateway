//go:build desktop

package main

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
)

// The console's pages, by id. Tunnels themselves -- starting, stopping,
// reconnecting, their logs and the rules that route into them -- are run from
// the server's admin panel, so none of that is here.
const (
	pageHome     = "home"
	pageNodes    = "nodes"
	pageRules    = "rules"
	pageGateway  = "gateway"
	pageRequests = "requests"
	pageSettings = "settings"
)

// attachedView is the console of a service that is answering: drawn
// natively, driving the service through its interface.
func attachedView(cx *core.Scope, state *core.Signal[*connState], c *conn, t func(string, ...any) string) core.Node {
	k := &ctl{
		app:   cx,
		state: state,
		conn:  c,
		t:     t,
		toast: ui.NewToaster(cx),
		page:  core.NewSignal(cx, pageHome),
	}

	item := func(id string, icon func() *core.SVG) ui.SidebarItem {
		return ui.SidebarItem{ID: id, Text: t("page." + id), Icon: icon, TestID: "nav-" + id}
	}
	pageOf := func(id string, build func(cx *core.Scope, k *ctl) core.Node) core.Node {
		return core.Show{
			When: func() bool { return k.page.Get() == id },
			Then: func(cx *core.Scope) core.Node { return build(cx, k) },
		}
	}

	return core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
		ui.SidebarShell{
			DefaultWidth: 196, MinWidth: 168, MaxWidth: 280,
			Sidebar: []core.Node{ui.Sidebar{
				Sections: []ui.SidebarSection{{Items: []ui.SidebarItem{
					item(pageHome, lucide.House),
					item(pageNodes, lucide.Server),
					item(pageRules, lucide.ListFilter),
					item(pageGateway, lucide.Shield),
					item(pageRequests, lucide.Activity),
					item(pageSettings, lucide.Settings),
				}}},
				Selected: k.page.Get,
				OnSelect: k.page.Set,
				TestID:   "nav",
			}},
			Header: []core.Node{
				textOf(cx, 15, core.FontWeightSemibold, func() string { return t("page." + k.page.Get()) }),
			},
			Content: []core.Node{
				outdatedBanner(cx, state, c, t),
				core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
					pageOf(pageHome, homePage),
					pageOf(pageNodes, nodesPage),
					pageOf(pageRules, rulesPage),
					pageOf(pageGateway, gatewayPage),
					pageOf(pageRequests, requestsPage),
					pageOf(pageSettings, settingsPage),
				}},
			},
		},
		promptDialog(cx, k),
		ui.Toasts{Toaster: k.toast},
	}}
}
