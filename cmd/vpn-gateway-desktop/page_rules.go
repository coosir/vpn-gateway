//go:build desktop

package main

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	vgui "github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

// matcherKinds are what a rule added here can match on, in the order they
// are offered.
var matcherKinds = []string{
	"domain_suffix", "domain", "domain_keyword", "ip_cidr", "geosite", "geoip", "process_name", "port",
}

// rulesPage edits the proxy rules: which traffic goes through a node, which
// goes direct and which is blocked, first match wins.
//
// Changes are made to a draft and applied together, as the service rebuilds
// its routing on every apply and a half-edited list is not something to
// route by.
func rulesPage(cx *core.Scope, k *ctl) core.Node {
	t := k.t
	colors := ui.ColorsOf(cx)
	applying := core.NewSignal(cx, false)

	// draft is the list being edited; nil means "the service's own", so the
	// page follows the service until somebody changes something.
	draft := core.NewSignalFunc(cx, []client.Rule(nil), func(a, b []client.Rule) bool { return false })
	dirty := func() bool { return draft.Get() != nil }
	rules := func() []client.Rule {
		if d := draft.Get(); d != nil {
			return d
		}
		return k.st().ProxyRules
	}
	edit := func(fn func([]client.Rule) []client.Rule) {
		cur := draft.GetUntracked()
		if cur == nil {
			cur = slices.Clone(k.state.GetUntracked().State.ProxyRules)
		}
		draft.Set(fn(slices.Clone(cur)))
	}

	apply := func() {
		next := draft.GetUntracked()
		if next == nil {
			return
		}
		k.run(applying, t("rules.applied"), func(ctx context.Context, a *api) error {
			if err := a.SetProxyRules(ctx, next); err != nil {
				return err
			}
			k.app.Post(func() { draft.Set(nil) })
			return nil
		})
	}

	// The new rule's fields.
	kind := core.NewSignal(cx, matcherKinds[0])
	value := core.NewSignal(cx, "")
	outbound := core.NewSignal(cx, client.TargetProxy)
	add := func() {
		r, err := newRule(kind.GetUntracked(), value.GetUntracked(), outbound.GetUntracked())
		if err != nil {
			k.toast.Show(ui.ToastContent{Type: ui.ToastError, Title: t("error.title"), Description: err.Error()})
			return
		}
		edit(func(rs []client.Rule) []client.Rule { return append(rs, r) })
		value.Set("")
	}

	outboundOptions := func() []ui.Option[string] {
		st := k.st()
		opts := []ui.Option[string]{
			{Value: client.TargetProxy, Label: t("node.proxy")},
			{Value: client.TargetAuto, Label: t("node.auto")},
			{Value: client.TargetDirect, Label: t("node.direct")},
			{Value: client.TargetBlock, Label: t("node.block")},
		}
		for _, n := range st.AllNodes {
			if n.Unsupported == "" {
				opts = append(opts, ui.Option[string]{Value: n.OutboundTag(), Label: n.Name, Group: t("rules.nodes")})
			}
		}
		return opts
	}

	notice := core.Show{
		When: func() bool { return k.st().Mode != client.ModeRule },
		Then: func(cx *core.Scope) core.Node {
			return ui.Textf(func() string { return t("rules.inactive", t("mode."+k.st().Mode)) },
				13, core.FontWeightNormal, colors.Warn)
		},
	}

	type indexed struct {
		i int
		r client.Rule
	}
	list := ui.FormSection{
		TitleFunc: func() string { return t("rules.title", len(rules())) },
		FooterFunc: func() string {
			if len(rules()) == 0 {
				return t("rules.empty")
			}
			return t("rules.footer")
		},
		Children: []core.Node{
			core.Each(func() []indexed {
				rs := rules()
				out := make([]indexed, len(rs))
				for i, r := range rs {
					out[i] = indexed{i, r}
				}
				return out
			},
				// Rules have no identity of their own; their place is it.
				func(x indexed) int { return x.i },
				func(cx *core.Scope, item func() indexed, _ func() int) core.Node {
					return ui.FormRow{
						TitleFunc: func() string { return ruleSummary(item().r) },
						DetailFunc: func() string {
							r := item().r
							line := "→ " + nodeLabel(t, k.st(), r.Outbound)
							if err := ruleSetError(k.st(), r); err != "" {
								line += " · " + err
							}
							return line
						},
						Control: row(2,
							ui.Switch{
								Label:   t("rules.enabled"),
								Size:    ui.SizeSmall,
								Checked: func() bool { return !item().r.Disabled },
								OnChange: func(on bool) {
									i := item().i
									edit(func(rs []client.Rule) []client.Rule { rs[i].Disabled = !on; return rs })
								},
							},
							ui.IconButton{Icon: lucide.ArrowUp, Label: t("rules.up"), Variant: ui.IconButtonGhost,
								Disabled: func() bool { return item().i == 0 },
								OnPress: func() {
									i := item().i
									edit(func(rs []client.Rule) []client.Rule { rs[i-1], rs[i] = rs[i], rs[i-1]; return rs })
								}},
							ui.IconButton{Icon: lucide.ArrowDown, Label: t("rules.down"), Variant: ui.IconButtonGhost,
								Disabled: func() bool { return item().i >= len(rules())-1 },
								OnPress: func() {
									i := item().i
									edit(func(rs []client.Rule) []client.Rule { rs[i], rs[i+1] = rs[i+1], rs[i]; return rs })
								}},
							ui.IconButton{Icon: lucide.Trash, Label: t("rules.delete"), Variant: ui.IconButtonGhost,
								OnPress: func() {
									i := item().i
									edit(func(rs []client.Rule) []client.Rule { return slices.Delete(rs, i, i+1) })
								}},
						),
					}
				}),
		},
	}

	adder := ui.FormSection{TitleFunc: func() string { return t("rules.add") }, Children: []core.Node{
		core.View{Style: core.Style{Padding: core.All(12), Gap: 8}, Children: []core.Node{
			row(8,
				ui.Select[string]{
					Label:    t("rules.kind"),
					TestID:   "rule-kind",
					Options:  kindOptions(t),
					Value:    kind.Get,
					OnChange: kind.Set,
					Style:    core.Style{Width: core.Pt(150)},
				},
				core.View{Style: core.Style{FlexGrow: 1}, Children: []core.Node{
					ui.Input{Value: value.Get, OnChange: value.Set, OnSubmit: func(string) { add() },
						PlaceholderFunc: func() string { return t("rules.kind." + kind.Get() + ".hint") },
						Label:           t("rules.value"), TestID: "rule-value"},
				}},
				ui.Select[string]{
					Label:       t("rules.outbound"),
					TestID:      "rule-outbound",
					OptionsFunc: outboundOptions,
					Value:       outbound.Get,
					OnChange:    outbound.Set,
					Searchable:  true,
					Style:       core.Style{Width: core.Pt(170)},
				},
				ui.Button{TestID: "rule-add", Text: t("add"), Variant: ui.ButtonOutline, Icon: lucide.Plus,
					Disabled: func() bool { return strings.TrimSpace(value.Get()) == "" }, OnPress: add},
			),
		}},
	}}

	actions := row(8,
		grow(mutedOf(cx, 13, func() string {
			if dirty() {
				return t("rules.unsaved")
			}
			return ""
		})),
		ui.Button{TestID: "rules-revert", Text: t("revert"), Variant: ui.ButtonOutline,
			Disabled: func() bool { return !dirty() || applying.Get() },
			OnPress:  func() { draft.Set(nil) }},
		ui.Button{TestID: "rules-apply", Text: t("apply"), Variant: ui.ButtonPrimary, Busy: applying.Get,
			Disabled: func() bool { return !dirty() }, OnPress: apply},
	)

	return page(notice, actions, list, adder)
}

func kindOptions(t func(string, ...any) string) []ui.Option[string] {
	out := make([]ui.Option[string], len(matcherKinds))
	for i, k := range matcherKinds {
		out[i] = ui.Option[string]{Value: k, Label: t("rules.kind." + k)}
	}
	return out
}

// newRule builds a rule matching one kind of thing, any of the values given,
// separated by commas or spaces.
func newRule(kind, raw, outbound string) (client.Rule, error) {
	var values []string
	for _, v := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if v = strings.TrimSpace(v); v != "" {
			values = append(values, v)
		}
	}
	if len(values) == 0 {
		return client.Rule{}, fmt.Errorf("nothing to match")
	}
	r := client.Rule{Outbound: outbound}
	switch kind {
	case "domain":
		r.Domain = values
	case "domain_suffix":
		r.DomainSuffix = values
	case "domain_keyword":
		r.DomainKeyword = values
	case "ip_cidr":
		r.IPCIDR = values
	case "geosite":
		r.GeoSite = values
	case "geoip":
		r.GeoIP = values
	case "process_name":
		r.ProcessName = values
	case "port":
		for _, v := range values {
			p, err := strconv.Atoi(v)
			if err != nil || p <= 0 || p > 65535 {
				return client.Rule{}, fmt.Errorf("%q is not a port", v)
			}
			r.Port = append(r.Port, p)
		}
	default:
		return client.Rule{}, fmt.Errorf("unknown kind of match %q", kind)
	}
	return r, nil
}

// ruleSummary says what a rule matches, in the file's own words: a rule
// written by hand can match several kinds at once.
func ruleSummary(r client.Rule) string {
	var parts []string
	add := func(kind string, values []string) {
		if len(values) > 0 {
			parts = append(parts, kind+": "+strings.Join(values, ", "))
		}
	}
	add("domain", r.Domain)
	add("domain_suffix", r.DomainSuffix)
	add("domain_keyword", r.DomainKeyword)
	add("ip_cidr", r.IPCIDR)
	add("geosite", r.GeoSite)
	add("geoip", r.GeoIP)
	add("process_name", r.ProcessName)
	if len(r.Port) > 0 {
		ports := make([]string, len(r.Port))
		for i, p := range r.Port {
			ports[i] = strconv.Itoa(p)
		}
		add("port", ports)
	}
	if len(parts) == 0 {
		return "*"
	}
	return strings.Join(parts, "; ")
}

// ruleSetError is why a rule's geosite or geoip set could not be loaded, if
// it could not.
func ruleSetError(st vgui.State, r client.Rule) string {
	for _, name := range append(append([]string{}, r.GeoSite...), r.GeoIP...) {
		for key, err := range st.RuleSetErrors {
			if strings.HasSuffix(key, name) {
				return err
			}
		}
	}
	return ""
}
