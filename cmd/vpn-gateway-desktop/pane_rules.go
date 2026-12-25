//go:build desktop

package main

import (
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// proxyKinds are what a proxy rule can match on, in the web interface's
// order.
var proxyKinds = []string{"domain_suffix", "domain", "domain_keyword", "geosite", "ip_cidr", "geoip", "process_name", "port"}

// presetRules are the common set: the local network and China direct,
// everything abroad through the proxy.
var presetRules = []client.Rule{
	{IPCIDR: []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"}, Outbound: client.TargetDirect},
	{GeoSite: []string{"cn"}, Outbound: client.TargetDirect},
	{GeoSite: []string{"geolocation-!cn"}, Outbound: client.TargetProxy},
	{GeoIP: []string{"cn"}, Outbound: client.TargetDirect},
}

// draftRule is a rule as it is edited: its matchers as the text typed, in
// the order they were added.
type draftRule struct {
	Matchers [][2]string // kind, text
	Outbound string
	Disabled bool
}

func draftOf(r client.Rule) draftRule {
	d := draftRule{Outbound: r.Outbound, Disabled: r.Disabled}
	if d.Outbound == "" {
		d.Outbound = client.TargetProxy
	}
	for _, kind := range proxyKinds {
		if vs := ruleValues(r, kind); len(vs) > 0 {
			d.Matchers = append(d.Matchers, [2]string{kind, strings.Join(vs, ", ")})
		}
	}
	if len(d.Matchers) == 0 {
		d.Matchers = [][2]string{{"domain_suffix", ""}}
	}
	return d
}

func ruleValues(r client.Rule, kind string) []string {
	switch kind {
	case "domain_suffix":
		return r.DomainSuffix
	case "domain":
		return r.Domain
	case "domain_keyword":
		return r.DomainKeyword
	case "geosite":
		return r.GeoSite
	case "ip_cidr":
		return r.IPCIDR
	case "geoip":
		return r.GeoIP
	case "process_name":
		return r.ProcessName
	case "port":
		out := make([]string, len(r.Port))
		for i, p := range r.Port {
			out[i] = strconv.Itoa(p)
		}
		return out
	}
	return nil
}

// ruleOf turns a draft back into a rule, as the web interface's
// cleanProxyRule: empty matchers are dropped, and ports that are not numbers.
func ruleOf(d draftRule) client.Rule {
	r := client.Rule{Outbound: d.Outbound, Disabled: d.Disabled}
	if r.Outbound == "" {
		r.Outbound = client.TargetProxy
	}
	for _, m := range d.Matchers {
		var vs []string
		for _, v := range strings.Split(m[1], ",") {
			if v = strings.TrimSpace(v); v != "" {
				vs = append(vs, v)
			}
		}
		if len(vs) == 0 {
			continue
		}
		switch m[0] {
		case "domain_suffix":
			r.DomainSuffix = append(r.DomainSuffix, vs...)
		case "domain":
			r.Domain = append(r.Domain, vs...)
		case "domain_keyword":
			r.DomainKeyword = append(r.DomainKeyword, vs...)
		case "geosite":
			r.GeoSite = append(r.GeoSite, vs...)
		case "ip_cidr":
			r.IPCIDR = append(r.IPCIDR, vs...)
		case "geoip":
			r.GeoIP = append(r.GeoIP, vs...)
		case "process_name":
			r.ProcessName = append(r.ProcessName, vs...)
		case "port":
			for _, v := range vs {
				if p, err := strconv.Atoi(v); err == nil {
					r.Port = append(r.Port, p)
				}
			}
		}
	}
	return r
}

func cloneDrafts(ds []draftRule) []draftRule {
	out := make([]draftRule, len(ds))
	for i, d := range ds {
		out[i] = draftRule{Matchers: slices.Clone(d.Matchers), Outbound: d.Outbound, Disabled: d.Disabled}
	}
	return out
}

// rulesPane is the web interface's routing rules.
func rulesPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	n := core.NewSignal(cx, note{})
	applying := core.NewSignal(cx, false)
	confirmPreset := core.NewSignal(cx, false)

	// draft is the list being edited; nil means "the service's own", so the
	// pane follows the service until somebody changes something.
	draft := core.NewSignalFunc(cx, []draftRule(nil), func(a, b []draftRule) bool { return false })
	saved := func() []draftRule {
		rs := k.st().ProxyRules
		out := make([]draftRule, len(rs))
		for i, r := range rs {
			out[i] = draftOf(r)
		}
		return out
	}
	rules := func() []draftRule {
		if d := draft.Get(); d != nil {
			return d
		}
		return saved()
	}
	edit := func(fn func([]draftRule) []draftRule) {
		cur := draft.GetUntracked()
		if cur == nil {
			rs := k.state.GetUntracked().State.ProxyRules
			cur = make([]draftRule, len(rs))
			for i, r := range rs {
				cur[i] = draftOf(r)
			}
		}
		draft.Set(fn(cloneDrafts(cur)))
		n.Set(note{Text: t("rules.dirty")})
	}
	apply := func() {
		ds := rules()
		next := make([]client.Rule, len(ds))
		for i, d := range ds {
			next[i] = ruleOf(d)
		}
		k.run(applying, n, t("rules.saved"), func(ctx context.Context, a *api) error {
			if err := a.SetProxyRules(ctx, next); err != nil {
				return err
			}
			k.app.Post(func() { draft.Set(nil) })
			return nil
		})
		n.Set(note{Text: t("rules.applying")})
	}
	preset := func() {
		ds := make([]draftRule, len(presetRules))
		for i, r := range presetRules {
			ds[i] = draftOf(r)
		}
		edit(func([]draftRule) []draftRule { return ds })
	}

	targets := func() []ui.Option[string] {
		opts := []ui.Option[string]{
			opt(client.TargetProxy, t("t.proxy")), opt(client.TargetAuto, t("t.auto")),
			opt(client.TargetDirect, t("t.direct")), opt(client.TargetBlock, t("t.block")),
		}
		for _, nd := range k.st().AllNodes {
			opts = append(opts, opt("node-"+nd.ID, t("t.nodePrefix")+nd.Name))
		}
		return opts
	}
	kinds := func() []ui.Option[string] {
		out := make([]ui.Option[string], len(proxyKinds))
		for i, kd := range proxyKinds {
			out[i] = opt(kd, t("m."+kd))
		}
		return out
	}

	strip := wrapRow(8,
		label(cx, func() string { return t("prules.order") }, dimText(12)),
		badge(cx, func() string { return t("prules.orderGateway") }, fixed(tagPrimary), false),
		label(cx, fixed("›"), dimText(12)),
		badge(cx, func() string { return t("prules.orderRules") }, fixed(tagPrimary), false),
		label(cx, fixed("›"), dimText(12)),
		badge(cx, func() string { return t("prules.orderFinal") }, fixed(tagPlain), false),
	)
	missing := func() string {
		var names []string
		for name := range k.st().RuleSetErrors {
			names = append(names, name)
		}
		sort.Strings(names)
		return strings.Join(names, ", ")
	}

	toolbar := wrapRow(8,
		act{TestID: "rules-add", Text: func() string { return t("rules.add") }, OnPress: func() {
			edit(func(ds []draftRule) []draftRule {
				return append(ds, draftRule{Matchers: [][2]string{{"domain_suffix", ""}}, Outbound: client.TargetProxy})
			})
		}},
		act{TestID: "rules-preset", Text: func() string { return t("prules.preset") }, OnPress: func() {
			if len(rules()) > 0 {
				confirmPreset.Set(true)
				return
			}
			preset()
		}},
		spacer(),
		act{TestID: "rules-revert", Kind: btnQuiet, Text: func() string { return t("rules.revert") }, OnPress: func() {
			draft.Set(nil)
			n.Set(note{})
		}},
		act{TestID: "rules-apply", Kind: btnPrimary, Text: func() string { return t("rules.apply") }, Disabled: applying.Get, OnPress: apply},
		noteView(cx, n),
	)

	type indexed struct {
		i int
		d draftRule
	}
	list := core.Show{
		When: func() bool { return len(rules()) == 0 },
		Then: func(cx *core.Scope) core.Node { return emptyState(cx, func() string { return t("prules.empty") }) },
		Else: func(cx *core.Scope) core.Node {
			return core.View{Style: core.Style{Gap: 8}, Children: []core.Node{core.Each(func() []indexed {
				ds := rules()
				out := make([]indexed, len(ds))
				for i, d := range ds {
					out[i] = indexed{i, d}
				}
				return out
			},
				// Rules have no identity of their own; their place is it.
				func(x indexed) int { return x.i },
				func(cx *core.Scope, item func() indexed, _ func() int) core.Node {
					return ruleCard(cx, k, func() int { return item().i }, func() draftRule { return item().d },
						func() int { return len(rules()) }, edit, kinds, targets)
				})}}
		},
	}

	return []core.Node{
		paneHeader(cx, func() string { return t("prules.title") }, func() string { return t("prules.sub") }),
		strip,
		banner(cx, "warn", func() bool { return modeOf(k) != client.ModeRule }, func() string {
			if modeOf(k) == client.ModeGlobal {
				return t("prules.modeGlobal")
			}
			return t("prules.modeDirect")
		}),
		banner(cx, "warn", func() bool { return missing() != "" }, func() string { return t("prules.setsMissing", missing()) }),
		toolbar,
		list,
		modal(cx, confirmPreset.Get, 460, "preset-confirm", func(cx *core.Scope) []core.Node {
			return []core.Node{
				modalTitle(cx, func() string { return t("prules.preset") }),
				label(cx, func() string { return t("prules.presetConfirm") }, func(p palette) core.Style {
					return core.Style{FontSize: 13, Color: p.dim, LineHeightMultiple: 1.6}
				}),
				row(8, spacer(),
					act{Kind: btnQuiet, Text: func() string { return t("nodes.cancel") }, OnPress: func() { confirmPreset.Set(false) }},
					act{TestID: "preset-confirm-yes", Kind: btnPrimary, Text: func() string { return t("prules.preset") },
						OnPress: func() { confirmPreset.Set(false); preset() }},
				),
			}
		}),
	}
}

// ruleCard is a rule: its number, its matchers, and its
// outbound and actions beside them.
func ruleCard(cx *core.Scope, k *ctl, index func() int, rule func() draftRule, count func() int,
	edit func(func([]draftRule) []draftRule), kinds, targets func() []ui.Option[string]) core.Node {
	t := k.t
	type matcher struct {
		j    int
		kind string
		text string
	}
	matchers := func() []matcher {
		ms := rule().Matchers
		out := make([]matcher, len(ms))
		for j, m := range ms {
			out[j] = matcher{j, m[0], m[1]}
		}
		return out
	}
	change := func(fn func(d *draftRule)) {
		i := index()
		edit(func(ds []draftRule) []draftRule { fn(&ds[i]); return ds })
	}

	body := core.View{Style: core.Style{Gap: 6, FlexGrow: 1, FlexShrink: core.Shrink(1), MinWidth: core.Pt(0)}, Children: []core.Node{
		core.Each(matchers, func(m matcher) int { return m.j }, func(cx *core.Scope, m func() matcher, _ func() int) core.Node {
			// The field keeps its own text while it is typed in: writing it
			// back on every key would draw the card again under the caret.
			text := core.NewSignal(cx, m().text)
			cx.Effect(func() { text.Set(m().text) })
			return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 8}, Children: []core.Node{
				choice(cx, kinds, func() string { return m().kind }, func(kind string) {
					j := m().j
					change(func(d *draftRule) { d.Matchers[j][0] = kind })
				}, 140, "rule-kind", func() string { return t("rules.matcher") }),
				field{Value: text.Get, Mono: true, TestID: "rule-value",
					OnChange: func(s string) {
						text.Set(s)
						j := m().j
						change(func(d *draftRule) { d.Matchers[j][1] = s })
					},
					Placeholder: func() string {
						switch kd := m().kind; kd {
						case "ip_cidr", "port", "geosite", "geoip", "process_name":
							return t("ph." + kd)
						}
						return t("ph.domain")
					},
					Label: func() string { return t("m." + m().kind) }},
				act{Kind: btnQuiet, Text: fixed("✕"), Disabled: func() bool { return len(rule().Matchers) <= 1 }, OnPress: func() {
					j := m().j
					change(func(d *draftRule) { d.Matchers = slices.Delete(d.Matchers, j, j+1) })
				}},
			}}
		}),
		core.View{Style: core.Style{AlignItems: core.AlignStart}, Children: []core.Node{
			act{Kind: btnQuiet, Small: true, Text: func() string { return t("rules.matcher") }, OnPress: func() {
				change(func(d *draftRule) {
					used := map[string]bool{}
					for _, m := range d.Matchers {
						used[m[0]] = true
					}
					for _, kd := range proxyKinds {
						if !used[kd] {
							d.Matchers = append(d.Matchers, [2]string{kd, ""})
							return
						}
					}
				})
			}},
		}},
	}}

	side := core.View{Style: core.Style{Gap: 6, Width: core.Pt(190), FlexShrink: core.Shrink(0)}, Children: []core.Node{
		choice(cx, func() []ui.Option[string] {
			opts := targets()
			cur := rule().Outbound
			for _, o := range opts {
				if o.Value == cur {
					return opts
				}
			}
			return append(opts, opt(cur, cur))
		}, func() string { return rule().Outbound }, func(v string) { change(func(d *draftRule) { d.Outbound = v }) },
			190, "rule-outbound", func() string { return t("req.colOut") }),
		core.View{Style: core.Style{Direction: core.Row, JustifyContent: core.JustifyEnd, Gap: 4}, Children: []core.Node{
			act{Kind: btnQuiet, Small: true, Text: fixed("↑"), Disabled: func() bool { return index() == 0 }, OnPress: func() {
				i := index()
				edit(func(ds []draftRule) []draftRule { ds[i-1], ds[i] = ds[i], ds[i-1]; return ds })
			}},
			act{Kind: btnQuiet, Small: true, Text: fixed("↓"), Disabled: func() bool { return index() >= count()-1 }, OnPress: func() {
				i := index()
				edit(func(ds []draftRule) []draftRule { ds[i], ds[i+1] = ds[i+1], ds[i]; return ds })
			}},
			act{Kind: btnQuiet, Small: true, Text: func() string {
				if rule().Disabled {
					return t("rules.enable")
				}
				return t("rules.disable")
			}, OnPress: func() { change(func(d *draftRule) { d.Disabled = !d.Disabled }) }},
			act{Kind: btnQuiet, Small: true, Text: func() string { return t("rules.delete") }, OnPress: func() {
				i := index()
				edit(func(ds []draftRule) []draftRule { return slices.Delete(ds, i, i+1) })
			}},
		}},
	}}

	return core.View{
		TestID: "rule",
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Direction: core.Row, AlignItems: core.AlignStart, Gap: 10, Background: p.surface,
				BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg, Padding: core.Edges{Top: 10, Bottom: 10, Left: 12, Right: 12}, Shadows: shadowSm(p)}
			if rule().Disabled {
				s.Opacity, s.BorderStyle = core.Alpha(0.55), core.BorderDashed
			}
			return s
		},
		Children: []core.Node{
			label(cx, func() string { return strconv.Itoa(index() + 1) }, func(p palette) core.Style {
				return core.Style{FontSize: 11, FontFamily: mono, Color: p.faint, Padding: core.Edges{Top: 8}, MinWidth: core.Pt(18), TextAlign: core.TextAlignRight}
			}),
			body,
			side,
		},
	}
}
