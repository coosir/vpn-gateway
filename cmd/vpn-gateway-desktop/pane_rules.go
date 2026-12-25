//go:build desktop

package main

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// ruleKinds are what a rule can match on, in the order they are shown.
var ruleKinds = []string{"domain_suffix", "domain", "domain_keyword", "ip_cidr", "port", "process_name"}

func ruleValues(r client.Rule, kind string) []string {
	switch kind {
	case "domain_suffix":
		return r.DomainSuffix
	case "domain":
		return r.Domain
	case "domain_keyword":
		return r.DomainKeyword
	case "ip_cidr":
		return r.IPCIDR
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

// rulesPane is what decides which traffic goes into a tunnel: the rules from
// the configuration, then the ones the tunnels hand down. Each can be
// switched off, and that is applied at once.
func rulesPane(cx *core.Scope, k *ctl) []core.Node {
	t := k.t
	busy := core.NewSignal(cx, false)
	rules := func() []client.Rule { return k.st().Rules }

	flip := func(i int) {
		next := slices.Clone(k.state.GetUntracked().State.Rules)
		if i >= len(next) {
			return
		}
		next[i].Disabled = !next[i].Disabled
		k.run(busy, nil, "", func(ctx context.Context, a *api) error { return a.SetRules(ctx, next) })
	}

	type indexed struct {
		i int
		r client.Rule
	}
	return []core.Node{
		paneHeader(cx, func() string { return t("rules.title") }, func() string { return t("rules.sub") }),
		core.Show{
			When: func() bool { return len(rules()) == 0 },
			Then: func(cx *core.Scope) core.Node { return emptyState(cx, func() string { return t("rules.empty") }) },
			Else: func(cx *core.Scope) core.Node {
				return core.View{Style: core.Style{Gap: 10}, Children: []core.Node{core.Each(func() []indexed {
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
						return ruleCard(cx, k, func() client.Rule { return item().r }, busy.Get, func() { flip(item().i) })
					})}}
			},
		},
	}
}

// ruleCard is a rule: where it came from, where it sends, and what it
// matches.
func ruleCard(cx *core.Scope, k *ctl, rule func() client.Rule, busy func() bool, flip func()) core.Node {
	t := k.t
	target := func() string {
		switch to := rule().Tunnel; to {
		case client.TargetDirect, client.TargetBlock:
			return t("t." + to)
		default:
			return to
		}
	}
	kinds := func() []string {
		var out []string
		for _, kind := range ruleKinds {
			if len(ruleValues(rule(), kind)) > 0 {
				out = append(out, kind)
			}
		}
		return out
	}
	return core.View{
		TestID: "rule",
		StyleFunc: func() core.Style {
			p := pal(cx)
			s := core.Style{Gap: 10, Background: p.surface, BorderWidth: 1, BorderColor: p.hair, CornerRadius: radiusLg,
				Padding: core.Edges{Top: 14, Bottom: 14, Left: 16, Right: 16}, Shadows: shadowSm(p)}
			if rule().Disabled {
				s.Opacity, s.BorderStyle, s.Background = core.Alpha(0.55), core.BorderDashed, p.bg
			}
			return s
		},
		Children: []core.Node{
			core.View{StyleFunc: func() core.Style {
				return core.Style{Direction: core.Row, AlignItems: core.AlignCenter, Gap: 6,
					Padding: core.Edges{Bottom: 8}, Borders: core.Edges{Bottom: 1}, BorderColor: pal(cx).hair}
			}, Children: []core.Node{
				badge(cx, func() string {
					if rule().Auto {
						return t("rules.auto")
					}
					return t("rules.custom")
				}, func() string {
					if rule().Auto {
						return tagPrimary
					}
					return tagPlain
				}, false),
				label(cx, fixed("→"), dimText(12)),
				badge(cx, target, fixed(tagPlain), false),
				core.Show{When: func() bool { return rule().Disabled }, Then: func(cx *core.Scope) core.Node {
					return badge(cx, func() string { return t("rules.disabled") }, fixed(tagDown), false)
				}},
				spacer(),
				act{TestID: "rule-toggle", Kind: btnQuiet, Small: true, Disabled: busy, OnPress: flip, Text: func() string {
					if rule().Disabled {
						return t("rules.enable")
					}
					return t("rules.disable")
				}},
			}},
			core.Each(kinds, func(kind string) string { return kind }, func(cx *core.Scope, kind func() string, _ func() int) core.Node {
				return core.View{Style: core.Style{Direction: core.Row, AlignItems: core.AlignStart, Gap: 8}, Children: []core.Node{
					label(cx, func() string { return t("m."+kind()) + ":" }, dimText(12.5)),
					growing(label(cx, func() string { return strings.Join(ruleValues(rule(), kind()), ", ") },
						monoText(12, func(p palette) core.Color { return p.ink }))),
				}}
			}),
			core.Show{When: func() bool { return rule().Auto }, Then: func(cx *core.Scope) core.Node {
				return label(cx, func() string { return t("rules.autoHint") }, dimText(11.5))
			}},
		},
	}
}
