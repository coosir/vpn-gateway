//go:build desktop

package main

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// The node form is the web interface's: one table of fields, each shown for
// the protocols (and the transport, and "tls" for optional TLS) it belongs
// to.

type fieldKind uint8

const (
	kindText fieldKind = iota
	kindNumber
	kindSelect
	kindSwitch
)

type nodeField struct {
	key         string
	label       string // a string key, or the label itself when it has no key
	kind        fieldKind
	types       string // the tokens it shows for; empty is always
	wide        bool
	placeholder string
	options     [][2]string // value, label
	advanced    bool
}

var nodeTypes = [][2]string{
	{"vless", "VLESS"}, {"vmess", "VMess"}, {"trojan", "Trojan"}, {"shadowsocks", "Shadowsocks"},
	{"hysteria2", "Hysteria2"}, {"tuic", "TUIC"}, {"anytls", "AnyTLS"}, {"socks", "SOCKS5"}, {"http", "HTTP"},
}

// tlsOptional are the protocols TLS is a choice for.
var tlsOptional = map[string]bool{"vmess": true, "vless": true, "http": true}

var nodeFields = []nodeField{
	{key: "name", label: "nodes.nodeName", placeholder: "HongKong-01"},
	{key: "server", label: "nodes.server", placeholder: "example.com"},
	{key: "port", label: "nodes.port", kind: kindNumber, placeholder: "443"},
	{key: "uuid", label: "nodes.uuid", types: "vless vmess tuic", wide: true, placeholder: "b831381d-6324-4d53-ad4f-8cda48b30811"},
	{key: "username", label: "nodes.username", types: "socks http"},
	{key: "password", label: "nodes.password", types: "trojan shadowsocks hysteria2 tuic anytls socks http"},
	{key: "method", label: "nodes.method", kind: kindSelect, types: "shadowsocks", options: opts1(
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
		"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "none")},
	{key: "security", label: "nodes.security", kind: kindSelect, types: "vmess",
		options: append([][2]string{{"", "auto"}}, opts1("aes-128-gcm", "chacha20-poly1305", "none", "zero")...)},
	{key: "alter_id", label: "nodes.alterId", kind: kindNumber, types: "vmess", placeholder: "0"},
	{key: "flow", label: "nodes.flow", kind: kindSelect, types: "vless", options: [][2]string{{"", "—"}, {"xtls-rprx-vision", "xtls-rprx-vision"}}},
	{key: "tls", label: "TLS", kind: kindSwitch, types: "vmess vless http socks"},
	{key: "sni", label: "nodes.sni", types: "trojan hysteria2 tuic anytls tls", placeholder: "example.com"},
	{key: "allow_insecure", label: "nodes.allowInsecure", kind: kindSwitch, types: "trojan hysteria2 tuic anytls tls"},
	{key: "transport", label: "nodes.transport", kind: kindSelect, types: "trojan vmess vless", wide: true, options: [][2]string{
		{"", "TCP"}, {"ws", "WebSocket"}, {"grpc", "gRPC"}, {"http", "HTTP/2"}, {"httpupgrade", "HTTPUpgrade"}}},
	{key: "path", label: "nodes.path", types: "ws http httpupgrade", placeholder: "/"},
	{key: "host", label: "nodes.host", types: "ws http httpupgrade"},
	{key: "service_name", label: "nodes.serviceName", types: "grpc", wide: true},
	{key: "plugin", label: "nodes.plugin", types: "shadowsocks", placeholder: "obfs-local"},
	{key: "plugin_opts", label: "nodes.pluginOpts", types: "shadowsocks", placeholder: "obfs=http;obfs-host=example.com"},
	{key: "obfs", label: "nodes.obfs", kind: kindSelect, types: "hysteria2", options: [][2]string{{"", "—"}, {"salamander", "salamander"}}},
	{key: "obfs_password", label: "nodes.obfsPassword", types: "hysteria2"},
	{key: "up_mbps", label: "nodes.upMbps", kind: kindNumber, types: "hysteria2"},
	{key: "down_mbps", label: "nodes.downMbps", kind: kindNumber, types: "hysteria2"},
	{key: "congestion_control", label: "nodes.congestion", kind: kindSelect, types: "tuic", options: [][2]string{{"", "cubic"}, {"bbr", "bbr"}, {"new_reno", "new_reno"}}},
	{key: "udp_relay_mode", label: "nodes.udpRelay", kind: kindSelect, types: "tuic", options: [][2]string{{"", "native"}, {"quic", "quic"}}},
	{key: "alpn", label: "nodes.alpn", advanced: true, placeholder: "h2,http/1.1"},
	{key: "fingerprint", label: "nodes.fingerprint", kind: kindSelect, advanced: true, options: append([][2]string{{"", "—"}},
		opts1("chrome", "firefox", "safari", "ios", "edge", "random")...)},
	{key: "reality_public_key", label: "nodes.realityKey", types: "vless", wide: true, advanced: true},
	{key: "reality_short_id", label: "nodes.realityShortId", types: "vless", advanced: true},
}

// wideColumn spans a field across the form.
var wideColumn, _ = core.ParseGridLines("1 / -1")

// advancedTypes are the tokens the TLS section shows for.
const advancedTypes = "trojan hysteria2 tuic anytls tls"

func opts1(vs ...string) [][2]string {
	out := make([][2]string, len(vs))
	for i, v := range vs {
		out[i] = [2]string{v, v}
	}
	return out
}

// formValues is the form's state: every field as text, switches "1" or "".
type formValues map[string]string

// tokens are what decides which fields show.
func (v formValues) tokens() map[string]bool {
	typ := v["type"]
	tok := map[string]bool{typ: true}
	if tr := v["transport"]; tr != "" && (typ == "trojan" || typ == "vmess" || typ == "vless") {
		tok[tr] = true
	}
	if tlsOptional[typ] && v["tls"] != "" {
		tok["tls"] = true
	}
	return tok
}

func shownFor(types string, tok map[string]bool) bool {
	if types == "" {
		return true
	}
	for _, t := range strings.Fields(types) {
		if tok[t] {
			return true
		}
	}
	return false
}

// valuesOfNode fills the form from a node, as the web interface's
// fillNodeForm.
func valuesOfNode(n *client.CustomNode) formValues {
	v := formValues{"type": "vless", "port": "443", "method": "2022-blake3-aes-128-gcm"}
	if n == nil {
		return v
	}
	raw, _ := json.Marshal(n)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, f := range nodeFields {
		switch x := m[f.key].(type) {
		case string:
			v[f.key] = x
		case float64:
			if x != 0 {
				v[f.key] = strconv.FormatFloat(x, 'f', -1, 64)
			}
		case bool:
			if x {
				v[f.key] = "1"
			}
		case []any:
			parts := make([]string, 0, len(x))
			for _, p := range x {
				if s, ok := p.(string); ok {
					parts = append(parts, s)
				}
			}
			v[f.key] = strings.Join(parts, ",")
		}
	}
	if n.Type != "" {
		v["type"] = n.Type
	}
	if v["port"] == "" {
		v["port"] = "443"
	}
	v["method"], v["security"] = "2022-blake3-aes-128-gcm", ""
	if n.Type == "shadowsocks" && n.Method != "" {
		v["method"] = n.Method
	}
	if n.Type == "vmess" {
		v["security"] = n.Method
	}
	return v
}

// nodeOfValues reads the form, as the web interface's readNodeForm: fields
// hidden for the protocol are left out.
func nodeOfValues(v formValues) map[string]any {
	tok := v.tokens()
	typ := v["type"]
	n := map[string]any{"type": typ}
	for _, f := range nodeFields {
		if f.key == "method" || f.key == "security" || f.key == "tls" || f.key == "allow_insecure" || f.key == "alpn" {
			continue
		}
		if !shownFor(f.types, tok) || (f.advanced && !shownFor(advancedTypes, tok)) {
			continue
		}
		val := strings.TrimSpace(v[f.key])
		if val == "" {
			continue
		}
		if f.kind == kindNumber {
			if num, err := strconv.Atoi(val); err == nil && num != 0 {
				n[f.key] = num
			}
			continue
		}
		n[f.key] = val
	}
	n["name"] = strings.TrimSpace(v["name"])
	n["server"] = strings.TrimSpace(v["server"])
	if typ == "shadowsocks" {
		n["method"] = v["method"]
	}
	if typ == "vmess" && v["security"] != "" {
		n["method"] = v["security"]
	}
	if tlsOptional[typ] || typ == "socks" {
		n["tls"] = v["tls"] != ""
	}
	n["allow_insecure"] = v["allow_insecure"] != ""
	var alpn []string
	for _, a := range strings.Split(v["alpn"], ",") {
		if a = strings.TrimSpace(a); a != "" {
			alpn = append(alpn, a)
		}
	}
	if len(alpn) > 0 {
		n["alpn"] = alpn
	}
	if _, ok := n["reality_public_key"]; ok {
		n["tls"] = true
	}
	return n
}

// nodeForm draws the form over vals.
func nodeForm(cx *core.Scope, t func(string, ...any) string, vals *core.Signal[formValues]) core.Node {
	get := func(key string) func() string { return func() string { return vals.Get()[key] } }
	set := func(key string) func(string) {
		return func(s string) {
			next := formValues{}
			for k, v := range vals.GetUntracked() {
				next[k] = v
			}
			next[key] = s
			vals.Set(next)
		}
	}
	name := func(f nodeField) func() string {
		return func() string {
			if strings.Contains(f.label, ".") {
				return t(f.label)
			}
			return f.label
		}
	}
	control := func(f nodeField) core.Node {
		switch f.kind {
		case kindSelect:
			options := f.options
			return choice(cx, func() []ui.Option[string] {
				out := make([]ui.Option[string], len(options))
				for i, o := range options {
					out[i] = opt(o[0], o[1])
				}
				return out
			}, get(f.key), set(f.key), 0, "node-"+f.key, name(f))
		case kindSwitch:
			return row(8,
				onOff{TestID: "node-" + f.key, Label: name(f), Checked: func() bool { return vals.Get()[f.key] != "" },
					OnChange: func(on bool) {
						if on {
							set(f.key)("1")
						} else {
							set(f.key)("")
						}
					}},
				growing(label(cx, name(f), inkText(12, core.FontWeightNormal))),
			)
		}
		return field{Value: get(f.key), OnChange: set(f.key), Placeholder: fixed(f.placeholder), Label: name(f),
			TestID: "node-" + f.key, Mono: f.key != "name"}
	}
	cell := func(f nodeField) core.Node {
		tok := func() map[string]bool { return vals.Get().tokens() }
		return core.Show{
			When: func() bool { return shownFor(f.types, tok()) },
			Then: func(cx *core.Scope) core.Node {
				st := core.Style{Gap: 4, MinWidth: core.Pt(0)}
				if f.wide {
					st.GridColumn = wideColumn
				}
				if f.kind == kindSwitch {
					st.Padding = core.Edges{Top: 18}
					return core.View{Style: st, Children: []core.Node{control(f)}}
				}
				return core.View{Style: st, Children: []core.Node{smallLabel(cx, name(f)), control(f)}}
			},
		}
	}

	var main, advanced []core.Node
	main = append(main, core.View{Style: core.Style{Gap: 4}, Children: []core.Node{
		smallLabel(cx, func() string { return t("nodes.type") }),
		choice(cx, func() []ui.Option[string] {
			out := make([]ui.Option[string], len(nodeTypes))
			for i, o := range nodeTypes {
				out[i] = opt(o[0], o[1])
			}
			return out
		}, get("type"), set("type"), 0, "node-type", func() string { return t("nodes.type") }),
	}})
	for _, f := range nodeFields {
		if f.advanced {
			advanced = append(advanced, cell(f))
		} else {
			main = append(main, cell(f))
		}
	}
	grid := func(children []core.Node) core.Node {
		return core.View{Style: core.Style{Display: core.DisplayGrid, GridTemplateColumns: "1fr 1fr", ColumnGap: 12, RowGap: 10},
			Children: children}
	}
	openAdvanced := core.NewSignal(cx, false)
	return column(10,
		grid(main),
		core.Show{
			When: func() bool { return shownFor(advancedTypes, vals.Get().tokens()) },
			Then: func(cx *core.Scope) core.Node {
				return column(10,
					core.View{
						Role: core.RoleButton, TestID: "node-advanced", Focusable: func() bool { return true },
						OnPress: func(core.PressEvent) { openAdvanced.Set(!openAdvanced.GetUntracked()) },
						Style:   core.Style{Cursor: core.CursorPointer},
						Children: []core.Node{label(cx, func() string {
							mark := "▸ "
							if openAdvanced.Get() {
								mark = "▾ "
							}
							return mark + t("nodes.advancedTLS")
						}, func(p palette) core.Style {
							return core.Style{FontSize: 12, FontWeight: core.FontWeightSemibold, Color: p.dim}
						})},
					},
					core.Show{When: openAdvanced.Get, Then: func(cx *core.Scope) core.Node { return grid(advanced) }},
				)
			},
		},
	)
}
