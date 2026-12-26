package client

import (
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Builds 0070 to 0098 were also an ordinary proxy client, with nodes,
// subscriptions and rules of their own in the same file. That is gone, and
// those files still have to load: a configuration refused over a setting that
// no longer means anything is a machine off its intranet.
//
// What it held is passed over rather than deleted. Somebody's nodes and the
// address of their subscription are not this program's to throw away, and
// SaveSettings leaves alone what it does not own.
var (
	retiredKeys = []string{
		"gateway_disabled", "mode", "proxy_rules", "request_log",
		"subscriptions", "custom_nodes", "selected_node",
	}
	retiredDNSKeys  = []string{"remote"}
	retiredRuleKeys = []string{"geosite", "geoip", "outbound"}
	// Until build 0100 the interface was also a page, and this opened it.
	retiredUIKeys = []string{"open"}
)

// withoutRetired is a configuration file without the settings this version no
// longer has. A file with none of them comes back as it was, so that an error
// about it names the line somebody will find it on.
func withoutRetired(raw []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return raw, nil
	}
	root := doc.Content[0]
	found := dropKeys(root, retiredKeys)
	if dns := mappingValue(root, "dns"); dns != nil {
		found = dropKeys(dns, retiredDNSKeys) || found
	}
	if ui := mappingValue(root, "ui"); ui != nil {
		found = dropKeys(ui, retiredUIKeys) || found
	}
	if rules := mappingValue(root, "rules"); rules != nil && rules.Kind == yaml.SequenceNode {
		var kept []*yaml.Node
		for _, r := range rules.Content {
			if retiredTarget(r) {
				found = true
				continue
			}
			if dropKeys(r, retiredRuleKeys) {
				found = true
				if !hasMatcherKey(r) {
					// It matched by rule set alone, and there are none now.
					continue
				}
			}
			kept = append(kept, r)
		}
		rules.Content = kept
	}
	if !found {
		return raw, nil
	}
	return yaml.Marshal(&doc)
}

// retiredTarget reports whether a rule sends to a proxy node, or the group of
// them, which were briefly kept among the gateway's rules.
func retiredTarget(rule *yaml.Node) bool {
	t := mappingValue(rule, "tunnel")
	return t != nil && (t.Value == "proxy" || strings.HasPrefix(t.Value, "node-") || strings.HasPrefix(t.Value, "node:"))
}

func hasMatcherKey(rule *yaml.Node) bool {
	for _, key := range []string{"domain", "domain_suffix", "domain_keyword", "ip_cidr", "port", "process_name"} {
		if mappingValue(rule, key) != nil {
			return true
		}
	}
	return false
}

func mappingValue(m *yaml.Node, key string) *yaml.Node {
	if m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// dropKeys takes keys out of a mapping and reports whether it had any.
func dropKeys(m *yaml.Node, keys []string) bool {
	if m.Kind != yaml.MappingNode {
		return false
	}
	var kept []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if !slices.Contains(keys, m.Content[i].Value) {
			kept = append(kept, m.Content[i], m.Content[i+1])
		}
	}
	found := len(kept) != len(m.Content)
	m.Content = kept
	return found
}
