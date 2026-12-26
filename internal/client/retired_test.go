package client

import (
	"os"
	"strings"
	"testing"
)

const withProxySettings = `# mine
bundle: /etc/vpn-gateway/client.json
gateway_disabled: true
mode: global
proxy: {enabled: true}
dns:
  default: local
  remote: https://1.1.1.1/dns-query
request_log: {enabled: true, limit: 200}
selected_node: hk
custom_nodes:
  # the good one
  - {id: hk, name: HK, type: vless, server: hk.example.com, port: 443, uuid: u}
subscriptions:
  - {id: s, name: Air, url: "https://sub.example/x"}
proxy_rules:
  - {geosite: [cn], outbound: direct}
rules:
  - domain_suffix: [corp.example.com]
    geosite: [corp]
    tunnel: office
  - geosite: [cn]
    tunnel: office
  - domain_suffix: [google.com]
    tunnel: proxy
  - domain_suffix: [youtube.com]
    tunnel: node-hk
`

// A file from when the client was also an ordinary proxy still loads, with
// its gateway, and saving over it does not throw away what it had.
func TestAFileWithProxySettingsStillLoads(t *testing.T) {
	path := writeClientConfig(t, withProxySettings)
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bundle == "" || len(cfg.Rules) != 1 || cfg.Rules[0].Tunnel != "office" || len(cfg.Rules[0].DomainSuffix) != 1 {
		t.Errorf("bundle %q, rules %+v", cfg.Bundle, cfg.Rules)
	}

	cfg.OnFailure = TargetBlock
	if err := SaveSettings(path, cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# mine", "# the good one", "hk.example.com", "https://sub.example/x", "proxy_rules:", "on_failure: block"} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%q is gone from the file:\n%s", want, raw)
		}
	}
	if again, err := LoadConfig(path); err != nil || again.OnFailure != TargetBlock {
		t.Errorf("the saved file: %+v, %v", again, err)
	}
}

// ui.open opened the page the interface used to be. The sample configuration
// had it, so a great many files do.
func TestAFileThatOpenedThePageStillLoads(t *testing.T) {
	cfg, err := LoadConfig(writeClientConfig(t, "proxy: {enabled: true}\nui:\n  enabled: true\n  listen: 127.0.0.1:9999\n  open: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UI.Enabled || cfg.UI.Listen != "127.0.0.1:9999" {
		t.Errorf("ui = %+v", cfg.UI)
	}
}

// Passing over what is retired must not pass over what is misspelt.
func TestAnUnknownSettingIsStillRefused(t *testing.T) {
	for _, extra := range []string{"on_failur: block\n", "mode: rule\non_failur: block\n"} {
		_, err := LoadConfig(writeClientConfig(t, "proxy: {enabled: true}\n"+extra))
		if err == nil || !strings.Contains(err.Error(), "on_failur") {
			t.Errorf("err = %v, want it to name the setting", err)
		}
	}
}

func TestABundleIsNotRequiredToLoad(t *testing.T) {
	if _, err := LoadConfig(writeClientConfig(t, "proxy: {enabled: true}\n")); err != nil {
		t.Errorf("a configuration without a bundle was refused: %v", err)
	}
}
