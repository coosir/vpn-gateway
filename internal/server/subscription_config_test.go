package server

import "testing"

func TestSubscriptionEndpointValidation(t *testing.T) {
	for _, cfg := range []SubscriptionConfig{{}, {"https://subscriptions.example.com:8443", "vpn.example.com:443"}, {"https://subscriptions.example.com", "[2001:db8::1]:443"}} {
		if err := cfg.Validate(); err != nil {
			t.Errorf("valid config rejected: %+v: %v", cfg, err)
		}
	}
	for _, cfg := range []SubscriptionConfig{
		{"http://example.com", "vpn.example.com:443"},
		{"https://user:pass@example.com", "vpn.example.com:443"},
		{"https://example.com/sub", "vpn.example.com:443"},
		{"https://example.com?token=x", "vpn.example.com:443"},
		{"https://example.com", "vpn.example.com:0"},
		{"https://example.com", "vpn.example.com:65536"},
		{"https://example.com", "vpn.example.com, skip-cert-verify=true:443"},
		{"https://example.com", "vpn.example.com\n[Rule]:443"},
		{"", "vpn.example.com:443"},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("bad config accepted: %+v", cfg)
		}
	}
}
