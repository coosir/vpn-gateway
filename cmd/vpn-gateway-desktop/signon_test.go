//go:build desktop

package main

import (
	"strings"
	"testing"

	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
)

func TestACookieIsTheGatewaysWhenItsDomainCoversTheHost(t *testing.T) {
	for _, c := range []struct {
		host, domain string
		want         bool
	}{
		{"vpn.example.com", "vpn.example.com", true},
		{"vpn.example.com", ".example.com", true},
		{"vpn.example.com", "example.com", true},
		{"VPN.Example.com", ".EXAMPLE.com", true},
		// The identity provider's cookies are not the answer, even with the
		// same name.
		{"vpn.example.com", "login.microsoftonline.com", false},
		{"vpn.example.com", "ple.com", false},
		{"vpn.example.com", "other.vpn.example.com", false},
		{"vpn.example.com", "", false},
	} {
		if got := domainMatches(c.host, c.domain); got != c.want {
			t.Errorf("domainMatches(%q, %q) = %v, want %v", c.host, c.domain, got, c.want)
		}
	}
}

// Only questions that name the cookie and the address get a window; the rest
// are the console's to ask.
func TestOnlySignOnsGetAWindow(t *testing.T) {
	got := signOnsOf([]ui.PromptView{
		{ID: "a", CookieName: "webvpn", URL: "https://vpn.example/+CSCOE+/saml/sp/login"},
		{ID: "b", URL: "https://vpn.example/"},
		{ID: "c", CookieName: "webvpn"},
	})
	if len(got) != 1 || got["a"].ID != "a" {
		t.Errorf("windows for %v", got)
	}
}

func TestTheClosingPageEscapesWhatTheServiceSaid(t *testing.T) {
	page := signOnPage(`refused: <script>x</script>`)
	if strings.Contains(page, "<script>x") {
		t.Errorf("the message was written into the page unescaped:\n%s", page)
	}
}

func TestLinksInTheLogCarryNoToken(t *testing.T) {
	got := redactLink("http://127.0.0.1:8645/?token=s3cret")
	if strings.Contains(got, "s3cret") || !strings.Contains(got, "127.0.0.1:8645") {
		t.Errorf("logged as %q", got)
	}
}
