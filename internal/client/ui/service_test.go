package ui

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
)

func TestServiceStatusNeedsTheToken(t *testing.T) {
	_, _, _, srv := testServer(t)
	if resp := do(t, srv, http.MethodGet, "/api/service", "", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("GET /api/service without a token returned %d, want 401", resp.StatusCode)
	}
}

// The desktop application installs and removes the service natively. This
// interface is what the service serves, so it offers none of that: a page
// that asked it to would be asking the process answering to take itself away.
func TestTheInterfaceDoesNotManageTheService(t *testing.T) {
	_, _, _, srv := testServer(t)

	resp := do(t, srv, http.MethodGet, "/api/service", "tok", "")
	defer resp.Body.Close()
	var st serviceStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st.Supported {
		t.Error("the page was told it can manage the service")
	}

	for _, path := range []string{"/api/service/install", "/api/service/uninstall", "/api/service/start"} {
		if resp := do(t, srv, http.MethodPost, path, "tok", ""); resp.StatusCode/100 == 2 {
			t.Errorf("POST %s answered %d; nothing should install or remove the service from here", path, resp.StatusCode)
		}
	}
}

func TestServiceLinkPathSitsBesideTheConfiguration(t *testing.T) {
	// The application looks here for the service, so both sides have to work
	// it out the same way.
	got := ServiceLinkPath("/Users/someone/Library/Application Support/vpn-gateway/client.yaml")
	want := filepath.Join("/Users/someone/Library/Application Support/vpn-gateway", "service-link")
	if got != want {
		t.Errorf("link path = %q, want %q", got, want)
	}
}
