package api

import (
	"net/http"
	"testing"

	"github.com/vpn-gateway/vpn-gateway/internal/server"
)

func TestUpdatingAnImageNeedsAnAdministrator(t *testing.T) {
	ts := vncServer(t, server.TunnelConfig{Name: "fct", Provider: "mock", Image: "i", DataPort: 21000, ControlPort: 21001})
	res, err := http.Post(ts.URL+"/api/v1/admin/tunnels/fct/image", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d without a token, want 401", res.StatusCode)
	}
}

func TestUpdatingAnUnknownTunnelsImage(t *testing.T) {
	ts := vncServer(t)
	if code, _ := call(t, ts, "POST", "/api/v1/admin/tunnels/nope/image", nil); code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", code)
	}
}

func TestATunnelWithoutAContainerHasNoImageToUpdate(t *testing.T) {
	ts := vncServer(t, server.TunnelConfig{Name: "here", Provider: "direct"})
	code, out := call(t, ts, "POST", "/api/v1/admin/tunnels/here/image", nil)
	if code != http.StatusBadGateway || out["error"] == nil {
		t.Fatalf("status %d %v, want a refusal", code, out)
	}
}
