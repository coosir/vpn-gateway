package client

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// A tunnel switched off on the server is named, so it can be shown, and kept
// out of what routing is built from.
func TestADisabledTunnelIsNamedButNotRouted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"name":"old","disabled":true,"trojan_password":"p"},{"name":"office","wanted":true,"trojan_password":"p"},{"name":"idle","trojan_password":"p"}]`))
	}))
	defer srv.Close()
	tunnels, disabled, err := fetchTunnels(context.Background(), NewAPI(srv.URL, "tok"), nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if len(tunnels) != 2 || tunnels[0].Name != "idle" || tunnels[1].Name != "office" || !slices.Equal(disabled, []string{"old"}) {
		t.Errorf("tunnels %+v, disabled %v", tunnels, disabled)
	}
}
