package forticlient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/coder/websocket"
)

// FortiClient's window is a web page on a service FortiClient runs on
// loopback: it lists the VPNs over HTTP (GET /vpn) and connects one by
// sending {"type":"FCT_VPN_CONNECT"} over the service's websocket. Nothing on
// that service asks who is calling, so the agent, in the same container, can
// press Connect the same way the window does -- and for a SAML VPN that is
// the only way there is, since the CLI refuses one.
//
// The service picks its port when it starts and writes it to this file.
var servicePortFile = "/var/run/forticlient/service_port"

// fctAPI talks to that service.
type fctAPI struct {
	base string // http://127.0.0.1:<port>
}

func newFCTAPI() (*fctAPI, error) {
	b, err := os.ReadFile(servicePortFile)
	if err != nil {
		return nil, fmt.Errorf("FortiClient's service is not up: %w", err)
	}
	port := strings.TrimSpace(string(b))
	if port == "" {
		return nil, errors.New("FortiClient's service has not written its port yet")
	}
	return &fctAPI{base: "http://127.0.0.1:" + port}, nil
}

// vpnProfile is the part of a GET /vpn entry this needs.
type vpnProfile struct {
	Name      string `json:"connection_name"`
	Type      string `json:"type"`
	Corporate bool   `json:"corporate"`
	Default   bool   `json:"default"`
}

func (f *fctAPI) vpns(ctx context.Context) ([]vpnProfile, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+"/vpn", nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET /vpn: %s", resp.Status)
	}
	var list []vpnProfile
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return nil, fmt.Errorf("GET /vpn: %w", err)
	}
	return list, nil
}

// pickVPN chooses which VPN to connect when nobody named one: the default
// one, or else the only one EMS pushed, or else the only one there is.
func pickVPN(list []vpnProfile) (string, error) {
	var corporate []string
	for _, v := range list {
		if v.Default && v.Name != "" {
			return v.Name, nil
		}
		if v.Corporate {
			corporate = append(corporate, v.Name)
		}
	}
	switch {
	case len(corporate) == 1:
		return corporate[0], nil
	case len(list) == 1:
		return list[0].Name, nil
	case len(list) == 0:
		return "", errors.New("FortiClient has no VPN yet")
	}
	return "", errors.New("FortiClient has several VPNs; set extra.vpn_name to the one to connect")
}

// connect asks FortiClient to connect name, as the window's Connect button
// does. sessionBus is the desktop session's D-Bus address: FortiClient keeps
// a SAML VPN's sign-in and saved credentials in that session.
func (f *fctAPI) connect(ctx context.Context, name, sessionBus string) error {
	ws := "ws" + strings.TrimPrefix(f.base, "http") + "/websocket"
	c, _, err := websocket.Dial(ctx, ws, nil)
	if err != nil {
		return fmt.Errorf("open FortiClient's websocket: %w", err)
	}
	defer c.CloseNow()
	msg, err := json.Marshal(map[string]any{
		"type": "FCT_VPN_CONNECT",
		"msg": map[string]any{
			"connection_name":          name,
			"dbus_session_bus_address": sessionBus,
		},
	})
	if err != nil {
		return err
	}
	if err := c.Write(ctx, websocket.MessageText, msg); err != nil {
		return fmt.Errorf("send the connect request: %w", err)
	}
	// Closed politely, so the request is read before the socket goes.
	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	go func() { <-closeCtx.Done(); c.CloseNow() }()
	_ = c.Close(websocket.StatusNormalClosure, "")
	return nil
}
