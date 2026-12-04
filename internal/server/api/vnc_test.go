package api

import (
	"bufio"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"github.com/vpn-gateway/vpn-gateway/internal/server"
	"github.com/vpn-gateway/vpn-gateway/internal/server/tunnel"
)

// fakeVNC greets like an RFB server and echoes what it is sent.
func fakeVNC(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("RFB 003.008\n"))
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func vncServer(t *testing.T, tunnels ...server.TunnelConfig) *httptest.Server {
	t.Helper()
	cfg := &server.Config{StateDir: t.TempDir(), PortBase: 21000, Tunnels: tunnels}
	mgr, err := tunnel.NewManager(cfg, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(New(mgr, "tok", nil, slog.New(slog.DiscardHandler)).Handler())
	t.Cleanup(ts.Close)
	return ts
}

func dialScreen(ts *httptest.Server, path string) (*websocket.Conn, error) {
	return websocket.Dial("ws"+strings.TrimPrefix(ts.URL, "http")+path, "", ts.URL)
}

func TestAnAdministratorSeesATunnelsScreenThroughATicket(t *testing.T) {
	port := fakeVNC(t)
	ts := vncServer(t, server.TunnelConfig{Name: "fct", Provider: "mock", Image: "i", DataPort: 21000, ControlPort: 21001, VNCPort: port})

	code, out := call(t, ts, "POST", "/api/v1/admin/tunnels/fct/vnc", nil)
	if code != http.StatusOK {
		t.Fatalf("ticket: %d %v", code, out)
	}
	path, _ := out["path"].(string)
	ws, err := dialScreen(ts, path)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(5 * time.Second))
	r := bufio.NewReader(ws)
	greeting, err := r.ReadString('\n')
	if err != nil || greeting != "RFB 003.008\n" {
		t.Fatalf("greeting %q, %v", greeting, err)
	}
	if _, err := ws.Write([]byte("RFB 003.008\n")); err != nil {
		t.Fatal(err)
	}
	if back, err := r.ReadString('\n'); err != nil || back != "RFB 003.008\n" {
		t.Fatalf("echo %q, %v", back, err)
	}

	// A ticket is good once.
	if _, err := dialScreen(ts, path); err == nil {
		t.Fatal("a used ticket opened the screen again")
	}
}

func TestTheScreenNeedsATicketFromAnAdministrator(t *testing.T) {
	port := fakeVNC(t)
	ts := vncServer(t,
		server.TunnelConfig{Name: "fct", Provider: "mock", Image: "i", DataPort: 21000, ControlPort: 21001, VNCPort: port},
		server.TunnelConfig{Name: "plain", Provider: "mock", Image: "i", DataPort: 21002, ControlPort: 21003})

	if _, err := dialScreen(ts, "/api/v1/vnc/made-up"); err == nil {
		t.Fatal("a made-up ticket opened the screen")
	}
	req, _ := http.NewRequest("POST", ts.URL+"/api/v1/admin/tunnels/fct/vnc", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ticket without a token: %d", res.StatusCode)
	}
	if code, _ := call(t, ts, "POST", "/api/v1/admin/tunnels/plain/vnc", nil); code != http.StatusConflict {
		t.Fatalf("ticket for a tunnel without vnc_port: %d", code)
	}
	if code, _ := call(t, ts, "POST", "/api/v1/admin/tunnels/nope/vnc", nil); code != http.StatusNotFound {
		t.Fatalf("ticket for no tunnel: %d", code)
	}
}

func TestATicketExpires(t *testing.T) {
	var tk vncTickets
	now := time.Now()
	id := tk.issue("fct", "admin", now)
	if _, ok := tk.redeem(id, now.Add(vncTicketTTL+time.Second)); ok {
		t.Fatal("an expired ticket was accepted")
	}
}

func TestTheViewerAndNoVNCAreServed(t *testing.T) {
	ts := vncServer(t)
	for path, want := range map[string]string{
		"/admin/vnc/fct":                               "text/html",
		"/admin/novnc/core/rfb.js":                     "javascript",
		"/admin/novnc/vendor/pako/lib/zlib/inflate.js": "javascript",
	} {
		res, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), want) {
			t.Errorf("GET %s: %d %s", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
	}
}
