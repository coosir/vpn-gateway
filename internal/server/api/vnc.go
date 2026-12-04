package api

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// A tunnel's screen in the browser.
//
// A tunnel with vnc_port publishes its container's VNC server on the host. The
// admin page opens it in a tab of its own: the page asks for a ticket with the
// administrator's token, and the browser's WebSocket -- which cannot carry an
// Authorization header -- presents the ticket instead. The server relays that
// WebSocket to the VNC port on its own loopback, and noVNC draws the screen.

//go:embed web/vnc.html
var vncPage []byte

//go:embed web/novnc
var novncFiles embed.FS

const (
	// vncTicketTTL is how long a ticket waits to be used. The page uses it
	// straight away; a ticket is good for one connection.
	vncTicketTTL = 30 * time.Second

	// vncDialTimeout bounds reaching the container's VNC server.
	vncDialTimeout = 5 * time.Second
)

type vncTicket struct {
	tunnel  string
	user    string
	expires time.Time
}

// vncTickets hands out and redeems single-use tickets.
type vncTickets struct {
	mu sync.Mutex
	m  map[string]vncTicket
}

func (t *vncTickets) issue(tunnel, user string, now time.Time) string {
	b := make([]byte, 24)
	rand.Read(b)
	id := hex.EncodeToString(b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = map[string]vncTicket{}
	}
	for k, v := range t.m {
		if now.After(v.expires) {
			delete(t.m, k)
		}
	}
	t.m[id] = vncTicket{tunnel: tunnel, user: user, expires: now.Add(vncTicketTTL)}
	return id
}

func (t *vncTickets) redeem(id string, now time.Time) (vncTicket, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.m[id]
	if !ok {
		return vncTicket{}, false
	}
	delete(t.m, id)
	return v, now.Before(v.expires)
}

// vncAddr is where a tunnel's screen is reached from this server: the port
// the container's VNC server is published on, which includes loopback.
func (s *Server) vncAddr(name string) (string, bool) {
	tc, ok := s.mgr.Config(name)
	if !ok || tc.VNCPort <= 0 {
		return "", false
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(tc.VNCPort)), true
}

// postVNCTicket gives an administrator a ticket for one connection to a
// tunnel's screen.
func (s *Server) postVNCTicket(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, ok := s.mgr.Config(name); !ok {
		writeErr(w, http.StatusNotFound, "no such tunnel")
		return
	}
	if _, ok := s.vncAddr(name); !ok {
		writeErr(w, http.StatusConflict, "this tunnel has no vnc_port")
		return
	}
	user, _ := r.Context().Value(userContextKey).(string)
	id := s.vncTickets.issue(name, user, time.Now())
	writeJSON(w, http.StatusOK, map[string]any{
		"ticket": id,
		"path":   "/api/v1/vnc/" + id,
	})
}

// vncSocket relays a WebSocket that presents a ticket to the tunnel's VNC
// server.
func (s *Server) vncSocket(w http.ResponseWriter, r *http.Request) {
	t, ok := s.vncTickets.redeem(r.PathValue("ticket"), time.Now())
	if !ok {
		writeErr(w, http.StatusUnauthorized, "the screen's ticket is unknown or has expired; open it again from the admin page")
		return
	}
	addr, ok := s.vncAddr(t.tunnel)
	if !ok {
		writeErr(w, http.StatusConflict, "this tunnel has no vnc_port")
		return
	}
	upstream, err := net.DialTimeout("tcp", addr, vncDialTimeout)
	if err != nil {
		writeErr(w, http.StatusBadGateway, fmt.Sprintf("the tunnel's screen is not reachable (is it running?): %v", err))
		return
	}
	s.log.Info("vnc opened in the browser", "tunnel", t.tunnel, "user", t.user, "remote", r.RemoteAddr)

	websocket.Server{
		// The ticket is the authorisation; it was only ever given to this
		// site's own page, so the origin needs no second look.
		Handshake: func(*websocket.Config, *http.Request) error { return nil },
		Handler: func(ws *websocket.Conn) {
			ws.PayloadType = websocket.BinaryFrame
			relay(ws, upstream)
			s.log.Info("vnc closed in the browser", "tunnel", t.tunnel, "user", t.user)
		},
	}.ServeHTTP(w, r)
	upstream.Close()
}

// relay copies both ways until either side is done, then closes both.
func relay(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	cp := func(dst io.Writer, src io.Reader) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	a.Close()
	b.Close()
	<-done
}

// serveVNCPage serves the viewer. Like the admin page it holds no data: what
// it shows needs the administrator's token, which it finds where the admin
// page left it.
func serveVNCPage(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// noVNC is loaded from this server; the WebSocket goes back to it.
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; "+
		"connect-src 'self' ws://"+r.Host+" wss://"+r.Host+"; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Write(vncPage)
}

// novncHandler serves noVNC's library, as the viewer page imports it.
func novncHandler() http.Handler {
	sub, err := fs.Sub(novncFiles, "web/novnc")
	if err != nil {
		panic(err)
	}
	files := http.StripPrefix("/admin/novnc/", http.FileServerFS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		files.ServeHTTP(w, r)
	})
}
