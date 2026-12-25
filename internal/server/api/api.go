// Package api serves the vpn-gateway control API that clients poll to learn
// which tunnels exist, whether they are up, what routes and DNS they claim,
// and to answer interactive authentication prompts.
//
// This is the only interface between a client and the server's container
// fleet. Clients never talk to a container directly.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server"
	"github.com/vpn-gateway/vpn-gateway/internal/server/certs"
	"github.com/vpn-gateway/vpn-gateway/internal/server/clientcfg"
	"github.com/vpn-gateway/vpn-gateway/internal/server/subscription"
	"github.com/vpn-gateway/vpn-gateway/internal/server/tunnel"
	"github.com/vpn-gateway/vpn-gateway/internal/server/users"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

type contextKey string

const (
	userContextKey    contextKey = "username"
	tokenContextKey   contextKey = "token"
	isAdminContextKey contextKey = "isAdmin"
)

// TrojanPasswordGenerator manages dynamic Trojan passwords and revocation.
type TrojanPasswordGenerator interface {
	GetOrCreatePassword(token, username, tunnelName string) string
	RevokeSession(token string)
	RevokeUser(username string)
}

// Server exposes the control API.
type Server struct {
	mgr        *tunnel.Manager
	log        *slog.Logger
	token      string
	usersMgr   *users.Manager
	trojanAuth TrojanPasswordGenerator

	store              TunnelStore
	portBase           int
	subscriptions      *subscription.Manager
	subscriptionConfig server.SubscriptionConfig
	subscriptionTLS    *certs.Material

	// The listener as clients reach it: where it listens, the address it has
	// from outside when one is configured, and its certificate.
	clientListen, clientAddress string
	clientTLS                   *certs.Material

	vncTickets vncTickets
}

// New builds the API server.
func New(mgr *tunnel.Manager, token string, usersMgr *users.Manager, log *slog.Logger, trojanAuth ...TrojanPasswordGenerator) *Server {
	var ta TrojanPasswordGenerator
	if len(trojanAuth) > 0 {
		ta = trojanAuth[0]
	}
	return &Server{mgr: mgr, log: log, token: token, usersMgr: usersMgr, trojanAuth: ta}
}

// SetTrojanAuth sets the dynamic Trojan password generator.
func (s *Server) SetTrojanAuth(ta TrojanPasswordGenerator) {
	s.trojanAuth = ta
}

// LoginRequest is the body for POST /api/v1/auth/login.
type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Remember asks for a session that is still good after the server
	// restarts, for a client that keeps the token instead of the password.
	// Clients from before it do not send it: they sign in again.
	Remember bool `json:"remember,omitempty"`
}

// LoginResponse is the reply for POST /api/v1/auth/login.
type LoginResponse struct {
	OK       bool   `json:"ok"`
	Username string `json:"username,omitempty"`
	Token    string `json:"token,omitempty"`
	IsAdmin  bool   `json:"is_admin,omitempty"`
	// Remembered says the session was asked to outlive a restart and will.
	Remembered bool   `json:"remembered,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Handler returns the routed, authenticated handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Health is deliberately unauthenticated so a reverse proxy or the
	// systemd unit can probe it. It reveals nothing.
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":            true,
			"contract":      contract.Version,
			"requires_auth": true,
		})
	})

	// Login is unauthenticated so a client can verify credentials and obtain a session token.
	mux.HandleFunc("POST /api/v1/auth/login", s.postLogin)
	mux.HandleFunc("POST /api/v1/login", s.postLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.auth(s.postLogout))
	mux.HandleFunc("POST /api/v1/logout", s.auth(s.postLogout))

	mux.HandleFunc("PUT /api/v1/auth/password", s.auth(s.changePassword))
	mux.HandleFunc("GET /api/v1/auth/me", s.auth(s.getMe))

	// User management endpoints (super administrators only)
	mux.HandleFunc("GET /api/v1/users", s.superAdminAuth(s.listUsers))
	mux.HandleFunc("POST /api/v1/users", s.superAdminAuth(s.postUser))
	mux.HandleFunc("PUT /api/v1/users/{username}", s.superAdminAuth(s.putUser))
	mux.HandleFunc("DELETE /api/v1/users/{username}", s.superAdminAuth(s.deleteUser))

	// A subscription can download a profile, but cannot enter API middleware.
	mux.HandleFunc("GET /sub/{token}/{format}", s.getSubscription)
	mux.HandleFunc("GET /api/v1/users/{username}/subscriptions", s.superAdminAuth(s.listSubscriptions))
	mux.HandleFunc("POST /api/v1/users/{username}/subscriptions", s.superAdminAuth(s.createSubscription))
	mux.HandleFunc("DELETE /api/v1/users/{username}/subscriptions/{id}", s.superAdminAuth(s.deleteSubscription))

	// Client endpoints (Authenticated user or Admin)
	mux.HandleFunc("GET /api/v1/client-config", s.auth(s.getClientConfig))
	mux.HandleFunc("GET /api/v1/tunnels", s.auth(s.listTunnels))
	mux.HandleFunc("GET /api/v1/events", s.auth(s.streamEvents))
	mux.HandleFunc("GET /api/v1/tunnels/{name}", s.auth(s.getTunnel))
	mux.HandleFunc("GET /api/v1/tunnels/{name}/logs", s.auth(s.getLogs))
	mux.HandleFunc("GET /api/v1/tunnels/{name}/challenge", s.auth(s.getChallenge))
	mux.HandleFunc("POST /api/v1/tunnels/{name}/auth", s.auth(s.postAuth))

	// Tunnel control endpoints (Admin only)
	mux.HandleFunc("POST /api/v1/tunnels/{name}/start", s.adminAuth(s.postStart))
	mux.HandleFunc("POST /api/v1/tunnels/{name}/stop", s.adminAuth(s.postStop))
	mux.HandleFunc("POST /api/v1/tunnels/{name}/reconnect", s.adminAuth(s.postReconnect))

	// Tunnel configuration (Admin only). Changes take effect at once.
	mux.HandleFunc("GET /api/v1/admin/info", s.adminAuth(s.getAdminInfo))
	mux.HandleFunc("GET /api/v1/admin/tunnels", s.adminAuth(s.listTunnelConfigs))
	mux.HandleFunc("POST /api/v1/admin/tunnels", s.adminAuth(s.postTunnelConfig))
	mux.HandleFunc("PUT /api/v1/admin/tunnels/{name}", s.adminAuth(s.putTunnelConfig))
	mux.HandleFunc("DELETE /api/v1/admin/tunnels/{name}", s.adminAuth(s.deleteTunnelConfig))

	// A tunnel's screen in the browser (Admin only): the ticket is asked for
	// with the token, and the WebSocket, which cannot send one, presents it.
	mux.HandleFunc("POST /api/v1/admin/tunnels/{name}/vnc", s.adminAuth(s.postVNCTicket))
	mux.HandleFunc("POST /api/v1/admin/tunnels/{name}/image", s.adminAuth(s.postUpdateImage))
	mux.HandleFunc("GET /api/v1/vnc/{ticket}", s.vncSocket)

	// The admin page itself. It is public in the way a login page is: it
	// holds no data, and everything it shows comes from the API above.
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
	mux.HandleFunc("GET /admin/", serveAdminPage)
	mux.HandleFunc("GET /admin/vnc/{name}", serveVNCPage)
	mux.Handle("GET /admin/novnc/", novncHandler())

	return mux
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}

	if s.usersMgr == nil {
		writeJSON(w, http.StatusUnauthorized, LoginResponse{
			OK:    false,
			Error: "user authentication required but user manager not initialized",
		})
		return
	}

	token, isAdmin, remembered, err := s.usersMgr.SignIn(req.Username, req.Password, req.Remember)
	if err != nil {
		s.log.Warn("user authentication failed", "username", req.Username, "error", err)
		writeJSON(w, http.StatusUnauthorized, LoginResponse{
			OK:    false,
			Error: "invalid username or password",
		})
		return
	}

	s.log.Info("user authenticated successfully", "username", req.Username, "is_admin", isAdmin)
	writeJSON(w, http.StatusOK, LoginResponse{
		OK:         true,
		Username:   req.Username,
		Token:      token,
		IsAdmin:    isAdmin,
		Remembered: remembered,
	})
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	tok, _ := r.Context().Value(tokenContextKey).(string)
	if tok != "" {
		if s.usersMgr != nil {
			s.usersMgr.RevokeSession(tok)
		}
		if s.trojanAuth != nil {
			s.trojanAuth.RevokeSession(tok)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// getMe says who a token belongs to, for a client that kept only that.
func (s *Server) getMe(w http.ResponseWriter, r *http.Request) {
	isAdmin, _ := r.Context().Value(isAdminContextKey).(bool)
	writeJSON(w, http.StatusOK, map[string]any{"username": userOf(r), "is_admin": isAdmin})
}

// SetClientConfig gives the server what a client needs to reach the listener,
// so one that knows only this API's address can be set up by signing in.
func (s *Server) SetClientConfig(listen, publicAddress string, mat *certs.Material) {
	s.clientListen, s.clientAddress, s.clientTLS = listen, publicAddress, mat
}

// getClientConfig is what `vgctl client-config` prints, for a client that has
// signed in. The control API is where the client already found it, so api_url
// is left for the client to fill in, and so is the listener's host unless the
// configuration says what it is called from outside.
func (s *Server) getClientConfig(w http.ResponseWriter, r *http.Request) {
	if s.clientTLS == nil {
		writeErr(w, http.StatusServiceUnavailable, "the trojan listener is disabled, so there is nothing for a client to connect to")
		return
	}
	_, port, err := net.SplitHostPort(s.clientListen)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "the trojan listener's address has no port")
		return
	}
	address := ":" + port
	if host, _, err := net.SplitHostPort(s.clientAddress); err == nil && strings.EqualFold(host, requestHost(r)) {
		address = s.clientAddress
	}
	b := clientcfg.Build(address, "", s.clientTLS, nil)
	b.RequiresAuth = true
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, b)
}

// requestHost is the host a request was sent to, without its port.
func requestHost(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return host
	}
	return strings.Trim(r.Host, "[]")
}

func (s *Server) masterToken(r *http.Request) bool {
	tok, _ := r.Context().Value(tokenContextKey).(string)
	return s.token != "" && tok == s.token
}

func (s *Server) canManageUsers(r *http.Request) bool {
	return s.masterToken(r) || (s.usersMgr != nil && s.usersMgr.IsSuperAdmin(userOf(r)))
}

func (s *Server) superAdminAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.adminAuth(func(w http.ResponseWriter, r *http.Request) {
		if !s.canManageUsers(r) {
			writeErr(w, http.StatusForbidden, "super administrator privileges required")
			return
		}
		next(w, r)
	})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	if s.masterToken(r) || s.usersMgr == nil {
		writeErr(w, http.StatusForbidden, "user login required")
		return
	}
	var req struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
		// Renew asks for a remembered session under the new password: the
		// change ends every session there was, this one's included, and a
		// client that keeps no password could not sign in again by itself.
		Renew bool `json:"renew,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Current == "" {
		writeErr(w, http.StatusBadRequest, "请输入当前密码")
		return
	}
	if err := s.usersMgr.ChangePassword(userOf(r), req.Current, req.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	reply := map[string]any{"ok": true}
	if req.Renew {
		token, isAdmin, remembered, err := s.usersMgr.SignIn(userOf(r), req.New, true)
		if err != nil {
			// The password has changed all the same, so this is not a refusal.
			s.log.Error("could not sign a user in again after a password change", "username", userOf(r), "error", err)
		} else {
			reply["token"], reply["is_admin"], reply["remembered"] = token, isAdmin, remembered
		}
	}
	writeJSON(w, http.StatusOK, reply)
}

// adminAuth requires the admin API token or an authenticated user with IsAdmin=true.
func (s *Server) adminAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Master admin token
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && s.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1 {
			ctx := context.WithValue(r.Context(), userContextKey, "admin")
			ctx = context.WithValue(ctx, isAdminContextKey, true)
			ctx = context.WithValue(ctx, tokenContextKey, s.token)
			next(w, r.WithContext(ctx))
			return
		}

		// 2. User session token
		if ok && s.usersMgr != nil {
			if username, isAdmin, valid := s.usersMgr.Validate(got); valid {
				if !isAdmin {
					writeErr(w, http.StatusForbidden, "administrator privileges required")
					return
				}
				ctx := context.WithValue(r.Context(), userContextKey, username)
				ctx = context.WithValue(ctx, isAdminContextKey, true)
				ctx = context.WithValue(ctx, tokenContextKey, got)
				next(w, r.WithContext(ctx))
				return
			}
		}

		// 3. Basic Auth
		if s.usersMgr != nil {
			username, password, ok := r.BasicAuth()
			if ok {
				if tok, isAdmin, err := s.usersMgr.Authenticate(username, password); err == nil {
					if !isAdmin {
						writeErr(w, http.StatusForbidden, "administrator privileges required")
						return
					}
					ctx := context.WithValue(r.Context(), userContextKey, username)
					ctx = context.WithValue(ctx, isAdminContextKey, true)
					ctx = context.WithValue(ctx, tokenContextKey, tok)
					next(w, r.WithContext(ctx))
					return
				}
			}
		}

		writeErr(w, http.StatusUnauthorized, "admin authorization required")
	}
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Admin API token
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if ok && s.token != "" && subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1 {
			ctx := context.WithValue(r.Context(), userContextKey, "admin")
			ctx = context.WithValue(ctx, isAdminContextKey, true)
			ctx = context.WithValue(ctx, tokenContextKey, s.token)
			next(w, r.WithContext(ctx))
			return
		}

		// 2. User session token
		if ok && s.usersMgr != nil {
			if username, isAdmin, valid := s.usersMgr.Validate(got); valid {
				ctx := context.WithValue(r.Context(), userContextKey, username)
				ctx = context.WithValue(ctx, isAdminContextKey, isAdmin)
				ctx = context.WithValue(ctx, tokenContextKey, got)
				next(w, r.WithContext(ctx))
				return
			}
		}

		// 3. Basic Auth
		if s.usersMgr != nil {
			username, password, ok := r.BasicAuth()
			if ok {
				if tok, isAdmin, err := s.usersMgr.Authenticate(username, password); err == nil {
					ctx := context.WithValue(r.Context(), userContextKey, username)
					ctx = context.WithValue(ctx, isAdminContextKey, isAdmin)
					ctx = context.WithValue(ctx, tokenContextKey, tok)
					next(w, r.WithContext(ctx))
					return
				}
			}
		}

		writeErr(w, http.StatusUnauthorized, "invalid or missing authorization")
	}
}

// canUse reports whether the caller may see and use a tunnel. Administrators
// may use every one; other users what their access allows.
func (s *Server) canUse(r *http.Request, tunnel string) bool {
	if isAdmin, _ := r.Context().Value(isAdminContextKey).(bool); isAdmin {
		return true
	}
	if s.usersMgr == nil {
		return true
	}
	username, _ := r.Context().Value(userContextKey).(string)
	return s.usersMgr.CanUse(username, tunnel)
}

// lookupFor finds a tunnel the caller may use, answering 404 for one they
// may not: a user limited to some tunnels is not told the others exist.
func (s *Server) lookupFor(w http.ResponseWriter, r *http.Request) (*tunnel.Tunnel, bool) {
	name := r.PathValue("name")
	t, ok := s.mgr.Lookup(name)
	if !ok || !s.canUse(r, name) {
		writeErr(w, http.StatusNotFound, "no such tunnel")
		return nil, false
	}
	return t, true
}

// accessRequest is how a user's tunnel access is set.
type accessRequest struct {
	Restricted *bool     `json:"restricted,omitempty"`
	Tunnels    *[]string `json:"tunnels,omitempty"`
}

// applyAccess sets a user's access when the request says anything about it.
func (s *Server) applyAccess(username string, req accessRequest) error {
	if req.Restricted == nil && req.Tunnels == nil {
		return nil
	}
	restricted := req.Tunnels != nil
	if req.Restricted != nil {
		restricted = *req.Restricted
	}
	var tunnels []string
	if req.Tunnels != nil {
		tunnels = *req.Tunnels
	}
	for _, name := range tunnels {
		if _, ok := s.mgr.Lookup(name); !ok {
			return fmt.Errorf("no tunnel named %q", name)
		}
	}
	return s.usersMgr.SetAccess(username, restricted, tunnels)
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	if s.usersMgr == nil {
		writeJSON(w, http.StatusOK, []users.UserSummary{})
		return
	}
	writeJSON(w, http.StatusOK, s.usersMgr.List())
}

func (s *Server) postUser(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username     string `json:"username"`
		Password     string `json:"password"`
		IsAdmin      bool   `json:"is_admin"`
		IsSuperAdmin bool   `json:"is_super_admin"`
		accessRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}
	if s.usersMgr == nil {
		writeErr(w, http.StatusInternalServerError, "user manager not available")
		return
	}
	for _, name := range ptrSlice(req.Tunnels) {
		if _, ok := s.mgr.Lookup(name); !ok {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("no tunnel named %q", name))
			return
		}
	}
	if err := s.usersMgr.AddWithRole(req.Username, req.Password, req.IsAdmin, req.IsSuperAdmin); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.applyAccess(strings.TrimSpace(req.Username), req.accessRequest); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "username": req.Username, "is_admin": req.IsAdmin || req.IsSuperAdmin, "is_super_admin": req.IsSuperAdmin})
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	var req struct {
		Password     *string `json:"password,omitempty"`
		IsAdmin      *bool   `json:"is_admin,omitempty"`
		IsSuperAdmin *bool   `json:"is_super_admin,omitempty"`
		accessRequest
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}
	if s.usersMgr == nil {
		writeErr(w, http.StatusInternalServerError, "user manager not available")
		return
	}
	if req.Password != nil && *req.Password != "" {
		if err := s.usersMgr.UpdatePassword(username, *req.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.applyAccess(username, req.accessRequest); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.IsAdmin != nil || req.IsSuperAdmin != nil {
		if err := s.usersMgr.SetRole(username, req.IsAdmin, req.IsSuperAdmin); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username})
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if s.usersMgr == nil {
		writeErr(w, http.StatusInternalServerError, "user manager not available")
		return
	}
	if err := s.usersMgr.Delete(username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": username})
}

func (s *Server) listTunnels(w http.ResponseWriter, r *http.Request) {
	var snaps []tunnel.Snapshot
	for _, snap := range s.mgr.Snapshots() {
		if s.canUse(r, snap.Name) {
			snaps = append(snaps, snap)
		}
	}
	if snaps == nil {
		snaps = []tunnel.Snapshot{}
	}
	tok, _ := r.Context().Value(tokenContextKey).(string)
	uname, _ := r.Context().Value(userContextKey).(string)
	if tok != "" && s.trojanAuth != nil {
		for i := range snaps {
			snaps[i].TrojanPassword = s.trojanAuth.GetOrCreatePassword(tok, uname, snaps[i].Name)
		}
	}
	writeJSON(w, http.StatusOK, snaps)
}

// streamEvents pushes tunnel state changes to a client as server-sent
// events. It is how an interactive authentication prompt reaches the person
// who has to answer it without them watching for it.
func (s *Server) streamEvents(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	username, _ := r.Context().Value(userContextKey).(string)
	isAdmin, _ := r.Context().Value(isAdminContextKey).(bool)
	tok, _ := r.Context().Value(tokenContextKey).(string)
	if username != "" && s.usersMgr != nil {
		unreg := s.usersMgr.RegisterCancel(username, cancel)
		defer unreg()
	}

	events, release := s.mgr.Subscribe()
	defer release()

	writeFilteredEvent := func(ev tunnel.Event) bool {
		if !s.canUse(r, ev.Tunnel.Name) {
			return true
		}
		evClone := ev
		if evClone.Tunnel.Challenge != nil && evClone.Tunnel.Challenge.TargetUser != "" {
			if username != "" && username != evClone.Tunnel.Challenge.TargetUser && !isAdmin {
				evClone.Tunnel.Challenge = nil
				return writeEvent(w, rc, evClone)
			}
		}
		if tok != "" && s.trojanAuth != nil {
			evClone.Tunnel.TrojanPassword = s.trojanAuth.GetOrCreatePassword(tok, username, evClone.Tunnel.Name)
		}
		return writeEvent(w, rc, evClone)
	}

	// Send the current state first, so a client that connects late does not
	// also have to poll to learn where things stand -- including a challenge
	// that was raised before it arrived.
	now := time.Now()
	for _, snap := range s.mgr.Snapshots() {
		if !writeFilteredEvent(tunnel.Event{At: now, Tunnel: snap}) {
			return
		}
	}

	// Comment-only keepalives stop an intermediary from reaping a stream
	// that is idle because nothing is changing, which is the normal case.
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if !writeFilteredEvent(ev) {
				return
			}
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			if rc.Flush() != nil {
				return
			}
		}
	}
}

func writeEvent(w http.ResponseWriter, rc *http.ResponseController, ev tunnel.Event) bool {
	b, err := json.Marshal(ev)
	if err != nil {
		return false
	}
	if _, err := w.Write([]byte("data: " + string(b) + "\n\n")); err != nil {
		return false
	}
	return rc.Flush() == nil
}

func (s *Server) getTunnel(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupFor(w, r)
	if !ok {
		return
	}
	snap := t.Snapshot()
	tok, _ := r.Context().Value(tokenContextKey).(string)
	uname, _ := r.Context().Value(userContextKey).(string)
	if tok != "" && s.trojanAuth != nil {
		snap.TrojanPassword = s.trojanAuth.GetOrCreatePassword(tok, uname, snap.Name)
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupFor(w, r)
	if !ok {
		return
	}
	tail := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 5000 {
			tail = n
		}
	}
	out, err := t.Logs(r.Context(), tail)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte(out))
}

func (s *Server) getChallenge(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupFor(w, r)
	if !ok {
		return
	}
	ch, err := t.Client().Challenge(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if ch == nil {
		writeJSON(w, http.StatusOK, contract.Challenge{})
		return
	}
	username, _ := r.Context().Value(userContextKey).(string)
	isAdmin, _ := r.Context().Value(isAdminContextKey).(bool)
	if ch.TargetUser != "" && username != ch.TargetUser && !isAdmin {
		writeJSON(w, http.StatusOK, contract.Challenge{})
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// postAuth relays an authentication answer from the client GUI to the
// container. The answer is never logged.
func (s *Server) postAuth(w http.ResponseWriter, r *http.Request) {
	t, ok := s.lookupFor(w, r)
	if !ok {
		return
	}
	var ans contract.AuthAnswer
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&ans); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed answer: "+err.Error())
		return
	}
	if err := t.Client().Answer(r.Context(), ans); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.log.Info("relayed auth answer", "tunnel", t.Snapshot().Name)
	w.WriteHeader(http.StatusNoContent)
}

// postStart asks a tunnel to dial. Tunnels wait to be asked rather than
// dialling on their own: every attempt authenticates against a corporate
// gateway, and a server reconnecting on its own schedule can lock an account
// while nobody is watching.
func (s *Server) postStart(w http.ResponseWriter, r *http.Request) {
	username, _ := r.Context().Value(userContextKey).(string)
	if err := s.mgr.StartWithInitiator(r.PathValue("name"), username); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.log.Info("tunnel asked to dial", "tunnel", r.PathValue("name"), "initiator", username)
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) postStop(w http.ResponseWriter, r *http.Request) {
	if err := s.mgr.Stop(r.PathValue("name")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.log.Info("tunnel asked to stop", "tunnel", r.PathValue("name"))
	w.WriteHeader(http.StatusAccepted)
}

func (s *Server) postReconnect(w http.ResponseWriter, r *http.Request) {
	t, ok := s.mgr.Lookup(r.PathValue("name"))
	if !ok {
		writeErr(w, http.StatusNotFound, "no such tunnel")
		return
	}
	if err := t.Client().Reconnect(r.Context()); err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Serve runs the API until ctx is cancelled.
func Serve(ctx context.Context, addr string, h http.Handler, log *slog.Logger) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutCtx)
	}()
	log.Info("control API listening", "addr", addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func ptrSlice(p *[]string) []string {
	if p == nil {
		return nil
	}
	return *p
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, contract.APIError{Message: msg})
}
