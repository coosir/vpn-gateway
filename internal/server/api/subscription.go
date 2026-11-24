package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/server"
	"github.com/vpn-gateway/vpn-gateway/internal/server/certs"
	"github.com/vpn-gateway/vpn-gateway/internal/server/subscription"
	"gopkg.in/yaml.v3"
)

func (s *Server) SetSubscriptions(m *subscription.Manager, cfg server.SubscriptionConfig, mat *certs.Material) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Enabled() && (m == nil || mat == nil || !server.SubscriptionHostname(mat.ServerName)) {
		return errors.New("subscriptions need a listener certificate with a valid server name")
	}
	if mat != nil {
		copy := *mat
		copy.Fingerprint = strings.ToLower(strings.ReplaceAll(mat.Fingerprint, ":", ""))
		if cfg.Enabled() && mat.SelfSigned {
			decoded, err := hex.DecodeString(copy.Fingerprint)
			if err != nil || len(decoded) != 32 {
				return errors.New("subscriptions need a SHA-256 certificate fingerprint")
			}
		}
		mat = &copy
	}
	s.subscriptions, s.subscriptionConfig, s.subscriptionTLS = m, cfg, mat
	return nil
}

func (s *Server) subscriptionsEnabled(w http.ResponseWriter) bool {
	if s.subscriptions == nil || !s.subscriptionConfig.Enabled() {
		writeErr(w, http.StatusServiceUnavailable, "subscriptions are disabled; configure subscriptions.base_url and server_address")
		return false
	}
	return true
}

func (s *Server) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.subscriptionsEnabled(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.subscriptions.List(r.PathValue("username")))
}
func (s *Server) createSubscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.subscriptionsEnabled(w) {
		return
	}
	var req struct {
		Label     string    `json:"label"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if req.ExpiresAt.IsZero() {
		req.ExpiresAt = time.Now().Add(90 * 24 * time.Hour)
	}
	summary, token, err := s.subscriptions.Create(r.PathValue("username"), req.Label, req.ExpiresAt)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	base := strings.TrimRight(s.subscriptionConfig.BaseURL, "/") + "/sub/" + token
	writeJSON(w, http.StatusCreated, struct {
		subscription.Summary
		Links map[string]string `json:"links"`
	}{summary, map[string]string{"clash": base + "/clash", "surge": base + "/surge"}})
}
func (s *Server) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	if !s.subscriptionsEnabled(w) {
		return
	}
	if err := s.subscriptions.Delete(r.PathValue("username"), r.PathValue("id")); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, subscription.ErrNotFound) {
			code = http.StatusNotFound
		}
		writeErr(w, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type subscriptionNode struct{ name, password string }

func (s *Server) getSubscription(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	// Give invalid and expired tokens the same response; no login cookies or API
	// bearer credentials are accepted at this endpoint.
	if s.subscriptions == nil || !s.subscriptionConfig.Enabled() {
		http.NotFound(w, r)
		return
	}
	grant, ok := s.subscriptions.Resolve(r.PathValue("token"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	format := r.PathValue("format")
	if format != "clash" && format != "surge" {
		http.NotFound(w, r)
		return
	}
	nodes := []subscriptionNode{}
	for _, cfg := range s.mgr.Configs() {
		if cfg.Disabled {
			continue
		}
		if password := s.subscriptions.Password(grant, cfg.Name); password != "" {
			// Prefixing avoids collisions with built-in policies and the select group.
			nodes = append(nodes, subscriptionNode{"tunnel-" + cfg.Name, password})
		}
	}
	host, portText, _ := net.SplitHostPort(s.subscriptionConfig.ServerAddress)
	port, _ := strconv.Atoi(portText)
	var body []byte
	if format == "clash" {
		var err error
		body, err = s.clashProfile(host, port, nodes)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "could not render profile")
			return
		}
		h.Set("Content-Type", "application/yaml; charset=utf-8")
	} else {
		managedURL := strings.TrimRight(s.subscriptionConfig.BaseURL, "/") + "/sub/" + r.PathValue("token") + "/surge"
		body = append([]byte("#!MANAGED-CONFIG "+managedURL+" interval=86400 strict=true\n"), s.surgeProfile(host, port, nodes)...)
		h.Set("Content-Type", "text/plain; charset=utf-8")
	}
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="vpn-gateway.%s"`, map[string]string{"clash": "yaml", "surge": "conf"}[format]))
	w.Write(body)
}

func (s *Server) clashProfile(host string, port int, nodes []subscriptionNode) ([]byte, error) {
	proxies := []map[string]any{}
	names := []string{}
	for _, n := range nodes {
		p := map[string]any{"name": n.name, "type": "trojan", "server": host, "port": port, "password": n.password, "sni": s.subscriptionTLS.ServerName, "udp": true, "skip-cert-verify": false}
		if s.subscriptionTLS.SelfSigned {
			p["fingerprint"] = s.subscriptionTLS.Fingerprint
		}
		proxies = append(proxies, p)
		names = append(names, n.name)
	}
	if len(names) == 0 {
		names = []string{"REJECT"}
	}
	return yaml.Marshal(map[string]any{"mode": "rule", "allow-lan": false, "proxies": proxies, "proxy-groups": []map[string]any{{"name": "VPN-Gateway", "type": "select", "proxies": names}}, "rules": []string{"MATCH,VPN-Gateway"}})
}
func (s *Server) surgeProfile(host string, port int, nodes []subscriptionNode) []byte {
	var b strings.Builder
	b.WriteString("[General]\n\n[Proxy]\n")
	names := []string{}
	for _, n := range nodes {
		fmt.Fprintf(&b, "%s = trojan, %s, %d, password=%s, sni=%s", n.name, host, port, n.password, s.subscriptionTLS.ServerName)
		if s.subscriptionTLS.SelfSigned {
			fmt.Fprintf(&b, ", server-cert-fingerprint-sha256=%s", s.subscriptionTLS.Fingerprint)
		}
		b.WriteByte('\n')
		names = append(names, n.name)
	}
	if len(names) == 0 {
		names = []string{"REJECT"}
	}
	fmt.Fprintf(&b, "\n[Proxy Group]\nVPN-Gateway = select, %s\n\n[Rule]\nFINAL,VPN-Gateway\n", strings.Join(names, ", "))
	return []byte(b.String())
}
