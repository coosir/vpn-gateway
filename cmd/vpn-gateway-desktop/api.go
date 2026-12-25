//go:build desktop

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
	"github.com/vpn-gateway/vpn-gateway/internal/client/ui"
	"github.com/vpn-gateway/vpn-gateway/pkg/contract"
)

// api talks to the interface the background service serves.
//
// The service owns the network: it runs the client, brings up the TUN
// interface and keeps the configuration. This application owns the window
// and drives the service through the same endpoints a browser would, with
// the token the service published beside the configuration.
type api struct {
	link  string
	base  string
	token string
	// http is for requests that answer at once. Some do not: connecting
	// waits for the gateway, so each call names its own deadline through its
	// context instead of a client-wide timeout cutting it short.
	http *http.Client
}

// requestTimeout bounds an ordinary request. Calls that are known to take
// longer pass a context with a deadline of their own.
const requestTimeout = 5 * time.Second

func newAPI(link string) (*api, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("the service published an unreadable link: %w", err)
	}
	token := u.Query().Get("token")
	if token == "" || u.Host == "" {
		return nil, fmt.Errorf("the service published a link with no token: %s", link)
	}
	return &api{
		link:  link,
		base:  u.Scheme + "://" + u.Host,
		token: token,
		http:  &http.Client{},
	}, nil
}

// Link is the link the service published, which also opens its interface in
// a browser.
func (a *api) Link() string { return a.link }

// do sends one request. in, when not nil, is sent as JSON; out, when not nil,
// receives the JSON answer. An answer outside 2xx is returned as the error
// the service gave, which is written for people to read.
func (a *api) do(ctx context.Context, method, path string, in, out any) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, requestTimeout)
		defer cancel()
	}
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return answerError(resp)
	}
	if out == nil {
		io.Copy(io.Discard, resp.Body)
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// errOldService is a service from before it could do what was asked.
var errOldService = errors.New("the background service is too old for this")

// answerError turns a refusal into the sentence the service wrote for it.
func answerError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e contract.APIError
	if json.Unmarshal(raw, &e) == nil && e.Message != "" {
		return errors.New(e.Message)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return errOldService
	}
	if text := strings.TrimSpace(string(raw)); text != "" {
		return fmt.Errorf("%s: %s", resp.Status, text)
	}
	return fmt.Errorf("the service answered %s", resp.Status)
}

// State is everything the interface shows at one moment.
func (a *api) State(ctx context.Context) (ui.State, error) {
	var st ui.State
	err := a.do(ctx, http.MethodGet, "/api/state", nil, &st)
	return st, err
}

// Watch follows the service's state as it changes, calling fn with each one,
// until ctx ends or the stream breaks. The service sends the whole state
// once on connecting and again whenever something in it changes, so fn
// always has a complete picture.
func (a *api) Watch(ctx context.Context, fn func(ui.State)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+"/api/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return answerError(resp)
	}
	return readEvents(resp.Body, fn)
}

// readEvents reads a server-sent event stream of states. Comment lines are
// the service's keepalives and carry nothing.
func readEvents(r io.Reader, fn func(ui.State)) error {
	sc := bufio.NewScanner(r)
	// A state carries every route of every tunnel, which outgrows the
	// scanner's default line.
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if data.Len() == 0 {
				continue
			}
			var st ui.State
			if err := json.Unmarshal([]byte(data.String()), &st); err != nil {
				return fmt.Errorf("the service sent a state that does not parse: %w", err)
			}
			data.Reset()
			fn(st)
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// Connect starts the client. It waits for the gateway, which can take a
// while when a tunnel has to sign in first.
func (a *api) Connect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/connect", nil, nil)
}

func (a *api) Disconnect(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/disconnect", nil, nil)
}

// SetRules replaces the routing rules, in order. The ones tunnels hand down go
// along marked as such: the service keeps only which of them are off.
func (a *api) SetRules(ctx context.Context, rules []client.Rule) error {
	if rules == nil {
		rules = []client.Rule{}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPut, "/api/rules", rules, nil)
}

// What can be asked of one tunnel. The gateway takes these from an
// administrator only.
const (
	tunnelStart     = "start"
	tunnelStop      = "stop"
	tunnelReconnect = "reconnect"
)

// Tunnel asks the gateway to start, stop or reconnect a tunnel.
func (a *api) Tunnel(ctx context.Context, name, what string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/tunnels/"+url.PathEscape(name)+"/"+what, nil, nil)
}

// Logs is the end of a tunnel's log, tail lines of it.
func (a *api) Logs(ctx context.Context, name string, tail int) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := a.read(ctx, "/api/tunnels/"+url.PathEscape(name)+"/logs?tail="+strconv.Itoa(tail))
	return string(raw), err
}

// GeneratedConfig is the configuration the routing engine is running, as
// indented JSON.
func (a *api) GeneratedConfig(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	raw, err := a.read(ctx, "/api/generated-config")
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, raw, "", "  "); err != nil {
		return "", fmt.Errorf("the service sent a configuration that does not parse: %w", err)
	}
	return out.String(), nil
}

// read is do for an answer that is not decoded.
func (a *api) read(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	resp, err := a.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, answerError(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// SignIn signs in to the gateway at address, the one configured when it is
// empty. The service keeps the session it is given, not the password.
func (a *api) SignIn(ctx context.Context, address, username, password string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/gateway/login",
		map[string]string{"address": address, "username": username, "password": password}, nil)
}

func (a *api) SignOut(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/gateway/logout", nil, nil)
}

// ChangePassword changes the signed-in user's password on the gateway's
// server.
func (a *api) ChangePassword(ctx context.Context, current, next string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPut, "/api/gateway/password",
		map[string]string{"current_password": current, "new_password": next}, nil)
}

// ImportBundle hands the service the client bundle the server issued.
func (a *api) ImportBundle(ctx context.Context, raw []byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/api/bundle", bytes.NewReader(raw))
	defer cancel()
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return answerError(resp)
	}
	return nil
}

// settingsPatch is what changing settings sends. Every field is optional:
// what is left nil stays as it is.
type settingsPatch struct {
	TUN         *tunPatch           `json:"tun,omitempty"`
	Proxy       *client.ProxyConfig `json:"proxy,omitempty"`
	DNSDefault  *string             `json:"dns_default,omitempty"`
	OnFailure   *string             `json:"on_failure,omitempty"`
	AutoRoutes  *bool               `json:"auto_routes,omitempty"`
	AutoDomains *bool               `json:"auto_domains,omitempty"`
}

type tunPatch struct {
	Enabled           *bool   `json:"enabled,omitempty"`
	StrictRoute       *bool   `json:"strict_route,omitempty"`
	Stack             *string `json:"stack,omitempty"`
	MTU               *uint32 `json:"mtu,omitempty"`
	OutboundInterface *string `json:"outbound_interface,omitempty"`
}

// SetSettings changes the settings the patch names. Changing how traffic
// enters restarts the client, which can take a moment.
func (a *api) SetSettings(ctx context.Context, p settingsPatch) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPut, "/api/settings", p, nil)
}

// networkInterface is one interface traffic can leave by.
type networkInterface struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses"`
}

func (a *api) Interfaces(ctx context.Context) ([]networkInterface, error) {
	var out []networkInterface
	err := a.do(ctx, http.MethodGet, "/api/interfaces", nil, &out)
	return out, err
}

// Answer gives the gateway what a person typed, or the cookie a sign-on
// window captured.
func (a *api) Answer(ctx context.Context, id, value string) error {
	return a.do(ctx, http.MethodPost, "/api/prompts/"+url.PathEscape(id), map[string]string{"value": value}, nil)
}

// Defer puts a question aside, so it is not asked again until the gateway
// asks again.
func (a *api) Defer(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodDelete, "/api/prompts/"+url.PathEscape(id), nil, nil)
}
