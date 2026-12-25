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
	// waits for the gateway, a subscription is fetched from the internet,
	// and latency tests dial every node, so each call names its own deadline
	// through its context instead of a client-wide timeout cutting it short.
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
	// A state carries every node of every subscription, which outgrows the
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

// SetMode chooses how traffic is routed: rule, global or direct.
func (a *api) SetMode(ctx context.Context, mode string) error {
	return a.do(ctx, http.MethodPost, "/api/mode", map[string]string{"mode": mode}, nil)
}

// SelectNode picks what the proxy group sends through: client.TargetAuto,
// client.TargetDirect or one node's id.
func (a *api) SelectNode(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodPost, "/api/nodes/select", map[string]string{"id": id}, nil)
}

// Ping measures every node, or one when id is set, in milliseconds. A node
// that could not be reached is missing from the answer or reported as zero.
func (a *api) Ping(ctx context.Context, id string) (map[string]int, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var out struct {
		Latencies map[string]int `json:"latencies"`
	}
	var in any
	if id != "" {
		in = map[string]string{"id": id}
	}
	err := a.do(ctx, http.MethodPost, "/api/nodes/ping", in, &out)
	return out.Latencies, err
}

// AddNode adds a node from a share link (ss://, vmess://, trojan://, ...).
func (a *api) AddNode(ctx context.Context, link string) error {
	return a.do(ctx, http.MethodPost, "/api/nodes", map[string]string{"url": link}, nil)
}

// AddNodeFields adds a node described field by field, as the node form
// writes it.
func (a *api) AddNodeFields(ctx context.Context, node map[string]any) error {
	return a.do(ctx, http.MethodPost, "/api/nodes", map[string]any{"node": node}, nil)
}

// EditNode replaces a node added by hand.
func (a *api) EditNode(ctx context.Context, id string, node map[string]any) error {
	return a.do(ctx, http.MethodPut, "/api/nodes/"+url.PathEscape(id), node, nil)
}

func (a *api) DeleteNode(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodDelete, "/api/nodes/"+url.PathEscape(id), nil, nil)
}

// subscriptionRequest is what adding a subscription sends.
type subscriptionRequest struct {
	Name        string `json:"name,omitempty"`
	URL         string `json:"url"`
	AutoUpdate  bool   `json:"auto_update"`
	UpdateHours int    `json:"update_hours,omitempty"`
}

// AddSubscription fetches a subscription and keeps its nodes. The service
// downloads it before answering.
func (a *api) AddSubscription(ctx context.Context, sub subscriptionRequest) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/subscriptions", sub, nil)
}

// EditSubscription changes a subscription's name, address and schedule.
func (a *api) EditSubscription(ctx context.Context, id string, sub subscriptionRequest) error {
	return a.do(ctx, http.MethodPut, "/api/subscriptions/"+url.PathEscape(id), sub, nil)
}

func (a *api) UpdateSubscription(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/subscriptions/"+url.PathEscape(id)+"/update", nil, nil)
}

func (a *api) DeleteSubscription(ctx context.Context, id string) error {
	return a.do(ctx, http.MethodDelete, "/api/subscriptions/"+url.PathEscape(id), nil, nil)
}

// SetProxyRules replaces the proxy rules, in order. The service validates
// them and applies them at once.
func (a *api) SetProxyRules(ctx context.Context, rules []client.Rule) error {
	if rules == nil {
		rules = []client.Rule{}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPut, "/api/proxy-rules", rules, nil)
}

// SetGateway turns the enterprise gateway on or off without forgetting it.
func (a *api) SetGateway(ctx context.Context, on bool) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/api/gateway", map[string]bool{"enabled": on}, nil)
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
	DNSRemote   *string             `json:"dns_remote,omitempty"`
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

func (a *api) RequestLog(ctx context.Context) (ui.RequestLogView, error) {
	var out ui.RequestLogView
	err := a.do(ctx, http.MethodGet, "/api/request-log", nil, &out)
	return out, err
}

func (a *api) SetRequestLog(ctx context.Context, on bool) error {
	return a.do(ctx, http.MethodPut, "/api/request-log", map[string]bool{"enabled": on}, nil)
}

func (a *api) ClearRequestLog(ctx context.Context) error {
	return a.do(ctx, http.MethodDelete, "/api/request-log", nil, nil)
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
