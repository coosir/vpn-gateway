package server

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// SubscriptionConfig describes the public endpoints, never inferred from Host
// or forwarded headers supplied by a caller. Empty means disabled.
type SubscriptionConfig struct {
	BaseURL       string `yaml:"base_url"`
	ServerAddress string `yaml:"server_address"`
}

var subscriptionHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]*$`)

func (c SubscriptionConfig) Enabled() bool { return c.BaseURL != "" }

func (c SubscriptionConfig) Validate() error {
	if c.BaseURL == "" && c.ServerAddress == "" {
		return nil
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("subscriptions.base_url: want an HTTPS origin without path, credentials, query or fragment")
	}
	host, port, err := net.SplitHostPort(c.ServerAddress)
	n, portErr := strconv.Atoi(port)
	if err != nil || portErr != nil || n < 1 || n > 65535 || !SubscriptionHostname(host) {
		return fmt.Errorf("subscriptions.server_address: want a reachable hostname:port or [IPv6]:port")
	}
	return nil
}

// SubscriptionHostname also keeps host/SNI values safe in line-based profiles.
func SubscriptionHostname(host string) bool {
	return net.ParseIP(host) != nil || (len(host) <= 253 && subscriptionHost.MatchString(host) && !strings.Contains(host, ".."))
}
