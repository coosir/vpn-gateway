// Package engine is the routing engine the client runs: sing-box, with only
// the parts an enterprise gateway needs.
//
// It is apart from the client so that a program which drives a client someone
// else runs -- the desktop window, over the background service -- can use the
// client's types without carrying an engine it never starts.
package engine

import (
	"context"
	"fmt"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/dns/transport/local"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/block"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/mixed"
	"github.com/sagernet/sing-box/protocol/trojan"
	"github.com/sagernet/sing-box/protocol/tun"
	singjson "github.com/sagernet/sing/common/json"
)

// Engine is one sing-box instance.
type Engine struct{ box *box.Box }

// Build makes an engine of a generated configuration, without starting it.
// What it returns is client.Engine, spelled out because the client's own
// tests run on this package and it cannot import the client back.
func Build(ctx context.Context, raw []byte) (interface {
	Start() error
	Select(tag, outbound string) error
	Close() error
}, error) {
	ctx = Context(ctx)
	opts, err := Parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	b, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		return nil, fmt.Errorf("build the routing engine: %w", err)
	}
	return &Engine{b}, nil
}

// Parse reads a generated configuration the way sing-box will. ctx is one
// from Context.
func Parse(ctx context.Context, raw []byte) (option.Options, error) {
	var opts option.Options
	if err := singjson.UnmarshalContext(ctx, raw, &opts); err != nil {
		return opts, fmt.Errorf("the generated configuration was rejected: %w", err)
	}
	return opts, nil
}

// Start brings the engine up.
func (e *Engine) Start() error { return e.box.Start() }

// Close stops the engine and gives back what it held.
func (e *Engine) Close() error { return e.box.Close() }

// Select points the selector called tag at one of its outbounds, leaving
// every other connection alone.
func (e *Engine) Select(tag, outbound string) error {
	ob, ok := e.box.Outbound().Outbound(tag)
	if !ok {
		return fmt.Errorf("there is no selector %q", tag)
	}
	selector, ok := ob.(*group.Selector)
	if !ok {
		return fmt.Errorf("outbound %q is not a selector", tag)
	}
	if !selector.SelectOutbound(outbound) {
		return fmt.Errorf("selector %q does not offer %q", tag, outbound)
	}
	return nil
}

// Context registers only the protocols the client uses.
func Context(ctx context.Context) context.Context {
	inR := inbound.NewRegistry()
	tun.RegisterInbound(inR)
	mixed.RegisterInbound(inR)

	outR := outbound.NewRegistry()
	direct.RegisterOutbound(outR)
	block.RegisterOutbound(outR)
	trojan.RegisterOutbound(outR)
	group.RegisterSelector(outR)

	dnsR := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsR)
	transport.RegisterTCP(dnsR)
	transport.RegisterTLS(dnsR)
	transport.RegisterHTTPS(dnsR)
	local.RegisterTransport(dnsR)

	return box.Context(ctx, inR, outR, endpoint.NewRegistry(), dnsR, service.NewRegistry(), certificate.NewRegistry())
}
