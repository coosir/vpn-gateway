package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing-box/transport/trojan"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio/deadline"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/rw"
)

var _ adapter.TCPInjectableInbound = (*DynamicTrojanInbound)(nil)

// Keep credentials out of the logging context. For multiplexed connections
// the source is always the peer of the authenticated transport.
type peerKey struct{}
type authenticatedPeer struct {
	username string
	ip       netip.Addr
}

type connectionLogger struct{ log.ContextLogger }

func (l connectionLogger) ErrorContext(ctx context.Context, args ...any) {
	if peer, ok := ctx.Value(peerKey{}).(authenticatedPeer); ok {
		args = append(args, " username=", peer.username, " source_ip=", peer.ip.String())
	}
	l.ContextLogger.ErrorContext(ctx, args...)
}

// DynamicTrojanInbound implements an inbound listener that validates Trojan connections
// dynamically against active user sessions.
type DynamicTrojanInbound struct {
	inbound.Adapter
	router    adapter.ConnectionRouterEx
	logger    log.ContextLogger
	listener  *listener.Listener
	tlsConfig tls.ServerConfig
	auth      Authenticator
	traffic   *trafficTracker

	routes      *routeTable
	connections adapter.ConnectionManager
}

// NewDynamicTrojanInbound creates an inbound adapter with dynamic authentication.
func NewDynamicTrojanInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.TrojanInboundOptions, auth Authenticator, traffic *trafficTracker, routes *routeTable) (adapter.Inbound, error) {
	inboundAdapter := inbound.NewAdapter(C.TypeTrojan, tag)
	// Use the original connection manager implementation with a logger that
	// annotates its own errors, without logging normal closes or duplicating EOFs.
	logger = connectionLogger{logger}
	inb := &DynamicTrojanInbound{
		Adapter:     inboundAdapter,
		router:      router,
		logger:      logger,
		auth:        auth,
		traffic:     traffic,
		routes:      routes,
		connections: route.NewConnectionManager(ctx, logger),
	}
	if options.TLS != nil {
		tlsConfig, err := tls.NewServerWithOptions(tls.ServerOptions{
			Context: ctx,
			Logger:  logger,
			Options: common.PtrValueOrDefault(options.TLS),
		})
		if err != nil {
			return nil, err
		}
		inb.tlsConfig = tlsConfig
	}
	inb.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           []string{N.NetworkTCP},
		Listen:            options.ListenOptions,
		ConnectionHandler: inb,
	})
	return inb, nil
}

func (h *DynamicTrojanInbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if err := h.connections.Start(stage, scope); err != nil {
		return err
	}
	if stage != adapter.StartStateStart {
		return nil
	}
	if h.tlsConfig != nil {
		if err := h.tlsConfig.Start(); err != nil {
			return err
		}
		scope.Add(h.tlsConfig.Close)
	}
	if err := h.listener.Start(); err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	return nil
}

func (h *DynamicTrojanInbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if h.tlsConfig != nil {
		tlsConn, err := tls.ServerHandshake(ctx, conn, h.tlsConfig)
		if err != nil {
			N.CloseOnHandshakeFailure(conn, onClose, err)
			h.logger.ErrorContext(ctx, "process connection from ", metadata.Source, ": TLS handshake: ", err)
			return
		}
		conn = tlsConn
	}
	authRes, err := h.authenticate(conn)
	if err == nil {
		ctx = context.WithValue(ctx, peerKey{}, authenticatedPeer{username: authRes.Username, ip: metadata.Source.Addr.Unmap()})
		err = h.handleConnection(ctx, conn, metadata, onClose, authRes)
	}
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		h.logger.ErrorContext(ctx, "process connection from ", metadata.Source, ": ", err)
	}
}

func (h *DynamicTrojanInbound) authenticate(conn net.Conn) (AuthResult, error) {
	var key [trojan.KeyLength]byte
	if _, err := io.ReadFull(conn, key[:]); err != nil {
		return AuthResult{}, err
	}
	authRes, ok := h.auth.ValidateTrojanKey(key)
	if !ok {
		return AuthResult{}, errors.New("unauthorized trojan credential or expired session")
	}
	return authRes, nil
}

func (h *DynamicTrojanInbound) handleConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc, authRes AuthResult) error {
	if err := rw.SkipN(conn, 2); err != nil {
		return err
	}

	var command byte
	if err := binary.Read(conn, binary.BigEndian, &command); err != nil {
		return err
	}

	destination, err := M.SocksaddrSerializer.ReadAddrPort(conn)
	if err != nil {
		return err
	}

	if err := rw.SkipN(conn, 2); err != nil {
		return err
	}

	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	metadata.User = authRes.TunnelName
	metadata.Destination = destination

	untrack := h.auth.TrackConnection(authRes.Username, authRes.Token, authRes.TunnelName, conn)
	wrappedClose := func(it error) {
		untrack()
		if onClose != nil {
			onClose(it)
		}
	}

	h.logger.InfoContext(ctx, "[", authRes.TunnelName, "] connection for user [", authRes.Username, "] to ", destination)

	switch command {
	case trojan.CommandTCP:
		h.routeConnection(ctx, conn, metadata, wrappedClose)
	case trojan.CommandUDP:
		h.routePacketConnection(ctx, &trojan.PacketConn{Conn: conn}, metadata, wrappedClose)
	default:
		return trojan.HandleMuxConnection(ctx, conn, metadata.Source, &dynamicMuxHandler{
			inbound:  h,
			metadata: metadata,
			onClose:  wrappedClose,
		}, h.logger, wrappedClose)
	}
	return nil
}

// tunnelOutbound finds the outbound a tunnel's traffic leaves by.
//
// It is looked up as each connection arrives rather than fixed in route rules
// when the listener starts. Rules cannot change while sing-box runs, and the
// set of tunnels can: one added in the admin page is reachable at once, and
// changing one swaps its outbound without restarting the listener under every
// other tunnel's connections.
func (h *DynamicTrojanInbound) tunnelOutbound(name string, network string) (adapter.Outbound, error) {
	ob, ok := h.routes.lookup(name)
	if !ok {
		return nil, fmt.Errorf("no tunnel named %q", name)
	}
	if !common.Contains(ob.Network(), network) {
		return nil, fmt.Errorf("tunnel %q does not carry %s", name, network)
	}
	return ob, nil
}

// routeConnection is what sing-box's router does for a connection, minus the
// rule matching.
func (h *DynamicTrojanInbound) routeConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Network = N.NetworkTCP
	ob, err := h.tunnelOutbound(metadata.User, N.NetworkTCP)
	if err != nil {
		h.logger.ErrorContext(ctx, err)
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	if deadline.NeedAdditionalReadDeadline(conn) {
		conn = deadline.NewConn(conn)
	}
	conn = h.traffic.RoutedConnection(ctx, conn, metadata, nil, ob)
	if handler, ok := ob.(adapter.ConnectionHandler); ok {
		handler.NewConnection(ctx, conn, metadata, onClose)
		return
	}
	h.connections.NewConnection(ctx, ob, conn, metadata, onClose)
}

func (h *DynamicTrojanInbound) routePacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Network = N.NetworkUDP
	ob, err := h.tunnelOutbound(metadata.User, N.NetworkUDP)
	if err != nil {
		h.logger.ErrorContext(ctx, err)
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	conn = h.traffic.RoutedPacketConnection(ctx, conn, metadata, nil, ob)
	if handler, ok := ob.(adapter.PacketConnectionHandler); ok {
		handler.NewPacketConnection(ctx, conn, metadata, onClose)
		return
	}
	h.connections.NewPacketConnection(ctx, ob, conn, metadata, onClose)
}

type dynamicMuxHandler struct {
	inbound  *DynamicTrojanInbound
	metadata adapter.InboundContext
	onClose  N.CloseHandlerFunc
}

func (h *dynamicMuxHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	meta := h.metadata
	meta.Source = source
	meta.Destination = destination
	h.inbound.routeConnection(ctx, conn, meta, onClose)
}

func (h *dynamicMuxHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	meta := h.metadata
	meta.Source = source
	meta.Destination = destination
	h.inbound.routePacketConnection(ctx, conn, meta, onClose)
}
