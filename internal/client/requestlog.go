package client

import (
	"context"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Limits for the request viewer. The default is enough to see what a few
// minutes of browsing did; the cap keeps a configuration from asking for an
// amount of memory nobody meant to spend.
const (
	DefaultRequestLogLimit = 500
	MaxRequestLogLimit     = 2000

	// requestRuleLimit is how much of a matched rule is kept. A rule naming a
	// hundred domains is still recognisable after this, and 500 copies of one
	// that is not would be the largest thing the client holds.
	requestRuleLimit = 2000
	// requestErrorLimit is the same for a failure. The beginning of a
	// sing-box error names the destination and the outbound, which is the
	// part worth reading.
	requestErrorLimit = 500
)

// RequestEntry is one connection as the request viewer shows it.
//
// It is a snapshot, not a live record: Upload, Download, DurationMS and Closed
// are filled in when the viewer asks, so a connection still open reads as it
// is at that moment rather than as it was when it opened.
type RequestEntry struct {
	ID       uint64    `json:"id"`
	Time     time.Time `json:"time"`
	Network  string    `json:"network"`
	Protocol string    `json:"protocol,omitempty"`
	// Inbound is the tag of the interface traffic came in through: the TUN
	// adapter or the local proxy port.
	Inbound string `json:"inbound,omitempty"`
	Source  string `json:"source,omitempty"`
	// Target is what was asked for -- a name and port when one is known,
	// otherwise the address. Destination is the address actually dialed,
	// which differs when the name was resolved or came from a fake address.
	Target      string `json:"target"`
	Destination string `json:"destination,omitempty"`
	// Rule is the rule that matched, as sing-box describes it. Empty means
	// nothing did and the engine's final outbound carried it.
	Rule string `json:"rule,omitempty"`
	// Outbound is the outbound the rule chose: a tunnel's selector, the proxy
	// group, direct or block. Chain is what that resolved to, so a selector
	// still shows the tunnel behind it and the proxy group its node.
	Outbound string   `json:"outbound"`
	Chain    []string `json:"chain,omitempty"`
	// Blocked is true when the connection was refused by the block outbound.
	Blocked bool `json:"blocked,omitempty"`

	Upload     int64 `json:"upload"`
	Download   int64 `json:"download"`
	DurationMS int64 `json:"duration_ms"`
	// Closed is false while the connection is still open, and its duration
	// counts up until it is.
	Closed bool   `json:"closed"`
	Error  string `json:"error,omitempty"`
}

// RequestLog keeps the most recent connections in memory for the interface to
// show.
//
// It is always installed on the engine and decides per connection whether to
// record, so switching it on neither restarts the engine nor interrupts
// anything. Nothing is written to disk: this is for looking at what just
// happened, not for keeping a record of where somebody went.
type RequestLog struct {
	enabled atomic.Bool
	limit   atomic.Int32

	mu    sync.Mutex
	seq   uint64
	order []*requestRecord // oldest first, at most limit entries
}

// requestRecord is one connection while it exists. The counters are atomic
// because the copy loops on both directions add to them.
type requestRecord struct {
	entry    RequestEntry
	started  time.Time
	ended    time.Time
	closed   bool
	err      string
	upload   atomic.Int64
	download atomic.Int64
}

// NewRequestLog builds a log from the configuration. It starts disabled
// unless the configuration says otherwise.
func NewRequestLog(cfg RequestLogConfig) *RequestLog {
	l := &RequestLog{}
	l.Configure(cfg)
	return l
}

// Configure applies a new configuration. Lowering the limit drops the oldest
// entries at once, so the buffer never holds more than it says it does.
func (l *RequestLog) Configure(cfg RequestLogConfig) {
	if l == nil {
		return
	}
	l.enabled.Store(cfg.Enabled)
	l.limit.Store(int32(cfg.EffectiveLimit()))
	l.mu.Lock()
	l.trimLocked()
	l.mu.Unlock()
}

// Enabled reports whether connections are being recorded.
func (l *RequestLog) Enabled() bool {
	return l != nil && l.enabled.Load()
}

// SetEnabled turns recording on or off without touching what is already
// recorded.
func (l *RequestLog) SetEnabled(on bool) {
	if l == nil {
		return
	}
	l.enabled.Store(on)
}

// Limit is how many entries are kept.
func (l *RequestLog) Limit() int {
	if l == nil {
		return 0
	}
	return int(l.limit.Load())
}

// Clear drops everything recorded so far. Connections still open finish in
// the background but are no longer listed.
func (l *RequestLog) Clear() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.order = nil
	l.mu.Unlock()
}

// Entries returns the recorded connections, newest first.
func (l *RequestLog) Entries() []RequestEntry {
	if l == nil {
		return []RequestEntry{}
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]RequestEntry, 0, len(l.order))
	for i := len(l.order) - 1; i >= 0; i-- {
		rec := l.order[i]
		entry := rec.entry
		entry.Upload = rec.upload.Load()
		entry.Download = rec.download.Load()
		if rec.closed {
			entry.Closed = true
			entry.DurationMS = rec.ended.Sub(rec.started).Milliseconds()
			entry.Error = rec.err
		} else {
			entry.DurationMS = now.Sub(rec.started).Milliseconds()
		}
		out = append(out, entry)
	}
	return out
}

// open records a connection that is about to be carried. It returns nil when
// the viewer is off, in which case the connection is not wrapped at all.
func (l *RequestLog) open(entry RequestEntry) *requestRecord {
	if l == nil || !l.enabled.Load() {
		return nil
	}
	now := time.Now()
	entry.Time = now
	if entry.Destination == entry.Target {
		entry.Destination = ""
	}

	l.mu.Lock()
	l.seq++
	entry.ID = l.seq
	rec := &requestRecord{entry: entry, started: now}
	l.order = append(l.order, rec)
	l.trimLocked()
	l.mu.Unlock()
	return rec
}

// finish marks an open record done. The first reason wins: a connection that
// failed to dial is closed immediately afterwards, and the close must not
// wipe out why.
func (l *RequestLog) finish(rec *requestRecord, reason error) {
	if l == nil || rec == nil {
		return
	}
	l.mu.Lock()
	if !rec.closed {
		rec.closed = true
		rec.ended = time.Now()
		if reason != nil {
			rec.err = truncate(reason.Error(), requestErrorLimit)
		}
	}
	l.mu.Unlock()
}

// finishOpen closes every connection that is still open. Rebuilding the engine
// ends them all, and an entry that stays "active" forever is worse than one
// that says when it stopped.
func (l *RequestLog) finishOpen(reason string) {
	if l == nil {
		return
	}
	now := time.Now()
	l.mu.Lock()
	for _, rec := range l.order {
		if rec.closed {
			continue
		}
		rec.closed = true
		rec.ended = now
		if reason != "" {
			rec.err = reason
		}
	}
	l.mu.Unlock()
}

// trimLocked drops the oldest entries beyond the limit. The caller holds mu.
func (l *RequestLog) trimLocked() {
	limit := int(l.limit.Load())
	if limit <= 0 {
		l.order = nil
		return
	}
	if len(l.order) > limit {
		drop := len(l.order) - limit
		l.order = append([]*requestRecord(nil), l.order[drop:]...)
	}
}

func socksaddrString(addr M.Socksaddr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

// targetOf is what the person asked for: the name the sniffer or the request
// itself revealed, with the port it was going to, or the address when only
// one is known.
func targetOf(metadata adapter.InboundContext) string {
	name := metadata.Domain
	if name == "" {
		name = metadata.Destination.Fqdn
	}
	if name == "" {
		return socksaddrString(metadata.Destination)
	}
	if metadata.Destination.Port == 0 {
		return name
	}
	return net.JoinHostPort(name, strconv.Itoa(int(metadata.Destination.Port)))
}

func ruleOf(matchedRule adapter.Rule) string {
	if matchedRule == nil {
		return ""
	}
	return truncate(matchedRule.String(), requestRuleLimit)
}

func chainOf(chain []adapter.Outbound) []string {
	if len(chain) == 0 {
		return nil
	}
	out := make([]string, 0, len(chain))
	for _, outbound := range chain {
		out = append(out, outbound.Tag())
	}
	return out
}

// entryOf describes a connection from what the router knows about it.
func entryOf(metadata adapter.InboundContext, matchedRule adapter.Rule, outbound adapter.Outbound) RequestEntry {
	tag := outbound.Tag()
	chain := chainOf(metadata.OutboundChain)
	return RequestEntry{
		Network:     metadata.Network,
		Protocol:    metadata.Protocol,
		Inbound:     metadata.Inbound,
		Source:      socksaddrString(metadata.Source),
		Target:      targetOf(metadata),
		Destination: socksaddrString(metadata.Destination),
		Rule:        ruleOf(matchedRule),
		Outbound:    tag,
		Chain:       chain,
		// A selector falls back to the block outbound when its tunnel is
		// down and that is the failure policy, so the refusal is not always
		// the outbound the rule named.
		Blocked: tag == tagBlock || slices.Contains(chain, tagBlock),
	}
}

// truncate cuts s to at most limit characters, on a rune boundary so a
// truncated rule is still valid text.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := 0
	for i := range s {
		if i > limit {
			break
		}
		cut = i
	}
	return s[:cut] + "…"
}

// requestTracker hands every routed connection to the request log.
//
// sing-box calls a tracker after the rule has matched and the outbound has
// been chosen but before the connection is dialed, which is the one moment
// that has both answers. Rejected connections never get this far, so the
// generated rules send blocked traffic to the block outbound instead of
// rejecting it: a refusal is exactly what somebody checking their rules wants
// to see.
type requestTracker struct {
	log *RequestLog
}

var _ adapter.ConnectionTracker = (*requestTracker)(nil)

func (t *requestTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	// Describing the connection means rendering the matched rule, which for a
	// rule naming a hundred domains is not free. Nothing is asked of it while
	// recording is off.
	if !t.log.Enabled() {
		return conn
	}
	rec := t.log.open(entryOf(metadata, matchedRule, matchOutbound))
	if rec == nil {
		return conn
	}
	return &requestConn{Conn: conn, log: t.log, rec: rec}
}

func (t *requestTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	if !t.log.Enabled() {
		return conn
	}
	rec := t.log.open(entryOf(metadata, matchedRule, matchOutbound))
	if rec == nil {
		return conn
	}
	return &requestPacketConn{PacketConn: conn, log: t.log, rec: rec}
}

// RoutedFlow is for traffic carried as flows rather than connections, which
// today is only ICMP sent direct. The viewer does not show those.
func (t *requestTracker) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	return nil
}

// requestConn counts a TCP connection's traffic and notices when it ends. A
// connection whose dial fails is closed without ever being read or written,
// so the failure is taken from the handshake hook instead.
type requestConn struct {
	net.Conn
	log *RequestLog
	rec *requestRecord
}

func (c *requestConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rec.download.Add(int64(n))
	}
	return n, err
}

func (c *requestConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.rec.upload.Add(int64(n))
	}
	return n, err
}

func (c *requestConn) Close() error {
	c.log.finish(c.rec, nil)
	return c.Conn.Close()
}

func (c *requestConn) ConnHandshakeSuccess(net.Conn) error { return nil }

func (c *requestConn) HandshakeFailure(err error) error {
	c.log.finish(c.rec, err)
	return nil
}

// requestPacketConn is the same for a UDP session.
type requestPacketConn struct {
	N.PacketConn
	log *RequestLog
	rec *requestRecord
}

func (c *requestPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.PacketConn.ReadPacket(buffer)
	if err == nil && buffer.Len() > 0 {
		c.rec.download.Add(int64(buffer.Len()))
	}
	return destination, err
}

func (c *requestPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	n := int64(buffer.Len())
	err := c.PacketConn.WritePacket(buffer, destination)
	if err == nil && n > 0 {
		c.rec.upload.Add(n)
	}
	return err
}

func (c *requestPacketConn) Close() error {
	c.log.finish(c.rec, nil)
	return c.PacketConn.Close()
}

func (c *requestPacketConn) PacketConnHandshakeSuccess(net.PacketConn) error { return nil }

func (c *requestPacketConn) HandshakeFailure(err error) error {
	c.log.finish(c.rec, err)
	return nil
}
