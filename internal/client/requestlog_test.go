package client

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/proxy"
)

func TestRequestLogRecordsNothingUntilSwitchedOn(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{})
	if rec := log.open(RequestEntry{Target: "a.example:443", Outbound: tagDirect}); rec != nil {
		t.Fatal("a connection was recorded while the viewer was off")
	}
	if got := len(log.Entries()); got != 0 {
		t.Fatalf("recorded %d entries while off", got)
	}

	log.SetEnabled(true)
	rec := log.open(RequestEntry{Target: "a.example:443", Outbound: tagDirect})
	if rec == nil {
		t.Fatal("nothing was recorded after the viewer was switched on")
	}
	log.finish(rec, nil)
	if got := len(log.Entries()); got != 1 {
		t.Fatalf("recorded %d entries while on, want 1", got)
	}

	// Switching it off again keeps what was recorded, and stops adding.
	log.SetEnabled(false)
	log.open(RequestEntry{Target: "b.example:443", Outbound: tagDirect})
	if got := len(log.Entries()); got != 1 {
		t.Errorf("entries = %d after switching off, want the one already recorded", got)
	}
}

func TestRequestLogKeepsTheNewestAndDropsTheOldest(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{Enabled: true, Limit: 3})
	for i := 0; i < 5; i++ {
		rec := log.open(RequestEntry{Target: fmt.Sprintf("host%d:80", i), Outbound: tagDirect})
		log.finish(rec, nil)
	}

	entries := log.Entries()
	if len(entries) != 3 {
		t.Fatalf("kept %d entries, want 3", len(entries))
	}
	// Newest first: the viewer reads top-down.
	for i, want := range []string{"host4:80", "host3:80", "host2:80"} {
		if entries[i].Target != want {
			t.Errorf("entry %d is %q, want %q", i, entries[i].Target, want)
		}
	}
}

func TestRequestLogLimitsAreClamped(t *testing.T) {
	if got := (RequestLogConfig{}).EffectiveLimit(); got != DefaultRequestLogLimit {
		t.Errorf("the default limit is %d, want %d", got, DefaultRequestLogLimit)
	}
	if got := (RequestLogConfig{Limit: -1}).EffectiveLimit(); got != DefaultRequestLogLimit {
		t.Errorf("a negative limit gave %d, want the default", got)
	}
	if got := (RequestLogConfig{Limit: MaxRequestLogLimit + 1000}).EffectiveLimit(); got != MaxRequestLogLimit {
		t.Errorf("a huge limit gave %d, want it capped at %d", got, MaxRequestLogLimit)
	}
}

func TestRequestLogCountsTrafficAndNoticesTheEnd(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{Enabled: true})
	rec := log.open(RequestEntry{Target: "a.example:443", Outbound: tagDirect})
	if rec == nil {
		t.Fatal("nothing was recorded")
	}

	clientConn, serverConn := net.Pipe()
	wrapped := &requestConn{Conn: clientConn, log: log, rec: rec}

	// download: bytes arriving from the far end, read through the wrapper.
	go func() { _, _ = serverConn.Write([]byte("hello")) }()
	buf := make([]byte, 16)
	n, err := wrapped.Read(buf)
	if err != nil || n != 5 {
		t.Fatalf("read through the viewer returned %d, %v", n, err)
	}

	// upload: bytes written towards the far end.
	go func() {
		_, _ = serverConn.Read(buf)
	}()
	if _, err := wrapped.Write([]byte("world")); err != nil {
		t.Fatalf("write through the viewer: %v", err)
	}

	open := log.Entries()[0]
	if open.Closed {
		t.Fatal("a connection still open was reported as closed")
	}
	waitFor(t, func() bool { return log.Entries()[0].Download == 5 }, "the download count")
	waitFor(t, func() bool { return log.Entries()[0].Upload == 5 }, "the upload count")

	if err := wrapped.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	done := log.Entries()[0]
	if !done.Closed {
		t.Error("a closed connection was not reported as closed")
	}
	if done.DurationMS < 0 {
		t.Errorf("duration is %d ms", done.DurationMS)
	}
	serverConn.Close()
}

func TestRequestLogKeepsTheReasonAConnectionFailed(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{Enabled: true})
	rec := log.open(RequestEntry{Target: "a.example:443", Outbound: tagBlock, Blocked: true})
	if rec == nil {
		t.Fatal("nothing was recorded")
	}
	wrapped := &requestConn{Conn: discardConn{}, log: log, rec: rec}

	// sing-box reports a failed dial through this hook, then closes the
	// connection; the close must not wipe out why it failed.
	if err := wrapped.HandshakeFailure(errors.New("open connection: operation not permitted")); err != nil {
		t.Fatalf("recording the failure: %v", err)
	}
	_ = wrapped.Close()

	entry := log.Entries()[0]
	if !entry.Closed {
		t.Error("the failed connection is still shown as open")
	}
	if !strings.Contains(entry.Error, "not permitted") {
		t.Errorf("the failure was not kept: %q", entry.Error)
	}
	if !entry.Blocked {
		t.Error("the block outbound was not recorded as a refusal")
	}
}

// UDP is a session rather than a connection, so its traffic is counted where
// sing-box reads and writes packets rather than where a byte stream moves.
func TestRequestLogCountsPacketTraffic(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{Enabled: true})
	rec := log.open(RequestEntry{Target: "quic.example:443", Network: "udp", Outbound: tagDirect})
	if rec == nil {
		t.Fatal("nothing was recorded")
	}
	wrapped := &requestPacketConn{PacketConn: fakePacketConn{}, log: log, rec: rec}

	up := buf.New()
	if _, err := up.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	if err := wrapped.WritePacket(up, M.ParseSocksaddr("1.2.3.4:443")); err != nil {
		t.Fatalf("write a packet: %v", err)
	}
	up.Release()

	down := buf.New()
	if _, err := wrapped.ReadPacket(down); err != nil {
		t.Fatalf("read a packet: %v", err)
	}
	down.Release()

	if err := wrapped.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	entry := log.Entries()[0]
	if entry.Upload != 5 {
		t.Errorf("upload is %d, want 5", entry.Upload)
	}
	if entry.Download != 5 {
		t.Errorf("download is %d, want 5", entry.Download)
	}
	if !entry.Closed {
		t.Error("the packet session was not reported as closed")
	}
}

// fakePacketConn answers every read with five bytes and accepts every write.
type fakePacketConn struct{}

func (fakePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	_, err := buffer.Write([]byte("reply"))
	return M.ParseSocksaddr("5.6.7.8:443"), err
}

func (fakePacketConn) WritePacket(*buf.Buffer, M.Socksaddr) error { return nil }
func (fakePacketConn) Close() error                               { return nil }
func (fakePacketConn) LocalAddr() net.Addr                        { return &net.UDPAddr{} }
func (fakePacketConn) SetDeadline(time.Time) error                { return nil }
func (fakePacketConn) SetReadDeadline(time.Time) error            { return nil }
func (fakePacketConn) SetWriteDeadline(time.Time) error           { return nil }
func TestRequestLogClearForgetsEverything(t *testing.T) {
	log := NewRequestLog(RequestLogConfig{Enabled: true})
	rec := log.open(RequestEntry{Target: "a.example:443", Outbound: tagDirect})
	log.finish(rec, nil)
	if len(log.Entries()) != 1 {
		t.Fatal("nothing to clear")
	}
	log.Clear()
	if got := len(log.Entries()); got != 0 {
		t.Errorf("%d entries survived a clear", got)
	}
}

// discardConn is a connection that is never read or written, for exercising
// the failure path where a dial fails before any traffic moves.
type discardConn struct{}

func (discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (discardConn) Close() error                     { return nil }
func (discardConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (discardConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (discardConn) SetDeadline(time.Time) error      { return nil }
func (discardConn) SetReadDeadline(time.Time) error  { return nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s never became true", what)
}

// requestThrough sends one request through the client's local proxy and lets
// the connection go afterwards, so the viewer has a finished entry to show.
func requestThrough(f *fullStack, host string) error {
	d, err := proxy.SOCKS5("tcp", f.clientProxy, nil, proxy.Direct)
	if err != nil {
		return err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return errors.New("the SOCKS5 dialer does not support contexts")
	}
	transport := &http.Transport{
		DialContext:       cd.DialContext,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	resp, err := client.Get("http://" + host + "/")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 256))
	return err
}

// finishedRequest waits for the viewer to have a finished entry for target.
func finishedRequest(t *testing.T, log *RequestLog, target string) RequestEntry {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, e := range log.Entries() {
			if strings.HasPrefix(e.Target, target) && e.Closed {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no finished entry for %s; the viewer has %+v", target, log.Entries())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// This is the point of the feature: a request shows which rule matched and
// where it actually went, so a routing mistake can be seen rather than
// inferred from what fails to load.
func TestTheRequestViewerShowsTheRuleAndWhereTrafficWent(t *testing.T) {
	cfg := baseConfig()
	cfg.AutoRoutes = false
	cfg.AutoDomains = false
	cfg.RequestLog.Enabled = true
	cfg.Rules = []Rule{{DomainSuffix: []string{"office.example.com"}, Tunnel: "office"}}
	stack := startFullStack(t, cfg, "office")

	if err := requestThrough(stack, "intranet.office.example.com"); err != nil {
		t.Fatalf("request: %v", err)
	}

	entry := finishedRequest(t, stack.client.RequestLog(), "intranet.office.example.com")
	if entry.Outbound != routePrefix+"office" {
		t.Errorf("outbound is %q, want the office selector", entry.Outbound)
	}
	if !containsString(entry.Chain, tunnelPrefix+"office") {
		t.Errorf("chain is %v, want it to end at the office tunnel", entry.Chain)
	}
	if !strings.Contains(entry.Rule, "office.example.com") {
		t.Errorf("rule is %q, want the one that was written", entry.Rule)
	}
	if entry.Network != "tcp" {
		t.Errorf("network is %q, want tcp", entry.Network)
	}
	if entry.Inbound != tagProxyIn {
		t.Errorf("inbound is %q, want %q", entry.Inbound, tagProxyIn)
	}
	if entry.Upload == 0 || entry.Download == 0 {
		t.Errorf("traffic is %d up / %d down, want both counted", entry.Upload, entry.Download)
	}
}

// A refusal is a routing decision too, and the one most worth seeing.
func TestTheRequestViewerShowsBlockedTraffic(t *testing.T) {
	cfg := baseConfig()
	cfg.AutoRoutes = false
	cfg.AutoDomains = false
	cfg.RequestLog.Enabled = true
	cfg.Rules = []Rule{{DomainSuffix: []string{"blocked.example.com"}, Tunnel: TargetBlock}}
	stack := startFullStack(t, cfg, "office")

	if err := requestThrough(stack, "ads.blocked.example.com"); err == nil {
		t.Fatal("the blocked request was carried")
	}

	entry := finishedRequest(t, stack.client.RequestLog(), "ads.blocked.example.com")
	if !entry.Blocked {
		t.Error("the refused request is not marked as blocked")
	}
	if entry.Outbound != tagBlock {
		t.Errorf("outbound is %q, want %q", entry.Outbound, tagBlock)
	}
	if entry.Error == "" {
		t.Error("the refusal has no reason recorded")
	}
}

// When a tunnel is down and the failure policy is to block, the selector
// falls back to the block outbound: the rule named the tunnel, but the
// refusal is what happened, and that is what the viewer has to say.
func TestTheRequestViewerShowsATunnelFallingBackToBlock(t *testing.T) {
	cfg := baseConfig()
	cfg.AutoRoutes = false
	cfg.AutoDomains = false
	cfg.OnFailure = TargetBlock
	cfg.RequestLog.Enabled = true
	cfg.Rules = []Rule{{DomainSuffix: []string{"office.example.com"}, Tunnel: "office"}}
	stack := startFullStack(t, cfg, "office")

	if err := requestThrough(stack, "a.office.example.com"); err != nil {
		t.Fatalf("baseline request: %v", err)
	}
	stack.setFailed("office")

	if err := requestThrough(stack, "b.office.example.com"); err == nil {
		t.Fatal("traffic for a failed tunnel was carried")
	}
	entry := finishedRequest(t, stack.client.RequestLog(), "b.office.example.com")
	if !entry.Blocked {
		t.Errorf("the fallback to block is not shown as a refusal; chain is %v", entry.Chain)
	}
	if entry.Outbound != routePrefix+"office" {
		t.Errorf("outbound is %q, want the office selector the rule named", entry.Outbound)
	}
	if !containsString(entry.Chain, tagBlock) {
		t.Errorf("chain is %v, want it to end at the block outbound", entry.Chain)
	}
	if entry.Error == "" {
		t.Error("the refusal has no reason recorded")
	}
}

func TestTheRequestViewerRecordsNothingWhileOff(t *testing.T) {
	cfg := baseConfig()
	cfg.AutoRoutes = false
	cfg.AutoDomains = false
	cfg.Rules = []Rule{{DomainSuffix: []string{"office.example.com"}, Tunnel: "office"}}
	stack := startFullStack(t, cfg, "office")

	if err := requestThrough(stack, "intranet.office.example.com"); err != nil {
		t.Fatalf("request: %v", err)
	}
	if entries := stack.client.RequestLog().Entries(); len(entries) != 0 {
		t.Errorf("the viewer recorded %d requests while off", len(entries))
	}
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
