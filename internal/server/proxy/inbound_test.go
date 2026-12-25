package proxy

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/trojan"
	M "github.com/sagernet/sing/common/metadata"
)

type failingOutbound struct{ outbound.Adapter }

func (*failingOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, io.EOF
}
func (*failingOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, io.EOF
}

func TestConnectionFailureLogsAuthenticatedPeer(t *testing.T) {
	ctx := context.Background()
	var output bytes.Buffer
	factory := log.NewDefaultFactory(ctx, log.Formatter{DisableColors: true}, &output, "", nil, false)
	factory.SetLevel(log.LevelWarn)
	if err := factory.Start(); err != nil {
		t.Fatal(err)
	}
	defer factory.Close()
	auth := NewDynamicAuthenticator(nil, slog.New(slog.DiscardHandler))
	password := auth.GetOrCreatePassword("private-session", "alice", "office")
	routes := newRouteTable()
	routes.set("office", &failingOutbound{outbound.NewAdapter("socks", "tunnel-office", []string{"tcp", "udp"}, nil)}, nil)
	in, err := NewDynamicTrojanInbound(ctx, nil, factory.Logger(), "test", option.TrojanInboundOptions{}, auth, newTrafficTracker(nil), routes)
	if err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"192.0.2.8", "2001:db8::1"} {
		output.Reset()
		server, client := net.Pipe()
		server.SetDeadline(time.Now().Add(3 * time.Second))
		go func() {
			defer client.Close()
			trojan.NewClientConn(client, trojan.Key(password), M.ParseSocksaddr("10.2.64.9:80")).Write(nil)
		}()
		in.(*DynamicTrojanInbound).NewConnection(ctx, server, adapter.InboundContext{Source: M.ParseSocksaddrHostPort(ip, 4321)}, nil)
		line := output.String()
		for _, field := range []string{"open connection to 10.2.64.9:80", "tunnel-office", "EOF", "username=alice", "source_ip=" + ip} {
			if !strings.Contains(line, field) {
				t.Fatalf("missing %q in %q", field, line)
			}
		}
		if strings.Count(line, "\n") != 1 || strings.Contains(line, "private-session") {
			t.Fatalf("unexpected log: %q", line)
		}
	}
}
