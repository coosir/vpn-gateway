package engine

import (
	"testing"

	tun "github.com/sagernet/sing-tun"

	"github.com/vpn-gateway/vpn-gateway/internal/client"
)

// The client answers which TUN stacks a build has without importing the
// engine, so what it says has to be what the engine was built with.
func TestTheClientKnowsWhichStacksAreBuiltIn(t *testing.T) {
	if client.StackAvailable("gvisor") != tun.WithGVisor {
		t.Errorf("the client says gvisor is available: %t; the engine: %t", client.StackAvailable("gvisor"), tun.WithGVisor)
	}
}
