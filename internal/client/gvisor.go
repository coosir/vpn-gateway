//go:build with_gvisor

package client

// withGVisor is whether the engine is built with the gvisor stack, which is
// sing-tun's own build tag.
const withGVisor = true
