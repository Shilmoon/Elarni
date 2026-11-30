package socks

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
)

// Routing does not send the program that serves a loopback proxy to that proxy; it asks the
// client for its server only when that server is on this device.
func TestLoopbackServerIsTheServerOnThisDevice(t *testing.T) {
	for _, c := range []struct {
		address  net.Address
		loopback bool
	}{
		{net.ParseAddress("127.0.0.1"), true},
		{net.ParseAddress("::1"), true},
		{net.ParseAddress("192.0.2.7"), false},
		{net.ParseAddress("2001:db8::7"), false},
		{net.DomainAddress("localhost"), false},
	} {
		server := net.TCPDestination(c.address, 1080)
		client := &Client{server: protocol.NewServerSpec(server, nil)}
		got, loopback := client.LoopbackServer()
		if loopback != c.loopback || loopback && got != server {
			t.Errorf("%s: LoopbackServer() = %s, %t; want %t", c.address, got, loopback, c.loopback)
		}
	}
}
