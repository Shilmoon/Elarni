package kcp

import (
	"context"
	"fmt"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// The XDNS connections of a closed outbound give their places in the limits of the process back once they are
// closed, whichever comes first, though their resolvers never answer: another server's connection gets one at
// once. It had to wait until their closing exchange with the server gave up, 8 s at least.
func TestAClosedOutboundLeavesXDNSToTheNextOne(t *testing.T) {
	resolver, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resolver.Close() })
	stream := func() *internet.MemoryStreamConfig {
		settings, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{ProtocolName: ProtocolName, Udpmasks: []*serial.TypedMessage{
			serial.ToTypedMessage(&xdns.Config{
				Domains:   []*xdns.DomainProto{{Name: "t.example.com", LenLimit: 255, LabelLimit: 63, Types: []int32{16}, Edns0: 1232}},
				Resolvers: []*xdns.ResolverProto{{Type: "udp", Addr: resolver.LocalAddr().String()}},
			}),
		}})
		if err != nil {
			t.Fatal(err)
		}
		return settings
	}
	dial := func(settings *internet.MemoryStreamConfig) (stat.Connection, error) {
		return DialKCP(context.Background(), net.TCPDestination(net.DomainAddress("vpn.invalid"), 443), settings)
	}
	// dialOnceFree dials as soon as there is a place: a connection gives its own back a moment after it ends.
	dialOnceFree := func(t *testing.T, settings *internet.MemoryStreamConfig) stat.Connection {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			conn, err := dial(settings)
			if err == nil {
				return conn
			}
			if time.Now().After(deadline) {
				t.Fatalf("no closed connection gave its place back: %v", err)
			}
		}
	}
	for _, closedFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("connection closed first %v", closedFirst), func(t *testing.T) {
			// The clients of other tests may still close: the places are taken up to the last one here.
			roomForClosingClients(t)
			silent := stream()
			conn := dialOnceFree(t, silent)
			if _, err := conn.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			var taken []stat.Connection
			full := stream()
			t.Cleanup(func() {
				internet.ReleaseTransport(full)
				for _, conn := range taken {
					conn.Close()
				}
			})
			for {
				conn, err := dial(full)
				if err != nil {
					break
				}
				taken = append(taken, conn)
			}
			if closedFirst {
				conn.Close()
				internet.ReleaseTransport(silent)
			} else {
				internet.ReleaseTransport(silent)
				if _, err := conn.Write([]byte("in use")); err != nil {
					t.Fatalf("a connection still in use ended with its outbound: %v", err)
				}
				conn.Close()
			}
			taken = append(taken, dialOnceFree(t, full))
		})
	}
}
