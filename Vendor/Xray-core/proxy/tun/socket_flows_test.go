package tun

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// An app socket's flows end with the socket: when its owner closes it (a SOCKS association ends) and when
// the context it was opened with ends. Then a serve that reads its link to the end returns, as an
// outbound's does, without waiting for anything else, and the socket starts no flow again.
func TestSocketFlowsEndWithTheirSocket(t *testing.T) {
	for _, end := range []struct {
		name string
		end  func(*SocketFlow, context.CancelFunc)
	}{
		{"Close", func(flow *SocketFlow, _ context.CancelFunc) { flow.Close() }},
		{"context", func(_ *SocketFlow, cancel context.CancelFunc) { cancel() }},
	} {
		t.Run(end.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			started, done := make(chan net.Destination, 4), make(chan struct{}, 4)
			flows := &SocketFlows{ctx: context.Background()} // no FakeDNS, no dispatcher
			flow := flows.Open(ctx, net.UDPDestination(net.LocalHostIP, 40000), func(_ context.Context, destination net.Destination, link *transport.Link) {
				started <- destination
				for {
					mb, err := link.Reader.ReadMultiBuffer()
					buf.ReleaseMulti(mb)
					if err != nil {
						break
					}
				}
				done <- struct{}{}
			}, func([]byte, net.Destination) {})
			defer flow.Close()
			// the socket's flow and the flow of a DNS server it also sends to
			for _, dst := range []net.Destination{net.UDPDestination(net.LocalHostIP, 9), net.UDPDestination(net.LocalHostIP, 53)} {
				flow.Send(dst, buf.FromBytes([]byte("datagram")))
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatalf("no flow started for %v", dst)
				}
			}
			end.end(flow, cancel)
			for range 2 {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("a flow outlived its socket")
				}
			}
			flow.Send(net.UDPDestination(net.LocalHostIP, 9), buf.FromBytes([]byte("late")))
			flow.udp.RLock()
			defer flow.udp.RUnlock()
			if n := len(flow.udp.udpConns); n != 0 {
				t.Errorf("%d flows after the socket ended", n)
			}
		})
	}
}
