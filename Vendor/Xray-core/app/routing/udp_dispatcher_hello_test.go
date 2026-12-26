package routing

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
)

// halfHellos is a dispatcher that never finds a ClientHello whole.
type halfHellos struct{ *policyPeer }

func (halfHellos) NoteQUICPeer(context.Context, net.Destination, buf.MultiBuffer) bool { return true }

// What an association holds while it waits for the rest of a ClientHello is bounded in datagrams, peers and
// time, and ends with the association.
func TestAnAssociationHoldsHalfAClientHelloWithinBounds(t *testing.T) {
	open := func() *UDPDispatcher {
		direct := newPolicyPeer(func(uint64, net.Destination) policyRouteDecision { return policyRouteDecision{"direct", "direct"} })
		server := NewUDPDispatcher(halfHellos{direct}, func(_ context.Context, packet *udp.Packet) { packet.Payload.Release() })
		t.Cleanup(func() { _ = server.Close() })
		first := peerAt(1, 3478)
		server.Dispatch(context.Background(), first, buf.FromBytes([]byte("x")))
		half := func(port net.Port) {
			b, to := buf.FromBytes([]byte{0xc0, 0, 0, 0, 1}), peerAt(2, port)
			b.UDP = &to
			server.Dispatch(context.Background(), first, b)
		}
		for range helloBacklog + 5 {
			half(1000)
		}
		for port := range net.Port(helloLimit + 5) {
			half(1001 + port)
		}
		return server
	}
	held := func(server *UDPDispatcher) (peers, most int) {
		server.mu.RLock()
		defer server.mu.RUnlock()
		for _, hello := range server.hellos {
			most = max(most, len(hello.held))
		}
		return len(server.hellos), most
	}

	server := open()
	if peers, most := held(server); peers > helloLimit || most > helloBacklog {
		t.Errorf("%d peers held, the most with %d datagrams", peers, most)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if peers, _ := held(server); peers == 0 && server.awaiting.Load() == 0 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("%d peers are still held", peers)
		}
	}

	server = open()
	server.Close()
	if peers, _ := held(server); peers != 0 {
		t.Errorf("%d peers are held by an association that ended", peers)
	}
}
