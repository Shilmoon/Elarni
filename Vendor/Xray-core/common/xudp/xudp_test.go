package xudp

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/pipe"
	"lukechampine.com/blake3"
)

// The first flow of a source has the id that servers know the source by; the source's other flows have ids of
// their own, which stay the same for as long as the flow's number does.
func TestTheFlowsOfASourceHaveTheirOwnIDs(t *testing.T) {
	ctx := context.WithValue(context.Background(), "cone", true)
	source := net.UDPDestination(net.LocalHostIP, 40000)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Name: "socks", Source: source})

	var ofSource [8]byte
	h := blake3.New(8, ensureBaseKey())
	h.Write([]byte(source.String()))
	h.Sum(ofSource[:0])
	if id := GetGlobalID(ctx); id != ofSource {
		t.Errorf("the id of the first flow is %x, that of its source %x", id, ofSource)
	}
	second, third := session.ContextWithUDPFlow(ctx, &session.UDPFlow{Number: 1}), session.ContextWithUDPFlow(ctx, &session.UDPFlow{Number: 2})
	ids := map[[8]byte]bool{ofSource: true, GetGlobalID(second): true, GetGlobalID(third): true}
	if len(ids) != 3 {
		t.Errorf("three flows of a source have %d ids", len(ids))
	}
	if GetGlobalID(second) != GetGlobalID(session.ContextWithUDPFlow(ctx, &session.UDPFlow{Number: 1})) {
		t.Error("the id of a flow changes")
	}
}

// A server takes no empty datagram and none that is too large. The next one opens the flow there instead, and goes
// to its own peer.
func TestTheFrameThatOpensAFlowNamesThePeerOfItsDatagram(t *testing.T) {
	dropped, peer := net.UDPDestination(net.LocalHostIP, 1000), net.UDPDestination(net.ParseAddress("192.0.2.1"), 2000)
	for name, size := range map[string]int{"empty": 0, "too large": buf.Size} {
		t.Run(name, func(t *testing.T) {
			frames, out := pipe.New(pipe.WithoutSizeLimit())
			first, second := buf.New(), buf.FromBytes([]byte("payload"))
			first.Extend(int32(size))
			first.UDP, second.UDP = &dropped, &peer
			if err := NewPacketWriter(out, dropped, [8]byte{1}).WriteMultiBuffer(buf.MultiBuffer{first, second}); err != nil {
				t.Fatal(err)
			}
			mb, err := frames.ReadMultiBuffer()
			if err != nil || len(mb) != 1 {
				t.Fatalf("%d frames, %v", len(mb), err)
			}
			mb[0].Advance(7) // the lengths, New, its options and UDP
			address, port, err := AddrParser.ReadAddressPort(nil, mb[0])
			if err != nil || net.UDPDestination(address, port) != peer {
				t.Errorf("the frame names %v:%v, %v", address, port, err)
			}
		})
	}
}
