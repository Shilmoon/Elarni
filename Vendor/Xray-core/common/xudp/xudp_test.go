package xudp

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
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
