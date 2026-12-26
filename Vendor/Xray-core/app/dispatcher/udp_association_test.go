package dispatcher

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
)

// Elarni: an app socket behind a proxy inbound (a SOCKS UDP associate) is one association of
// routing.UDPDispatcher, one link routed by its first destination. These tests put one before
// the real dispatcher and the two rule sets of rule_sets_test.go: the tunnel's own rules send
// 10.0.0.0/8 to the servers, the rule set "other" 192.0.2.0/24, and neither sends other UDP there.

type udpAssociation struct {
	t      *testing.T
	sets   *flowSets
	server *routing.UDPDispatcher
	first  *net.Destination
	got    chan string
}

func newUDPAssociation(t *testing.T) *udpAssociation {
	a := &udpAssociation{t: t, sets: newFlowSets(t), got: make(chan string, 8)}
	var links atomic.Int32
	for _, tag := range []string{"a1", "b1", "default"} {
		// An outbound that holds its flow and tells of each datagram it is handed.
		a.sets.handlers.again[tag] = func(_ context.Context, link *buf.Link) {
			index := links.Add(1)
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				if err != nil {
					return
				}
				for _, b := range mb {
					a.got <- fmt.Sprintf("%v by link %d to %s", b.UDP.Address, index, tag)
				}
				buf.ReleaseMulti(mb)
			}
		}
	}
	a.server = routing.NewUDPDispatcher(a.sets.dispatcher, func(_ context.Context, packet *udp.Packet) { packet.Payload.Release() })
	t.Cleanup(func() { _ = a.server.Close() })
	return a
}

// send sends a datagram to the address as the SOCKS server does, with the socket's first
// destination and the datagram's own, and returns where it arrived.
func (a *udpAssociation) send(address string) string {
	a.t.Helper()
	to := net.UDPDestination(net.ParseAddress(address), 5000)
	if a.first == nil {
		a.first = &to
	}
	payload := buf.New()
	payload.WriteString("x")
	payload.UDP = &to
	common.Must(a.server.Dispatch(session.ContextWithInbound(a.sets.ctx, &session.Inbound{Tag: "socks"}), *a.first, payload))
	select {
	case arrived := <-a.got:
		return arrived
	case <-time.After(5 * time.Second):
		a.t.Fatalf("the datagram to %s reached no outbound", address)
		return ""
	}
}

func TestAfterAMoveANewDestinationOfAnAssociationGoesWhereTheRulesInUseSendIt(t *testing.T) {
	a := newUDPAssociation(t)
	if got := a.send("10.0.0.5"); got != "10.0.0.5 by link 1 to a1" {
		t.Fatalf("the first datagram: %s", got)
	}
	// Compatible peers share the existing full-cone link even with per-peer evaluation active.
	if got := a.send("10.0.0.6"); got != "10.0.0.6 by link 1 to a1" {
		t.Fatalf("compatible second destination before a move: %s", got)
	}
	// Incompatible peers are evaluated and split even without a move (PR 16).
	if got := a.send("192.0.2.5"); got != "192.0.2.5 by link 2 to default" {
		t.Fatalf("incompatible destination before a move: %s", got)
	}
	if _, err := a.sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	// Established peers keep their existing links after the move (no transport migration).
	if got := a.send("192.0.2.5"); got != "192.0.2.5 by link 2 to default" {
		t.Fatalf("after the move an established destination left its link: %s", got)
	}
	if got := a.send("10.0.0.5"); got != "10.0.0.5 by link 1 to a1" {
		t.Fatalf("after the move the socket's first destination left its link: %s", got)
	}
	// New destinations are evaluated under the rules in use and share their new link.
	if got := a.send("192.0.2.6"); got != "192.0.2.6 by link 3 to b1" {
		t.Fatalf("after the move a new destination: %s", got)
	}
	if got := a.send("192.0.2.7"); got != "192.0.2.7 by link 3 to b1" {
		t.Fatalf("the next new destination: %s", got)
	}
	if got := a.send("10.0.0.6"); got != "10.0.0.6 by link 1 to a1" {
		t.Fatalf("the established compatible destination left link 1: %s", got)
	}
}

// A socket whose flow no rule sends to a server keeps its link, and with it its port, for a new
// destination the rules moved to send the same way.
func TestAfterAMoveANewDestinationSentTheSameWayStaysOnTheLinkOfItsAssociation(t *testing.T) {
	a := newUDPAssociation(t)
	if got := a.send("203.0.113.1"); got != "203.0.113.1 by link 1 to default" {
		t.Fatalf("the first datagram: %s", got)
	}
	if _, err := a.sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	if got := a.send("203.0.113.2"); got != "203.0.113.2 by link 1 to default" {
		t.Fatalf("after the move a new destination the rules in use send the same way: %s", got)
	}
}
