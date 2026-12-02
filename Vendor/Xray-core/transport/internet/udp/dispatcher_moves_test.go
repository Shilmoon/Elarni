package udp

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: the datagrams of one association (a SOCKS UDP associate) share one link, routed once by
// its first destination. After the tunnel moves to a server with other rules the first new
// destination is one decision by what is in use (moves.go). The dispatcher here is the core's as
// the association sees it: it answers each datagram with the number of the link that carried it.

type movingPeer struct {
	mu    sync.Mutex
	move  uint64
	same  bool
	links []*movedLink
	asked []string
	ended chan int
}

type movedLink struct {
	first net.Destination
	route *routing_session.FlowRoute
	end   func()
}

type moveKey struct{}

func (*movingPeer) Type() interface{} { return routing.DispatcherType() }
func (*movingPeer) Start() error      { return nil }
func (*movingPeer) Close() error      { return nil }
func (*movingPeer) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (p *movingPeer) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	p.mu.Lock()
	index := len(p.links)
	p.links = append(p.links, &movedLink{
		first: dest,
		route: routing_session.FlowRouteFromContext(ctx),
		end:   func() { downWriter.Close() },
	})
	p.mu.Unlock()
	go func() {
		defer func() { p.ended <- index }()
		for {
			mb, err := upReader.ReadMultiBuffer()
			if err != nil {
				return
			}
			for _, b := range mb {
				reply := buf.New()
				reply.WriteString(strconv.Itoa(index))
				reply.UDP = b.UDP
				downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
			}
			buf.ReleaseMulti(mb)
		}
	}()
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

// Moves, InUse and SharesOutbound are what the core's dispatcher tells of the tunnel's moves.
func (p *movingPeer) Moves() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.move
}

func (p *movingPeer) InUse(ctx context.Context) (context.Context, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return context.WithValue(ctx, moveKey{}, p.move), p.move
}

func (p *movingPeer) SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	link := -1
	for index, known := range p.links {
		if flow != nil && known.route == flow {
			link = index
		}
	}
	p.asked = append(p.asked, fmt.Sprintf("%v by move %v about link %d", target, ctx.Value(moveKey{}), link))
	return p.same
}

func (p *movingPeer) moveTo(same bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.move++
	p.same = same
}

func (p *movingPeer) questions() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.asked...)
}

func (p *movingPeer) link(index int) *movedLink {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.links[index]
}

// association is one app socket behind the proxy inbound, with the full cone of the SOCKS server:
// every datagram is handed over with the socket's first destination, and carries its own.
type association struct {
	t       *testing.T
	peer    *movingPeer
	server  *Dispatcher
	first   *net.Destination
	replies chan string
}

func newAssociation(t *testing.T) *association {
	a := &association{t: t, peer: &movingPeer{ended: make(chan int, 8)}, replies: make(chan string, 8)}
	a.server = NewDispatcher(a.peer, func(_ context.Context, packet *udp.Packet) {
		a.replies <- packet.Source.String() + " by link " + packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(a.server.RemoveRay)
	return a
}

// send sends a datagram to the destination and returns the number of the link that carried it.
func (a *association) send(to net.Destination) int {
	a.t.Helper()
	if a.first == nil {
		a.first = &to
	}
	payload := buf.New()
	payload.WriteString("x")
	payload.UDP = &to
	a.server.Dispatch(context.Background(), *a.first, payload)
	select {
	case reply := <-a.replies:
		var link int
		if _, err := fmt.Sscanf(reply, to.String()+" by link %d", &link); err != nil {
			a.t.Fatalf("the datagram to %v was answered %q", to, reply)
		}
		return link
	case <-time.After(5 * time.Second):
		a.t.Fatalf("the datagram to %v got no answer", to)
		return -1
	}
}

func (a *association) linkEnded(want int) {
	a.t.Helper()
	select {
	case index := <-a.peer.ended:
		if index != want {
			a.t.Fatalf("link %d ended, want link %d", index, want)
		}
	case <-time.After(5 * time.Second):
		a.t.Fatalf("link %d did not end", want)
	}
}

func peerAt(last byte, port net.Port) net.Destination {
	return net.UDPDestination(net.IPAddress([]byte{192, 0, 2, last}), port)
}

// The destinations the socket talks to keep the link they have; the first one it sends to after a
// move, which the rules in use send another way, starts the association's new link, routed as a
// connection to that destination, and the later new ones share it.
func TestAfterAMoveANewDestinationOfAnAssociationIsRoutedByWhatIsInUse(t *testing.T) {
	a := newAssociation(t)
	first, second, third, fourth := peerAt(1, 5000), peerAt(2, 5000), peerAt(3, 5000), peerAt(1, 5001)
	if a.send(first) != 0 || a.send(second) != 0 {
		t.Fatal("before a move the destinations of an association did not share its link")
	}
	if asked := a.peer.questions(); len(asked) != 0 {
		t.Fatalf("with no move since the link was routed its new destination was asked about: %v", asked)
	}
	a.peer.moveTo(false)
	if link := a.send(first); link != 0 {
		t.Fatalf("after a move a destination the socket talks to went by link %d, it keeps link 0", link)
	}
	if asked := a.peer.questions(); len(asked) != 0 {
		t.Fatalf("a destination the socket talks to was asked about: %v", asked)
	}
	if link := a.send(third); link != 1 {
		t.Fatalf("a new destination the rules in use send another way went by link %d, want a new link", link)
	}
	if routed := a.peer.link(1).first; routed != third {
		t.Fatalf("the new link was routed as a connection to %v, want %v", routed, third)
	}
	want := fmt.Sprintf("%v by move 1 about link 0", third)
	if asked := a.peer.questions(); len(asked) != 1 || asked[0] != want {
		t.Fatalf("the questions were %v, want one: %q", asked, want)
	}
	// Another port of an address it talks to is a new destination too, and joins the new link.
	if link := a.send(fourth); link != 1 {
		t.Fatalf("the next new destination went by link %d, the association has one new link", link)
	}
	if asked := a.peer.questions(); len(asked) != 1 {
		t.Fatalf("a destination of the link routed under the rules in use was asked about: %v", asked)
	}
	if a.send(second) != 0 || a.send(third) != 1 {
		t.Fatal("a destination left the link it has")
	}
	a.server.RemoveRay()
	ended := map[int]bool{}
	for range 2 {
		select {
		case index := <-a.peer.ended:
			ended[index] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("the end of the association ended the links %v, want both", ended)
		}
	}
}

// A new destination the rules in use send the way of the link rides it, from the port the socket
// has: the link then counts as routed under those rules, as a socket opened under them would be.
func TestAfterAMoveANewDestinationSentTheSameWayKeepsTheLinkOfAnAssociation(t *testing.T) {
	a := newAssociation(t)
	first, second, third, fourth := peerAt(1, 5000), peerAt(2, 5000), peerAt(3, 5000), peerAt(4, 5000)
	a.send(first)
	a.peer.moveTo(true)
	if link := a.send(second); link != 0 {
		t.Fatalf("a new destination the rules in use send the way of the link went by link %d", link)
	}
	if asked := a.peer.questions(); len(asked) != 1 {
		t.Fatalf("the first new destination after a move is one question to the rules in use, asked: %v", asked)
	}
	if link := a.send(third); link != 0 {
		t.Fatalf("the next new destination went by link %d", link)
	}
	if asked := a.peer.questions(); len(asked) != 1 {
		t.Fatalf("a link that goes the way of the rules in use was asked about again: %v", asked)
	}
	// The next move asks again.
	a.peer.moveTo(false)
	if link := a.send(fourth); link != 1 {
		t.Fatalf("after the next move a new destination sent another way went by link %d", link)
	}
	want := fmt.Sprintf("%v by move 2 about link 0", fourth)
	if asked := a.peer.questions(); len(asked) != 2 || asked[1] != want {
		t.Fatalf("the questions were %v, want the second: %q", asked, want)
	}
}

// When the association's new link ends first, the older one is the association's again: its
// destinations go on by it, and a new one is asked about against it.
func TestTheOlderLinkOfAnAssociationOutlivesTheNewerOne(t *testing.T) {
	a := newAssociation(t)
	first, second, third := peerAt(1, 5000), peerAt(2, 5000), peerAt(3, 5000)
	a.send(first)
	a.peer.moveTo(false)
	if link := a.send(second); link != 1 {
		t.Fatalf("the new destination went by link %d", link)
	}
	a.peer.link(1).end()
	a.linkEnded(1)
	if link := a.send(first); link != 0 {
		t.Fatalf("after the newer link ended a destination of the older one went by link %d", link)
	}
	if link := a.send(third); link != 2 {
		t.Fatalf("a new destination went by link %d, want one routed by the rules in use", link)
	}
	want := fmt.Sprintf("%v by move 1 about link 0", third)
	if asked := a.peer.questions(); len(asked) != 2 || asked[1] != want {
		t.Fatalf("the questions were %v, want the second: %q", asked, want)
	}
}
