package udp

import (
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: the datagrams of one association (a SOCKS UDP associate) evaluate routing policy for
// every new destination (even without a Recovery move), share links when decisions are compatible,
// keep established peers pinned to their live links across policy switches and moves, and bound
// association memory cleanly (moves.go).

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
	a := &association{t: t, peer: &movingPeer{same: true, ended: make(chan int, 16)}, replies: make(chan string, 16)}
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

// Every new destination is evaluated against open links; compatible peers share a link, established
// peers keep their link without re-evaluation across moves, and incompatible new destinations open
// a separate link routed by that destination.
func TestAfterAMoveANewDestinationOfAnAssociationIsRoutedByWhatIsInUse(t *testing.T) {
	a := newAssociation(t)
	first, second, third, fourth := peerAt(1, 5000), peerAt(2, 5000), peerAt(3, 5000), peerAt(1, 5001)
	if a.send(first) != 0 || a.send(second) != 0 {
		t.Fatal("compatible destinations of an association did not share its link")
	}
	// second is a new peer and is evaluated even before a move; re-sending first/second does not re-ask.
	if asked := a.peer.questions(); len(asked) != 1 || asked[0] != fmt.Sprintf("%v by move 0 about link 0", second) {
		t.Fatalf("before move questions = %v, want 1 question for %v", asked, second)
	}
	a.peer.moveTo(false)
	if link := a.send(first); link != 0 {
		t.Fatalf("after a move a destination the socket talks to went by link %d, it keeps link 0", link)
	}
	if asked := a.peer.questions(); len(asked) != 1 {
		t.Fatalf("established destination was re-asked: %v", asked)
	}
	if link := a.send(third); link != 1 {
		t.Fatalf("a new destination the rules in use send another way went by link %d, want a new link", link)
	}
	if routed := a.peer.link(1).first; routed != third {
		t.Fatalf("the new link was routed as a connection to %v, want %v", routed, third)
	}
	want := fmt.Sprintf("%v by move 1 about link 0", third)
	if asked := a.peer.questions(); len(asked) != 2 || asked[1] != want {
		t.Fatalf("the questions were %v, want second %q", asked, want)
	}
	// Another port of an address it talks to is a new destination too; when compatible with link 1, it joins link 1.
	a.peer.mu.Lock()
	a.peer.same = true
	a.peer.mu.Unlock()
	if link := a.send(fourth); link != 1 {
		t.Fatalf("the next compatible new destination went by link %d, want link 1", link)
	}
	if a.send(second) != 0 || a.send(third) != 1 {
		t.Fatal("an established destination left the link it has")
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

// A new destination the rules in use send the way of an existing link rides it, and a subsequent
// move re-evaluates new peers against the moved rules.
func TestAfterAMoveANewDestinationSentTheSameWayKeepsTheLinkOfAnAssociation(t *testing.T) {
	a := newAssociation(t)
	first, second, third, fourth := peerAt(1, 5000), peerAt(2, 5000), peerAt(3, 5000), peerAt(4, 5000)
	a.send(first)
	a.peer.moveTo(true)
	if link := a.send(second); link != 0 {
		t.Fatalf("a new destination the rules in use send the way of the link went by link %d", link)
	}
	if link := a.send(third); link != 0 {
		t.Fatalf("the next new destination went by link %d", link)
	}
	// Established peers are never re-asked.
	askedBefore := len(a.peer.questions())
	if a.send(second) != 0 || a.send(third) != 0 {
		t.Fatal("established peers left link 0")
	}
	if len(a.peer.questions()) != askedBefore {
		t.Fatalf("established peers triggered extra questions: %v", a.peer.questions())
	}
	// The next move splits incompatible new peers onto a new link.
	a.peer.moveTo(false)
	if link := a.send(fourth); link != 1 {
		t.Fatalf("after the next move a new destination sent another way went by link %d", link)
	}
	want := fmt.Sprintf("%v by move 2 about link 0", fourth)
	if asked := a.peer.questions(); asked[len(asked)-1] != want {
		t.Fatalf("the last question was %q, want %q", asked[len(asked)-1], want)
	}
}

// When the association's new link ends first, the older one remains active: its destinations go on
// by it, the ended link is unlinked immediately, and a new destination is evaluated against the older link.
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

// policyRouteDecision models PR 15's owner-aware routing decision for unit-testing transport/internet/udp
// with F5 routeGeneration (Moves() stays 0 across policy group switches).
type policyRouteDecision struct {
	owner string // e.g. "g1", "g2", "block", "direct"
	exit  string // e.g. "exit-a", "exit-b", "block", "direct"
}

type policyPeer struct {
	mu       sync.Mutex
	routeGen uint64
	moves    uint64
	decide   func(gen uint64, dst net.Destination) policyRouteDecision
	links    []*policyLink
	counts   map[string]*atomic.Int32
	ended    chan int
}

type policyLink struct {
	index    int
	first    net.Destination
	decision policyRouteDecision
	route    *routing_session.FlowRoute
	number   uint64
	end      func()
}

type routeGenKey struct{}

func newPolicyPeer(decide func(gen uint64, dst net.Destination) policyRouteDecision) *policyPeer {
	return &policyPeer{
		routeGen: 1,
		decide:   decide,
		counts: map[string]*atomic.Int32{
			"exit-a": new(atomic.Int32),
			"exit-b": new(atomic.Int32),
			"block":  new(atomic.Int32),
			"direct": new(atomic.Int32),
		},
		ended: make(chan int, 64),
	}
}

func (*policyPeer) Type() interface{} { return routing.DispatcherType() }
func (*policyPeer) Start() error      { return nil }
func (*policyPeer) Close() error      { return nil }
func (*policyPeer) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (p *policyPeer) Moves() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.moves
}

func (p *policyPeer) RouteGeneration() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.routeGen
}

func (p *policyPeer) InUse(ctx context.Context) (context.Context, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return context.WithValue(ctx, routeGenKey{}, p.moves), p.moves
}

func (p *policyPeer) InUseRoute(ctx context.Context) (context.Context, uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return context.WithValue(ctx, routeGenKey{}, p.routeGen), p.routeGen
}

func (p *policyPeer) SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, _, target net.Destination) bool {
	p.mu.Lock()
	gen, _ := ctx.Value(routeGenKey{}).(uint64)
	if gen == 0 {
		gen = p.routeGen
	}
	var settled policyRouteDecision
	found := false
	for _, l := range p.links {
		if l.route == flow {
			settled = l.decision
			found = true
			break
		}
	}
	decide := p.decide
	p.mu.Unlock()
	if !found {
		return false
	}
	cand := decide(gen, target)
	return cand == settled
}

func (p *policyPeer) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	p.mu.Lock()
	gen := p.routeGen
	dec := p.decide(gen, dest)
	idx := len(p.links)
	cnt := p.counts[dec.exit]
	if cnt == nil {
		cnt = new(atomic.Int32)
		p.counts[dec.exit] = cnt
	}
	pl := &policyLink{
		index:    idx,
		first:    dest,
		decision: dec,
		route:    routing_session.FlowRouteFromContext(ctx),
		number:   session.UDPFlowFromContext(ctx).Number,
		end:      func() { downWriter.Close() },
	}
	p.links = append(p.links, pl)
	p.mu.Unlock()

	go func() {
		defer func() { p.ended <- idx }()
		for {
			mb, err := upReader.ReadMultiBuffer()
			if err != nil {
				return
			}
			for _, b := range mb {
				cnt.Add(1)
				if dec.exit != "block" {
					reply := buf.New()
					reply.WriteString(fmt.Sprintf("%s:%d", dec.exit, idx))
					reply.UDP = b.UDP
					_ = downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
				}
			}
			buf.ReleaseMulti(mb)
		}
	}()
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

// One UDP association reaches Peer A via A, Peer B via B, and Peer C via Block even without any
// Recovery move; compatible peers on each exit share one link, and Block never replies or leaks.
func TestAssociationRoutesThreePeersWithoutMoveAndSharesCompatibleLinks(t *testing.T) {
	peerA1, peerA2 := peerAt(1, 5000), peerAt(2, 5000)
	peerB1, peerB2 := peerAt(3, 5000), peerAt(4, 5000)
	peerC1, peerC2 := peerAt(5, 5000), peerAt(6, 5000)

	pp := newPolicyPeer(func(_ uint64, dst net.Destination) policyRouteDecision {
		switch dst {
		case peerA1, peerA2:
			return policyRouteDecision{owner: "g1", exit: "exit-a"}
		case peerB1, peerB2:
			return policyRouteDecision{owner: "g2", exit: "exit-b"}
		default:
			return policyRouteDecision{owner: "block", exit: "block"}
		}
	})

	type reply struct {
		src  net.Destination
		body string
	}
	replies := make(chan reply, 16)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- reply{src: packet.Source, body: packet.Payload.String()}
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	send := func(dst net.Destination) {
		p := buf.New()
		p.WriteString("hello")
		p.UDP = &dst
		d.Dispatch(context.Background(), peerC1, p)
	}
	expectReply := func(dst net.Destination, wantBody string) {
		t.Helper()
		select {
		case r := <-replies:
			if r.src != dst || r.body != wantBody {
				t.Fatalf("reply for %v = (%v, %q), want (%v, %q)", dst, r.src, r.body, dst, wantBody)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for reply from %v", dst)
		}
	}

	// Send Block FIRST to verify split flows for A and B still preserve full-cone sharing.
	send(peerC1)
	send(peerC2)
	send(peerA1)
	expectReply(peerA1, "exit-a:1")
	send(peerB1)
	expectReply(peerB1, "exit-b:2")
	// Compatible second peers must share existing links for exit-a (link 1) and exit-b (link 2).
	send(peerA2)
	expectReply(peerA2, "exit-a:1")
	send(peerB2)
	expectReply(peerB2, "exit-b:2")

	// No reply from blocked peers.
	select {
	case unexpected := <-replies:
		t.Fatalf("blocked peer produced unexpected reply %+v", unexpected)
	case <-time.After(50 * time.Millisecond):
	}

	if gotA, gotB, gotBlock := pp.counts["exit-a"].Load(), pp.counts["exit-b"].Load(), pp.counts["block"].Load(); gotA != 2 || gotB != 2 || gotBlock != 2 {
		t.Fatalf("exit counts = A:%d B:%d block:%d, want 2/2/2", gotA, gotB, gotBlock)
	}
	pp.mu.Lock()
	numLinks := len(pp.links)
	pp.mu.Unlock()
	if numLinks != 3 {
		t.Fatalf("opened %d links across 6 peers on 3 decisions, want 3 (1 per compatible decision)", numLinks)
	}
}

// Switching policy group G1 (A -> B) advances F5 routeGeneration without any Recovery move (Moves() == 0):
// established Peer A stays on A, established Peer B stays on G2/B, new Peer D1 & D2 share a new G1/B link
// separate from G2/B, and new Peer B2 shares G2/B.
func TestAssociationPolicyGroupSwitchReevaluatesNewPeersWithoutMigratingEstablished(t *testing.T) {
	peerA := peerAt(10, 5000)
	peerB := peerAt(20, 5000)
	peerB2 := peerAt(21, 5000)
	peerD1 := peerAt(11, 5000)
	peerD2 := peerAt(12, 5000)

	var g1Exit atomic.Value
	g1Exit.Store("exit-a")

	pp := newPolicyPeer(func(gen uint64, dst net.Destination) policyRouteDecision {
		switch dst {
		case peerA, peerD1, peerD2:
			if gen >= 2 {
				return policyRouteDecision{owner: "g1", exit: "exit-b"}
			}
			return policyRouteDecision{owner: "g1", exit: "exit-a"}
		default:
			return policyRouteDecision{owner: "g2", exit: "exit-b"}
		}
	})

	type reply struct {
		src  net.Destination
		body string
	}
	replies := make(chan reply, 16)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- reply{src: packet.Source, body: packet.Payload.String()}
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	ask := func(dst net.Destination) string {
		t.Helper()
		p := buf.New()
		p.WriteString("ping")
		p.UDP = &dst
		d.Dispatch(context.Background(), peerA, p)
		select {
		case r := <-replies:
			if r.src != dst {
				t.Fatalf("reply source = %v, want %v", r.src, dst)
			}
			return r.body
		case <-time.After(5 * time.Second):
			t.Fatalf("no reply for %v", dst)
			return ""
		}
	}

	if got := ask(peerA); got != "exit-a:0" {
		t.Fatalf("peerA before switch = %q, want exit-a:0", got)
	}
	if got := ask(peerB); got != "exit-b:1" {
		t.Fatalf("peerB before switch = %q, want exit-b:1", got)
	}

	// Switch G1 (A -> B) by advancing routeGeneration while Recovery Moves() stays 0.
	pp.mu.Lock()
	pp.routeGen = 2
	pp.mu.Unlock()
	if pp.Moves() != 0 {
		t.Fatalf("Moves() = %d, want 0", pp.Moves())
	}

	// Established Peer A MUST stay on link 0 (exit-a); established Peer B stays on link 1 (exit-b).
	if got := ask(peerA); got != "exit-a:0" {
		t.Fatalf("established peerA migrated after G1 switch: got %q, want exit-a:0", got)
	}
	if got := ask(peerB); got != "exit-b:1" {
		t.Fatalf("established peerB migrated after G1 switch: got %q, want exit-b:1", got)
	}

	// New G1 peers D1 & D2 must route to exit-b on a NEW link (2), NOT sharing G2's link 1.
	if got := ask(peerD1); got != "exit-b:2" {
		t.Fatalf("new peerD1 after G1 switch = %q, want exit-b:2", got)
	}
	if got := ask(peerD2); got != "exit-b:2" {
		t.Fatalf("new peerD2 did not share G1's new link: got %q, want exit-b:2", got)
	}

	// Unrelated G2 new peer B2 still shares G2's existing link 1.
	if got := ask(peerB2); got != "exit-b:1" {
		t.Fatalf("new G2 peerB2 = %q, want exit-b:1", got)
	}
}

// handleInput must map replies from a FlowRoute-resolved real IP back to the original FakeDNS IP on
// the opening port without mutating dest across packets in a single MultiBuffer batch or mislabeling
// other ports or literal peers.
func TestAssociationReverseSourceAddressesAndBatchSafety(t *testing.T) {
	fakeDst := net.UDPDestination(net.ParseAddress("198.18.0.10"), 443)
	realIP := net.ParseAddress("203.0.113.50")
	realSamePort := net.UDPDestination(realIP, 443)
	realOtherPort := net.UDPDestination(realIP, 8443)
	otherPeer := net.UDPDestination(net.ParseAddress("203.0.113.51"), 443)

	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	defer upW.Close()
	defer downW.Close()

	route := routing_session.NewFlowRoute()
	route.Resolve(realIP)

	type got struct {
		source net.Destination
		udp    *net.Destination
		body   string
	}
	replies := make(chan got, 8)
	v := &Dispatcher{callback: func(_ context.Context, p *udp.Packet) {
		var u *net.Destination
		if p.Payload.UDP != nil {
			cp := *p.Payload.UDP
			u = &cp
		}
		replies <- got{source: p.Source, udp: u, body: p.Payload.String()}
		p.Payload.Release()
	}}
	ctx, cancel := context.WithCancel(context.Background())
	entry := &connEntry{
		link:   &transport.Link{Reader: downR, Writer: upW},
		cancel: cancel,
		route:  route,
		id:     xudp.NewFlow(),
		first:  fakeDst,
		peers:  map[net.Destination]struct{}{fakeDst: {}},
	}
	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)
	v.conn = entry
	t.Cleanup(func() {
		v.RemoveRay()
		upR.Interrupt()
	})

	go handleInput(ctx, v, entry, fakeDst, v.callback)

	// Send a batch containing: (1) reply from another peer, (2) reply with nil b.UDP (must use original fakeDst,
	// NOT mutated otherPeer!), (3) reply from resolved real IP on opening port (must map to fakeDst),
	// (4) reply from resolved real IP on another port (must keep realOtherPort).
	b1 := buf.FromBytes([]byte("other"))
	b1.UDP = &otherPeer
	b2 := buf.FromBytes([]byte("nil-udp"))
	b3 := buf.FromBytes([]byte("resolved"))
	b3.UDP = &realSamePort
	b4 := buf.FromBytes([]byte("other-port"))
	b4.UDP = &realOtherPort

	if err := downW.WriteMultiBuffer(buf.MultiBuffer{b1, b2, b3, b4}); err != nil {
		t.Fatal(err)
	}

	wants := []struct {
		body string
		src  net.Destination
	}{
		{"other", otherPeer},
		{"nil-udp", fakeDst},
		{"resolved", fakeDst},
		{"other-port", realOtherPort},
	}
	for _, w := range wants {
		select {
		case r := <-replies:
			if r.body != w.body || r.source != w.src {
				t.Fatalf("batch packet %q: got source %v (udp=%v), want %v", w.body, r.source, r.udp, w.src)
			}
			if w.body == "resolved" && (r.udp == nil || *r.udp != fakeDst) {
				t.Fatalf("resolved packet payload.UDP = %v, want %v", r.udp, fakeDst)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %q", w.body)
		}
	}
}

// Port-53 DNS destinations must never ride a non-DNS full-cone link and vice versa.
func TestAssociationPort53DNSIsolation(t *testing.T) {
	pp := newPolicyPeer(func(_ uint64, _ net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: "direct", exit: "direct"}
	})
	replies := make(chan string, 8)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	dnsPeer := peerAt(53, 53)
	webPeer := peerAt(53, 443)
	ask := func(dst net.Destination) string {
		p := buf.New()
		p.WriteString("q")
		p.UDP = &dst
		d.Dispatch(context.Background(), webPeer, p)
		return <-replies
	}
	webLink := ask(webPeer)
	dnsLink := ask(dnsPeer)
	if webLink == dnsLink {
		t.Fatalf("port-53 DNS shared non-DNS link %q", webLink)
	}
	// A second non-DNS peer still shares the non-DNS link.
	if got := ask(peerAt(54, 443)); got != webLink {
		t.Fatalf("second non-DNS peer got %q, want shared %q", got, webLink)
	}
}

// Bounded split links and clean idle expiry: churning past maxAssociationLinks evicts the
// least-recently-used links while preserving an actively used link, and idle expiry unlinks
// finished links and clears their peer maps cleanly.
func TestAssociationBoundedSplitLinksLRUEvictionAndExpiryCleanup(t *testing.T) {
	prevIdle := idleTimeout
	idleTimeout = 120 * time.Millisecond
	t.Cleanup(func() { idleTimeout = prevIdle })

	// Every destination port gets a distinct decision to force split links up to maxAssociationLinks.
	pp := newPolicyPeer(func(_ uint64, dst net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: fmt.Sprintf("owner-%d", dst.Port), exit: "exit-a"}
	})
	replies := make(chan string, 64)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	ask := func(dst net.Destination) string {
		t.Helper()
		p := buf.New()
		p.WriteString("x")
		p.UDP = &dst
		d.Dispatch(context.Background(), dst, p)
		select {
		case r := <-replies:
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("no reply for %v", dst)
			return ""
		}
	}

	hotPeer := peerAt(1, 1000)
	hotLink := ask(hotPeer)

	// Open more than maxAssociationLinks distinct routes while periodically touching hotPeer.
	for i := 1; i <= maxAssociationLinks+6; i++ {
		time.Sleep(time.Millisecond)
		ask(peerAt(2, net.Port(2000+i)))
		if i%2 == 0 {
			time.Sleep(time.Millisecond)
			if got := ask(hotPeer); got != hotLink {
				t.Fatalf("hot peer was evicted during churn at step %d: got %q, want %q", i, got, hotLink)
			}
		}
		d.RLock()
		count := 0
		for link := d.conn; link != nil; link = link.former {
			count++
		}
		d.RUnlock()
		if count > maxAssociationLinks {
			t.Fatalf("open links = %d, exceeds maxAssociationLinks %d", count, maxAssociationLinks)
		}
	}

	// Wait for idle expiry: every link must expire and unlink cleanly from d.conn.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		d.RLock()
		empty := d.conn == nil
		d.RUnlock()
		if empty {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expired links remained attached to association after idleTimeout")
}

// The links of an association go to one server, which tells them by their numbers: each has its own, the only one 0.
// A peer whose link was lost, or made room for another, comes back with the number that link had.
func TestTheLinksOfAnAssociationHaveTheirOwnNumbers(t *testing.T) {
	pp := newPolicyPeer(func(_ uint64, dst net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: fmt.Sprintf("owner-%d", dst.Port), exit: "exit-a"}
	})
	replies := make(chan string, 64)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)
	// ask returns the link that carries the peer's datagram
	ask := func(peer net.Destination) *policyLink {
		t.Helper()
		p := buf.New()
		p.WriteString("x")
		p.UDP = &peer
		d.Dispatch(context.Background(), peer, p)
		select {
		case reply := <-replies:
			var index int
			if _, err := fmt.Sscanf(reply, "exit-a:%d", &index); err != nil {
				t.Fatal(err)
			}
			pp.mu.Lock()
			defer pp.mu.Unlock()
			return pp.links[index]
		case <-time.After(5 * time.Second):
			t.Fatalf("no reply from %v", peer)
			return nil
		}
	}
	lose := func(link *policyLink) {
		t.Helper()
		link.end()
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			select {
			case index := <-pp.ended:
				if index != link.index {
					t.Fatalf("link %d ended, want link %d", index, link.index)
				}
			default:
				if time.Now().After(deadline) {
					t.Fatalf("link %d does not end", link.index)
				}
				continue
			}
			return
		}
	}

	one, two, other := peerAt(1, 1000), peerAt(1, 1000), peerAt(3, 2000) // one and two share a link
	two.Address = peerAt(2, 1000).Address
	for range 3 { // whatever peer opens the only link
		if first := ask(one); first.number != 0 {
			t.Fatalf("the only link has the number %d", first.number)
		} else {
			lose(first)
		}
	}
	first := ask(one)
	if shared := ask(two); shared != first {
		t.Fatalf("a peer routed as the first has link %d", shared.index)
	}
	second := ask(other)
	if first.number != 0 || second.number == 0 {
		t.Fatalf("two links have the numbers %d and %d", first.number, second.number)
	}
	lose(first)
	if back := ask(two); back == first || back.number != 0 {
		t.Errorf("the first link's peer came back to link %d as %d", back.index, back.number)
	}
	lose(second)
	if back := ask(other); back == second || back.number != second.number {
		t.Errorf("the second link's peer came back to link %d as %d, it was %d", back.index, back.number, second.number)
	}

	// A link that closed a moment ago, and that nothing has cleaned up after yet, does not live either.
	d.Lock()
	var closing *connEntry
	for link := d.conn; link != nil; link = link.former {
		if link.has(other) {
			closing = link
		}
	}
	closing.Close()
	reopened, err := d.open(context.Background(), other, false, d.conn)
	if err != nil {
		t.Fatal(err)
	}
	reopened.note(other)
	d.Unlock()
	if reopened.id.Number != second.number {
		t.Errorf("the second link's peer came back as %d while its link closed, it was %d", reopened.id.Number, second.number)
	}
	if index := <-pp.ended; index != ask(other).index-1 {
		t.Fatalf("link %d ended", index)
	}

	// The association may have maxAssociationLinks at a time: the one used the longest ago makes room.
	numbers := map[uint64]bool{0: true, second.number: true}
	for port := net.Port(3000); port < 3000+maxAssociationLinks-1; port++ {
		time.Sleep(time.Millisecond) // lastUsed tells them apart
		link := ask(peerAt(4, port))
		if numbers[link.number] {
			t.Errorf("link %d has the number %d of another", link.index, link.number)
		}
		numbers[link.number] = true
	}
	if back := ask(one); back.number != 0 {
		t.Errorf("the peer of the link that made room came back as %d", back.number)
	}
}

// linkTo is the association's next link, after the ones before it have ended. The server calls its first peer called;
// nil when the outbound sends no id.
func linkTo(t *testing.T, d *Dispatcher, peer net.Destination, called *net.Destination) *connEntry {
	t.Helper()
	link := &connEntry{first: peer, firstFake: called != nil && called.Address != peer.Address}
	if link.id = d.numbers.Take(peer); link.id.Number != 0 {
		t.Fatalf("the only link has the number %d", link.id.Number)
	}
	link.id.Target.Store(called)
	link.note(peer)
	return link
}

func expectSender(t *testing.T, d *Dispatcher, link *connEntry, from, sender net.Destination) {
	t.Helper()
	if got := d.replySource(link, link.first, from); got != sender {
		t.Errorf("the app gets an answer of %v from %v, want %v", from, got, sender)
	}
}

// The server gives a link the socket it kept of the ended ones that had its number, whose peers send to it still.
func TestAnswersToAnEarlierLinkKeepTheirSender(t *testing.T) {
	at := func(address string, port net.Port) net.Destination {
		return net.UDPDestination(net.ParseAddress(address), port)
	}
	first, relay, second := at("198.18.0.1", 1000), at("198.18.0.2", 1000), at("198.18.0.3", 1000)
	firstName, secondName := at("first.test", 1000), at("second.test", 1000)
	literal, relayAt := at("192.0.2.1", 1000), at("192.0.2.3", 1000)
	d := new(Dispatcher)

	link := linkTo(t, d, first, &firstName)
	link.note(relay) // a later peer goes to the server by the address that this core looked up
	link.fake = map[udpPeer]net.Address{{relayAt.Address, relayAt.Port}: relay.Address}
	d.forget(link)
	d.forget(linkTo(t, d, literal, &literal))

	link = linkTo(t, d, second, &secondName)
	for range 2 {
		expectSender(t, d, link, firstName, first)
		expectSender(t, d, link, literal, literal)
		expectSender(t, d, link, relayAt, relay)
		// the first to answer from an address the app does not know
		expectSender(t, d, link, at("192.0.2.2", 1000), second)
	}
	// not a peer that the app has sent to
	for _, stranger := range []net.Destination{at("first.test", 2000), at("unknown.test", 1000)} {
		expectSender(t, d, link, stranger, stranger)
	}
	d.forget(link)

	// The later peer comes back first: its answer is the link's own now, which can take others from then on.
	relayName := at("relay.test", 1000)
	link = linkTo(t, d, relay, &relayName)
	expectSender(t, d, link, relayAt, relay)
	if link.remoteFirst != relayAt.Address {
		t.Errorf("the link's first peer is at %v, want %v", link.remoteFirst, relayAt.Address)
	}
}

// Without an id at the server a link gets the answers of its own peers alone.
func TestALinkWithoutAnIDHasNoEarlierPeers(t *testing.T) {
	peer := net.UDPDestination(net.ParseAddress("192.0.2.1"), 1000)
	named, name := net.UDPDestination(net.ParseAddress("198.18.0.1"), 1000), net.UDPDestination(net.DomainAddress("first.test"), 1000)
	for _, ids := range [][2]*net.Destination{{nil, nil}, {nil, &name}, {&peer, nil}} {
		d := new(Dispatcher)
		d.forget(linkTo(t, d, peer, ids[0]))
		link := linkTo(t, d, named, ids[1])
		link.firstFake = true
		expectSender(t, d, link, peer, named)
	}
}

// Concurrent first packets for the same peer across a generation switch must serialize settlement
// and recheck established ownership under v.Lock() so the peer is never established on two exits.
func TestAssociationConcurrentFirstPacketsAcrossSwitchNeverSplitOwner(t *testing.T) {
	peerA := peerAt(1, 5000)
	peerTarget := peerAt(2, 5000)

	pp := newPolicyPeer(func(gen uint64, dst net.Destination) policyRouteDecision {
		if dst == peerA || gen == 1 {
			return policyRouteDecision{owner: "g1", exit: "exit-a"}
		}
		return policyRouteDecision{owner: "g1", exit: "exit-b"}
	})

	enteredGen1 := make(chan struct{})
	releaseGen1 := make(chan struct{})
	var blockedOnce sync.Once
	wrapped := &gatedPolicyPeer{
		policyPeer: pp,
		onShares: func(gen uint64, target net.Destination) {
			if target == peerTarget && gen == 1 {
				blockedOnce.Do(func() {
					close(enteredGen1)
					<-releaseGen1
				})
			}
		},
	}

	replies := make(chan string, 16)
	d := NewDispatcher(wrapped, func(_ context.Context, packet *udp.Packet) {
		replies <- packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	// Establish link 0 (exit-a, gen 1) with peerA.
	p0 := buf.FromBytes([]byte("init"))
	p0.UDP = &peerA
	d.Dispatch(context.Background(), peerA, p0)
	if got := <-replies; got != "exit-a:0" {
		t.Fatalf("init reply = %q, want exit-a:0", got)
	}

	// Goroutine 1 starts settling peerTarget under generation 1 and blocks in SharesOutbound.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		b := buf.FromBytes([]byte("g1"))
		b.UDP = &peerTarget
		d.Dispatch(context.Background(), peerA, b)
	}()

	select {
	case <-enteredGen1:
	case <-time.After(5 * time.Second):
		t.Fatal("goroutine 1 did not enter SharesOutbound under gen 1")
	}

	// Switch to generation 2 (peerTarget -> exit-b) while goroutine 1 is in flight.
	pp.mu.Lock()
	pp.routeGen = 2
	pp.mu.Unlock()

	// Goroutine 2 dispatches the same peerTarget concurrently under generation 2.
	wg.Add(1)
	go func() {
		defer wg.Done()
		b := buf.FromBytes([]byte("g2"))
		b.UDP = &peerTarget
		d.Dispatch(context.Background(), peerA, b)
	}()

	// Give goroutine 2 time to hit per-peer settlement serialization, then release goroutine 1.
	time.Sleep(20 * time.Millisecond)
	close(releaseGen1)
	wg.Wait()

	r1 := <-replies
	r2 := <-replies
	if r1 != r2 {
		t.Fatalf("concurrent first packets split across two exits: %q vs %q", r1, r2)
	}

	// Verify strictly ONE live link owns peerTarget.
	d.RLock()
	owners := 0
	for link := d.conn; link != nil; link = link.former {
		if link.has(peerTarget) {
			owners++
		}
	}
	d.RUnlock()
	if owners != 1 {
		t.Fatalf("peerTarget owned by %d links, want strictly 1", owners)
	}
}

type gatedPolicyPeer struct {
	*policyPeer
	onShares func(gen uint64, target net.Destination)
}

func (g *gatedPolicyPeer) SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool {
	gen, _ := ctx.Value(routeGenKey{}).(uint64)
	if g.onShares != nil {
		g.onShares(gen, target)
	}
	return g.policyPeer.SharesOutbound(ctx, flow, original, target)
}

// Exceeding peerLimit on one link must open a fresh bounded link rather than admitting unrecorded
// overflow peers, so a subsequent policy switch never silently migrates any admitted exchange.
func TestAssociationPeerLimitOverflowDoesNotMigrateAfterSwitch(t *testing.T) {
	pp := newPolicyPeer(func(gen uint64, _ net.Destination) policyRouteDecision {
		if gen == 1 {
			return policyRouteDecision{owner: "g1", exit: "exit-a"}
		}
		return policyRouteDecision{owner: "g1", exit: "exit-b"}
	})
	replies := make(chan string, peerLimit+128)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- packet.Payload.String()
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	ask := func(dst net.Destination) string {
		t.Helper()
		b := buf.FromBytes([]byte("p"))
		b.UDP = &dst
		d.Dispatch(context.Background(), dst, b)
		select {
		case r := <-replies:
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %v", dst)
			return ""
		}
	}

	const overflow = 24
	total := peerLimit + overflow
	peers := make([]net.Destination, total)
	for i := range total {
		peers[i] = net.UDPDestination(net.IPAddress([]byte{198, 51, byte(i / 250), byte(1 + i%250)}), net.Port(10000+i))
		got := ask(peers[i])
		if i < peerLimit && got != "exit-a:0" {
			t.Fatalf("peer %d got %q, want exit-a:0", i, got)
		}
		if i >= peerLimit && got != "exit-a:1" {
			t.Fatalf("overflow peer %d got %q, want exit-a:1 (fresh bounded link)", i, got)
		}
	}

	// Switch G1 to exit-b (gen 2).
	pp.mu.Lock()
	pp.routeGen = 2
	pp.mu.Unlock()

	// Every previously admitted peer — including all overflow peers — MUST stay on exit-a!
	for i := peerLimit - 5; i < total; i++ {
		got := ask(peers[i])
		want := "exit-a:0"
		if i >= peerLimit {
			want = "exit-a:1"
		}
		if got != want {
			t.Fatalf("admitted peer %d silently migrated after switch: got %q, want %q", i, got, want)
		}
	}
	if gotB := pp.counts["exit-b"].Load(); gotB != 0 {
		t.Fatalf("exit-b received %d packets from established/overflow peers, want 0", gotB)
	}

	// A genuinely new peer after the switch goes to exit-b.
	freshPeer := net.UDPDestination(net.ParseAddress("203.0.113.99"), 443)
	if got := ask(freshPeer); got != "exit-b:2" {
		t.Fatalf("post-switch new peer got %q, want exit-b:2", got)
	}
}

// LRU eviction in transport/internet/udp must immediately cancel the evicted link's dispatch
// context so blocked outbounds (e.g. blackhole waiting on <-ctx.Done()) terminate promptly.
func TestAssociationLRUEvictionCancelsBlockedOutboundsPromptly(t *testing.T) {
	var active atomic.Int32
	var canceled atomic.Int32
	pp := newPolicyPeer(func(_ uint64, dst net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: fmt.Sprintf("blk-%d", dst.Port), exit: "block"}
	})
	blk := &blockingCancelPeer{
		policyPeer: pp,
		active:     &active,
		canceled:   &canceled,
	}
	d := NewDispatcher(blk, func(_ context.Context, packet *udp.Packet) {
		packet.Payload.Release()
	})
	t.Cleanup(d.RemoveRay)

	const total = maxAssociationLinks + 4
	for i := range total {
		time.Sleep(time.Millisecond)
		dst := peerAt(20, net.Port(6000+i))
		b := buf.FromBytes([]byte("blk"))
		b.UDP = &dst
		d.Dispatch(context.Background(), dst, b)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if active.Load() <= int32(maxAssociationLinks) && canceled.Load() >= int32(total-maxAssociationLinks) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("active=%d canceled=%d after %d distinct blocked routes (want active<=%d, canceled>=%d)",
		active.Load(), canceled.Load(), total, maxAssociationLinks, total-maxAssociationLinks)
}

type blockingCancelPeer struct {
	*policyPeer
	active   *atomic.Int32
	canceled *atomic.Int32
}

func (b *blockingCancelPeer) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	upR, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	b.mu.Lock()
	idx := len(b.links)
	pl := &policyLink{
		index:    idx,
		first:    dest,
		decision: b.decide(b.routeGen, dest),
		route:    routing_session.FlowRouteFromContext(ctx),
		end:      func() { downW.Close() },
	}
	b.links = append(b.links, pl)
	b.mu.Unlock()
	b.active.Add(1)
	go func() {
		defer func() {
			b.active.Add(-1)
			b.canceled.Add(1)
			upR.Interrupt()
			downW.Close()
		}()
		<-ctx.Done()
	}()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

// Remotely resolved FakeDNS flows (FlowRoute.Resolved() == nil) must restore the original IPv4
// or IPv6 FakeDNS destination on real-IP replies while keeping literal and unsolicited peers exact.
func TestAssociationRemotelyResolvedFakeDNSRepliesIPv4AndIPv6(t *testing.T) {
	realServerIP := net.ParseAddress("142.250.1.1")
	literalPeer := net.UDPDestination(net.ParseAddress("203.0.113.7"), 443)
	unsolicited := net.UDPDestination(net.ParseAddress("198.51.100.9"), 51234)

	cases := []struct {
		name    string
		fakeDst net.Destination
	}{
		{name: "IPv4FakeDNS", fakeDst: net.UDPDestination(net.ParseAddress("198.18.0.42"), 443)},
		{name: "IPv6FakeDNS", fakeDst: net.UDPDestination(net.ParseAddress("fc00::42"), 443)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			upR, upW := pipe.New(pipe.WithoutSizeLimit())
			downR, downW := pipe.New(pipe.WithoutSizeLimit())
			defer upW.Close()
			defer downW.Close()

			type got struct {
				source net.Destination
				udp    *net.Destination
				body   string
			}
			replies := make(chan got, 8)
			v := &Dispatcher{callback: func(_ context.Context, p *udp.Packet) {
				var u *net.Destination
				if p.Payload.UDP != nil {
					cp := *p.Payload.UDP
					u = &cp
				}
				replies <- got{source: p.Source, udp: u, body: p.Payload.String()}
				p.Payload.Release()
			}}
			ctx, cancel := context.WithCancel(context.Background())
			entry := &connEntry{
				link:      &transport.Link{Reader: downR, Writer: upW},
				cancel:    cancel,
				route:     routing_session.NewFlowRoute(), // Resolved() remains nil (remote proxy)
				id:        xudp.NewFlow(),
				first:     tc.fakeDst,
				firstFake: true,
				peers:     map[net.Destination]struct{}{tc.fakeDst: {}, literalPeer: {}},
				literal:   map[udpPeer]struct{}{{literalPeer.Address, literalPeer.Port}: {}},
			}
			entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, time.Minute)
			v.conn = entry
			t.Cleanup(func() {
				v.RemoveRay()
				upR.Interrupt()
			})

			go handleInput(ctx, v, entry, tc.fakeDst, v.callback)

			realReply := net.UDPDestination(realServerIP, 443)
			samePortUnsolicited := net.UDPDestination(unsolicited.Address, 443)
			b1 := buf.FromBytes([]byte("remote-fake"))
			b1.UDP = &realReply
			b2 := buf.FromBytes([]byte("literal-443"))
			b2.UDP = &literalPeer
			b3 := buf.FromBytes([]byte("unsolicited"))
			b3.UDP = &unsolicited
			b4 := buf.FromBytes([]byte("same-port-unsolicited"))
			b4.UDP = &samePortUnsolicited
			b5 := buf.FromBytes([]byte("remote-fake-2"))
			b5.UDP = &realReply

			if err := downW.WriteMultiBuffer(buf.MultiBuffer{b1, b2, b3, b4, b5}); err != nil {
				t.Fatal(err)
			}

			wants := []struct {
				body string
				src  net.Destination
			}{
				{"remote-fake", tc.fakeDst},
				{"literal-443", literalPeer},
				{"unsolicited", unsolicited},
				{"same-port-unsolicited", samePortUnsolicited},
				{"remote-fake-2", tc.fakeDst},
			}
			for _, w := range wants {
				select {
				case r := <-replies:
					if r.body != w.body || r.source != w.src || r.udp == nil || *r.udp != w.src {
						t.Fatalf("%s: got (source=%v udp=%v), want %v", w.body, r.source, r.udp, w.src)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for %s", w.body)
				}
			}
		})
	}
}

// Secondary FakeDNS and domain peers resolving to different ports on the same real host share one
// link with exact forward/reverse translation, while aliases resolving to the same real IP:port
// split cleanly so neither receives the other's reverse source address.
func TestAssociationFakeDNSAliasesAndDomainsSplitOnRealEndpointCollision(t *testing.T) {
	realHost := net.ParseAddress("198.51.100.80")
	alias1 := net.UDPDestination(net.ParseAddress("198.18.0.1"), 443)
	alias2 := net.UDPDestination(net.ParseAddress("198.18.0.2"), 443)
	otherPort := net.UDPDestination(net.ParseAddress("198.18.0.3"), 8443)

	fakeMap := map[net.Address]string{
		alias1.Address:    "alias1.test",
		alias2.Address:    "alias2.test",
		otherPort.Address: "other.test",
	}

	pp := newPolicyPeer(func(_ uint64, _ net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: "g1", exit: "exit-a"}
	})
	type reply struct {
		src  net.Destination
		body string
	}
	replies := make(chan reply, 16)
	d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
		replies <- reply{src: packet.Source, body: packet.Payload.String()}
		packet.Payload.Release()
	})
	d.fakeDomainFn = func(_ context.Context, addr net.Address) (string, bool) {
		name, ok := fakeMap[addr]
		return name, ok
	}
	d.resolveIPFn = func(_ context.Context, domain string, _ internet.DomainStrategy) (net.Address, error) {
		if domain != "" {
			return realHost, nil
		}
		return nil, fmt.Errorf("unknown domain")
	}
	t.Cleanup(d.RemoveRay)

	sendAndRecv := func(dst net.Destination) reply {
		t.Helper()
		b := buf.FromBytes([]byte("q"))
		b.UDP = &dst
		d.Dispatch(context.Background(), alias1, b)
		select {
		case r := <-replies:
			return r
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %v", dst)
			return reply{}
		}
	}

	r1 := sendAndRecv(alias1)
	// Resolve link 0's FlowRoute to realHost as freedom/proxyman does.
	pp.mu.Lock()
	pp.links[0].route.Resolve(realHost)
	pp.mu.Unlock()

	// Non-colliding FakeDNS peer on port 8443 shares link 0 and gets exact reverse source address.
	rOther := sendAndRecv(otherPort)
	if rOther.body != r1.body {
		t.Fatalf("non-colliding FakeDNS peer used %q, want shared %q", rOther.body, r1.body)
	}
	if rOther.src != otherPort {
		t.Fatalf("non-colliding FakeDNS peer reply source = %v, want %v", rOther.src, otherPort)
	}

	// Colliding FakeDNS alias2 on the same realHost:443 must split onto link 1.
	r2 := sendAndRecv(alias2)
	if r2.body == r1.body {
		t.Fatalf("colliding FakeDNS alias2 shared link %q with alias1", r1.body)
	}
	if r2.src != alias2 {
		t.Fatalf("alias2 reply source = %v, want %v", r2.src, alias2)
	}

	// Distinct domain destinations resolving to the same realHost:443 must also split cleanly,
	// while a distinct domain on another port (9443) shares an existing link with exact reverse address.
	dom1 := net.UDPDestination(net.DomainAddress("dom1.test"), 443)
	dom2 := net.UDPDestination(net.DomainAddress("dom2.test"), 443)
	domOther := net.UDPDestination(net.DomainAddress("dom3.test"), 9443)

	rd1 := sendAndRecv(dom1)
	if rd1.body == r1.body || rd1.body == r2.body {
		t.Fatalf("colliding dom1 shared link %q with alias1/alias2", rd1.body)
	}
	if rd1.src != dom1 {
		t.Fatalf("dom1 reply source = %v, want %v", rd1.src, dom1)
	}
	rd2 := sendAndRecv(dom2)
	if rd2.body == rd1.body || rd2.body == r1.body || rd2.body == r2.body {
		t.Fatalf("colliding dom2 shared link %q with prior colliding links", rd2.body)
	}
	if rd2.src != dom2 {
		t.Fatalf("dom2 reply source = %v, want %v", rd2.src, dom2)
	}
	rdOther := sendAndRecv(domOther)
	if rdOther.src != domOther {
		t.Fatalf("non-colliding dom3 reply source = %v, want %v", rdOther.src, domOther)
	}
	if rdOther.body != r1.body && rdOther.body != r2.body && rdOther.body != rd1.body && rdOther.body != rd2.body {
		t.Fatalf("non-colliding dom3 opened unexpected new link %q", rdOther.body)
	}
}

// A domain-first link must derive its address family strictly from authoritative outbound
// resolution (FlowRoute.Resolved() or latched remoteFirst), never speculative local DNS: peers
// arriving before authoritative resolution split cleanly, and once IPv4/IPv6 is published, only
// compatible-family peers share the link.
func TestAssociationDomainFirstFlowSeparatesResolvedAddressFamily(t *testing.T) {
	cases := []struct {
		name         string
		domain       string
		resolvedIP   string
		sameFamPeer  net.Destination
		otherFamPeer net.Destination
	}{
		{
			name:         "IPv4ResolvedSplitsIPv6Literal",
			domain:       "v4.example.test",
			resolvedIP:   "198.51.100.1",
			sameFamPeer:  net.UDPDestination(net.ParseAddress("198.51.100.2"), 443),
			otherFamPeer: net.UDPDestination(net.ParseAddress("2001:db8::1"), 443),
		},
		{
			name:         "IPv6ResolvedSplitsIPv4Literal",
			domain:       "v6.example.test",
			resolvedIP:   "2001:db8::10",
			sameFamPeer:  net.UDPDestination(net.ParseAddress("2001:db8::20"), 443),
			otherFamPeer: net.UDPDestination(net.ParseAddress("198.51.100.20"), 443),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pp := newPolicyPeer(func(_ uint64, _ net.Destination) policyRouteDecision {
				return policyRouteDecision{owner: "g1", exit: "exit-a"}
			})
			replies := make(chan string, 8)
			d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
				replies <- packet.Payload.String()
				packet.Payload.Release()
			})
			t.Cleanup(d.RemoveRay)

			firstDst := net.UDPDestination(net.DomainAddress(tc.domain), 443)
			ask := func(dst net.Destination) string {
				t.Helper()
				b := buf.FromBytes([]byte("p"))
				b.UDP = &dst
				d.Dispatch(context.Background(), firstDst, b)
				select {
				case r := <-replies:
					return r
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for %v", dst)
					return ""
				}
			}

			firstLink := ask(firstDst)
			pp.mu.Lock()
			pp.links[0].route.Resolve(net.ParseAddress(tc.resolvedIP))
			pp.mu.Unlock()
			if got := ask(tc.sameFamPeer); got != firstLink {
				t.Fatalf("same-family literal peer got %q, want shared %q", got, firstLink)
			}
			if got := ask(tc.otherFamPeer); got == firstLink {
				t.Fatalf("opposite-family literal peer %v shared domain-first link %q", tc.otherFamPeer, firstLink)
			}
		})
	}

	// Regression for late outbound resolution: local DNS predicts IPv6 for the domain-first link
	// while FlowRoute.Resolve later publishes IPv4. Before Resolve runs, an IPv6 literal MUST split
	// instead of trusting local DNS; once Resolve publishes IPv4, IPv4 literals share the link.
	t.Run("LateResolveOverridesSpeculativeIPv6DNS", func(t *testing.T) {
		pp := newPolicyPeer(func(_ uint64, _ net.Destination) policyRouteDecision {
			return policyRouteDecision{owner: "g1", exit: "exit-a"}
		})
		replies := make(chan string, 16)
		d := NewDispatcher(pp, func(_ context.Context, packet *udp.Packet) {
			replies <- packet.Payload.String()
			packet.Payload.Release()
		})
		d.resolveIPFn = func(_ context.Context, domain string, _ internet.DomainStrategy) (net.Address, error) {
			if domain == "dual.example.test" {
				return net.ParseAddress("2001:db8::1"), nil
			}
			return nil, fmt.Errorf("unknown domain %q", domain)
		}
		t.Cleanup(d.RemoveRay)

		firstDst := net.UDPDestination(net.DomainAddress("dual.example.test"), 443)
		earlyV6 := net.UDPDestination(net.ParseAddress("2001:db8::2"), 443)
		laterV4 := net.UDPDestination(net.ParseAddress("198.51.100.2"), 443)
		laterV6 := net.UDPDestination(net.ParseAddress("2001:db8::3"), 443)

		ask := func(dst net.Destination) string {
			t.Helper()
			b := buf.FromBytes([]byte("p"))
			b.UDP = &dst
			d.Dispatch(context.Background(), firstDst, b)
			select {
			case r := <-replies:
				return r
			case <-time.After(5 * time.Second):
				t.Fatalf("timed out waiting for %v", dst)
				return ""
			}
		}

		firstLink := ask(firstDst)
		// Before FlowRoute.Resolve runs, earlyV6 must split despite local DNS predicting IPv6.
		v6Link := ask(earlyV6)
		if v6Link == firstLink {
			t.Fatalf("early IPv6 literal shared unresolved domain link %q", firstLink)
		}

		// Outbound later publishes IPv4 via FlowRoute.Resolve.
		pp.mu.Lock()
		pp.links[0].route.Resolve(net.ParseAddress("198.51.100.1"))
		pp.mu.Unlock()

		// Compatible IPv4 literal now shares firstLink.
		if got := ask(laterV4); got != firstLink {
			t.Fatalf("post-Resolve IPv4 literal got %q, want shared %q", got, firstLink)
		}
		// New IPv6 literal must stay isolated from IPv4 firstLink.
		if got := ask(laterV6); got == firstLink {
			t.Fatalf("post-Resolve IPv6 literal shared IPv4 domain link %q", firstLink)
		}
	})
}

// Concurrent resolutions of the same domain on ports 443 and 8443 returning distinct IPs
// (192.0.2.1 and 192.0.2.2) must key forward translations by full (addr, port) so neither port
// overwrites the other's forward or reverse mapping.
func TestAssociationConcurrentCrossPortTranslationsIsolated(t *testing.T) {
	pp := newPolicyPeer(func(_ uint64, _ net.Destination) policyRouteDecision {
		return policyRouteDecision{owner: "g1", exit: "exit-a"}
	})
	var mu sync.Mutex
	seenOut := map[net.Port][]net.Address{}
	type reply struct {
		src  net.Destination
		body string
	}
	replies := make(chan reply, 16)

	// Wrap policyPeer to record the exact translated outbound b.UDP seen on link 0.
	obs := &recordingPolicyPeer{
		policyPeer: pp,
		onWrite: func(dst net.Destination) {
			mu.Lock()
			seenOut[dst.Port] = append(seenOut[dst.Port], dst.Address)
			mu.Unlock()
		},
	}
	d := NewDispatcher(obs, func(_ context.Context, packet *udp.Packet) {
		replies <- reply{src: packet.Source, body: packet.Payload.String()}
		packet.Payload.Release()
	})

	var entered atomic.Int32
	bothIn := make(chan struct{})
	d.resolveIPFn = func(_ context.Context, domain string, _ internet.DomainStrategy) (net.Address, error) {
		if domain != "multi.example.test" {
			return nil, fmt.Errorf("unexpected domain %q", domain)
		}
		idx := entered.Add(1)
		if idx == 2 {
			close(bothIn)
		} else {
			select {
			case <-bothIn:
			case <-time.After(5 * time.Second):
				return nil, fmt.Errorf("timeout waiting for concurrent lookup")
			}
		}
		if idx == 1 {
			return net.ParseAddress("192.0.2.1"), nil
		}
		return net.ParseAddress("192.0.2.2"), nil
	}
	t.Cleanup(d.RemoveRay)

	firstLiteral := net.UDPDestination(net.ParseAddress("198.51.100.1"), 5000)
	b0 := buf.FromBytes([]byte("init"))
	b0.UDP = &firstLiteral
	d.Dispatch(context.Background(), firstLiteral, b0)
	r0 := <-replies

	dom443 := net.UDPDestination(net.DomainAddress("multi.example.test"), 443)
	dom8443 := net.UDPDestination(net.DomainAddress("multi.example.test"), 8443)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		b := buf.FromBytes([]byte("a"))
		b.UDP = &dom443
		d.Dispatch(context.Background(), firstLiteral, b)
	}()
	go func() {
		defer wg.Done()
		b := buf.FromBytes([]byte("b"))
		b.UDP = &dom8443
		d.Dispatch(context.Background(), firstLiteral, b)
	}()
	wg.Wait()

	gotFirst := map[net.Destination]string{}
	for range 2 {
		r := <-replies
		gotFirst[r.src] = r.body
	}
	if gotFirst[dom443] != r0.body || gotFirst[dom8443] != r0.body {
		t.Fatalf("initial cross-port replies = %v, want both on %q with exact domain sources", gotFirst, r0.body)
	}

	// Follow-up packets on both ports must preserve each port's exact forward & reverse mapping.
	for _, dst := range []net.Destination{dom443, dom8443} {
		b := buf.FromBytes([]byte("again"))
		b.UDP = &dst
		d.Dispatch(context.Background(), firstLiteral, b)
		r := <-replies
		if r.src != dst || r.body != r0.body {
			t.Fatalf("follow-up for %v = (%v, %q), want (%v, %q)", dst, r.src, r.body, dst, r0.body)
		}
	}

	mu.Lock()
	p443 := append([]net.Address(nil), seenOut[443]...)
	p8443 := append([]net.Address(nil), seenOut[8443]...)
	mu.Unlock()
	if len(p443) != 2 || len(p8443) != 2 {
		t.Fatalf("outbound packet counts: port443=%v port8443=%v, want 2 each", p443, p8443)
	}
	if p443[0] != p443[1] {
		t.Fatalf("port 443 translation drifted: %v -> %v", p443[0], p443[1])
	}
	if p8443[0] != p8443[1] {
		t.Fatalf("port 8443 translation drifted: %v -> %v", p8443[0], p8443[1])
	}
	if p443[0] == p8443[0] {
		t.Fatalf("expected distinct IPs across ports 443 and 8443, both got %v", p443[0])
	}
}

type recordingPolicyPeer struct {
	*policyPeer
	onWrite func(dst net.Destination)
}

func (r *recordingPolicyPeer) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	r.mu.Lock()
	gen := r.routeGen
	dec := r.decide(gen, dest)
	idx := len(r.links)
	pl := &policyLink{
		index:    idx,
		first:    dest,
		decision: dec,
		route:    routing_session.FlowRouteFromContext(ctx),
		end:      func() { downWriter.Close() },
	}
	r.links = append(r.links, pl)
	r.mu.Unlock()

	go func() {
		defer func() { r.ended <- idx }()
		for {
			mb, err := upReader.ReadMultiBuffer()
			if err != nil {
				return
			}
			for _, b := range mb {
				if b.UDP != nil && r.onWrite != nil {
					r.onWrite(*b.UDP)
				}
				reply := buf.New()
				reply.WriteString(fmt.Sprintf("%s:%d", dec.exit, idx))
				reply.UDP = b.UDP
				_ = downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
			}
			buf.ReleaseMulti(mb)
		}
	}()
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}
