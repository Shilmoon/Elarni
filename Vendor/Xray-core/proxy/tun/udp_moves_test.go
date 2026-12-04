package tun

import (
	"context"
	stdnet "net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: the tunnel may move to another server, with other rules and another DNS, while an app's
// UDP socket is open (app/router/rule_sets.go). The socket's flow was routed once, by its first
// datagram, under what was in use then. The peers it talks to keep that flow. The first peer it
// sends to after the move is routed by what is in use now: when that is the outbound the flow
// went to, the flow goes on taking the socket's new peers; otherwise the datagram starts the
// socket's new flow, which takes the new peers from then, and the old one keeps the peers it has.

type moveKey struct{}

// movingFlows is fakeFlows on a tunnel whose moves the test makes: asked gets each destination the
// rules are asked about, with the move the question was put under, and answers is what they say.
type movingFlows struct {
	*udpConnectionHandler
	started chan *udpConn
	move    atomic.Uint64
	asked   chan string
	answers chan bool
}

func newMovingFlows(t *testing.T) *movingFlows {
	f := &movingFlows{asked: make(chan string, 8), answers: make(chan bool)}
	f.udpConnectionHandler, f.started = fakeFlows(t, nil, nil)
	f.moves = f.move.Load
	f.inUse = func() (context.Context, uint64) {
		move := f.move.Load()
		return context.WithValue(context.Background(), moveKey{}, move), move
	}
	f.alike = func(ctx context.Context, _ *routing_session.FlowRoute, dst net.Destination) bool {
		f.asked <- dst.NetAddr() + " under " + string('0'+rune(ctx.Value(moveKey{}).(uint64)))
		return <-f.answers
	}
	// A name is looked up by the DNS in use: each move's gives another address.
	f.real = func(ctx context.Context, _ net.Address) (net.Address, error) {
		return net.IPAddress([]byte{203, 0, 113, 100 + byte(ctx.Value(moveKey{}).(uint64))}), nil
	}
	return f
}

func (f *movingFlows) send(src net.Destination, payload string, peers ...net.Destination) {
	for _, peer := range peers {
		f.HandlePacket(src, peer, buf.FromBytes([]byte(payload)))
	}
}

func (f *movingFlows) question(t *testing.T, want string, answer bool) {
	t.Helper()
	select {
	case got := <-f.asked:
		if got != want {
			t.Fatalf("the rules were asked about %q, want %q", got, want)
		}
		f.answers <- answer
	case <-time.After(time.Second):
		t.Fatalf("the rules were not asked about %q", want)
	}
}

func (f *movingFlows) noQuestion(t *testing.T) {
	t.Helper()
	select {
	case got := <-f.asked:
		t.Fatalf("the rules were asked about %q", got)
	default:
	}
}

func peerAt(last byte, port net.Port) net.Destination {
	return net.UDPDestination(net.IPAddress([]byte{203, 0, 113, last}), port)
}

func TestUDPAfterAMoveTheFirstNewPeerOfASocketIsRoutedByWhatIsInUse(t *testing.T) {
	f := newMovingFlows(t)
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	one, two, three, four := peerAt(1, 50000), peerAt(2, 50000), peerAt(3, 50000), peerAt(4, 50000)
	f.send(src, "a", one, two)
	socket := startedFlow(t, f.started)
	sent(t, socket, 2)
	f.noQuestion(t) // a flow routed under what is in use takes the socket's peers as it ever did

	f.move.Store(1)
	// The peers the socket talks to keep the flow, whatever the rules in use say of them.
	f.send(src, "b", one, two)
	if got := sent(t, socket, 2); !slices.Equal(got, []string{"b to 203.0.113.1:50000", "b to 203.0.113.2:50000"}) {
		t.Fatalf("after the move the socket's flow got %q", got)
	}
	f.noQuestion(t)
	// A new one waits for the rules in use, with what the app sends it meanwhile.
	f.send(src, "c", three)
	f.send(src, "d", three)
	f.question(t, "203.0.113.3:50000 under 1", true)
	if got := sent(t, socket, 2); !slices.Equal(got, []string{"c to 203.0.113.3:50000", "d to 203.0.113.3:50000"}) {
		t.Fatalf("the peer the rules in use send the flow's way got %q", got)
	}
	// The flow is one of what is in use now, as if its first datagram had been that one.
	f.send(src, "e", four, three)
	if got := sent(t, socket, 2); !slices.Equal(got, []string{"e to 203.0.113.4:50000", "e to 203.0.113.3:50000"}) {
		t.Fatalf("the socket's flow then got %q", got)
	}
	f.noQuestion(t)
	if len(f.started) != 0 {
		t.Fatal("a second flow started for a socket whose peers all go one way")
	}
}

func TestUDPAfterAMoveANewPeerWithAnotherRouteStartsTheSocketsNewFlow(t *testing.T) {
	f := newMovingFlows(t)
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	one, two, three, four := peerAt(1, 50000), peerAt(2, 50000), peerAt(3, 50000), peerAt(4, 50000)
	f.send(src, "a", one, two)
	old := startedFlow(t, f.started)
	sent(t, old, 2)

	f.move.Store(1)
	f.send(src, "b", three)
	f.send(src, "c", three)
	f.question(t, "203.0.113.3:50000 under 1", false)
	next := startedFlow(t, f.started)
	if next.dst != three || next.key != old.key {
		t.Fatalf("the new flow is for %v with the key %v, the socket's is %v", next.dst, next.key, old.key)
	}
	if got := sent(t, next, 2); !slices.Equal(got, []string{"b to 203.0.113.3:50000", "c to 203.0.113.3:50000"}) {
		t.Fatalf("the socket's new flow got %q", got)
	}
	// One new flow for the socket: its new peers share it, and one public port, without a question.
	f.send(src, "d", four, peerAt(1, 50001))
	if got := sent(t, next, 2); !slices.Equal(got, []string{"d to 203.0.113.4:50000", "d to 203.0.113.1:50001"}) {
		t.Fatalf("the new peers, one of them a new port of an old address, got %q in the socket's new flow", got)
	}
	// The peers of the old flow keep it.
	f.send(src, "e", one, two)
	if got := sent(t, old, 2); !slices.Equal(got, []string{"e to 203.0.113.1:50000", "e to 203.0.113.2:50000"}) {
		t.Fatalf("the peers the socket talked to before the move got %q in its old flow", got)
	}
	f.noQuestion(t)

	// When the new flow ends first, the old one is the socket's again.
	next.Close()
	f.send(src, "f", one)
	if got := sent(t, old, 1); got[0] != "f to 203.0.113.1:50000" {
		t.Fatalf("after the new flow ended the old one got %q", got)
	}
	f.send(src, "g", peerAt(5, 50000))
	f.question(t, "203.0.113.5:50000 under 1", true)
	if got := sent(t, old, 1); got[0] != "g to 203.0.113.5:50000" {
		t.Fatalf("the old flow, the socket's again, got %q", got)
	}
	if len(f.started) != 0 {
		t.Fatalf("%d more flows started", len(f.started))
	}

	// When the old flow ends, its peers are new ones of the socket's flow.
	f.move.Store(2)
	f.send(src, "h", peerAt(6, 50000))
	f.question(t, "203.0.113.6:50000 under 2", false)
	third := startedFlow(t, f.started)
	sent(t, third, 1)
	old.Close()
	f.send(src, "i", one)
	if got := sent(t, third, 1); got[0] != "i to 203.0.113.1:50000" {
		t.Fatalf("after its flow ended the peer's datagram went to a flow that got %q", got)
	}
}

// A name of FakeDNS that the socket first sends to after a move is one decision by what is in use:
// the rules in use say whether it goes the flow's way, and the DNS in use gives its address.
func TestUDPAfterAMoveAFakeNameIsRoutedAndLookedUpByWhatIsInUse(t *testing.T) {
	f := newMovingFlows(t)
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	name, later := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478), net.UDPDestination(net.ParseAddress("198.18.0.7"), 3478)
	f.send(src, "a", peerAt(1, 50000))
	old := startedFlow(t, f.started)
	sent(t, old, 1)
	f.send(src, "b", name)
	f.question(t, "198.18.0.6:3478 under 0", true)
	if got := sent(t, old, 1); got[0] != "b to 203.0.113.100:3478" {
		t.Fatalf("before a move the name's datagram went on as %q", got)
	}

	f.move.Store(1)
	// The name the socket talks to keeps its address.
	f.send(src, "c", name)
	if got := sent(t, old, 1); got[0] != "c to 203.0.113.100:3478" {
		t.Fatalf("after the move a name the socket talks to went on as %q", got)
	}
	f.send(src, "d", later)
	f.question(t, "198.18.0.7:3478 under 1", true)
	if got := sent(t, old, 1); got[0] != "d to 203.0.113.101:3478" {
		t.Fatalf("a name first sent to after the move went on as %q, the DNS in use gives 203.0.113.101", got)
	}

	// One the rules in use send another way starts the socket's new flow, which is routed by it.
	f.move.Store(2)
	apart := net.UDPDestination(net.ParseAddress("198.18.0.8"), 3478)
	f.send(src, "e", apart)
	f.question(t, "198.18.0.8:3478 under 2", false)
	next := startedFlow(t, f.started)
	if next.key != old.key || next.dst != apart {
		t.Fatalf("the flow that started is for %v with the key %v", next.dst, next.key)
	}
	if got := sent(t, next, 1); got[0] != "e to 198.18.0.8:3478" {
		t.Fatalf("the socket's new flow got %q", got)
	}
	f.send(src, "f", name)
	if got := sent(t, old, 1); got[0] != "f to 203.0.113.100:3478" {
		t.Fatalf("the name of the old flow went on as %q", got)
	}
}

// twoSetCore is fakeNameCore with a second rule set, which has a DNS of its own, and a server to
// move to under it.
func newTwoSetCore(t *testing.T, hosts, otherHosts map[string]string, other ...*router.RoutingRule) *fakeNameCore {
	servers := &router.BalancingRule{Tag: "servers", OutboundSelector: []string{"none"}}
	never := &router.RoutingRule{InboundTag: []string{"never"}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "servers"}}
	f := newFakeNameCoreWith(t, hosts, &router.Config{Rule: []*router.RoutingRule{never}, BalancingRule: []*router.BalancingRule{servers}})
	var records []*dnsapp.Config_HostMapping
	for name, address := range otherHosts {
		rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &dnsapp.Config_HostMapping{Domain: rule, Ip: [][]byte{stdnet.ParseIP(address).To4()}})
	}
	view, err := f.instance.GetFeature(featuredns.ClientType()).(*dnsapp.DNS).NewView("other", &dnsapp.Config{StaticHosts: records})
	if err != nil {
		t.Fatal(err)
	}
	rules := f.instance.GetFeature(routing.RouterType()).(*router.Router)
	if err := rules.InstallRuleSet("other", &router.Config{Rule: append(other, never), BalancingRule: []*router.BalancingRule{servers}}, view); err != nil {
		t.Fatal(err)
	}
	f.move = func() {
		if _, err := rules.Select("servers", "b1", "other"); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func toPort(port net.Port, tag string) *router.RoutingRule {
	return &router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: tag}, PortList: &net.PortList{Range: []*net.PortRange{{From: uint32(port), To: uint32(port)}}}}
}

func (f *fakeNameCore) flowStarted(t *testing.T, dst net.Destination) {
	t.Helper()
	select {
	case got := <-f.started:
		if got != dst {
			t.Fatalf("a flow started for %v, want one for %v", got, dst)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("no flow started for %v", dst)
	}
}

// The socket was open, and its flow went direct, when the tunnel moved to a server whose rules
// block a peer. The first datagram to that peer went out by the old flow, past the rule.
func TestAfterAMoveAPeerTheRulesInUseBlockDoesNotRideTheSocketsOldFlow(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	blocked, gotBlocked := reflector(t, other)
	f := newTwoSetCore(t, nil, nil, toPort(blocked.Port, "block"))
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	socket := f.ask(t, src, first)
	f.flowStarted(t, first)
	f.move()
	f.udp.HandlePacket(src, blocked, buf.FromBytes([]byte("binding request")))
	f.flowStarted(t, blocked)
	// The peer the socket talks to keeps the flow and the port.
	for range 2 {
		if port := f.ask(t, src, first); port != socket {
			t.Fatalf("after the move the socket's peer saw it at port %s, it was at %s", port, socket)
		}
	}
	if n := gotBlocked.Load(); n != 0 {
		t.Fatalf("%d datagrams reached a peer the rules in use block", n)
	}
	if n := len(f.started); n != 0 {
		t.Fatalf("%d more flows started", n)
	}
}

// A new peer the rules in use send the old flow's way keeps the socket's one flow, and its port.
func TestAfterAMoveAPeerTheRulesInUseSendTheSameWayKeepsTheSocketsFlow(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, other)
	third, _ := reflector(t, other)
	f := newTwoSetCore(t, nil, nil, toPort(third.Port, "other"))
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	socket := f.ask(t, src, first)
	f.move()
	for _, peer := range []net.Destination{second, first, second} {
		if port := f.ask(t, src, peer); port != socket {
			t.Fatalf("%v saw the socket at port %s, it is at %s", peer, port, socket)
		}
	}
	if n := len(f.started); n != 1 {
		t.Fatalf("%d flows for a socket whose peers go one way", n)
	}
}

// The new peers of the socket leave by the outbound the rules in use give the first of them, from
// one port, and the peer of the old flow still sees the old one.
func TestAfterAMoveTheNewPeersOfASocketShareOneNewFlow(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	third, _ := reflector(t, other)
	fourth, _ := reflector(t, other)
	f := newTwoSetCore(t, nil, nil, toPort(third.Port, "other"), toPort(fourth.Port, "other"))
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	socket := f.ask(t, src, first)
	f.move()
	moved := f.ask(t, src, third)
	if moved == socket {
		t.Fatalf("a peer the rules in use send to another outbound left from the socket's old port %s", socket)
	}
	if port := f.ask(t, src, fourth); port != moved {
		t.Fatalf("the socket's second new peer saw it at port %s, the first at %s", port, moved)
	}
	if port := f.ask(t, src, first); port != socket {
		t.Fatalf("the peer of the old flow saw the socket at port %s, it was at %s", port, socket)
	}
	if started := f.flowsStarted(); started[first] != 1 || started[third] != 1 || len(started) != 2 {
		t.Fatalf("flows started for %v", started)
	}
}

// samePort returns two reflectors at one port, on this host's two addresses.
func samePort(t *testing.T, other string) (own, others net.Destination, gotOwn, gotOthers *atomic.Int32) {
	for range 16 {
		own, gotOwn = reflector(t, "127.0.0.1")
		conn, err := stdnet.ListenPacket("udp4", stdnet.JoinHostPort(other, own.Port.String()))
		if err != nil {
			continue
		}
		conn.Close()
		return own, net.UDPDestination(net.ParseAddress(other), own.Port), gotOwn, reflectorAt(t, other, own.Port)
	}
	t.Skip("no port is free on both addresses")
	return
}

func reflectorAt(t *testing.T, address string, port net.Port) *atomic.Int32 {
	conn, err := stdnet.ListenPacket("udp4", stdnet.JoinHostPort(address, port.String()))
	if err != nil {
		t.Skip("the port was taken: ", err)
	}
	t.Cleanup(func() { conn.Close() })
	got := new(atomic.Int32)
	go func() {
		data := make([]byte, 2048)
		for {
			_, peer, err := conn.ReadFrom(data)
			if err != nil {
				return
			}
			got.Add(1)
			_, _ = conn.WriteTo([]byte(peer.String()), peer)
		}
	}()
	return got
}

// The name was looked up by the DNS of the tunnel's own rules, whichever was in use: the DNS of
// the server moved to gives the name another address, and the app's datagram went to the first.
func TestAfterAMoveANameOfASocketIsLookedUpByTheDNSInUse(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	own, _, gotOwn, gotOthers := samePort(t, other)
	f := newTwoSetCore(t, map[string]string{"first.test": "127.0.0.1", "name.test": "127.0.0.1"}, map[string]string{"first.test": "127.0.0.1", "name.test": other})
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	socket := f.ask(t, src, f.fake("first.test", first.Port))
	f.move()
	if port := f.ask(t, src, f.fake("name.test", own.Port)); port != socket {
		t.Fatalf("a name the rules in use send the flow's way saw the socket at port %s, it is at %s", port, socket)
	}
	if gotOwn.Load() != 0 || gotOthers.Load() != 1 {
		t.Fatalf("the datagram reached the address the DNS of the rules left gives %d times, that of the DNS in use %d times", gotOwn.Load(), gotOthers.Load())
	}
}

// Elarni (1.3): if peer B samples stale==true before alike() returns false, and peer A confirms
// the flow for that move concurrently, peer B must re-check stale under handler.Lock() and NOT
// evict the freshly confirmed flow from udpConns[c.key].
func TestSettleRechecksStaleUnderLockBeforeEvictingConfirmedFlow(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("198.51.100.10"), 50000)
	firstDst := net.UDPDestination(net.ParseAddress("203.0.113.1"), 443)
	peerA := net.UDPDestination(net.ParseAddress("203.0.113.2"), 443)
	peerB := net.UDPDestination(net.ParseAddress("203.0.113.3"), 443)

	peerBInAlike := make(chan struct{})
	releasePeerB := make(chan struct{})

	h := &udpConnectionHandler{
		udpConns:         make(map[udpFlowKey]*udpConn),
		handleConnection: func(_ net.Conn, _ net.Destination) {},
		inUse: func() (context.Context, uint64) {
			return context.Background(), 2
		},
		moves: func() uint64 { return 2 },
		alike: func(_ context.Context, _ *routing_session.FlowRoute, dst net.Destination) bool {
			if dst == peerB {
				close(peerBInAlike)
				<-releasePeerB
				return false
			}
			return true
		},
	}

	key := udpFlowKey{src, net.Destination{}}
	c := &udpConn{
		handler: h,
		key:     key,
		src:     src,
		dst:     firstDst,
		route:   &routing_session.FlowRoute{},
		queue:   newPacketQueue(16),
	}
	c.confirmed.Store(1)
	h.udpConns[key] = c

	names := c.loadNames()
	bA := buf.New()
	bA.WriteString("a")
	bB := buf.New()
	bB.WriteString("b")
	names.Lock()
	names.waiting[udpPeer{peerA.Address, peerA.Port}] = []*buf.Buffer{bA}
	names.waiting[udpPeer{peerB.Address, peerB.Port}] = []*buf.Buffer{bB}
	names.Unlock()

	doneB := make(chan struct{})
	go func() {
		defer close(doneB)
		c.settle(names, peerB, false)
	}()

	<-peerBInAlike
	// Peer A settles and confirms c for move=2 while peer B is blocked in alike().
	c.settle(names, peerA, false)
	if got := c.confirmed.Load(); got != 2 {
		t.Fatalf("expected peer A to confirm move 2, got %d", got)
	}

	// Release peer B: it must see c is already confirmed under h.Lock() and NOT evict c.
	close(releasePeerB)
	<-doneB

	h.Lock()
	primary := h.udpConns[key]
	isolated := h.udpConns[udpFlowKey{src, peerB}]
	h.Unlock()

	if primary != c {
		t.Fatal("confirmed primary flow was evicted by concurrent peer B")
	}
	if isolated == nil || isolated == c {
		t.Fatal("non-matching peer B was not placed on an isolated per-destination flow")
	}
	c.queue.close()
	isolated.queue.close()
}

// Elarni (1.3): concurrent confirmation and eviction serialize under handler.Lock(), so across
// arbitrary interleavings c is NEVER both confirmed for move and evicted from udpConns[c.key].
func TestSettleConfirmAndEvictNeverLeaveConfirmedFlowEvicted(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("198.51.100.11"), 50001)
	firstDst := net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	peerA := net.UDPDestination(net.ParseAddress("203.0.113.11"), 443)
	peerB := net.UDPDestination(net.ParseAddress("203.0.113.12"), 443)

	for range 100 {
		h := &udpConnectionHandler{
			udpConns:         make(map[udpFlowKey]*udpConn),
			handleConnection: func(_ net.Conn, _ net.Destination) {},
			inUse:            func() (context.Context, uint64) { return context.Background(), 2 },
			moves:            func() uint64 { return 2 },
			alike: func(_ context.Context, _ *routing_session.FlowRoute, dst net.Destination) bool {
				return dst == peerA
			},
		}
		key := udpFlowKey{src, net.Destination{}}
		c := &udpConn{
			handler: h,
			key:     key,
			src:     src,
			dst:     firstDst,
			route:   &routing_session.FlowRoute{},
			queue:   newPacketQueue(16),
		}
		c.confirmed.Store(1)
		h.udpConns[key] = c

		names := c.loadNames()
		bA, bB := buf.New(), buf.New()
		bA.WriteString("a")
		bB.WriteString("b")
		names.Lock()
		names.waiting[udpPeer{peerA.Address, peerA.Port}] = []*buf.Buffer{bA}
		names.waiting[udpPeer{peerB.Address, peerB.Port}] = []*buf.Buffer{bB}
		names.Unlock()

		start := make(chan struct{})
		doneA, doneB := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(doneA)
			<-start
			c.settle(names, peerA, false)
		}()
		go func() {
			defer close(doneB)
			<-start
			c.settle(names, peerB, false)
		}()
		close(start)
		<-doneA
		<-doneB

		h.Lock()
		primary := h.udpConns[key]
		confirmed := c.confirmed.Load()
		for _, conn := range h.udpConns {
			conn.queue.close()
		}
		c.queue.close()
		h.Unlock()

		if confirmed == 2 && primary != c {
			t.Fatal("race: flow c was confirmed for move 2 AND evicted from udpConns[c.key]")
		}
		if confirmed != 2 && primary == c {
			t.Fatal("race: neither confirmation nor eviction took effect on stale flow c")
		}
	}
}

// Elarni (1.3): a peer that sampled stale=false for move 2 (taking the checkPeers path)
// must not flip stale=true and evict c after another peer confirms c for move 3.
func TestSettleNonStalePeerDoesNotEvictFlowConfirmedForNewerMove(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("198.51.100.12"), 50002)
	firstDst := net.UDPDestination(net.ParseAddress("203.0.113.20"), 443)
	peerY := net.UDPDestination(net.ParseAddress("203.0.113.21"), 443)

	var c *udpConn
	h := &udpConnectionHandler{
		udpConns:         make(map[udpFlowKey]*udpConn),
		handleConnection: func(_ net.Conn, _ net.Destination) {},
		checkPeers:       true,
		inUse:            func() (context.Context, uint64) { return context.Background(), 2 },
		moves:            func() uint64 { return 3 },
		alike: func(_ context.Context, _ *routing_session.FlowRoute, _ net.Destination) bool {
			// While peer Y is checking alike() for move 2, the tunnel advances to move 3
			// and peer X confirms c for move 3 before Y takes the table lock.
			c.confirm(3)
			return false
		},
	}
	key := udpFlowKey{src, net.Destination{}}
	c = &udpConn{
		handler: h,
		key:     key,
		src:     src,
		dst:     firstDst,
		route:   &routing_session.FlowRoute{},
		queue:   newPacketQueue(16),
	}
	c.confirmed.Store(2)
	h.udpConns[key] = c

	names := c.loadNames()
	bY := buf.New()
	bY.WriteString("y")
	names.Lock()
	names.waiting[udpPeer{peerY.Address, peerY.Port}] = []*buf.Buffer{bY}
	names.Unlock()

	c.settle(names, peerY, false)

	h.Lock()
	primary := h.udpConns[key]
	isolated := h.udpConns[udpFlowKey{src, peerY}]
	for _, conn := range h.udpConns {
		conn.queue.close()
	}
	h.Unlock()

	if primary != c {
		t.Fatal("non-stale move-2 peer evicted primary flow c that was confirmed for move 3")
	}
	if isolated == nil || isolated == c {
		t.Fatal("non-matching peer Y did not get an isolated per-destination flow")
	}
}
