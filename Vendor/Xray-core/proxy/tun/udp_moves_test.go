package tun

import (
	"context"
	stdnet "net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	applog "github.com/xtls/xray-core/app/log"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/router"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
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
	f := startFakeNameCore(t, internet.DomainStrategy_FORCE_IP4, hosts, &router.Config{Rule: []*router.RoutingRule{never}, BalancingRule: []*router.BalancingRule{servers}}, true)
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

// policyTUNCore is a full Xray core with TUN UDP full-cone routing, FakeDNS, outbound uplink stats,
// policy groups (g1, g2), distinct freedom exits ("exit-a", "exit-b", "forbidden-default"), and a
// fail-closed "block" blackhole outbound.
type policyTUNCore struct {
	udp        *udpConnectionHandler
	engine     featuredns.FakeDNSEngine
	router     *router.Router
	stats      stats.Manager
	replies    chan fakeNameReply
	started    chan net.Destination
	startedMap chan *udpConn
	answered   int64 // bytes of the datagrams that came to an ask
}

func newPolicyTUNCore(t *testing.T, hosts map[string]string, rules []*router.RoutingRule, groups []router.PolicyGroupConfig) *policyTUNCore {
	t.Helper()
	var records []*dnsapp.Config_HostMapping
	for name, address := range hosts {
		rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &dnsapp.Config_HostMapping{Domain: rule, Ip: [][]byte{stdnet.ParseIP(address).To4()}})
	}
	direct := func(tag string) *core.OutboundHandlerConfig {
		return &core.OutboundHandlerConfig{
			Tag:            tag,
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_FORCE_IP4}),
			ProxySettings:  serial.ToTypedMessage(&freedom.Config{DomainStrategy: internet.DomainStrategy_FORCE_IP4}),
		}
	}
	balancers := make([]*router.BalancingRule, 0, len(groups))
	for _, g := range groups {
		balancers = append(balancers, &router.BalancingRule{Tag: g.Balancer, OutboundSelector: []string{"block"}})
	}
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}),
			serial.ToTypedMessage(&appstats.Config{}),
			serial.ToTypedMessage(&apppolicy.Config{System: &apppolicy.SystemPolicy{Stats: &apppolicy.SystemPolicy_Stats{OutboundUplink: true}}}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&dnsapp.Config{StaticHosts: records}),
			serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{{IpPool: "198.18.0.0/15", LruSize: 65535}}}),
			serial.ToTypedMessage(&router.Config{Rule: rules, BalancingRule: balancers}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			direct("forbidden-default"),
			direct("exit-a"),
			direct("exit-b"),
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r := instance.GetFeature(routing.RouterType()).(*router.Router)
	if len(groups) > 0 {
		if _, err := r.InstallPolicyGroups(router.PolicyConfig{
			Revision: 1,
			BlockTag: "block",
			Groups:   groups,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })

	created, err := core.CreateObject(instance, &Config{Name: "test-policy-tun", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	handler := created.(*Handler)
	t.Cleanup(func() { handler.cancel() })
	handler.sniffingRequest = session.SniffingRequest{
		Enabled:                        true,
		RouteOnly:                      true,
		OverrideDestinationForProtocol: []string{"fakedns", "http", "tls", "quic"},
	}

	p := &policyTUNCore{
		engine:     instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine),
		router:     r,
		stats:      instance.GetFeature(stats.ManagerType()).(stats.Manager),
		replies:    make(chan fakeNameReply, 32),
		started:    make(chan net.Destination, 32),
		startedMap: make(chan *udpConn, 32),
	}
	p.udp = newUdpConnectionHandler(func(conn net.Conn, dst net.Destination) {
		p.started <- dst
		p.startedMap <- conn.(*udpConn)
		handler.HandleConnection(conn, dst)
	}, func(data []byte, src, _ net.Destination) error {
		p.replies <- fakeNameReply{from: src, reported: string(data)}
		return nil
	})
	handler.attach(p.udp)
	t.Cleanup(p.udp.Close)
	return p
}

func (p *policyTUNCore) fake(name string, port net.Port) net.Destination {
	return net.UDPDestination(p.engine.GetFakeIPForDomain(name)[0], port)
}

// uplinkBytes is what the exit tag has sent. An answer can come before its datagram is counted, so it
// waits until the exits have sent all that was answered.
func (p *policyTUNCore) uplinkBytes(tag string) int64 {
	read := func(tag string) int64 {
		c := p.stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>uplink")
		if c == nil {
			return 0
		}
		return c.Value()
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if read("exit-a")+read("exit-b")+read("forbidden-default") >= p.answered {
			break
		}
	}
	return read(tag)
}

func (p *policyTUNCore) ask(t *testing.T, src, dst net.Destination, payload string) string {
	t.Helper()
	p.udp.HandlePacket(src, dst, buf.FromBytes([]byte(payload)))
	select {
	case r := <-p.replies:
		if r.from != dst {
			t.Fatalf("reply for %v arrived from %v, want exact reverse source %v", dst, r.from, dst)
		}
		_, port, err := stdnet.SplitHostPort(r.reported)
		if err != nil {
			t.Fatalf("reflector for %v reported %q", dst, r.reported)
		}
		p.answered += int64(len(payload))
		return port
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for reply from %v", dst)
		return ""
	}
}

func toPortBalancer(port net.Port, balancer string) *router.RoutingRule {
	return &router.RoutingRule{
		TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: balancer},
		PortList:  &net.PortList{Range: []*net.PortRange{{From: uint32(port), To: uint32(port)}}},
	}
}

func toDomainBalancer(t *testing.T, domain, balancer string) *router.RoutingRule {
	return &router.RoutingRule{
		TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: balancer},
		Domain:    named(t, domain),
	}
}

// PR 16 TUN acceptance: on one UDP socket (both literal IP and FakeDNS variants, without any
// Recovery move), Peer A1/A2 exit via exit-a sharing one full-cone port, Peer B1/B2 exit via exit-b
// sharing one full-cone port, and Peer C hits block with zero replies and zero leaks to default or
// any other exit. Exact reverse source addresses are preserved for every reply.
func TestTUNUDPSocketThreePeersLiteralIPAndFakeDNS(t *testing.T) {
	t.Run("LiteralIP", func(t *testing.T) {
		a1, gotA1 := reflector(t, "127.0.0.1")
		a2, gotA2 := reflector(t, "127.0.0.1")
		b1, gotB1 := reflector(t, "127.0.0.1")
		b2, gotB2 := reflector(t, "127.0.0.1")
		c1, gotC1 := reflector(t, "127.0.0.1")

		p := newPolicyTUNCore(t, nil,
			[]*router.RoutingRule{
				toPort(c1.Port, "block"),
				toPortBalancer(a1.Port, "g1"),
				toPortBalancer(a2.Port, "g1"),
				toPortBalancer(b1.Port, "g2"),
				toPortBalancer(b2.Port, "g2"),
			},
			[]router.PolicyGroupConfig{
				{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
				{Balancer: "g2", Member: "exit-b", Members: []string{"exit-a", "exit-b"}},
			},
		)

		src := net.UDPDestination(net.ParseAddress("198.51.100.200"), 45000)
		// Send Block FIRST to verify split flows for A and B still preserve full-cone sharing.
		p.udp.HandlePacket(src, c1, buf.FromBytes([]byte("blocked")))
		<-p.started

		portA1 := p.ask(t, src, a1, "a1-pkt")
		portB1 := p.ask(t, src, b1, "b1-pkt")
		portA2 := p.ask(t, src, a2, "a2-pkt")
		portB2 := p.ask(t, src, b2, "b2-pkt")
		p.udp.HandlePacket(src, c1, buf.FromBytes([]byte("blocked2")))

		if portA1 != portA2 {
			t.Fatalf("compatible A peers used different ports %s and %s, want shared full-cone port", portA1, portA2)
		}
		if portB1 != portB2 {
			t.Fatalf("compatible B peers used different ports %s and %s, want shared full-cone port", portB1, portB2)
		}
		if portA1 == portB1 {
			t.Fatalf("incompatible A and B peers shared port %s", portA1)
		}

		// Ensure no unexpected reply from blocked peer C.
		select {
		case unexpected := <-p.replies:
			t.Fatalf("blocked peer produced unexpected reply %+v", unexpected)
		case <-time.After(50 * time.Millisecond):
		}

		if gotA1.Load() != 1 || gotA2.Load() != 1 || gotB1.Load() != 1 || gotB2.Load() != 1 || gotC1.Load() != 0 {
			t.Fatalf("responder counts A1=%d A2=%d B1=%d B2=%d C=%d, want 1/1/1/1/0",
				gotA1.Load(), gotA2.Load(), gotB1.Load(), gotB2.Load(), gotC1.Load())
		}
		if p.uplinkBytes("exit-a") != int64(len("a1-pkt")+len("a2-pkt")) {
			t.Fatalf("exit-a uplink = %d, want %d", p.uplinkBytes("exit-a"), len("a1-pkt")+len("a2-pkt"))
		}
		if p.uplinkBytes("exit-b") != int64(len("b1-pkt")+len("b2-pkt")) {
			t.Fatalf("exit-b uplink = %d, want %d", p.uplinkBytes("exit-b"), len("b1-pkt")+len("b2-pkt"))
		}
		if p.uplinkBytes("forbidden-default") != 0 {
			t.Fatalf("forbidden-default leaked %d bytes", p.uplinkBytes("forbidden-default"))
		}
		// Exactly 3 flows: Block (c1), exit-a (a1+a2), exit-b (b1+b2).
		if gotFlows := len(p.started); gotFlows != 2 { // 1 already drained for c1
			t.Fatalf("started %d additional flows (total %d), want 2 additional (total 3)", gotFlows, gotFlows+1)
		}
	})

	t.Run("FakeDNS", func(t *testing.T) {
		a1, gotA1 := reflector(t, "127.0.0.1")
		a2, gotA2 := reflector(t, "127.0.0.1")
		b1, gotB1 := reflector(t, "127.0.0.1")
		b2, gotB2 := reflector(t, "127.0.0.1")
		c1, gotC1 := reflector(t, "127.0.0.1")

		p := newPolicyTUNCore(t,
			map[string]string{
				"a1.test": "127.0.0.1",
				"a2.test": "127.0.0.1",
				"b1.test": "127.0.0.1",
				"b2.test": "127.0.0.1",
				"c1.test": "127.0.0.1",
			},
			[]*router.RoutingRule{
				{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Domain: named(t, "c1.test")},
				toDomainBalancer(t, "a1.test", "g1"),
				toDomainBalancer(t, "a2.test", "g1"),
				toDomainBalancer(t, "b1.test", "g2"),
				toDomainBalancer(t, "b2.test", "g2"),
			},
			[]router.PolicyGroupConfig{
				{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
				{Balancer: "g2", Member: "exit-b", Members: []string{"exit-a", "exit-b"}},
			},
		)

		src := net.UDPDestination(net.ParseAddress("198.51.100.201"), 45001)
		fakeA1, fakeA2 := p.fake("a1.test", a1.Port), p.fake("a2.test", a2.Port)
		fakeB1, fakeB2 := p.fake("b1.test", b1.Port), p.fake("b2.test", b2.Port)
		fakeC1 := p.fake("c1.test", c1.Port)

		portA1 := p.ask(t, src, fakeA1, "fa1")
		portB1 := p.ask(t, src, fakeB1, "fb1")
		p.udp.HandlePacket(src, fakeC1, buf.FromBytes([]byte("fc1")))
		portA2 := p.ask(t, src, fakeA2, "fa2")
		portB2 := p.ask(t, src, fakeB2, "fb2")

		if portA1 != portA2 {
			t.Fatalf("FakeDNS compatible A peers used ports %s and %s, want shared port", portA1, portA2)
		}
		if portB1 != portB2 {
			t.Fatalf("FakeDNS compatible B peers used ports %s and %s, want shared port", portB1, portB2)
		}
		if portA1 == portB1 {
			t.Fatalf("FakeDNS incompatible A and B peers shared port %s", portA1)
		}

		select {
		case unexpected := <-p.replies:
			t.Fatalf("blocked FakeDNS peer produced unexpected reply %+v", unexpected)
		case <-time.After(50 * time.Millisecond):
		}

		if gotA1.Load() != 1 || gotA2.Load() != 1 || gotB1.Load() != 1 || gotB2.Load() != 1 || gotC1.Load() != 0 {
			t.Fatalf("FakeDNS responder counts A1=%d A2=%d B1=%d B2=%d C=%d, want 1/1/1/1/0",
				gotA1.Load(), gotA2.Load(), gotB1.Load(), gotB2.Load(), gotC1.Load())
		}
		if p.uplinkBytes("exit-a") != int64(len("fa1")+len("fa2")) ||
			p.uplinkBytes("exit-b") != int64(len("fb1")+len("fb2")) ||
			p.uplinkBytes("forbidden-default") != 0 {
			t.Fatalf("FakeDNS uplink stats A=%d B=%d default=%d",
				p.uplinkBytes("exit-a"), p.uplinkBytes("exit-b"), p.uplinkBytes("forbidden-default"))
		}
		if len(p.started) != 3 {
			t.Fatalf("FakeDNS started %d flows, want 3", len(p.started))
		}
	})
}

// PR 16 F5 TUN acceptance: switching policy group G1 (exit-a -> exit-b) bumps routeGeneration while
// Recovery Moves() remains 0. Established Peer A stays on exit-a without migration, new G1 Peers D1
// and D2 route via exit-b on a new shared flow (isolated from G2's existing exit-b flow!), and
// unrelated G2 Peers B1 and B2 keep sharing G2's exit-b flow.
func TestTUNUDPPolicyGroupSwitchReevaluatesNewPeersWithoutMigratingEstablished(t *testing.T) {
	a1, _ := reflector(t, "127.0.0.1")
	d1, _ := reflector(t, "127.0.0.1")
	d2, _ := reflector(t, "127.0.0.1")
	b1, _ := reflector(t, "127.0.0.1")
	b2, _ := reflector(t, "127.0.0.1")

	p := newPolicyTUNCore(t, nil,
		[]*router.RoutingRule{
			toPortBalancer(a1.Port, "g1"),
			toPortBalancer(d1.Port, "g1"),
			toPortBalancer(d2.Port, "g1"),
			toPortBalancer(b1.Port, "g2"),
			toPortBalancer(b2.Port, "g2"),
		},
		[]router.PolicyGroupConfig{
			{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
			{Balancer: "g2", Member: "exit-b", Members: []string{"exit-a", "exit-b"}},
		},
	)

	src := net.UDPDestination(net.ParseAddress("198.51.100.202"), 45002)
	portA := p.ask(t, src, a1, "a1-pre")
	flowA := <-p.startedMap
	portG2 := p.ask(t, src, b1, "b1-pre")
	<-p.startedMap
	if portA == portG2 {
		t.Fatalf("G1 and G2 shared initial port %s", portA)
	}

	genBefore := p.router.RouteGeneration()
	if _, err := p.router.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: "g1", Member: "exit-b"}}); err != nil {
		t.Fatal(err)
	}
	if p.router.Moves() != 0 {
		t.Fatalf("policy switch bumped Recovery Moves() to %d, want 0", p.router.Moves())
	}
	if p.router.RouteGeneration() <= genBefore {
		t.Fatalf("policy switch did not advance RouteGeneration: %d -> %d", genBefore, p.router.RouteGeneration())
	}

	// Established Peer A stays on exit-a with the exact same port (no migration!).
	exitABefore := p.uplinkBytes("exit-a")
	if port := p.ask(t, src, a1, "a1-post"); port != portA {
		t.Fatalf("established Peer A migrated from port %s to %s after G1 switch", portA, port)
	}
	if p.uplinkBytes("exit-a") != exitABefore+int64(len("a1-post")) {
		t.Fatalf("established Peer A did not stay on exit-a: uplink %d -> %d", exitABefore, p.uplinkBytes("exit-a"))
	}

	// New G1 Peers D1 and D2 must route via exit-b on a NEW flow separate from G2's exit-b flow.
	exitBBefore := p.uplinkBytes("exit-b")
	portD1 := p.ask(t, src, d1, "d1-post")
	portD2 := p.ask(t, src, d2, "d2-post")
	if portD1 == portA || portD1 == portG2 {
		t.Fatalf("new G1 peer D1 reused port %s (portA=%s, portG2=%s), want distinct G1/exit-b flow", portD1, portA, portG2)
	}
	if portD1 != portD2 {
		t.Fatalf("new G1 peers D1 (%s) and D2 (%s) did not share one full-cone flow", portD1, portD2)
	}

	// Unrelated G2 Peer B1 and new G2 Peer B2 continue sharing G2's existing exit-b flow.
	if port := p.ask(t, src, b1, "b1-post"); port != portG2 {
		t.Fatalf("established G2 Peer B1 changed port %s -> %s", portG2, port)
	}
	if port := p.ask(t, src, b2, "b2-post"); port != portG2 {
		t.Fatalf("new G2 Peer B2 used port %s, want shared G2 port %s", port, portG2)
	}
	wantBDelta := int64(len("d1-post") + len("d2-post") + len("b1-post") + len("b2-post"))
	if p.uplinkBytes("exit-b") != exitBBefore+wantBDelta {
		t.Fatalf("exit-b uplink delta = %d, want %d", p.uplinkBytes("exit-b")-exitBBefore, wantBDelta)
	}
	if p.uplinkBytes("forbidden-default") != 0 {
		t.Fatalf("forbidden-default leaked %d bytes", p.uplinkBytes("forbidden-default"))
	}

	// Once flowA expires/closes, a subsequent datagram to Peer A is treated as a new peer under
	// the current routeGeneration and joins G1's new exit-b flow (portD1).
	_ = flowA.Close()
	exitBAfterClose := p.uplinkBytes("exit-b")
	if port := p.ask(t, src, a1, "a1-reopen"); port != portD1 {
		t.Fatalf("after flowA expired, Peer A used port %s, want G1's current exit-b port %s", port, portD1)
	}
	if p.uplinkBytes("exit-b") != exitBAfterClose+int64(len("a1-reopen")) {
		t.Fatalf("reopened Peer A did not route via exit-b")
	}
}

// Two FakeDNS aliases (or distinct domain destinations) resolving to the same real IP:port must
// split onto separate flows so each receives replies bearing its exact original destination
// address, while compatible non-colliding FakeDNS/domain peers on other ports keep sharing one
// full-cone port and still receive their exact original destination addresses.
func TestTUNUDPFakeDNSAliasesAndDistinctDomainsPreserveReverseAddress(t *testing.T) {
	t.Run("FakeDNSAliasesSameRealEndpoint", func(t *testing.T) {
		shared, _ := reflector(t, "127.0.0.1")
		otherPort, _ := reflector(t, "127.0.0.1")

		p := newPolicyTUNCore(t,
			map[string]string{
				"alias1.test":    "127.0.0.1",
				"alias2.test":    "127.0.0.1",
				"otherport.test": "127.0.0.1",
			},
			[]*router.RoutingRule{
				toDomainBalancer(t, "alias1.test", "g1"),
				toDomainBalancer(t, "alias2.test", "g1"),
				toDomainBalancer(t, "otherport.test", "g1"),
			},
			[]router.PolicyGroupConfig{
				{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
			},
		)

		src := net.UDPDestination(net.ParseAddress("198.51.100.210"), 45100)
		alias1 := p.fake("alias1.test", shared.Port)
		alias2 := p.fake("alias2.test", shared.Port)
		other := p.fake("otherport.test", otherPort.Port)

		// p.ask asserts exact reverse source address (r.from == dst)!
		port1 := p.ask(t, src, alias1, "a1-1")
		port2 := p.ask(t, src, alias2, "a2-1")
		if port1 == port2 {
			t.Fatalf("colliding FakeDNS aliases shared port %s, want split flows", port1)
		}
		// Interleave follow-ups to verify neither alias steals the other's replies.
		if port := p.ask(t, src, alias1, "a1-2"); port != port1 {
			t.Fatalf("alias1 changed port %s -> %s", port1, port)
		}
		if port := p.ask(t, src, alias2, "a2-2"); port != port2 {
			t.Fatalf("alias2 changed port %s -> %s", port2, port)
		}
		// A compatible FakeDNS peer on a different port still shares a full-cone port.
		portOther := p.ask(t, src, other, "other-1")
		if portOther != port1 && portOther != port2 {
			t.Fatalf("non-colliding FakeDNS peer used new port %s, want shared port %s or %s", portOther, port1, port2)
		}
	})

	t.Run("DistinctDomainsSameAndDifferentPorts", func(t *testing.T) {
		shared, _ := reflector(t, "127.0.0.1")
		otherPort, _ := reflector(t, "127.0.0.1")

		p := newPolicyTUNCore(t,
			map[string]string{
				"dom1.test": "127.0.0.1",
				"dom2.test": "127.0.0.1",
				"dom3.test": "127.0.0.1",
			},
			[]*router.RoutingRule{
				toDomainBalancer(t, "dom1.test", "g1"),
				toDomainBalancer(t, "dom2.test", "g1"),
				toDomainBalancer(t, "dom3.test", "g1"),
			},
			[]router.PolicyGroupConfig{
				{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
			},
		)

		src := net.UDPDestination(net.ParseAddress("198.51.100.211"), 45101)
		dom1 := net.UDPDestination(net.DomainAddress("dom1.test"), shared.Port)
		dom2 := net.UDPDestination(net.DomainAddress("dom2.test"), shared.Port)
		dom3 := net.UDPDestination(net.DomainAddress("dom3.test"), otherPort.Port)

		port1 := p.ask(t, src, dom1, "d1-1")
		port2 := p.ask(t, src, dom2, "d2-1")
		if port1 == port2 {
			t.Fatalf("colliding domain destinations shared port %s, want split flows", port1)
		}
		if port := p.ask(t, src, dom1, "d1-2"); port != port1 {
			t.Fatalf("dom1 changed port %s -> %s", port1, port)
		}
		if port := p.ask(t, src, dom2, "d2-2"); port != port2 {
			t.Fatalf("dom2 changed port %s -> %s", port2, port)
		}
		// Distinct domain on a different port shares one full-cone port AND gets exact dom3 reverse address.
		port3 := p.ask(t, src, dom3, "d3-1")
		if port3 != port1 && port3 != port2 {
			t.Fatalf("non-colliding domain dom3 used new port %s, want shared port %s or %s", port3, port1, port2)
		}
	})
}
