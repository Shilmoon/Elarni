package shadowquic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

// A network change that moves the path to the server keeps the flows on the client they started on, and
// new flows go to a client started for the new path; see TestLinkedClientKeepsHeldFlowsAcrossABindingChange
// for the client in this process.
func TestHeldFlowsKeepTheirClientAcrossABindingChange(t *testing.T) {
	UseClientProgram(t)
	checkHeldFlowsAcrossABindingChange(t, startProgram)
}

func checkHeldFlowsAcrossABindingChange(t *testing.T, start func([]byte) (nativeClient, error)) {
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	path := usePath(t, address, binding{index: 1})
	starts := recordStarts(t, start)
	c := lifecycleClient(t, server)
	tcp, udp := tcpEcho(t), udpEchoServer(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "held 1")
	heldUDP := openFlow(t, c, xnet.Network_UDP, udp)
	mustEcho(t, heldUDP, "datagram 1")

	// A change that leaves the path as it was keeps the client for new flows too.
	internet.SocketPathChanged()
	same := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, same, "same path")
	same.end()
	if n := len(starts.list()); n != 1 {
		t.Fatalf("%d clients started for a path that did not change", n)
	}

	// The core's sockets would now leave through another interface.
	path.set(address, binding{index: 2}, nil)
	internet.SocketPathChanged()
	fresh := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, fresh, "fresh 1")
	all := starts.list()
	if len(all) != 2 || all[0].settings.BindInterfaceIndex != 1 || all[1].settings.BindInterfaceIndex != 2 {
		t.Fatalf("clients started: %+v", all)
	}
	if currentNative(c) != all[1].native {
		t.Fatal("new flows do not use the client started for the new path")
	}
	mustEcho(t, held, "held 2")
	mustEcho(t, heldUDP, "datagram 2")
	if !all[0].native.Running() {
		t.Fatal("the replaced client stopped while flows used it")
	}

	// It stops with its last flow; the new one runs on.
	held.end()
	if !all[0].native.Running() {
		t.Fatal("the replaced client stopped while a UDP flow used it")
	}
	heldUDP.end()
	if all[0].native.Running() {
		t.Fatal("the replaced client runs after its last flow ended")
	}
	mustEcho(t, fresh, "fresh 2")
	if !all[1].native.Running() {
		t.Fatal("the client of new flows stopped")
	}
}

// A server address of the other family (an IPv6-only network) is a new path: new flows go to a client
// for that address, the held flow stays on the old one.
func TestFamilyChangeStartsAClientForTheNewAddress(t *testing.T) {
	UseClientProgram(t)
	v4 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), StartTestServer(t))
	v6 := netip.AddrPortFrom(netip.IPv6Loopback(), startTestServerOn(t, "[::1]:0"))
	path := usePath(t, v4, binding{})
	starts := recordStarts(t, startProgram)
	c := lifecycleClient(t, v4.Port())
	tcp := tcpEcho(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "over IPv4")
	path.set(v6, binding{}, nil)
	internet.SocketPathChanged()
	fresh := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, fresh, "over IPv6")
	all := starts.list()
	if len(all) != 2 || all[1].settings.Server != v6.String() {
		t.Fatalf("clients started: %+v", all)
	}
	mustEcho(t, held, "still over IPv4")
	held.end()
	if all[0].native.Running() {
		t.Fatal("the IPv4 client runs after its last flow ended")
	}
	mustEcho(t, fresh, "over IPv6 again")
}

// A client whose interface no longer reaches the server is stopped at the change, with its flows, whether
// it was replaced before or still takes new flows; the next flow gets a client where the server is reached.
func TestAClientWhoseInterfaceIsLostStopsAtOnce(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	path := usePath(t, address, binding{index: 1})
	lost := useLostBindings(t)
	starts := recordStarts(t, startProgram)
	c := lifecycleClient(t, server)
	tcp := tcpEcho(t)

	old := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, old, "old 1")
	path.set(address, binding{index: 2}, nil)
	internet.SocketPathChanged()
	current := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, current, "current 1")
	mustEcho(t, old, "old 2")

	lost.lose(binding{index: 1})
	internet.SocketPathChanged()
	all := starts.list()
	if !stops(all[0].native, 5*time.Second) {
		t.Fatal("a replaced client whose interface was lost still runs")
	}
	if !old.ended(10 * time.Second) {
		t.Fatal("a flow on a lost interface did not end")
	}
	mustEcho(t, current, "current 2")

	lost.lose(binding{index: 2})
	path.set(address, binding{index: 3}, nil)
	internet.SocketPathChanged()
	if !stops(all[1].native, 5*time.Second) {
		t.Fatal("the client of new flows still runs after its interface was lost")
	}
	if !current.ended(10 * time.Second) {
		t.Fatal("a flow on a lost interface did not end")
	}
	next := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, next, "next")
	if all = starts.list(); len(all) != 3 || all[2].settings.BindInterfaceIndex != 3 {
		t.Fatalf("clients started: %+v", all)
	}
}

// A path that cannot be read keeps the running client, and the move is not forgotten: once the path reads
// again, the next flow gets a client for it although no further change was signalled.
func TestAFailedLookupKeepsTheClientAndTheMove(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	path := usePath(t, address, binding{index: 1})
	starts := recordStarts(t, startProgram)
	saved := lookupRetry
	t.Cleanup(func() { lookupRetry = saved })
	lookupRetry = time.Hour
	c := lifecycleClient(t, server)
	tcp := tcpEcho(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "held 1")
	path.set(netip.AddrPort{}, binding{}, errors.New("no network"))
	internet.SocketPathChanged()
	before := path.lookups.Load()
	for i := range 2 {
		during := openFlow(t, c, xnet.Network_TCP, tcp)
		mustEcho(t, during, "during "+strconv.Itoa(i))
		during.end()
	}
	if n := len(starts.list()); n != 1 {
		t.Fatalf("%d clients started while the path could not be read", n)
	}
	// Flows do not all wait for lookups that keep failing.
	if n := path.lookups.Load() - before; n != 1 {
		t.Fatalf("%d lookups for two flows after a failed one", n)
	}

	lookupRetry = 0
	path.set(address, binding{index: 2}, nil)
	after := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, after, "after")
	all := starts.list()
	if len(all) != 2 || all[1].settings.BindInterfaceIndex != 2 {
		t.Fatalf("the move was forgotten after a failed lookup; clients started: %+v", all)
	}
	mustEcho(t, held, "held 2")
}

// A replacement whose listener starts but whose server does not answer fails the new flow; the held flow
// on the old client goes on.
func TestAReplacementThatCannotReachItsServerLeavesTheHeldFlow(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	silent := silentUDP(t)
	path := usePath(t, address, binding{index: 1})
	starts := recordStarts(t, startProgram)
	c := lifecycleClient(t, server)
	tcp := tcpEcho(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "held 1")
	path.set(silent, binding{index: 2}, nil)
	internet.SocketPathChanged()
	fresh := openFlow(t, c, xnet.Network_TCP, tcp)
	if err := fresh.echoWithin("fresh", 6*time.Second); err == nil {
		t.Fatal("a flow went through a client whose server does not answer")
	}
	all := starts.list()
	if len(all) != 2 || all[1].settings.Server != silent.String() {
		t.Fatalf("clients started: %+v", all)
	}
	mustEcho(t, held, "held 2")
	if !all[0].native.Running() {
		t.Fatal("the replaced client stopped while a flow used it")
	}
}

// Closing the outbound stops every client, also one that still carries flows after a replacement.
func TestCloseStopsTheDrainingClientsToo(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	path := usePath(t, address, binding{index: 1})
	starts := recordStarts(t, startProgram)
	c := lifecycleClient(t, server)
	tcp := tcpEcho(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "held 1")
	path.set(address, binding{index: 2}, nil)
	internet.SocketPathChanged()
	fresh := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, fresh, "fresh")
	mustEcho(t, held, "held 2")

	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	all := starts.list()
	if len(all) != 2 {
		t.Fatalf("clients started: %+v", all)
	}
	for i, s := range all {
		if s.native.Running() {
			t.Fatalf("client %d runs after Close", i)
		}
	}
	if !held.ended(10*time.Second) || !fresh.ended(10*time.Second) {
		t.Fatal("a flow outlived Close")
	}
	if _, _, err := c.connect(context.Background()); err == nil {
		t.Fatal("a closed outbound started a client")
	}
}

// A client whose start was under way when the outbound closed is stopped too.
func TestCloseStopsAClientWhoseStartWasUnderWay(t *testing.T) {
	usePath(t, netip.MustParseAddrPort("127.0.0.1:1"), binding{})
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	stub := &stubClient{port: uint16(listener.Addr().(*net.TCPAddr).Port)}
	entered, proceed := make(chan struct{}), make(chan struct{})
	startClient = func([]byte) (nativeClient, error) {
		close(entered)
		<-proceed
		return stub, nil
	}
	t.Cleanup(func() { startClient = startNative })
	c := testClient(1)

	connected := make(chan struct{})
	go func() {
		defer close(connected)
		if conn, _, err := c.connect(context.Background()); err == nil {
			conn.Close()
		}
	}()
	<-entered
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		c.Close()
	}()
	// Wait until Close has marked the outbound closed and is waiting for the in-flight start.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		isClosed := c.closed
		c.mu.Unlock()
		if isClosed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Close did not start waiting for the in-flight start")
		}
	}
	close(proceed)
	<-closed
	<-connected
	if stub.Running() {
		t.Fatal("a client started while the outbound closed still runs")
	}
}

// A slow locateServer or replacement start runs outside c.mu so concurrent flows keep using the
// running client and ending flows release without blocking.
func TestSlowLookupAndReplacementDoNotBlockFlowsOrRelease(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	first := &stubClient{port: port}
	second := &stubClient{port: port}
	var started atomic.Int32
	startClient = func([]byte) (nativeClient, error) {
		if started.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	}
	t.Cleanup(func() { startClient = startNative })

	addr := netip.MustParseAddrPort("192.0.2.1:443")
	lookupEntered, lookupProceed := make(chan struct{}), make(chan struct{})
	var lookupCount atomic.Int32
	locateServer = func(*Client, context.Context) (netip.AddrPort, binding, error) {
		if lookupCount.Add(1) == 1 {
			return addr, binding{index: 1}, nil
		}
		close(lookupEntered)
		<-lookupProceed
		return addr, binding{index: 2}, nil
	}
	t.Cleanup(func() { locateServer = (*Client).locate })

	c := testClient(443)
	t.Cleanup(func() { c.Close() })
	up1, err := c.upstream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	internet.SocketPathChanged()
	replaced := make(chan *upstream, 1)
	go func() {
		u, err := c.upstream(context.Background())
		if err != nil {
			t.Errorf("replacement upstream: %v", err)
		}
		replaced <- u
	}()
	<-lookupEntered
	// While locateServer is blocked, another flow must get the running client immediately,
	// and release() on up1 must complete without blocking on the slow lookup.
	gotDone := make(chan *upstream, 1)
	go func() {
		u, err := c.upstream(context.Background())
		if err != nil {
			t.Errorf("concurrent upstream: %v", err)
		}
		gotDone <- u
	}()
	select {
	case u := <-gotDone:
		if u != up1 {
			t.Fatalf("concurrent flow got %p, want running client %p", u, up1)
		}
		c.release(u)
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent flow blocked behind slow locateServer")
	}
	released := make(chan struct{})
	go func() {
		c.release(up1)
		close(released)
	}()
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("release blocked behind slow locateServer")
	}
	close(lookupProceed)
	up2 := <-replaced
	if up2 == nil || up2.native != second {
		t.Fatalf("replacement did not switch to second client: %+v", up2)
	}
	c.release(up2)
}

// Rotating multi-A/AAAA DNS records for a domain server keep the running client when its current IP
// is still in the resolved set, and replace it when the IP is no longer resolved.
func TestRoundRobinDNSRotationKeepsRunningClient(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	var starts atomic.Int32
	startClient = func([]byte) (nativeClient, error) {
		starts.Add(1)
		return &stubClient{port: port}, nil
	}
	t.Cleanup(func() { startClient = startNative })

	ip1 := netip.MustParseAddrPort("192.0.2.1:443")
	ip2 := netip.MustParseAddrPort("192.0.2.2:443")
	ip3 := netip.MustParseAddrPort("198.51.100.3:443")
	path := usePath(t, ip1, binding{index: 1})
	savedLookup := lookupServerAddrs
	t.Cleanup(func() { lookupServerAddrs = savedLookup })
	var resolved []netip.Addr
	lookupServerAddrs = func(context.Context, string) ([]netip.Addr, error) {
		return resolved, nil
	}

	c := testClient(443)
	c.config.Address = xnet.NewIPOrDomain(xnet.DomainAddress("sq.example.com"))
	t.Cleanup(func() { c.Close() })

	up1, err := c.upstream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// DNS rotated to ip2, but ip1 is still in the record set -> keep up1.
	resolved = []netip.Addr{ip2.Addr(), ip1.Addr()}
	path.set(ip2, binding{index: 1}, nil)
	internet.SocketPathChanged()
	up2, err := c.upstream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if up2 != up1 || starts.Load() != 1 {
		t.Fatalf("DNS rotation needlessly started %d clients", starts.Load())
	}
	c.release(up2)

	// Split DNS / new IP where ip1 is no longer in the record set -> start a new client.
	resolved = []netip.Addr{ip3.Addr()}
	path.set(ip3, binding{index: 1}, nil)
	internet.SocketPathChanged()
	up3, err := c.upstream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if up3 == up1 || starts.Load() != 2 || up3.server != ip3 {
		t.Fatalf("new resolved IP did not replace client: starts=%d server=%v", starts.Load(), up3.server)
	}
	c.release(up3)
	c.release(up1)
}

// A loss that a check saw before a later change brought the interface back does not stop the client: the
// later change decides, and the client's flows go on.
func TestALossALaterChangeUndidKeepsTheClient(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	usePath(t, address, binding{index: 1})
	starts := recordStarts(t, startProgram)

	var lost atomic.Bool
	var checks atomic.Int32
	var gate sync.Once
	observed, release := make(chan struct{}), make(chan struct{})
	saved := bindingLost
	bindingLost = func(binding, netip.AddrPort) bool {
		gone := lost.Load()
		if gone {
			// The first check that sees the loss waits until the interface is back.
			gate.Do(func() {
				close(observed)
				<-release
			})
		}
		checks.Add(1)
		return gone
	}
	t.Cleanup(func() { bindingLost = saved })
	c := lifecycleClient(t, server)
	var released sync.Once
	letGo := func() { released.Do(func() { close(release) }) }
	t.Cleanup(letGo) // before Close, which waits for the check
	tcp := tcpEcho(t)

	held := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, held, "held 1")
	lost.Store(true)
	internet.SocketPathChanged()
	select {
	case <-observed:
	case <-time.After(10 * time.Second):
		t.Fatal("no check after the change")
	}
	lost.Store(false)
	internet.SocketPathChanged()
	mustEcho(t, held, "held 2")

	letGo()
	// The check of the later change runs after the earlier one is done; a client the earlier one stopped is
	// not checked again.
	all := starts.list()
	if len(all) != 1 {
		t.Fatalf("clients started: %+v", all)
	}
	for deadline := time.Now().Add(10 * time.Second); checks.Load() < 2 && all[0].native.Running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the later change was not checked")
		}
	}
	if !all[0].native.Running() {
		t.Fatal("a loss seen before the interface came back stopped the client")
	}
	mustEcho(t, held, "held 3")
	if n := len(starts.list()); n != 1 {
		t.Fatalf("%d clients started for a path that came back", n)
	}
}

// A UDP flow ends with its client: when the client was stopped for a lost interface, the flow's association
// ends at once, also when no datagram passes. A client a change only replaced keeps its idle UDP flows.
func TestAnIdleUDPFlowEndsWithItsLostClient(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	address := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server)
	path := usePath(t, address, binding{index: 1})
	lost := useLostBindings(t)
	starts := recordStarts(t, startProgram)
	c := lifecycleClient(t, server)
	tcp, udp := tcpEcho(t), udpEchoServer(t)

	idle := openFlow(t, c, xnet.Network_UDP, udp)
	mustEcho(t, idle, "datagram 1")

	// Replaced, the old client drains: its idle UDP flow goes on.
	path.set(address, binding{index: 2}, nil)
	internet.SocketPathChanged()
	fresh := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, fresh, "fresh 1")
	all := starts.list()
	if len(all) != 2 {
		t.Fatalf("clients started: %+v", all)
	}
	if idle.ended(500 * time.Millisecond) {
		t.Fatal("the idle UDP flow of a replaced client ended")
	}
	mustEcho(t, idle, "datagram 2")
	if !all[0].native.Running() {
		t.Fatal("the replaced client stopped while a UDP flow used it")
	}

	// Its interface is lost: the client stops, and the idle flow ends without another datagram.
	lost.lose(binding{index: 1})
	internet.SocketPathChanged()
	if !stops(all[0].native, 5*time.Second) {
		t.Fatal("a client whose interface was lost still runs")
	}
	if !idle.ended(5 * time.Second) {
		t.Fatal("an idle UDP flow outlived its stopped client")
	}
	mustEcho(t, fresh, "fresh 2")
}

// path is what locateServer reports in these tests: the server's address and the binding a socket of the
// core would get, as a network change leaves them.
type path struct {
	mu      sync.Mutex
	server  netip.AddrPort
	bound   binding
	err     error
	lookups atomic.Int32
}

func (p *path) set(server netip.AddrPort, bound binding, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.server, p.bound, p.err = server, bound, err
}

func usePath(t testing.TB, server netip.AddrPort, bound binding) *path {
	p := &path{server: server, bound: bound}
	locateServer = func(*Client, context.Context) (netip.AddrPort, binding, error) {
		p.lookups.Add(1)
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.server, p.bound, p.err
	}
	t.Cleanup(func() { locateServer = (*Client).locate })
	return p
}

// lostBindings stands for the platform's rule that a binding's interface no longer reaches the server.
type lostBindings struct {
	mu   sync.Mutex
	lost map[binding]bool
}

func (l *lostBindings) lose(bound binding) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lost[bound] = true
}

func useLostBindings(t testing.TB) *lostBindings {
	l := &lostBindings{lost: map[binding]bool{}}
	saved := bindingLost
	bindingLost = func(bound binding, _ netip.AddrPort) bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.lost[bound]
	}
	t.Cleanup(func() { bindingLost = saved })
	return l
}

// started is one client the outbound started: what it asked for, and the client.
type started struct {
	settings settings
	native   nativeClient
}

type startLog struct {
	mu  sync.Mutex
	all []started
}

func (s *startLog) list() []started {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.all)
}

// recordStarts makes the outbound start its clients with start and records each. The tests' bindings name
// no interface of this machine, so the client gets none; the record keeps what the outbound asked for.
func recordStarts(t testing.TB, start func([]byte) (nativeClient, error)) *startLog {
	log := &startLog{}
	startClient = func(description []byte) (nativeClient, error) {
		var asked settings
		if err := json.Unmarshal(description, &asked); err != nil {
			return nil, err
		}
		applied := asked
		applied.FwMark, applied.BindInterfaceIndex = 0, 0
		description, err := json.Marshal(applied)
		if err != nil {
			return nil, err
		}
		native, err := start(description)
		if err == nil {
			log.mu.Lock()
			log.all = append(log.all, started{asked, native})
			log.mu.Unlock()
		}
		return native, err
	}
	t.Cleanup(func() { startClient = startNative })
	return log
}

// shortHandshake limits the flows' handshake, so that one through a client whose server does not answer
// fails soon.
type shortHandshake struct{ policy.DefaultManager }

func (shortHandshake) ForLevel(level uint32) policy.Session {
	p := policy.DefaultManager{}.ForLevel(level)
	p.Timeouts.Handshake = 3 * time.Second
	return p
}

func lifecycleClient(t testing.TB, server uint16) *Client {
	c := testClient(server)
	c.policy = shortHandshake{}
	t.Cleanup(func() { c.Close() })
	return c
}

func currentNative(c *Client) nativeClient {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current == nil {
		return nil
	}
	return c.current.native
}

// stops waits until the client no longer runs.
func stops(native nativeClient, within time.Duration) bool {
	for deadline := time.Now().Add(within); native.Running(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			return false
		}
	}
	return true
}

// flow is one flow of the core through the outbound, as the dispatcher hands it over.
type flow struct {
	t        testing.TB
	udp      bool
	input    *pipe.Writer
	output   *pipe.Reader
	cancel   context.CancelFunc
	finished chan struct{}
	stop     sync.Once
}

func openFlow(t testing.TB, c *Client, network xnet.Network, port uint16) *flow {
	t.Helper()
	inputReader, input := pipe.New(pipe.WithoutSizeLimit())
	output, outputWriter := pipe.New(pipe.WithoutSizeLimit())
	ctx, cancel := context.WithCancel(context.Background())
	target := xnet.Destination{Network: network, Address: xnet.LocalHostIP, Port: xnet.Port(port)}
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
	f := &flow{t: t, udp: network == xnet.Network_UDP, input: input, output: output, cancel: cancel, finished: make(chan struct{})}
	go func() {
		defer close(f.finished)
		_ = c.Process(ctx, &transport.Link{Reader: inputReader, Writer: outputWriter}, nil)
	}()
	t.Cleanup(f.end)
	return f
}

func mustEcho(t testing.TB, f *flow, message string) {
	t.Helper()
	if err := f.echoWithin(message, 10*time.Second); err != nil {
		t.Fatalf("%s: %v", message, err)
	}
}

// echoWithin sends message to the echo server and waits for it to come back. UDP sends it again a few
// times: the first datagrams may leave before the client's connection exists.
func (f *flow) echoWithin(message string, wait time.Duration) error {
	tries := 1
	if f.udp {
		tries = 5
	}
	for range tries {
		b := buf.New()
		b.WriteString(message)
		if err := f.input.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			return err
		}
		got := ""
		for deadline := time.Now().Add(wait / time.Duration(tries)); time.Now().Before(deadline); {
			mb, err := f.output.ReadMultiBufferTimeout(time.Until(deadline))
			if errors.Is(err, buf.ErrReadTimeout) {
				break
			}
			if err != nil {
				return fmt.Errorf("the flow ended: %w", err)
			}
			for _, b := range mb {
				if f.udp && b.String() == message {
					buf.ReleaseMulti(mb)
					return nil
				}
				got += b.String()
			}
			buf.ReleaseMulti(mb)
			if !f.udp && len(got) >= len(message) {
				if got == message {
					return nil
				}
				return fmt.Errorf("%q came back", got)
			}
		}
	}
	return fmt.Errorf("%q did not come back", message)
}

// ended waits until the flow ends by itself.
func (f *flow) ended(within time.Duration) bool {
	select {
	case <-f.finished:
		return true
	case <-time.After(within):
		return false
	}
}

// end ends the flow as the app does and waits until the outbound let it go.
func (f *flow) end() {
	f.stop.Do(func() {
		f.cancel()
		f.input.Close()
		select {
		case <-f.finished:
		case <-time.After(10 * time.Second):
			f.t.Error("the outbound did not let a flow go")
		}
	})
}

func udpEchoServer(t testing.TB) uint16 {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	go func() {
		packet := make([]byte, 4096)
		for {
			n, from, err := socket.ReadFromUDP(packet)
			if err != nil {
				return
			}
			socket.WriteToUDP(packet[:n], from)
		}
	}()
	return uint16(socket.LocalAddr().(*net.UDPAddr).Port)
}

// silentUDP is a server address where nothing answers.
func silentUDP(t testing.TB) netip.AddrPort {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	go func() {
		packet := make([]byte, 4096)
		for {
			if _, _, err := socket.ReadFromUDP(packet); err != nil {
				return
			}
		}
	}()
	return socket.LocalAddr().(*net.UDPAddr).AddrPort()
}

// stubClient is a client that runs until stopped, with its listener elsewhere.
type stubClient struct {
	port    uint16
	stopped atomic.Bool
}

func (s *stubClient) Port() uint16  { return s.port }
func (s *stubClient) Running() bool { return !s.stopped.Load() }
func (s *stubClient) Stop()         { s.stopped.Store(true) }

// Elarni (1.2): Client.Close() cancels in-flight locate and keepsServer lookups via closeCtx
// instead of hanging indefinitely on a stalled resolver.
func TestCloseCancelsHangingLocateAndKeepsServer(t *testing.T) {
	t.Run("locate", func(t *testing.T) {
		origLocate := locateServer
		t.Cleanup(func() { locateServer = origLocate })

		started := make(chan struct{})
		locateServer = func(_ *Client, ctx context.Context) (netip.AddrPort, binding, error) {
			close(started)
			<-ctx.Done()
			return netip.AddrPort{}, binding{}, ctx.Err()
		}

		c := &Client{config: &ClientConfig{
			Address:    xnet.NewIPOrDomain(xnet.DomainAddress("server.example.test")),
			Port:       4433,
			ServerName: "server.example.test",
			Username:   "u",
			Password:   "p",
		}}

		pickDone := make(chan error, 1)
		go func() {
			_, _, err := c.pick(context.Background())
			pickDone <- err
		}()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("locate did not start")
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- c.Close() }()

		select {
		case err := <-closeDone:
			if err != nil {
				t.Fatalf("Close returned error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Client.Close() hung waiting on locate")
		}

		select {
		case <-pickDone:
		case <-time.After(2 * time.Second):
			t.Fatal("pick did not return after Close")
		}
	})

	t.Run("keepsServer", func(t *testing.T) {
		origLookup := lookupServerAddrs
		t.Cleanup(func() { lookupServerAddrs = origLookup })

		started := make(chan struct{})
		lookupServerAddrs = func(ctx context.Context, _ string) ([]netip.Addr, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		}

		c := &Client{config: &ClientConfig{
			Address:    xnet.NewIPOrDomain(xnet.DomainAddress("server.example.test")),
			Port:       4433,
			ServerName: "server.example.test",
			Username:   "u",
			Password:   "p",
		}}

		done := make(chan bool, 1)
		go func() {
			cur := netip.MustParseAddrPort("192.0.2.1:4433")
			next := netip.MustParseAddrPort("192.0.2.2:4433")
			done <- c.keepsServer(context.Background(), cur, next)
		}()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("lookupServerAddrs did not start")
		}

		if err := c.Close(); err != nil {
			t.Fatalf("Close returned error: %v", err)
		}

		select {
		case kept := <-done:
			if kept {
				t.Fatal("keepsServer returned true after Close cancellation")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("keepsServer hung after Client.Close()")
		}
	})
}
