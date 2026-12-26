package tun

import (
	"context"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	applog "github.com/xtls/xray-core/app/log"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/transport/internet"
)

// otherLocalAddress returns a second IPv4 address of this host, so that the tests that take it keep covering
// servers on another address than the flow's first name.
func otherLocalAddress(t *testing.T) string {
	if conn, err := stdnet.ListenPacket("udp4", "127.0.0.2:0"); err == nil {
		conn.Close()
		return "127.0.0.2"
	}
	addresses, _ := stdnet.InterfaceAddrs()
	for _, address := range addresses {
		if ip, ok := address.(*stdnet.IPNet); ok && ip.IP.To4() != nil && !ip.IP.IsLoopback() && !ip.IP.IsLinkLocalUnicast() {
			return ip.IP.String()
		}
	}
	t.Skip("this host has one IPv4 address")
	return ""
}

// reflector answers each datagram with the address it came from, as a STUN server does; got counts them.
func reflector(t *testing.T, address string) (at net.Destination, got *atomic.Int32) {
	conn, err := stdnet.ListenPacket("udp4", stdnet.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	return net.DestinationFromAddr(conn.LocalAddr()), reflectOn(t, conn)
}

// reflectOn is reflector on conn, which it closes when the test ends.
func reflectOn(t *testing.T, conn stdnet.PacketConn) *atomic.Int32 {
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

type fakeNameReply struct {
	from     net.Destination
	reported string
}

// fakeNameCore is a whole core with the app's settings (FakeDNS, sniffing for routing, a direct outbound
// with the app's strategies, a blocking outbound, a second direct one and a loopback outbound that sends its
// traffic through routing again as the inbound "again") and the TUN's UDP flows on it.
type fakeNameCore struct {
	udp        *udpConnectionHandler
	handler    *Handler
	engine     featuredns.FakeDNSEngine
	dispatcher *dispatcher.DefaultDispatcher
	replies    chan fakeNameReply
	started    chan net.Destination // the first destination of each flow that started
	instance   *core.Instance
	move       func() // to the server of the second rule set, where the core has one (udp_moves_test.go)
}

// newFakeNameCore starts one; hosts are the names its DNS knows, rules the routing rules.
func newFakeNameCore(t *testing.T, hosts map[string]string, rules ...*router.RoutingRule) *fakeNameCore {
	return startFakeNameCore(t, internet.DomainStrategy_FORCE_IP4, hosts, &router.Config{Rule: rules}, true)
}

// newFakeNameCoreWithStrategy starts one whose direct outbounds take strategy, as the app's Preferred IP sets it:
// ForceIPv4 or ForceIPv6 resolves names in the outbound handler, AsIs leaves them to freedom.
func newFakeNameCoreWithStrategy(t *testing.T, strategy internet.DomainStrategy, hosts map[string]string, rules ...*router.RoutingRule) *fakeNameCore {
	return startFakeNameCore(t, strategy, hosts, &router.Config{Rule: rules}, true)
}

// directOutbound is a direct outbound that takes strategy.
func directOutbound(tag string, strategy internet.DomainStrategy) *core.OutboundHandlerConfig {
	return &core.OutboundHandlerConfig{
		Tag:            tag,
		SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: strategy}),
		ProxySettings:  serial.ToTypedMessage(&freedom.Config{DomainStrategy: strategy}),
	}
}

func startFakeNameCore(t *testing.T, strategy internet.DomainStrategy, hosts map[string]string, rules *router.Config, fakeDNS bool, apps ...*serial.TypedMessage) *fakeNameCore {
	var records []*dnsapp.Config_HostMapping
	for name, address := range hosts {
		rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, &dnsapp.Config_HostMapping{Domain: rule, Ip: [][]byte{stdnet.ParseIP(address).To4()}})
	}
	config := &core.Config{
		App: append([]*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}), // no logs, as in the app
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&dnsapp.Config{StaticHosts: records}),
			serial.ToTypedMessage(rules),
		}, apps...),
		Outbound: []*core.OutboundHandlerConfig{directOutbound("direct", strategy), directOutbound("other", strategy),
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block, Delay: &freedom.Range{}}}})},
			{Tag: "again", ProxySettings: serial.ToTypedMessage(&loopback.Config{InboundTag: "again"})}},
	}
	if fakeDNS {
		config.App = append(config.App, serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{{IpPool: "198.18.0.0/15", LruSize: 65535}}}))
	}
	instance, err := core.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	created, err := core.CreateObject(instance, &Config{Name: "test", MTU: 1500})
	if err != nil {
		t.Fatal(err)
	}
	handler := created.(*Handler)
	t.Cleanup(func() { handler.cancel() })
	handler.sniffingRequest = session.SniffingRequest{Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"fakedns", "http", "tls", "quic"}}

	f := &fakeNameCore{replies: make(chan fakeNameReply, 8), started: make(chan net.Destination, 8), instance: instance, handler: handler}
	f.dispatcher = instance.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	f.udp = newUdpConnectionHandler(func(conn net.Conn, dst net.Destination) {
		f.started <- dst
		handler.HandleConnection(conn, dst)
	}, func(data []byte, src, _ net.Destination) error {
		f.replies <- fakeNameReply{src, string(data)}
		return nil
	})
	handler.attach(f.udp)
	t.Cleanup(f.udp.Close)
	f.engine, _ = instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
	return f
}

// fake is what the app's lookup of name got from FakeDNS.
func (f *fakeNameCore) fake(name string, port net.Port) net.Destination {
	return net.UDPDestination(f.engine.GetFakeIPForDomain(name)[0], port)
}

// ask sends a datagram from the app's socket at src to dst and returns the port its answer reports: the
// one the server saw the socket at. The answer must come from the address the app sent to.
func (f *fakeNameCore) ask(t *testing.T, src, dst net.Destination) string {
	t.Helper()
	return f.askWith(t, src, dst, "binding request")
}

// askWith is ask with a datagram of payload.
func (f *fakeNameCore) askWith(t *testing.T, src, dst net.Destination, payload string) string {
	t.Helper()
	f.udp.HandlePacket(src, dst, buf.FromBytes([]byte(payload)))
	select {
	case r := <-f.replies:
		if r.from != dst {
			t.Errorf("the answer to a datagram for %v reached the app from %v", dst, r.from)
		}
		_, port, err := stdnet.SplitHostPort(r.reported)
		if err != nil {
			t.Fatalf("the server at %v reported %q", dst, r.reported)
		}
		return port
	case <-time.After(5 * time.Second):
		t.Fatalf("no answer to the datagram for %v", dst)
		return ""
	}
}

// outboundOf waits until the dispatcher has routed a flow to the name host and returns the outbound that
// took it; a flow that goes through routing again is waited for until it has.
func (f *fakeNameCore) outboundOf(t *testing.T, host string) string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		_, _, entries := f.dispatcher.RecentConnections(0)
		for _, entry := range entries {
			if entry.Host == host && entry.Kind != "routing" {
				return entry.Outbound
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no flow to %s was routed: %+v", host, entries)
		}
	}
}

// flowsStarted counts the flows that started, by their first destination.
func (f *fakeNameCore) flowsStarted() map[net.Destination]int {
	started := map[net.Destination]int{}
	for len(f.started) > 0 {
		started[<-f.started]++
	}
	return started
}

func named(t *testing.T, name string) []*geodata.DomainRule {
	rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
	if err != nil {
		t.Fatal(err)
	}
	return []*geodata.DomainRule{rule}
}

// An app asks two STUN servers by name for its public address and then talks to a peer, all from one
// socket (a WebRTC call, a TeamSpeak stream). With FakeDNS both names are fake addresses. Through a whole
// core with the app's settings (sniffing, the direct outbound's strategies) the socket must leave from
// one port, each server must get its datagram, and each answer must come from the address the app sent to.
func TestUDPSocketKeepsOnePortForFakeNamesAndPeers(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, other)
	peer, _ := reflector(t, other)
	f := newFakeNameCore(t, map[string]string{"first.test": "127.0.0.1", "second.test": other})
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	ports := map[string]bool{}
	for _, dst := range []net.Destination{f.fake("first.test", first.Port), f.fake("second.test", second.Port), peer, f.fake("second.test", second.Port), f.fake("first.test", first.Port)} {
		ports[f.ask(t, src, dst)] = true
	}
	if len(ports) != 1 {
		t.Errorf("the servers and the peer saw the socket at ports %v, want one port", ports)
	}
	if n := len(f.started); n != 1 {
		t.Errorf("%d flows for one socket, want 1", n)
	}
}

// The socket's flow is routed once, by its first datagram. A name the socket also sends to, which the rules
// block or send to another outbound, must not ride that flow past its rule: it keeps a flow of its own,
// routed by its own name, while the names the rules send the socket's way still share the socket's port.
func TestUDPToANameWithAnotherRouteDoesNotFollowTheSocket(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, other)
	blocked, gotBlocked := reflector(t, other)
	elsewhere, _ := reflector(t, other)
	f := newFakeNameCore(t, map[string]string{"first.test": "127.0.0.1", "second.test": other, "blocked.test": other, "elsewhere.test": other},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Domain: named(t, "blocked.test")},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "other"}, Domain: named(t, "elsewhere.test")},
	)
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	socket := f.ask(t, src, f.fake("first.test", first.Port))
	// The blocking outbound holds its flow and takes what the app sends on.
	for range 2 {
		f.udp.HandlePacket(src, f.fake("blocked.test", blocked.Port), buf.FromBytes([]byte("binding request")))
		if tag := f.outboundOf(t, "blocked.test"); tag != "block" {
			t.Fatalf("a name the rules block went to the outbound %q", tag)
		}
	}
	for range 2 {
		if port := f.ask(t, src, f.fake("elsewhere.test", elsewhere.Port)); port == socket {
			t.Errorf("a name for another outbound left from the socket's port %s", port)
		}
	}
	if tag := f.outboundOf(t, "elsewhere.test"); tag != "other" {
		t.Errorf("a name for another outbound went to the outbound %q", tag)
	}
	if port := f.ask(t, src, f.fake("second.test", second.Port)); port != socket {
		t.Errorf("a name the rules send the socket's way left from port %s, the socket from %s", port, socket)
	}
	if n := gotBlocked.Load(); n != 0 {
		t.Errorf("%d datagrams reached a name the rules block", n)
	}
	if started := f.flowsStarted(); started[f.fake("first.test", first.Port)] != 1 || started[f.fake("elsewhere.test", elsewhere.Port)] != 1 ||
		started[f.fake("blocked.test", blocked.Port)] != 1 || len(started) != 3 {
		t.Errorf("flows started for %v", started)
	}
}

// An app whose per-app rule follows normal routing reaches its outbound through a loopback outbound and a
// second pass of the rules, so every name of its socket has the same first decision. Whether a name shares
// the socket's flow is decided by the outbound it ends at.
func TestUDPFakeNamesOfASocketThatIsRoutedTwice(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, other)
	blocked, gotBlocked := reflector(t, other)
	f := newFakeNameCore(t, map[string]string{"first.test": "127.0.0.1", "second.test": other, "blocked.test": other},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, InboundTag: []string{"again"}, Domain: named(t, "blocked.test")},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "direct"}, InboundTag: []string{"again"}},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "again"}, SourcePortList: &net.PortList{Range: []*net.PortRange{{From: 40001, To: 40001}}}},
	)
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40001)
	socket := f.ask(t, src, f.fake("first.test", first.Port))
	f.udp.HandlePacket(src, f.fake("blocked.test", blocked.Port), buf.FromBytes([]byte("binding request")))
	if tag := f.outboundOf(t, "blocked.test"); tag != "block" {
		t.Fatalf("a name the rules block went to the outbound %q", tag)
	}
	for range 2 {
		if port := f.ask(t, src, f.fake("second.test", second.Port)); port != socket {
			t.Errorf("a name the rules send the socket's way left from port %s, the socket from %s", port, socket)
		}
	}
	if n := gotBlocked.Load(); n != 0 {
		t.Errorf("%d datagrams reached a name the rules block", n)
	}
	if started := f.flowsStarted(); started[f.fake("first.test", first.Port)] != 1 || started[f.fake("blocked.test", blocked.Port)] != 1 || len(started) != 2 {
		t.Errorf("flows started for %v", started)
	}
}

// A call's servers often share one host: a STUN server and a relay at their own ports of one address, under
// two names, and a peer the app knows by that address. One socket talks to all of them, whichever comes
// first and also when the socket is routed twice, with names resolved by the outbound handler (ForceIPv4)
// or by freedom (AsIs). Each answer must come from the address and port the app sent to, though the host's
// address is the one the socket's first name stands for.
func TestUDPAnswersKeepTheAddressTheAppSentToOnOneHost(t *testing.T) {
	routedTwice := []*router.RoutingRule{
		{TargetTag: &router.RoutingRule_Tag{Tag: "direct"}, InboundTag: []string{"again"}},
		{TargetTag: &router.RoutingRule_Tag{Tag: "again"}, SourcePortList: &net.PortList{Range: []*net.PortRange{{From: 40001, To: 40001}}}},
	}
	for _, strategy := range []struct {
		name     string
		strategy internet.DomainStrategy
	}{
		{"ForceIPv4", internet.DomainStrategy_FORCE_IP4},
		{"AsIs", internet.DomainStrategy_AS_IS},
	} {
		t.Run(strategy.name, func(t *testing.T) {
			for _, test := range []struct {
				name         string
				port         net.Port // of the app's socket
				literalFirst bool
				rules        []*router.RoutingRule
			}{
				{name: "name first", port: 40000},
				{name: "literal first", port: 40000, literalFirst: true},
				{name: "routed twice", port: 40001, rules: routedTwice},
			} {
				t.Run(test.name, func(t *testing.T) {
					a, _ := reflector(t, "127.0.0.1")
					a2, _ := reflector(t, "127.0.0.1")
					b, _ := reflector(t, "127.0.0.1")
					peer, _ := reflector(t, "127.0.0.1")
					f := newFakeNameCoreWithStrategy(t, strategy.strategy, map[string]string{"first.test": "127.0.0.1", "second.test": "127.0.0.1"}, test.rules...)
					src := net.UDPDestination(net.ParseAddress("198.51.100.254"), test.port)
					first, firstAgain, second := f.fake("first.test", a.Port), f.fake("first.test", a2.Port), f.fake("second.test", b.Port)
					order := []net.Destination{first, firstAgain, second, peer, first, second, peer, firstAgain}
					if test.literalFirst {
						order = []net.Destination{peer, first, firstAgain, second, peer, first, second}
					}
					ports := map[string]bool{}
					for _, dst := range order {
						ports[f.ask(t, src, dst)] = true
					}
					if len(ports) != 1 {
						t.Errorf("the servers and the peer saw the socket at ports %v, want one port", ports)
					}
					if n := len(f.started); n != 1 {
						t.Errorf("%d flows for one socket, want 1", n)
					}
				})
			}
		})
	}
}

// During ICE gathering an app often sends to a STUN server by FakeDNS name and immediately to a relay
// on the same host by its literal IP, before the flow's outbound goroutine has dispatched or resolved
// the first name. The literal peer must still be noted so its reply keeps the literal address instead
// of being relabelled to the first name's fake IP.
func TestUDPLiteralPeerBeforeFirstNameResolvesKeepsLiteralAddress(t *testing.T) {
	for _, strategy := range []struct {
		name     string
		strategy internet.DomainStrategy
	}{
		{"ForceIPv4", internet.DomainStrategy_FORCE_IP4},
		{"AsIs", internet.DomainStrategy_AS_IS},
	} {
		t.Run(strategy.name, func(t *testing.T) {
			stun, _ := reflector(t, "127.0.0.1")
			relay, _ := reflector(t, "127.0.0.1")
			relayAfter, _ := reflector(t, "127.0.0.1")
			f := newFakeNameCoreWithStrategy(t, strategy.strategy, map[string]string{"stun.test": "127.0.0.1"})

			// Hold flow dispatch until both datagrams have been submitted to HandlePacket,
			// guaranteeing the literal peer is submitted before FlowRoute.Resolve runs.
			release := make(chan struct{})
			origHandle := f.udp.handleConnection
			f.udp.handleConnection = func(conn net.Conn, dst net.Destination) {
				<-release
				origHandle(conn, dst)
			}

			src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40002)
			first := f.fake("stun.test", stun.Port)
			f.udp.HandlePacket(src, first, buf.FromBytes([]byte("stun")))
			f.udp.HandlePacket(src, relay, buf.FromBytes([]byte("relay")))
			close(release)

			seen := map[net.Destination]string{}
			for range 2 {
				select {
				case r := <-f.replies:
					_, port, err := stdnet.SplitHostPort(r.reported)
					if err != nil {
						t.Fatalf("unexpected reply %q from %v", r.reported, r.from)
					}
					seen[r.from] = port
				case <-time.After(5 * time.Second):
					t.Fatalf("timed out waiting for replies; got %v", seen)
				}
			}
			if seen[first] == "" || seen[relay] == "" {
				t.Errorf("got replies from %v, want both %v and %v", seen, first, relay)
			}
			// Once FlowRoute.Resolve has published stun.test's authoritative IPv4 family, a
			// compatible IPv4 literal peer on another port must share an existing flow's port
			// without opening a new flow.
			flowsBefore := len(f.started)
			afterPort := f.ask(t, src, relayAfter)
			if afterPort != seen[first] && afterPort != seen[relay] {
				t.Errorf("post-resolution literal peer used port %s, want shared port %s or %s", afterPort, seen[first], seen[relay])
			}
			if len(f.started) != flowsBefore {
				t.Errorf("post-resolution compatible literal peer opened an extra flow (%d -> %d)", flowsBefore, len(f.started))
			}
		})
	}
}

// Literal peers live in their own set, so filling names.fake up to fakeNameLimit must not prevent a
// literal peer on the first name's host from keeping its literal reply address.
func TestUDPLiteralPeerNotedWhenFakeNameTableFull(t *testing.T) {
	fakeFirst := net.UDPDestination(net.ParseAddress("198.18.0.5"), 3478)
	host := net.ParseAddress("203.0.113.7")
	literalPeer := net.UDPDestination(host, 3479)

	h := newUdpConnectionHandler(nil, nil)
	h.fake = func(addr net.Address) bool { return addr == fakeFirst.Address }
	c := &udpConn{
		handler: h,
		src:     net.UDPDestination(net.ParseAddress("198.51.100.254"), 40003),
		dst:     fakeFirst,
		route:   routing_session.NewFlowRoute(),
	}
	c.route.Resolve(host)

	names := c.loadNames()
	for i := range fakeNameLimit {
		names.fake[udpPeer{net.ParseAddress("198.51.100.1"), net.Port(10000 + i)}] = net.ParseAddress("198.18.0.99")
	}

	c.noteLiteral(literalPeer)
	if got := c.appPeer(literalPeer); got != literalPeer {
		t.Errorf("appPeer(%v) = %v, want %v", literalPeer, got, literalPeer)
	}
	// First name's own port still maps back to the fake address.
	if got := c.appPeer(net.UDPDestination(host, fakeFirst.Port)); got != fakeFirst {
		t.Errorf("appPeer(first port) = %v, want %v", got, fakeFirst)
	}
}

// PR 21 (F6, Round 1 Finding 6): FakeDNS keeps one shared dual-stack IPv4 (198.18.0.0/15) +
// IPv6 (fc00::/18) mapping pool across real policy group selection switches (G1: member-a ->
// member-b) inside a live Xray core instance and resolves secondary real addresses inside the
// flow's effective F5 ownership context.
func TestFakeDNSV4AndV6SharedPoolAcrossPolicySelections(t *testing.T) {
	const (
		groupTag = "elarni-policy-group-0"
		blockTag = "elarni-policy-block"
		memberA  = "elarni-policy-client-a"
		memberB  = "elarni-policy-client-b"
	)
	inst, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}),
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{
				Pools: []*fakedns.FakeDnsPool{
					{IpPool: "198.18.0.0/15", LruSize: 256},
					{IpPool: "fc00::/18", LruSize: 256},
				},
			}),
			serial.ToTypedMessage(&dnsapp.Config{
				QueryStrategy: dnsapp.QueryStrategy_USE_IP,
				NameServer: []*dnsapp.NameServer{
					{Address: &net.Endpoint{Address: net.NewIPOrDomain(net.DomainAddress("fakedns"))}},
				},
			}),
			serial.ToTypedMessage(&router.Config{
				DomainStrategy: router.Config_AsIs,
				BalancingRule: []*router.BalancingRule{{
					Tag:              groupTag,
					OutboundSelector: []string{"elarni-exact:" + blockTag},
				}},
				Rule: []*router.RoutingRule{{
					Domain:    named(t, "app.policy.test"),
					TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: groupTag},
				}},
			}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: blockTag, ProxySettings: serial.ToTypedMessage(&freedom.Config{Firewall: []*freedom.FirewallConfig{{Action: freedom.RuleAction_Block, Delay: &freedom.Range{}}}})},
			{Tag: memberA, ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
			{Tag: memberB, ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.Start(); err != nil {
		t.Fatal(err)
	}
	defer inst.Close()

	r := inst.GetFeature(routing.RouterType()).(*router.Router)
	if _, err := r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1,
		BlockTag: blockTag,
		Groups: []router.PolicyGroupConfig{{
			Balancer: groupTag,
			Member:   memberA,
			Members:  []string{memberA, memberB},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	dnsClient := inst.GetFeature(featuredns.ClientType()).(featuredns.ContextClient)
	fakeEngine := inst.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)

	pickAndLookup := func(wantMember string) (net.IP, net.IP, routing.PolicyPinned) {
		t.Helper()
		snap := r.Snapshot()
		route, err := r.PickRoute(&routing_session.Context{
			Outbound: &session.Outbound{Target: net.TCPDestination(net.DomainAddress("app.policy.test"), 443)},
			Pinned:   snap,
		})
		if err != nil || route.GetOutboundTag() != wantMember {
			t.Fatalf("PickRoute under %s = (%v, %v), want %s", wantMember, route, err, wantMember)
		}
		gen, ok := snap.GroupGeneration(groupTag)
		if !ok {
			t.Fatalf("missing group generation for %s", groupTag)
		}
		ctx := routing.ContextWithPinned(context.Background(), snap)
		ctx = routing.ContextWithDNSContext(ctx, routing.DNSContextKey{
			Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: groupTag},
			Member:          wantMember,
			OwnerGeneration: gen,
		})
		ips4, _, err := dnsClient.LookupIPContext(ctx, "app.policy.test", featuredns.IPOption{IPv4Enable: true, IPv6Enable: false, FakeEnable: true})
		if err != nil || len(ips4) != 1 || ips4[0].To4() == nil {
			t.Fatalf("v4 FakeDNS lookup under %s = (%v, %v)", wantMember, ips4, err)
		}
		ips6, _, err := dnsClient.LookupIPContext(ctx, "app.policy.test", featuredns.IPOption{IPv4Enable: false, IPv6Enable: true, FakeEnable: true})
		if err != nil || len(ips6) != 1 || ips6[0].To4() != nil {
			t.Fatalf("v6 FakeDNS lookup under %s = (%v, %v)", wantMember, ips6, err)
		}
		return ips4[0], ips6[0], snap
	}

	v4A, v6A, snapA := pickAndLookup(memberA)
	// Switch real policy group selection G1: memberA -> memberB.
	if _, err := r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: groupTag, Member: memberB}}); err != nil {
		t.Fatal(err)
	}
	v4B, v6B, snapB := pickAndLookup(memberB)
	genA, _ := snapA.GroupGeneration(groupTag)
	genB, _ := snapB.GroupGeneration(groupTag)
	if genB <= genA {
		t.Fatalf("group generation did not advance on switch: %d -> %d", genA, genB)
	}
	if !v4A.Equal(v4B) || !v6A.Equal(v6B) {
		t.Fatalf("shared dual-stack FakeDNS pool diverged across G1 switch: v4 %v->%v, v6 %v->%v", v4A, v4B, v6A, v6B)
	}
	if fakeEngine.GetDomainFromFakeDNS(net.IPAddress(v4A)) != "app.policy.test" ||
		fakeEngine.GetDomainFromFakeDNS(net.IPAddress(v6A)) != "app.policy.test" {
		t.Fatalf("reverse FakeDNS lookup failed for v4=%v v6=%v", v4A, v6A)
	}

	// flowLookupContext propagates the flow's settled F5 policy group ownership and selected member
	// so real-address lookups for secondary FakeDNS v4/v6 peers stay in the effective F5 context.
	flow := &udpConn{route: routing_session.NewFlowRoute()}
	flow.route.SettleWithOwnership(memberB, routing.FlowOwnership{
		Role:            routing.FlowOwnerPolicyGroup,
		PolicyGroup:     groupTag,
		SelectedTag:     memberB,
		GroupGeneration: genB,
		HasPolicies:     true,
	})
	enriched := flowLookupContext(context.Background(), flow)
	owner, ok := routing.FlowOwnerFromContext(enriched)
	if !ok || owner.Role != routing.FlowOwnerPolicyGroup || owner.PolicyGroup != groupTag {
		t.Fatalf("enriched FlowOwner = (%+v, %v), want policy_group %s", owner, ok, groupTag)
	}
	outbounds := session.OutboundsFromContext(enriched)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1].Tag != memberB {
		t.Fatalf("enriched outbound tag = %+v, want %s", outbounds, memberB)
	}
}
