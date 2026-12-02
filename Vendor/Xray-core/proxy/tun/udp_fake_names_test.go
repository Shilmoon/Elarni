package tun

import (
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
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/loopback"
	"github.com/xtls/xray-core/transport/internet"
)

// otherLocalAddress returns a second IPv4 address of this host: the outbound restores a flow's first name
// for every datagram from that name's address, so the other servers of the test need another address.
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
	t.Cleanup(func() { conn.Close() })
	got = new(atomic.Int32)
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
	return net.DestinationFromAddr(conn.LocalAddr()), got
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
	engine     featuredns.FakeDNSEngine
	dispatcher *dispatcher.DefaultDispatcher
	replies    chan fakeNameReply
	started    chan net.Destination // the first destination of each flow that started
	instance   *core.Instance
	move       func() // to the server of the second rule set, where the core has one (udp_moves_test.go)
}

// newFakeNameCore starts one; hosts are the names its DNS knows, rules the routing rules.
func newFakeNameCore(t *testing.T, hosts map[string]string, rules ...*router.RoutingRule) *fakeNameCore {
	return newFakeNameCoreWith(t, hosts, &router.Config{Rule: rules})
}

func newFakeNameCoreWith(t *testing.T, hosts map[string]string, rules *router.Config) *fakeNameCore {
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
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}), // no logs, as in the app
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&dnsapp.Config{StaticHosts: records}),
			serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{{IpPool: "198.18.0.0/15", LruSize: 65535}}}),
			serial.ToTypedMessage(rules),
		},
		Outbound: []*core.OutboundHandlerConfig{direct("direct"), direct("other"),
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})},
			{Tag: "again", ProxySettings: serial.ToTypedMessage(&loopback.Config{InboundTag: "again"})}},
	})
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

	f := &fakeNameCore{replies: make(chan fakeNameReply, 8), started: make(chan net.Destination, 8), instance: instance}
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
	f.engine = instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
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
	f.udp.HandlePacket(src, dst, buf.FromBytes([]byte("binding request")))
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
