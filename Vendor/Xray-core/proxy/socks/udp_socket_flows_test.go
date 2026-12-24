package socks_test

import (
	"encoding/binary"
	"io"
	stdnet "net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	applog "github.com/xtls/xray-core/app/log"
	apppolicy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport/internet"
)

// The Apple packet bridge opens one SOCKS5 UDP association per app socket and sends all of that socket's
// destinations through it. With udpSocketFlows the SOCKS inbound serves the association as the TUN serves
// an app socket on the other platforms: one outbound flow, FakeDNS names looked up by the core, a flow of
// its own for a name the rules send another way, and each reply named by the address the app sent to.

// socketFlowsCore is a whole core with the app's settings for the bridge (a SOCKS inbound that sniffs for
// FakeDNS, the FakeDNS pool, static hosts, a direct outbound with the app's strategies, a second direct one
// and a blocking one).
type socketFlowsCore struct {
	server     string // the SOCKS inbound's TCP address
	engine     featuredns.FakeDNSEngine
	dispatcher *dispatcher.DefaultDispatcher
}

// newSocketFlowsCore starts one; socketFlows is the inbound's udpSocketFlows, hosts are the names its DNS
// knows, rules the routing rules. ForceIPv4 resolves names in the outbound handler, AsIs leaves them to
// freedom.
func newSocketFlowsCore(t *testing.T, socketFlows bool, strategy internet.DomainStrategy, hosts map[string]string, rules ...*router.RoutingRule) *socketFlowsCore {
	t.Helper()
	var records []*dnsapp.Config_HostMapping
	for name, address := range hosts {
		records = append(records, &dnsapp.Config_HostMapping{Domain: named(t, name)[0], Ip: [][]byte{stdnet.ParseIP(address).To4()}})
	}
	direct := func(tag string) *core.OutboundHandlerConfig {
		return &core.OutboundHandlerConfig{
			Tag:            tag,
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: strategy}),
			ProxySettings:  serial.ToTypedMessage(&freedom.Config{DomainStrategy: strategy}),
		}
	}
	port := freeTCPPort(t)
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&applog.Config{}), // no logs, as in the app
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&dnsapp.Config{StaticHosts: records}),
			serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{{IpPool: "198.18.0.0/15", LruSize: 65535}}}),
			serial.ToTypedMessage(&router.Config{Rule: rules}),
		},
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "bridge",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(port))}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
				SniffingSettings: &proxyman.SniffingConfig{
					Enabled:             true,
					DestinationOverride: []string{"fakedns", "http", "tls", "quic"},
					RouteOnly:           true,
				},
			}),
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: socketFlows}),
		}},
		Outbound: []*core.OutboundHandlerConfig{direct("direct"), direct("other"),
			{Tag: "block", ProxySettings: serial.ToTypedMessage(&blackhole.Config{})}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return &socketFlowsCore{
		server:     stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		engine:     instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine),
		dispatcher: instance.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher),
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*stdnet.TCPAddr).Port
}

// fake is what the app's lookup of name got from FakeDNS.
func (f *socketFlowsCore) fake(name string, port net.Port) net.Destination {
	return net.UDPDestination(f.engine.GetFakeIPForDomain(name)[0], port)
}

// outboundOf waits until the dispatcher has routed a flow to the name host and returns the outbound that
// took it.
func (f *socketFlowsCore) outboundOf(t *testing.T, host string) string {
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

func named(t *testing.T, name string) []*geodata.DomainRule {
	rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
	if err != nil {
		t.Fatal(err)
	}
	return []*geodata.DomainRule{rule}
}

// otherLocalAddress returns a second IPv4 address of this host, for servers on another address than the
// association's first name.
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
	network := "udp4"
	if ip := stdnet.ParseIP(address); ip != nil && ip.To4() == nil {
		network = "udp6"
	}
	conn, err := stdnet.ListenPacket(network, stdnet.JoinHostPort(address, "0"))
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

// appSocket is an app's UDP socket behind the bridge: a SOCKS5 UDP association of its own, written by hand
// from RFC 1928 rather than with this package's codec.
type appSocket struct {
	udp      stdnet.PacketConn
	relay    stdnet.Addr // where the inbound takes the association's datagrams
	answered int64       // bytes of the datagrams that came to an exchange
}

// associate opens an association with the inbound at server; it ends when the test does.
func associate(t *testing.T, server string) *appSocket {
	t.Helper()
	control, err := stdnet.DialTimeout("tcp", server, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { control.Close() })
	udp, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	control.SetDeadline(time.Now().Add(5 * time.Second))
	// version 5, one method: no authentication
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(control, method); err != nil || method[0] != 5 || method[1] != 0 {
		t.Fatalf("method selection %v: %v", method, err)
	}
	// UDP ASSOCIATE from the socket's own address
	local := udp.LocalAddr().(*stdnet.UDPAddr)
	request := append([]byte{5, 3, 0, 1}, local.IP.To4()...)
	request = binary.BigEndian.AppendUint16(request, uint16(local.Port))
	if _, err := control.Write(request); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil || reply[0] != 5 || reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("UDP ASSOCIATE reply %v: %v", reply, err)
	}
	control.SetDeadline(time.Time{})
	return &appSocket{udp: udp, relay: &stdnet.UDPAddr{IP: stdnet.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:]))}}
}

// send sends payload to dst through the association: by address, or by name when dst is a domain.
func (s *appSocket) send(t *testing.T, dst net.Destination, payload string) {
	t.Helper()
	datagram := []byte{0, 0, 0}
	switch {
	case dst.Address.Family().IsIPv4():
		datagram = append(append(datagram, 1), dst.Address.IP().To4()...)
	case dst.Address.Family().IsIPv6():
		datagram = append(append(datagram, 4), dst.Address.IP().To16()...)
	default:
		datagram = append(append(datagram, 3, byte(len(dst.Address.Domain()))), dst.Address.Domain()...)
	}
	datagram = binary.BigEndian.AppendUint16(datagram, uint16(dst.Port))
	if _, err := s.udp.WriteTo(append(datagram, payload...), s.relay); err != nil {
		t.Fatal(err)
	}
}

// receive returns the next datagram the association hands the socket and the sender its header names.
func (s *appSocket) receive(t *testing.T) (from net.Destination, payload string) {
	t.Helper()
	from, payload, err := s.receiveWithin(t, 5*time.Second)
	if err != nil {
		t.Fatalf("no answer: %v", err)
	}
	return from, payload
}

// receiveWithin is receive for a datagram that may not come.
func (s *appSocket) receiveWithin(t *testing.T, wait time.Duration) (from net.Destination, payload string, err error) {
	t.Helper()
	data := make([]byte, 2048)
	s.udp.SetReadDeadline(time.Now().Add(wait))
	n, _, err := s.udp.ReadFrom(data)
	if err != nil {
		return from, "", err
	}
	data = data[:n]
	if len(data) < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
		t.Fatalf("bad SOCKS UDP header in %v", data)
	}
	var address net.Address
	rest := data[4:]
	switch data[3] {
	case 1:
		address, rest = net.IPAddress(rest[:4]), rest[4:]
	case 4:
		address, rest = net.IPAddress(rest[:16]), rest[16:]
	case 3:
		address, rest = net.DomainAddress(string(rest[1:1+rest[0]])), rest[1+rest[0]:]
	default:
		t.Fatalf("bad SOCKS address type in %v", data)
	}
	return net.UDPDestination(address, net.Port(binary.BigEndian.Uint16(rest))), string(rest[2:]), nil
}

// exchange sends a datagram to dst and returns the sender its answer names and the port the server
// reported: the one it saw the socket at.
func (s *appSocket) exchange(t *testing.T, dst net.Destination) (from net.Destination, port string) {
	t.Helper()
	s.send(t, dst, "binding request")
	from, reported := s.receive(t)
	s.answered += int64(len("binding request"))
	_, port, err := stdnet.SplitHostPort(reported)
	if err != nil {
		t.Fatalf("the server at %v reported %q", dst, reported)
	}
	return from, port
}

// ask is exchange for an answer that must name the address and port the app sent to.
func (s *appSocket) ask(t *testing.T, dst net.Destination) string {
	t.Helper()
	from, port := s.exchange(t, dst)
	if from != dst {
		t.Errorf("the answer to a datagram for %v reached the app from %v", dst, from)
	}
	return port
}

var strategies = []struct {
	name     string
	strategy internet.DomainStrategy
}{
	{"ForceIPv4", internet.DomainStrategy_FORCE_IP4},
	{"AsIs", internet.DomainStrategy_AS_IS},
}

// An app socket talks to two names, which FakeDNS gave fake addresses, and to a peer by its address, all on
// one host (a STUN server, a relay and a peer of a call). The association must leave from one port, and
// each answer must name the address and port the app sent to: the fake address for a name.
func TestSocksUDPAssociationKeepsOnePortAndTheAddressesTheAppSentTo(t *testing.T) {
	for _, strategy := range strategies {
		t.Run(strategy.name, func(t *testing.T) {
			a, _ := reflector(t, "127.0.0.1")
			b, _ := reflector(t, "127.0.0.1")
			peer, _ := reflector(t, "127.0.0.1")
			f := newSocketFlowsCore(t, true, strategy.strategy, map[string]string{"first.test": "127.0.0.1", "second.test": "127.0.0.1"})
			app := associate(t, f.server)
			first, second := f.fake("first.test", a.Port), f.fake("second.test", b.Port)
			ports := map[string]bool{}
			for _, dst := range []net.Destination{first, second, peer, first, second, peer} {
				ports[app.ask(t, dst)] = true
			}
			if len(ports) != 1 {
				t.Errorf("the servers and the peer saw the socket at ports %v, want one port", ports)
			}
		})
	}
}

// The association's flow is routed once, by its first datagram. A name it also sends to, which the rules
// block or send to another outbound, must not ride that flow past its rule, while the names the rules send
// the socket's way still share the socket's port.
func TestSocksUDPToANameWithAnotherRouteDoesNotFollowTheAssociation(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, other)
	blocked, gotBlocked := reflector(t, other)
	elsewhere, _ := reflector(t, other)
	f := newSocketFlowsCore(t, true, internet.DomainStrategy_FORCE_IP4,
		map[string]string{"first.test": "127.0.0.1", "second.test": other, "blocked.test": other, "elsewhere.test": other},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Domain: named(t, "blocked.test")},
		&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "other"}, Domain: named(t, "elsewhere.test")},
	)
	app := associate(t, f.server)
	socket := app.ask(t, f.fake("first.test", first.Port))
	// The blocking outbound holds its flow and takes what the app sends on.
	for range 2 {
		app.send(t, f.fake("blocked.test", blocked.Port), "binding request")
		if tag := f.outboundOf(t, "blocked.test"); tag != "block" {
			t.Fatalf("a name the rules block went to the outbound %q", tag)
		}
	}
	for range 2 {
		if port := app.ask(t, f.fake("elsewhere.test", elsewhere.Port)); port == socket {
			t.Errorf("a name for another outbound left from the socket's port %s", port)
		}
	}
	if tag := f.outboundOf(t, "elsewhere.test"); tag != "other" {
		t.Errorf("a name for another outbound went to the outbound %q", tag)
	}
	for _, dst := range []net.Destination{f.fake("second.test", second.Port), f.fake("first.test", first.Port)} {
		if port := app.ask(t, dst); port != socket {
			t.Errorf("%v, which the rules send the socket's way, left from port %s, the socket from %s", dst, port, socket)
		}
	}
	if n := gotBlocked.Load(); n != 0 {
		t.Errorf("%d datagrams reached a name the rules block", n)
	}
}

// A SOCKS client may name a destination instead of giving its address (ATYP domain), first or after other
// destinations. It is answered, from the association's one port. An answer to the name the flow started
// with names that name.
func TestSocksUDPToADomainNameIsAnswered(t *testing.T) {
	for _, strategy := range strategies {
		t.Run(strategy.name, func(t *testing.T) {
			t.Run("first", func(t *testing.T) {
				a, _ := reflector(t, "127.0.0.1")
				peer, _ := reflector(t, "127.0.0.1")
				f := newSocketFlowsCore(t, true, strategy.strategy, map[string]string{"first.test": "127.0.0.1"})
				app := associate(t, f.server)
				name := net.UDPDestination(net.DomainAddress("first.test"), a.Port)
				ports := map[string]bool{}
				for _, dst := range []net.Destination{name, peer, name} {
					ports[app.ask(t, dst)] = true
				}
				if len(ports) != 1 {
					t.Errorf("the server and the peer saw the socket at ports %v, want one port", ports)
				}
			})
			t.Run("later", func(t *testing.T) {
				a, _ := reflector(t, "127.0.0.1")
				b, _ := reflector(t, "127.0.0.1")
				f := newSocketFlowsCore(t, true, strategy.strategy, map[string]string{"first.test": "127.0.0.1", "second.test": "127.0.0.1"})
				app := associate(t, f.server)
				first, name := f.fake("first.test", a.Port), net.UDPDestination(net.DomainAddress("second.test"), b.Port)
				socket := app.ask(t, first)
				for range 2 {
					from, port := app.exchange(t, name)
					if port != socket {
						t.Errorf("a datagram for %v left from port %s, the socket from %s", name, port, socket)
					}
					if from != name {
						t.Errorf("the answer to a datagram for %v reached the app from %v, want %v", name, from, name)
					}
				}
				if port := app.ask(t, first); port != socket {
					t.Errorf("the socket left from port %s after a name, from %s before", port, socket)
				}
			})
		})
	}
}

// Each association is an app socket of its own: two of them leave from two ports.
func TestSocksUDPAssociationsLeaveFromTheirOwnPorts(t *testing.T) {
	a, _ := reflector(t, "127.0.0.1")
	f := newSocketFlowsCore(t, true, internet.DomainStrategy_FORCE_IP4, map[string]string{"first.test": "127.0.0.1"})
	one, two := associate(t, f.server), associate(t, f.server)
	first := f.fake("first.test", a.Port)
	if p1, p2 := one.ask(t, first), two.ask(t, first); p1 == p2 {
		t.Errorf("two app sockets left from one port %s", p1)
	}
}

// Without udpSocketFlows an association is served as before.
func TestSocksUDPWithoutSocketFlowsStillEchoes(t *testing.T) {
	peer, got := reflector(t, "127.0.0.1")
	f := newSocketFlowsCore(t, false, internet.DomainStrategy_FORCE_IP4, nil)
	app := associate(t, f.server)
	for range 2 {
		app.ask(t, peer)
	}
	if n := got.Load(); n != 2 {
		t.Errorf("the peer got %d datagrams, want 2", n)
	}
}

// startRealIPReportingProxy starts a minimal SOCKS5 UDP relay that acts like a remote proxy
// outbound (Shadowsocks, Trojan, XUDP): when it receives a datagram addressed to a domain name,
// it resolves it remotely and replies with a real server IP (realServerIP) in the SOCKS5 header,
// rather than echoing the domain name. For literal IP destinations it echoes the literal IP. ended
// tells each time the core has closed a flow.
func startRealIPReportingProxy(t *testing.T, realServerIP stdnet.IP, unsolicited *net.Destination) (port int, ended <-chan struct{}) {
	t.Helper()
	tcpLn, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcpLn.Close() })
	udpRelay, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udpRelay.Close() })
	relayAddr := udpRelay.LocalAddr().(*stdnet.UDPAddr)
	closed := make(chan struct{}, 64)

	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c stdnet.Conn) {
				defer c.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 1:
					_, _ = io.ReadFull(c, make([]byte, 4+2))
				case 4:
					_, _ = io.ReadFull(c, make([]byte, 16+2))
				case 3:
					var l [1]byte
					_, _ = io.ReadFull(c, l[:])
					_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
				}
				rep := append([]byte{5, 0, 0, 1}, relayAddr.IP.To4()...)
				rep = binary.BigEndian.AppendUint16(rep, uint16(relayAddr.Port))
				_, _ = c.Write(rep)
				_, _ = io.Copy(io.Discard, c)
				closed <- struct{}{}
			}(conn)
		}
	}()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, client, err := udpRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 4 {
				continue
			}
			var replyIP stdnet.IP
			var dstPort uint16
			var payload []byte
			rest := buf[4:n]
			switch buf[3] {
			case 1:
				replyIP = stdnet.IP(append([]byte(nil), rest[:4]...))
				dstPort = binary.BigEndian.Uint16(rest[4:6])
				payload = rest[6:]
			case 3:
				dlen := int(rest[0])
				// Remote resolution: reply carries the real server IP, not the domain.
				replyIP = realServerIP.To4()
				dstPort = binary.BigEndian.Uint16(rest[1+dlen : 3+dlen])
				payload = rest[3+dlen:]
			default:
				continue
			}
			pkt := append([]byte{0, 0, 0, 1}, replyIP.To4()...)
			pkt = binary.BigEndian.AppendUint16(pkt, dstPort)
			pkt = append(pkt, payload...)
			_, _ = udpRelay.WriteTo(pkt, client)

			if unsolicited != nil && string(payload) == "trigger-unsolicited" {
				upkt := append([]byte{0, 0, 0, 1}, unsolicited.Address.IP().To4()...)
				upkt = binary.BigEndian.AppendUint16(upkt, uint16(unsolicited.Port))
				upkt = append(upkt, "from-peer"...)
				_, _ = udpRelay.WriteTo(upkt, client)
			}
			if unsolicited != nil && string(payload) == "trigger-same-port-unsolicited" {
				upkt := append([]byte{0, 0, 0, 1}, unsolicited.Address.IP().To4()...)
				upkt = binary.BigEndian.AppendUint16(upkt, dstPort)
				upkt = append(upkt, "same-port-unsolicited"...)
				_, _ = udpRelay.WriteTo(upkt, client)
			}
		}
	}()

	return tcpLn.Addr().(*stdnet.TCPAddr).Port, closed
}

// A proxy outbound (Shadowsocks, Trojan, XUDP, SOCKS) resolves the socket's first FakeDNS
// destination remotely without setting FlowRoute.Resolved, and reports the server's real IP on
// replies. The core must map replies for the first FakeDNS destination back to the fake address
// (including IPv4 real IP -> IPv6 FakeDNS) while keeping literal peers and unsolicited full-cone
// peers at their real addresses.
func TestSocksUDPRemoteProxyRealIPReplyMapsBackToFirstFakeDNS(t *testing.T) {
	realServerIP := stdnet.ParseIP("142.250.1.1")
	unsolicited := net.UDPDestination(net.ParseAddress("198.51.100.9"), 51234)
	remotePort, _ := startRealIPReportingProxy(t, realServerIP, &unsolicited)

	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			inboundPort := freeTCPPort(t)
			instance, err := core.New(&core.Config{
				App: []*serial.TypedMessage{
					serial.ToTypedMessage(&applog.Config{}),
					serial.ToTypedMessage(&dispatcher.Config{}),
					serial.ToTypedMessage(&proxyman.InboundConfig{}),
					serial.ToTypedMessage(&proxyman.OutboundConfig{}),
					serial.ToTypedMessage(&dnsapp.Config{}),
					serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{
						{IpPool: "198.18.0.0/15", LruSize: 65535},
						{IpPool: "fc00::/18", LruSize: 65535},
					}}),
					serial.ToTypedMessage(&router.Config{}),
				},
				Inbound: []*core.InboundHandlerConfig{{
					Tag: "bridge",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(inboundPort))}},
						Listen:   net.NewIPOrDomain(net.LocalHostIP),
						SniffingSettings: &proxyman.SniffingConfig{
							Enabled:             true,
							DestinationOverride: []string{"fakedns", "http", "tls", "quic"},
							RouteOnly:           true,
						},
					}),
					ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: mode.socketFlows}),
				}},
				Outbound: []*core.OutboundHandlerConfig{{
					Tag: "proxy",
					SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
						TargetStrategy: internet.DomainStrategy_AS_IS,
					}),
					ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
						Server: &protocol.ServerEndpoint{
							Address: net.NewIPOrDomain(net.LocalHostIP),
							Port:    uint32(remotePort),
						},
					}),
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { instance.Close() })

			server := stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(inboundPort))
			engine := instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
			fakeIPs := engine.GetFakeIPForDomain("quic.example.test")
			var fakeV4, fakeV6 net.Address
			for _, ip := range fakeIPs {
				if ip.Family().IsIPv4() {
					fakeV4 = ip
				} else if ip.Family().IsIPv6() {
					fakeV6 = ip
				}
			}
			if fakeV4 == nil || fakeV6 == nil {
				t.Fatalf("expected both IPv4 and IPv6 FakeDNS addresses, got %v", fakeIPs)
			}
			aliasIPs := engine.GetFakeIPForDomain("alias.example.test")
			var aliasV4 net.Address
			for _, ip := range aliasIPs {
				if ip.Family().IsIPv4() {
					aliasV4 = ip
				}
			}
			if aliasV4 == nil {
				t.Fatalf("expected IPv4 FakeDNS alias, got %v", aliasIPs)
			}

			t.Run("IPv4 FakeDNS plus literal same port and unsolicited peer", func(t *testing.T) {
				app := associate(t, server)
				fakeDst := net.UDPDestination(fakeV4, 443)
				app.send(t, fakeDst, "quic-v4")
				from, payload := app.receive(t)
				if from != fakeDst || payload != "quic-v4" {
					t.Fatalf("reply = (%v, %q), want (%v, %q)", from, payload, fakeDst, "quic-v4")
				}

				// A literal peer on the same port 443 must keep its literal address.
				literalDst := net.UDPDestination(net.ParseAddress("203.0.113.7"), 443)
				app.send(t, literalDst, "literal-443")
				from, payload = app.receive(t)
				if from != literalDst || payload != "literal-443" {
					t.Fatalf("literal reply = (%v, %q), want (%v, %q)", from, payload, literalDst, "literal-443")
				}

				// An unsolicited reply from another port must keep its real peer address (full cone).
				app.send(t, fakeDst, "trigger-unsolicited")
				gotFake, gotUnsolicited := false, false
				for range 2 {
					from, payload = app.receive(t)
					switch {
					case from == fakeDst && payload == "trigger-unsolicited":
						gotFake = true
					case from == unsolicited && payload == "from-peer":
						gotUnsolicited = true
					default:
						t.Fatalf("unexpected reply (%v, %q)", from, payload)
					}
				}
				if !gotFake || !gotUnsolicited {
					t.Fatalf("gotFake=%v gotUnsolicited=%v, want both", gotFake, gotUnsolicited)
				}

				// An unsolicited reply from a DIFFERENT IP on the SAME port 443 must NOT be
				// rewritten to fakeDst once remoteFirst (142.250.1.1) is latched.
				samePortUnsolicited := net.UDPDestination(unsolicited.Address, 443)
				app.send(t, fakeDst, "trigger-same-port-unsolicited")
				gotFake, gotSamePortUnsolicited := false, false
				for range 2 {
					from, payload = app.receive(t)
					switch {
					case from == fakeDst && payload == "trigger-same-port-unsolicited":
						gotFake = true
					case from == samePortUnsolicited && payload == "same-port-unsolicited":
						gotSamePortUnsolicited = true
					default:
						t.Fatalf("unexpected same-port unsolicited reply (%v, %q)", from, payload)
					}
				}
				if !gotFake || !gotSamePortUnsolicited {
					t.Fatalf("gotFake=%v gotSamePortUnsolicited=%v, want both", gotFake, gotSamePortUnsolicited)
				}

				// Sending to the remote server's colliding literal IP:port (142.250.1.1:443) must
				// split onto its own flow so literal replies keep 142.250.1.1:443 AND subsequent
				// fakeDst replies still restore fakeDst.
				collidingLiteral := net.UDPDestination(net.IPAddress(realServerIP), 443)
				app.send(t, collidingLiteral, "colliding-literal")
				from, payload = app.receive(t)
				if from != collidingLiteral || payload != "colliding-literal" {
					t.Fatalf("colliding literal reply = (%v, %q), want (%v, %q)", from, payload, collidingLiteral, "colliding-literal")
				}
				app.send(t, fakeDst, "quic-v4-after-colliding-literal")
				from, payload = app.receive(t)
				if from != fakeDst || payload != "quic-v4-after-colliding-literal" {
					t.Fatalf("fakeDst after colliding literal = (%v, %q), want (%v, %q)", from, payload, fakeDst, "quic-v4-after-colliding-literal")
				}

				// A second remotely resolved FakeDNS alias on the same port must split and keep
				// its exact FakeDNS address without stealing replies from fakeDst.
				aliasDst := net.UDPDestination(aliasV4, 443)
				app.send(t, aliasDst, "alias-v4")
				from, payload = app.receive(t)
				if from != aliasDst || payload != "alias-v4" {
					t.Fatalf("alias reply = (%v, %q), want (%v, %q)", from, payload, aliasDst, "alias-v4")
				}
				app.send(t, fakeDst, "quic-v4-again")
				from, payload = app.receive(t)
				if from != fakeDst || payload != "quic-v4-again" {
					t.Fatalf("first fake reply after alias = (%v, %q), want (%v, %q)", from, payload, fakeDst, "quic-v4-again")
				}
			})

			t.Run("IPv6 FakeDNS with IPv4 real server reply", func(t *testing.T) {
				app := associate(t, server)
				fakeDst := net.UDPDestination(fakeV6, 443)
				app.send(t, fakeDst, "quic-v6")
				from, payload := app.receive(t)
				if from != fakeDst || payload != "quic-v6" {
					t.Fatalf("reply = (%v, %q), want (%v, %q)", from, payload, fakeDst, "quic-v6")
				}

				// Same-port unsolicited packet from another IP must keep its real IPv4 source.
				samePortUnsolicited := net.UDPDestination(unsolicited.Address, 443)
				app.send(t, fakeDst, "trigger-same-port-unsolicited")
				gotFake, gotUnsolicited := false, false
				for range 2 {
					from, payload = app.receive(t)
					switch {
					case from == fakeDst && payload == "trigger-same-port-unsolicited":
						gotFake = true
					case from == samePortUnsolicited && payload == "same-port-unsolicited":
						gotUnsolicited = true
					default:
						t.Fatalf("IPv6 FakeDNS unexpected reply (%v, %q)", from, payload)
					}
				}
				if !gotFake || !gotUnsolicited {
					t.Fatalf("IPv6 FakeDNS gotFake=%v gotUnsolicited=%v, want both", gotFake, gotUnsolicited)
				}
			})
		})
	}
}

// A secondary port (8443) for the first FakeDNS destination replying from a different remote IP
// (192.0.2.2) BEFORE the original port (443) receives its genuine reply (142.250.1.1) must NOT
// capture remoteFirst for port 443: both ports must restore the FakeDNS address independently,
// while same-port unsolicited packets from other IPs still retain their real source addresses.
func TestSocksUDPRemoteProxySecondaryPortBeforeFirstReplyDoesNotCaptureFirstIdentity(t *testing.T) {
	ip443 := stdnet.ParseIP("142.250.1.1").To4()
	ip8443 := stdnet.ParseIP("192.0.2.2").To4()
	unsolicitedIP := stdnet.ParseIP("198.51.100.9").To4()

	startHeldPort443Proxy := func(t *testing.T) (port int, release443 func()) {
		t.Helper()
		tcpLn, err := stdnet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		udpRelay, err := stdnet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			tcpLn.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() {
			tcpLn.Close()
			udpRelay.Close()
		})
		relayAddr := udpRelay.LocalAddr().(*stdnet.UDPAddr)

		go func() {
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func(c stdnet.Conn) {
					defer c.Close()
					hdr := make([]byte, 2)
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					if _, err := io.ReadFull(c, make([]byte, hdr[1])); err != nil {
						return
					}
					_, _ = c.Write([]byte{5, 0})
					req := make([]byte, 4)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					switch req[3] {
					case 1:
						_, _ = io.ReadFull(c, make([]byte, 6))
					case 4:
						_, _ = io.ReadFull(c, make([]byte, 18))
					case 3:
						var l [1]byte
						_, _ = io.ReadFull(c, l[:])
						_, _ = io.ReadFull(c, make([]byte, int(l[0])+2))
					}
					rep := append([]byte{5, 0, 0, 1}, relayAddr.IP.To4()...)
					rep = binary.BigEndian.AppendUint16(rep, uint16(relayAddr.Port))
					_, _ = c.Write(rep)
					_, _ = io.Copy(io.Discard, c)
				}(conn)
			}
		}()

		releaseCh := make(chan struct{})
		var releaseOnce sync.Once
		gotFirst443 := make(chan struct{})
		var gotFirstOnce sync.Once

		go func() {
			buf := make([]byte, 2048)
			for {
				n, client, err := udpRelay.ReadFrom(buf)
				if err != nil {
					return
				}
				if n < 4 || buf[3] != 3 {
					continue
				}
				rest := buf[4:n]
				dlen := int(rest[0])
				dstPort := binary.BigEndian.Uint16(rest[1+dlen : 3+dlen])
				payload := append([]byte(nil), rest[3+dlen:]...)

				replyIP := ip443
				if dstPort == 8443 {
					replyIP = ip8443
				}
				pkt := append([]byte{0, 0, 0, 1}, replyIP...)
				pkt = binary.BigEndian.AppendUint16(pkt, dstPort)
				pkt = append(pkt, payload...)

				if dstPort == 443 && string(payload) == "hold-443" {
					gotFirstOnce.Do(func() { close(gotFirst443) })
					go func(dst stdnet.Addr, p []byte) {
						<-releaseCh
						_, _ = udpRelay.WriteTo(p, dst)
					}(client, pkt)
					continue
				}
				_, _ = udpRelay.WriteTo(pkt, client)
				if string(payload) == "probe-unsolicited" {
					upkt := append([]byte{0, 0, 0, 1}, unsolicitedIP...)
					upkt = binary.BigEndian.AppendUint16(upkt, dstPort)
					upkt = append(upkt, "unsolicited-other"...)
					_, _ = udpRelay.WriteTo(upkt, client)
				}
			}
		}()

		return tcpLn.Addr().(*stdnet.TCPAddr).Port, func() {
			<-gotFirst443
			releaseOnce.Do(func() { close(releaseCh) })
		}
	}

	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			for _, family := range []string{"IPv4FakeDNS", "IPv6FakeDNS"} {
				t.Run(family, func(t *testing.T) {
					remotePort, release443 := startHeldPort443Proxy(t)
					inboundPort := freeTCPPort(t)
					instance, err := core.New(&core.Config{
						App: []*serial.TypedMessage{
							serial.ToTypedMessage(&applog.Config{}),
							serial.ToTypedMessage(&dispatcher.Config{}),
							serial.ToTypedMessage(&proxyman.InboundConfig{}),
							serial.ToTypedMessage(&proxyman.OutboundConfig{}),
							serial.ToTypedMessage(&dnsapp.Config{}),
							serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{
								{IpPool: "198.18.0.0/15", LruSize: 65535},
								{IpPool: "fc00::/18", LruSize: 65535},
							}}),
							serial.ToTypedMessage(&router.Config{}),
						},
						Inbound: []*core.InboundHandlerConfig{{
							Tag: "bridge",
							ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
								PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(inboundPort))}},
								Listen:   net.NewIPOrDomain(net.LocalHostIP),
								SniffingSettings: &proxyman.SniffingConfig{
									Enabled:             true,
									DestinationOverride: []string{"fakedns", "http", "tls", "quic"},
									RouteOnly:           true,
								},
							}),
							ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: mode.socketFlows}),
						}},
						Outbound: []*core.OutboundHandlerConfig{{
							Tag: "proxy",
							SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
								TargetStrategy: internet.DomainStrategy_AS_IS,
							}),
							ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
								Server: &protocol.ServerEndpoint{
									Address: net.NewIPOrDomain(net.LocalHostIP),
									Port:    uint32(remotePort),
								},
							}),
						}},
					})
					if err != nil {
						t.Fatal(err)
					}
					if err := instance.Start(); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { instance.Close() })

					engine := instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
					fakeIPs := engine.GetFakeIPForDomain("secondary-port.example.test")
					var fakeAddr net.Address
					for _, ip := range fakeIPs {
						if (family == "IPv4FakeDNS" && ip.Family().IsIPv4()) ||
							(family == "IPv6FakeDNS" && ip.Family().IsIPv6()) {
							fakeAddr = ip
						}
					}
					if fakeAddr == nil {
						t.Fatalf("missing fake IP for %s in %v", family, fakeIPs)
					}
					dst443 := net.UDPDestination(fakeAddr, 443)
					dst8443 := net.UDPDestination(fakeAddr, 8443)
					unsolicited443 := net.UDPDestination(net.IPAddress(unsolicitedIP), 443)
					unsolicited8443 := net.UDPDestination(net.IPAddress(unsolicitedIP), 8443)

					app := associate(t, stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(inboundPort)))

					// 1. Send on original port 443 (held at remote proxy).
					app.send(t, dst443, "hold-443")

					// 2. Send on secondary port 8443; remote replies from 192.0.2.2:8443 FIRST.
					app.send(t, dst8443, "probe-unsolicited")
					got8443, gotUnsol8443 := false, false
					for range 2 {
						from, payload := app.receive(t)
						switch {
						case from == dst8443 && payload == "probe-unsolicited":
							got8443 = true
						case from == unsolicited8443 && payload == "unsolicited-other":
							gotUnsol8443 = true
						default:
							t.Fatalf("port 8443 unexpected reply (%v, %q)", from, payload)
						}
					}
					if !got8443 || !gotUnsol8443 {
						t.Fatalf("port 8443 got8443=%v gotUnsol8443=%v, want both", got8443, gotUnsol8443)
					}

					// 3. Release genuine port-443 reply from 142.250.1.1:443 -> MUST still restore dst443.
					release443()
					from, payload := app.receive(t)
					if from != dst443 || payload != "hold-443" {
						t.Fatalf("port 443 first reply = (%v, %q), want (%v, %q)", from, payload, dst443, "hold-443")
					}

					// 4. Follow-up on port 443 must restore dst443 while unsolicited 443 keeps its real IP.
					app.send(t, dst443, "probe-unsolicited")
					got443, gotUnsol443 := false, false
					for range 2 {
						from, payload := app.receive(t)
						switch {
						case from == dst443 && payload == "probe-unsolicited":
							got443 = true
						case from == unsolicited443 && payload == "unsolicited-other":
							gotUnsol443 = true
						default:
							t.Fatalf("port 443 follow-up unexpected reply (%v, %q)", from, payload)
						}
					}
					if !got443 || !gotUnsol443 {
						t.Fatalf("port 443 follow-up got443=%v gotUnsol443=%v, want both", got443, gotUnsol443)
					}

					// 5. Follow-up on port 8443 still restores dst8443 from 192.0.2.2.
					app.send(t, dst8443, "after-443")
					from, payload = app.receive(t)
					if from != dst8443 || payload != "after-443" {
						t.Fatalf("port 8443 follow-up = (%v, %q), want (%v, %q)", from, payload, dst8443, "after-443")
					}
				})
			}
		})
	}
}

// On a remote proxy where local DNS disagrees with remote resolution for the first FakeDNS/domain
// name (local DNS returns 127.0.0.1 while the remote proxy resolves it to 142.250.1.1), a second
// alias whose local DNS resolves to 142.250.1.1 must NOT trust the speculative local firstReal
// and share the flow: it must split so follow-up replies for the first name are never stolen.
func TestSocksUDPRemoteProxyLocalDNSDisagreementAliasSplits(t *testing.T) {
	realServerIP := stdnet.ParseIP("142.250.1.1")
	remotePort, _ := startRealIPReportingProxy(t, realServerIP, nil)

	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			inboundPort := freeTCPPort(t)
			instance, err := core.New(&core.Config{
				App: []*serial.TypedMessage{
					serial.ToTypedMessage(&applog.Config{}),
					serial.ToTypedMessage(&dispatcher.Config{}),
					serial.ToTypedMessage(&proxyman.InboundConfig{}),
					serial.ToTypedMessage(&proxyman.OutboundConfig{}),
					serial.ToTypedMessage(&dnsapp.Config{
						StaticHosts: []*dnsapp.Config_HostMapping{
							// Local DNS disagrees with remote proxy (127.0.0.1 vs remote 142.250.1.1).
							{Domain: named(t, "first.remote.test")[0], Ip: [][]byte{stdnet.ParseIP("127.0.0.1").To4()}},
							// Second alias resolves locally to first's actual remote endpoint!
							{Domain: named(t, "alias.remote.test")[0], Ip: [][]byte{realServerIP.To4()}},
						},
					}),
					serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{
						{IpPool: "198.18.0.0/15", LruSize: 65535},
					}}),
					serial.ToTypedMessage(&router.Config{}),
				},
				Inbound: []*core.InboundHandlerConfig{{
					Tag: "bridge",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(inboundPort))}},
						Listen:   net.NewIPOrDomain(net.LocalHostIP),
						SniffingSettings: &proxyman.SniffingConfig{
							Enabled:             true,
							DestinationOverride: []string{"fakedns", "http", "tls", "quic"},
							RouteOnly:           true,
						},
					}),
					ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: mode.socketFlows}),
				}},
				Outbound: []*core.OutboundHandlerConfig{{
					Tag: "proxy",
					SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
						TargetStrategy: internet.DomainStrategy_AS_IS,
					}),
					ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
						Server: &protocol.ServerEndpoint{
							Address: net.NewIPOrDomain(net.LocalHostIP),
							Port:    uint32(remotePort),
						},
					}),
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { instance.Close() })

			server := stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(inboundPort))
			engine := instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
			firstFake := net.UDPDestination(engine.GetFakeIPForDomain("first.remote.test")[0], 443)
			aliasFake := net.UDPDestination(engine.GetFakeIPForDomain("alias.remote.test")[0], 443)

			t.Run("FakeDNSAliases", func(t *testing.T) {
				app := associate(t, server)
				app.send(t, firstFake, "first-1")
				if from, body := app.receive(t); from != firstFake || body != "first-1" {
					t.Fatalf("first-1 = (%v, %q), want (%v, %q)", from, body, firstFake, "first-1")
				}
				app.send(t, aliasFake, "alias-1")
				if from, body := app.receive(t); from != aliasFake || body != "alias-1" {
					t.Fatalf("alias-1 = (%v, %q), want (%v, %q)", from, body, aliasFake, "alias-1")
				}
				// Follow-up to firstFake must NOT be stolen by aliasFake!
				app.send(t, firstFake, "first-2")
				if from, body := app.receive(t); from != firstFake || body != "first-2" {
					t.Fatalf("first-2 stolen: got (%v, %q), want (%v, %q)", from, body, firstFake, "first-2")
				}
				app.send(t, aliasFake, "alias-2")
				if from, body := app.receive(t); from != aliasFake || body != "alias-2" {
					t.Fatalf("alias-2 = (%v, %q), want (%v, %q)", from, body, aliasFake, "alias-2")
				}
			})

			t.Run("DomainDestinations", func(t *testing.T) {
				app := associate(t, server)
				firstDom := net.UDPDestination(net.DomainAddress("first.remote.test"), 443)
				aliasDom := net.UDPDestination(net.DomainAddress("alias.remote.test"), 443)
				app.send(t, firstDom, "dom-first-1")
				if from, body := app.receive(t); from != firstDom || body != "dom-first-1" {
					t.Fatalf("dom-first-1 = (%v, %q), want (%v, %q)", from, body, firstDom, "dom-first-1")
				}
				app.send(t, aliasDom, "dom-alias-1")
				if from, body := app.receive(t); from != aliasDom || body != "dom-alias-1" {
					t.Fatalf("dom-alias-1 = (%v, %q), want (%v, %q)", from, body, aliasDom, "dom-alias-1")
				}
				app.send(t, firstDom, "dom-first-2")
				if from, body := app.receive(t); from != firstDom || body != "dom-first-2" {
					t.Fatalf("dom-first-2 stolen: got (%v, %q), want (%v, %q)", from, body, firstDom, "dom-first-2")
				}
			})
		})
	}
}

// Literal IP and ATYP-domain destinations sent on a socket's UDP association must still obey
// routing rules: blocked destinations are blocked, destinations routed to another outbound get
// their own flow and port, and destinations on the same outbound keep sharing the socket's port.
func TestSocksUDPLiteralIPAndDomainRespectRoutingRules(t *testing.T) {
	other := otherLocalAddress(t)
	first, _ := reflector(t, "127.0.0.1")
	allowedPeer, _ := reflector(t, "127.0.0.1")
	blockedPeer, gotBlockedPeer := reflector(t, other)
	otherIPRule, err := geodata.ParseIPRules([]string{other + "/32"})
	if err != nil {
		t.Fatal(err)
	}
	blockedDomainServer, gotBlockedDomain := reflector(t, "127.0.0.1")
	elsewhereDomainServer, _ := reflector(t, "127.0.0.1")

	f := newSocketFlowsCore(t, true, internet.DomainStrategy_FORCE_IP4,
		map[string]string{
			"first.test":     "127.0.0.1",
			"blocked.test":   "127.0.0.1",
			"elsewhere.test": "127.0.0.1",
		},
		&router.RoutingRule{
			TargetTag: &router.RoutingRule_Tag{Tag: "block"},
			Ip:        otherIPRule,
			PortList:  &net.PortList{Range: []*net.PortRange{net.SinglePortRange(blockedPeer.Port)}},
		},
		&router.RoutingRule{
			TargetTag: &router.RoutingRule_Tag{Tag: "other"},
			Ip:        otherIPRule,
		},
		&router.RoutingRule{
			TargetTag: &router.RoutingRule_Tag{Tag: "block"},
			Domain:    named(t, "blocked.test"),
		},
		&router.RoutingRule{
			TargetTag: &router.RoutingRule_Tag{Tag: "other"},
			Domain:    named(t, "elsewhere.test"),
		},
	)
	otherPeer, _ := reflector(t, other)

	app := associate(t, f.server)
	socketPort := app.ask(t, f.fake("first.test", first.Port))

	// Allowed literal IP shares the socket's outbound flow and public port.
	if port := app.ask(t, allowedPeer); port != socketPort {
		t.Errorf("allowed literal peer left from port %s, want socket port %s", port, socketPort)
	}

	// Blocked literal IP must go to block, never reaching the server.
	for range 2 {
		app.send(t, blockedPeer, "blocked-ip")
		if tag := f.outboundOf(t, other); tag != "block" {
			t.Fatalf("blocked literal IP went to %q, want block", tag)
		}
	}

	// Literal IP routed to "other" must leave from a different port than the socket's flow.
	otherPort := app.ask(t, otherPeer)
	if otherPort == socketPort {
		t.Errorf("literal IP routed to other left from socket port %s", otherPort)
	}

	// Blocked ATYP domain must share the block path and never reach the server.
	blockedDomain := net.UDPDestination(net.DomainAddress("blocked.test"), blockedDomainServer.Port)
	for range 2 {
		app.send(t, blockedDomain, "blocked-domain")
	}
	// On a fresh association, blockedDomain also dispatches directly to "block".
	freshApp := associate(t, f.server)
	freshApp.send(t, blockedDomain, "blocked-domain-fresh")
	if tag := f.outboundOf(t, "blocked.test"); tag != "block" {
		t.Fatalf("blocked ATYP domain went to %q, want block", tag)
	}

	// ATYP domain routed to "other" shares otherPeer's compatible full-cone flow (same port as
	// otherPeer, different from socketPort on direct).
	elsewhereDomain := net.UDPDestination(net.DomainAddress("elsewhere.test"), elsewhereDomainServer.Port)
	if _, port := app.exchange(t, elsewhereDomain); port != otherPort || port == socketPort {
		t.Errorf("ATYP domain routed to other left from port %s, want shared other port %s (socket %s)", port, otherPort, socketPort)
	}

	if n := gotBlockedPeer.Load(); n != 0 {
		t.Errorf("%d datagrams reached blocked literal IP", n)
	}
	if n := gotBlockedDomain.Load(); n != 0 {
		t.Errorf("%d datagrams reached blocked ATYP domain", n)
	}
}

type policySocksCore struct {
	server string
	engine featuredns.FakeDNSEngine
	router *router.Router
	stats  stats.Manager
}

func newPolicySocksCore(t *testing.T, socketFlows bool, hosts map[string]string, rules []*router.RoutingRule, groups []router.PolicyGroupConfig) *policySocksCore {
	t.Helper()
	var records []*dnsapp.Config_HostMapping
	for name, address := range hosts {
		records = append(records, &dnsapp.Config_HostMapping{Domain: named(t, name)[0], Ip: [][]byte{stdnet.ParseIP(address).To4()}})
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
	port := freeTCPPort(t)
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
		Inbound: []*core.InboundHandlerConfig{{
			Tag: "bridge",
			ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
				PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(port))}},
				Listen:   net.NewIPOrDomain(net.LocalHostIP),
				SniffingSettings: &proxyman.SniffingConfig{
					Enabled:             true,
					DestinationOverride: []string{"fakedns", "http", "tls", "quic"},
					RouteOnly:           true,
				},
			}),
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: socketFlows}),
		}},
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
	return &policySocksCore{
		server: stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		engine: instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine),
		router: r,
		stats:  instance.GetFeature(stats.ManagerType()).(stats.Manager),
	}
}

func (f *policySocksCore) fake(name string, port net.Port) net.Destination {
	return net.UDPDestination(f.engine.GetFakeIPForDomain(name)[0], port)
}

// uplinkBytes is what the exit tag has sent. An answer can come before its datagram is counted, so it
// waits until the exits have sent all that app got answers to.
func (f *policySocksCore) uplinkBytes(app *appSocket, tag string) int64 {
	read := func(tag string) int64 {
		c := f.stats.GetCounter("outbound>>>" + tag + ">>>traffic>>>uplink")
		if c == nil {
			return 0
		}
		return c.Value()
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if read("exit-a")+read("exit-b")+read("forbidden-default") >= app.answered {
			break
		}
	}
	return read(tag)
}

func (s *appSocket) expectNoReply(t *testing.T, wait time.Duration) {
	t.Helper()
	data := make([]byte, 2048)
	s.udp.SetReadDeadline(time.Now().Add(wait))
	n, _, err := s.udp.ReadFrom(data)
	if err == nil {
		t.Fatalf("expected no reply, got %d bytes: %x", n, data[:n])
	}
}

func socksPortRule(port net.Port, tag string) *router.RoutingRule {
	return &router.RoutingRule{
		TargetTag: &router.RoutingRule_Tag{Tag: tag},
		PortList:  &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
	}
}

func socksPortBalancerRule(port net.Port, balancer string) *router.RoutingRule {
	return &router.RoutingRule{
		TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: balancer},
		PortList:  &net.PortList{Range: []*net.PortRange{net.SinglePortRange(port)}},
	}
}

func socksDomainBalancerRule(t *testing.T, domain, balancer string) *router.RoutingRule {
	return &router.RoutingRule{
		TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: balancer},
		Domain:    named(t, domain),
	}
}

// PR 16 acceptance for both Apple SOCKS bridge (UdpSocketFlows: true -> proxy/tun/socket_flows.go)
// and standard SOCKS5 UDP (UdpSocketFlows: false -> common/mux/server.go + transport/internet/udp):
//   - Three peers on one association (A -> exit-a, B -> exit-b, C -> block) for literal IP and FakeDNS.
//   - Exact reverse source addresses, responder counts, zero C reply, zero default leak.
//   - Compatible peers share one full-cone outbound port.
//   - Switching policy group G1 (exit-a -> exit-b, Moves() == 0) keeps established Peer A on exit-a,
//     routes new G1 Peer D to exit-b on a separate flow from G2, and keeps unrelated G2 Peer B on B.
func TestSocksUDPPolicyRoutingThreePeersAndGroupSwitch(t *testing.T) {
	modes := []struct {
		name        string
		socketFlows bool
	}{
		{"AppleBridge_UdpSocketFlows", true},
		{"StandardSOCKS5_UDPDispatcher", false},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Run("LiteralIP_ThreePeersAndG1Switch", func(t *testing.T) {
				a1, gotA1 := reflector(t, "127.0.0.1")
				a2, gotA2 := reflector(t, "127.0.0.1")
				d1, gotD1 := reflector(t, "127.0.0.1")
				d2, gotD2 := reflector(t, "127.0.0.1")
				b1, gotB1 := reflector(t, "127.0.0.1")
				b2, gotB2 := reflector(t, "127.0.0.1")
				c1, gotC1 := reflector(t, "127.0.0.1")

				f := newPolicySocksCore(t, mode.socketFlows, nil,
					[]*router.RoutingRule{
						socksPortRule(c1.Port, "block"),
						socksPortBalancerRule(a1.Port, "g1"),
						socksPortBalancerRule(a2.Port, "g1"),
						socksPortBalancerRule(d1.Port, "g1"),
						socksPortBalancerRule(d2.Port, "g1"),
						socksPortBalancerRule(b1.Port, "g2"),
						socksPortBalancerRule(b2.Port, "g2"),
					},
					[]router.PolicyGroupConfig{
						{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
						{Balancer: "g2", Member: "exit-b", Members: []string{"exit-a", "exit-b"}},
					},
				)

				app := associate(t, f.server)
				// Three peers without any Recovery move: A -> exit-a, B -> exit-b, C -> block.
				portA1 := app.ask(t, a1)
				portB1 := app.ask(t, b1)
				app.send(t, c1, "blocked-c")
				app.expectNoReply(t, 60*time.Millisecond)

				// Compatible peers share one full-cone outbound port on each exit.
				portA2 := app.ask(t, a2)
				portB2 := app.ask(t, b2)
				if portA1 != portA2 {
					t.Fatalf("compatible A peers got ports %s and %s, want shared port", portA1, portA2)
				}
				if portB1 != portB2 {
					t.Fatalf("compatible B peers got ports %s and %s, want shared port", portB1, portB2)
				}
				if portA1 == portB1 {
					t.Fatalf("A and B peers shared port %s", portA1)
				}

				// Switch G1 (exit-a -> exit-b) without a Recovery move (Moves() stays 0).
				genBefore := f.router.RouteGeneration()
				if _, err := f.router.SelectPolicyGroup("g1", "exit-b"); err != nil {
					t.Fatal(err)
				}
				if f.router.Moves() != 0 || f.router.RouteGeneration() <= genBefore {
					t.Fatalf("after G1 switch: Moves=%d RouteGeneration=%d (before %d)", f.router.Moves(), f.router.RouteGeneration(), genBefore)
				}

				// Established Peer A1 stays on exit-a with the same port (no migration).
				exitABefore := f.uplinkBytes(app, "exit-a")
				if port := app.ask(t, a1); port != portA1 {
					t.Fatalf("established Peer A1 migrated port %s -> %s after G1 switch", portA1, port)
				}
				if f.uplinkBytes(app, "exit-a") <= exitABefore {
					t.Fatalf("established Peer A1 did not keep using exit-a")
				}

				// New G1 Peers D1 & D2 route via exit-b on a NEW port separate from G2's exit-b port.
				exitBBefore := f.uplinkBytes(app, "exit-b")
				portD1 := app.ask(t, d1)
				portD2 := app.ask(t, d2)
				if portD1 == portA1 || portD1 == portB1 {
					t.Fatalf("new G1 peer D1 reused port %s (portA=%s portB=%s)", portD1, portA1, portB1)
				}
				if portD1 != portD2 {
					t.Fatalf("new G1 peers D1 (%s) and D2 (%s) did not share one flow", portD1, portD2)
				}

				// Unrelated G2 Peer B1 stays on portB1.
				if port := app.ask(t, b1); port != portB1 {
					t.Fatalf("unrelated G2 peer B1 changed port %s -> %s", portB1, port)
				}
				if f.uplinkBytes(app, "exit-b") <= exitBBefore {
					t.Fatalf("new G1 / G2 traffic did not reach exit-b")
				}
				if gotA1.Load() != 2 || gotA2.Load() != 1 || gotB1.Load() != 2 || gotB2.Load() != 1 ||
					gotD1.Load() != 1 || gotD2.Load() != 1 || gotC1.Load() != 0 {
					t.Fatalf("responder counts A1=%d A2=%d B1=%d B2=%d D1=%d D2=%d C=%d",
						gotA1.Load(), gotA2.Load(), gotB1.Load(), gotB2.Load(), gotD1.Load(), gotD2.Load(), gotC1.Load())
				}
				if f.uplinkBytes(app, "forbidden-default") != 0 {
					t.Fatalf("forbidden-default leaked %d bytes", f.uplinkBytes(app, "forbidden-default"))
				}
			})

			t.Run("FakeDNS_ThreePeersAndG1Switch", func(t *testing.T) {
				a1, gotA1 := reflector(t, "127.0.0.1")
				a2, gotA2 := reflector(t, "127.0.0.1")
				d1, gotD1 := reflector(t, "127.0.0.1")
				b1, gotB1 := reflector(t, "127.0.0.1")
				c1, gotC1 := reflector(t, "127.0.0.1")

				f := newPolicySocksCore(t, mode.socketFlows,
					map[string]string{
						"fa1.test": "127.0.0.1",
						"fa2.test": "127.0.0.1",
						"fd1.test": "127.0.0.1",
						"fb1.test": "127.0.0.1",
						"fc1.test": "127.0.0.1",
					},
					[]*router.RoutingRule{
						{TargetTag: &router.RoutingRule_Tag{Tag: "block"}, Domain: named(t, "fc1.test")},
						socksDomainBalancerRule(t, "fa1.test", "g1"),
						socksDomainBalancerRule(t, "fa2.test", "g1"),
						socksDomainBalancerRule(t, "fd1.test", "g1"),
						socksDomainBalancerRule(t, "fb1.test", "g2"),
					},
					[]router.PolicyGroupConfig{
						{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
						{Balancer: "g2", Member: "exit-b", Members: []string{"exit-a", "exit-b"}},
					},
				)

				app := associate(t, f.server)
				fakeA1, fakeA2 := f.fake("fa1.test", a1.Port), f.fake("fa2.test", a2.Port)
				fakeD1 := f.fake("fd1.test", d1.Port)
				fakeB1 := f.fake("fb1.test", b1.Port)
				fakeC1 := f.fake("fc1.test", c1.Port)

				// app.ask asserts exact reverse source address (from == fakeDst)!
				portA1 := app.ask(t, fakeA1)
				portB1 := app.ask(t, fakeB1)
				app.send(t, fakeC1, "blocked-fake")
				app.expectNoReply(t, 60*time.Millisecond)
				portA2 := app.ask(t, fakeA2)

				if portA1 != portA2 {
					t.Fatalf("%s FakeDNS compatible A peers used ports %s and %s, want shared port", mode.name, portA1, portA2)
				}
				if portA1 == portB1 {
					t.Fatalf("FakeDNS A and B peers shared port %s", portA1)
				}

				if _, err := f.router.SelectPolicyGroup("g1", "exit-b"); err != nil {
					t.Fatal(err)
				}
				// Established FakeDNS Peer A1 stays on exit-a with exact reverse source address.
				exitABefore := f.uplinkBytes(app, "exit-a")
				if port := app.ask(t, fakeA1); port != portA1 {
					t.Fatalf("established FakeDNS Peer A1 migrated port %s -> %s", portA1, port)
				}
				if f.uplinkBytes(app, "exit-a") <= exitABefore {
					t.Fatalf("established FakeDNS Peer A1 did not stay on exit-a")
				}

				// New FakeDNS Peer D1 routes via exit-b with exact reverse source address.
				exitBBefore := f.uplinkBytes(app, "exit-b")
				portD1 := app.ask(t, fakeD1)
				if portD1 == portA1 || portD1 == portB1 {
					t.Fatalf("new FakeDNS Peer D1 reused port %s (portA=%s portB=%s)", portD1, portA1, portB1)
				}
				if f.uplinkBytes(app, "exit-b") <= exitBBefore {
					t.Fatalf("new FakeDNS Peer D1 did not route via exit-b")
				}
				if gotA1.Load() != 2 || gotA2.Load() != 1 || gotB1.Load() != 1 || gotD1.Load() != 1 || gotC1.Load() != 0 {
					t.Fatalf("FakeDNS responder counts A1=%d A2=%d B1=%d D1=%d C=%d",
						gotA1.Load(), gotA2.Load(), gotB1.Load(), gotD1.Load(), gotC1.Load())
				}
				if f.uplinkBytes(app, "forbidden-default") != 0 {
					t.Fatalf("FakeDNS forbidden-default leaked %d bytes", f.uplinkBytes(app, "forbidden-default"))
				}
			})
		})
	}
}

// Closing a SOCKS5 UDP association after multi-peer churn releases all its split flows cleanly
// and allows subsequent associations to keep working normally.
func TestSocksUDPBridgeBoundedMemoryAndCleanClose(t *testing.T) {
	var peers []net.Destination
	var rules []*router.RoutingRule
	for i := range 12 {
		at, _ := reflector(t, "127.0.0.1")
		peers = append(peers, at)
		tag := "exit-a"
		if i%3 == 1 {
			tag = "exit-b"
		} else if i%3 == 2 {
			tag = "block"
		}
		rules = append(rules, socksPortRule(at.Port, tag))
	}
	f := newPolicySocksCore(t, true, nil, rules, nil)

	// Open an association with an explicit controllable TCP control socket so we can close it mid-test.
	control, err := stdnet.DialTimeout("tcp", f.server, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	udpConn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(control, method); err != nil {
		t.Fatal(err)
	}
	local := udpConn.LocalAddr().(*stdnet.UDPAddr)
	req := append([]byte{5, 3, 0, 1}, local.IP.To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(local.Port))
	if _, err := control.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(control, rep); err != nil {
		t.Fatal(err)
	}
	app := &appSocket{
		udp:   udpConn,
		relay: &stdnet.UDPAddr{IP: stdnet.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:]))},
	}

	portsA := map[string]bool{}
	portsB := map[string]bool{}
	for i, peer := range peers {
		switch i % 3 {
		case 0:
			portsA[app.ask(t, peer)] = true
		case 1:
			portsB[app.ask(t, peer)] = true
		case 2:
			app.send(t, peer, "drop-me")
		}
	}
	if len(portsA) != 1 || len(portsB) != 1 {
		t.Fatalf("expected 1 shared port per exit across 12 peers, got A=%v B=%v", portsA, portsB)
	}
	if f.uplinkBytes(app, "forbidden-default") != 0 {
		t.Fatalf("forbidden-default leaked %d bytes", f.uplinkBytes(app, "forbidden-default"))
	}

	// Closing the TCP control connection tears down the association and all its SocketFlows cleanly.
	_ = control.Close()

	// A new association opened right after works cleanly.
	app2 := associate(t, f.server)
	if port := app2.ask(t, peers[0]); port == "" {
		t.Fatal("fresh association failed after prior association closed")
	}
}

// Two FakeDNS aliases or two distinct ATYP-domain destinations resolving to the same real IP:port
// must split onto separate flows so each receives replies bearing its exact original destination
// across both Apple bridge (SocketFlows) and standard SOCKS5 UDP (transport/internet/udp), while
// a non-colliding third domain on another port keeps full-cone sharing and exact reverse source.
func TestSocksUDPFakeDNSAliasesAndDistinctDomainsReverseSource(t *testing.T) {
	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			shared, _ := reflector(t, "127.0.0.1")
			other, _ := reflector(t, "127.0.0.1")

			f := newPolicySocksCore(t, mode.socketFlows,
				map[string]string{
					"alias1.test": "127.0.0.1",
					"alias2.test": "127.0.0.1",
					"dom1.test":   "127.0.0.1",
					"dom2.test":   "127.0.0.1",
					"dom3.test":   "127.0.0.1",
				},
				[]*router.RoutingRule{
					socksDomainBalancerRule(t, "alias1.test", "g1"),
					socksDomainBalancerRule(t, "alias2.test", "g1"),
					socksDomainBalancerRule(t, "dom1.test", "g1"),
					socksDomainBalancerRule(t, "dom2.test", "g1"),
					socksDomainBalancerRule(t, "dom3.test", "g1"),
				},
				[]router.PolicyGroupConfig{
					{Balancer: "g1", Member: "exit-a", Members: []string{"exit-a", "exit-b"}},
				},
			)

			t.Run("FakeDNSAliasesSameRealIPPort", func(t *testing.T) {
				app := associate(t, f.server)
				fake1 := f.fake("alias1.test", shared.Port)
				fake2 := f.fake("alias2.test", shared.Port)

				port1 := app.ask(t, fake1)
				port2 := app.ask(t, fake2)
				if port1 == port2 {
					t.Fatalf("colliding FakeDNS aliases shared port %s, want split flows", port1)
				}
				if p := app.ask(t, fake1); p != port1 {
					t.Fatalf("alias1 changed port %s -> %s", port1, p)
				}
				if p := app.ask(t, fake2); p != port2 {
					t.Fatalf("alias2 changed port %s -> %s", port2, p)
				}
			})

			t.Run("DistinctDomainsSameAndDifferentPorts", func(t *testing.T) {
				app := associate(t, f.server)
				dom1 := net.UDPDestination(net.DomainAddress("dom1.test"), shared.Port)
				dom2 := net.UDPDestination(net.DomainAddress("dom2.test"), shared.Port)
				dom3 := net.UDPDestination(net.DomainAddress("dom3.test"), other.Port)

				port1 := app.ask(t, dom1)
				port2 := app.ask(t, dom2)
				if port1 == port2 {
					t.Fatalf("colliding domain destinations shared port %s, want split flows", port1)
				}
				if p := app.ask(t, dom1); p != port1 {
					t.Fatalf("dom1 changed port %s -> %s", port1, p)
				}
				if p := app.ask(t, dom2); p != port2 {
					t.Fatalf("dom2 changed port %s -> %s", port2, p)
				}
				// Distinct domain on a different port shares a full-cone port AND gets exact dom3 reverse address.
				port3 := app.ask(t, dom3)
				if port3 != port1 && port3 != port2 {
					t.Fatalf("non-colliding domain dom3 used port %s, want shared %s or %s", port3, port1, port2)
				}
			})
		})
	}
}

// Hitting 12 distinct blackhole routes on a single UDP association must evict older flows and
// cancel their dispatch contexts so live tracked outbounds in DefaultDispatcher remain <= 8
// instead of retaining all 12 blackhole handlers until inactivity timeout.
func TestSocksUDPLRUEvictionCancelsBlackholeOutbounds(t *testing.T) {
	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			const totalRoutes = 12
			const maxLive = 8
			outbounds := make([]*core.OutboundHandlerConfig, 0, totalRoutes)
			rules := make([]*router.RoutingRule, 0, totalRoutes)
			for i := range totalRoutes {
				tag := "block-" + strconv.Itoa(i)
				outbounds = append(outbounds, &core.OutboundHandlerConfig{
					Tag:           tag,
					ProxySettings: serial.ToTypedMessage(&blackhole.Config{}),
				})
				rules = append(rules, socksPortRule(net.Port(31000+i), tag))
			}

			port := freeTCPPort(t)
			instance, err := core.New(&core.Config{
				App: []*serial.TypedMessage{
					serial.ToTypedMessage(&applog.Config{}),
					serial.ToTypedMessage(&dispatcher.Config{}),
					serial.ToTypedMessage(&proxyman.InboundConfig{}),
					serial.ToTypedMessage(&proxyman.OutboundConfig{}),
					serial.ToTypedMessage(&dnsapp.Config{}),
					serial.ToTypedMessage(&router.Config{Rule: rules}),
				},
				Inbound: []*core.InboundHandlerConfig{{
					Tag: "socks-in",
					ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
						PortList: &net.PortList{Range: []*net.PortRange{net.SinglePortRange(net.Port(port))}},
						Listen:   net.NewIPOrDomain(net.LocalHostIP),
					}),
					ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: mode.socketFlows}),
				}},
				Outbound: outbounds,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { instance.Close() })

			d := instance.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
			server := stdnet.JoinHostPort("127.0.0.1", strconv.Itoa(port))

			// Open controllable SOCKS5 association so we can verify cleanup on close too.
			control, err := stdnet.DialTimeout("tcp", server, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer control.Close()
			udpConn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer udpConn.Close()
			if _, err := control.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			method := make([]byte, 2)
			if _, err := io.ReadFull(control, method); err != nil {
				t.Fatal(err)
			}
			local := udpConn.LocalAddr().(*stdnet.UDPAddr)
			req := append([]byte{5, 3, 0, 1}, local.IP.To4()...)
			req = binary.BigEndian.AppendUint16(req, uint16(local.Port))
			if _, err := control.Write(req); err != nil {
				t.Fatal(err)
			}
			rep := make([]byte, 10)
			if _, err := io.ReadFull(control, rep); err != nil {
				t.Fatal(err)
			}
			app := &appSocket{
				udp:   udpConn,
				relay: &stdnet.UDPAddr{IP: stdnet.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:]))},
			}

			for i := range totalRoutes {
				dst := net.UDPDestination(net.ParseAddress("198.51.100.1"), net.Port(31000+i))
				app.send(t, dst, "blocked-"+strconv.Itoa(i))
				// Wait for each distinct blackhole route to register so LRU eviction is exercised deterministically.
				wantTag := "block-" + strconv.Itoa(i)
				deadline := time.Now().Add(3 * time.Second)
				seen := false
				for time.Now().Before(deadline) {
					for _, own := range d.OpenConnectionsSnapshot() {
						if own.SelectedTag == wantTag {
							seen = true
							break
						}
					}
					if seen {
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				if !seen {
					t.Fatalf("route %s never registered in OpenConnectionsSnapshot", wantTag)
				}
			}

			// Evicted blackhole outbounds must cancel promptly, keeping live tracked outbounds <= 8.
			deadline := time.Now().Add(3 * time.Second)
			var liveCount int
			for time.Now().Before(deadline) {
				liveCount = len(d.OpenConnectionsSnapshot())
				if liveCount <= maxLive {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if liveCount > maxLive {
				t.Fatalf("live tracked blackhole outbounds = %d after 12 distinct routes, want <= %d", liveCount, maxLive)
			}
			if liveCount == 0 {
				t.Fatal("expected surviving blackhole outbounds to remain tracked until close")
			}

			// Closing the association must cancel all remaining tracked blackhole outbounds.
			_ = control.Close()
			deadline = time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if len(d.OpenConnectionsSnapshot()) == 0 {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("after association close, %d blackhole outbounds remained tracked", len(d.OpenConnectionsSnapshot()))
		})
	}
}

// A domain-first UDP flow that resolves to IPv4 must split when an IPv6 literal peer arrives on
// the same association so the IPv6 datagram is never written onto an IPv4-only outbound socket.
func TestSocksUDPDomainFirstSeparatesIPv6Literal(t *testing.T) {
	v6Probe, err := stdnet.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	_ = v6Probe.Close()

	modes := []struct {
		name        string
		socketFlows bool
	}{
		{name: "AppleBridge_UdpSocketFlows", socketFlows: true},
		{name: "StandardSOCKS5_UDPDispatcher", socketFlows: false},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			v4Peer, _ := reflector(t, "127.0.0.1")
			v6Peer, _ := reflector(t, "::1")
			f := newSocketFlowsCore(t, mode.socketFlows, internet.DomainStrategy_AS_IS, map[string]string{
				"v4only.test": "127.0.0.1",
			})
			app := associate(t, f.server)
			domV4 := net.UDPDestination(net.DomainAddress("v4only.test"), v4Peer.Port)
			if port := app.ask(t, domV4); port == "" {
				t.Fatal("domain-first IPv4 exchange failed")
			}
			if port := app.ask(t, v6Peer); port == "" {
				t.Fatal("IPv6 literal peer after IPv4-resolved domain flow failed")
			}
			if port := app.ask(t, domV4); port == "" {
				t.Fatal("domain-first IPv4 follow-up failed")
			}
		})
	}
}
