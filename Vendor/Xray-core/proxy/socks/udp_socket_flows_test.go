package socks_test

import (
	"encoding/binary"
	"io"
	stdnet "net"
	"strconv"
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
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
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

// appSocket is an app's UDP socket behind the bridge: a SOCKS5 UDP association of its own, written by hand
// from RFC 1928 rather than with this package's codec.
type appSocket struct {
	udp   stdnet.PacketConn
	relay stdnet.Addr // where the inbound takes the association's datagrams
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
	data := make([]byte, 2048)
	s.udp.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := s.udp.ReadFrom(data)
	if err != nil {
		t.Fatalf("no answer: %v", err)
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
	return net.UDPDestination(address, net.Port(binary.BigEndian.Uint16(rest))), string(rest[2:])
}

// exchange sends a datagram to dst and returns the sender its answer names and the port the server
// reported: the one it saw the socket at.
func (s *appSocket) exchange(t *testing.T, dst net.Destination) (from net.Destination, port string) {
	t.Helper()
	s.send(t, dst, "binding request")
	from, reported := s.receive(t)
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
					if from.Port != name.Port {
						t.Errorf("the answer to a datagram for %v reached the app from %v", name, from)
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
// rather than echoing the domain name. For literal IP destinations it echoes the literal IP.
func startRealIPReportingProxy(t *testing.T, realServerIP stdnet.IP, unsolicited *net.Destination) (port int) {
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
		}
	}()

	return tcpLn.Addr().(*stdnet.TCPAddr).Port
}

// A proxy outbound (Shadowsocks, Trojan, XUDP, SOCKS) resolves the socket's first FakeDNS
// destination remotely without setting FlowRoute.Resolved, and reports the server's real IP on
// replies. The core must map replies for the first FakeDNS destination back to the fake address
// (including IPv4 real IP -> IPv6 FakeDNS) while keeping literal peers and unsolicited full-cone
// peers at their real addresses.
func TestSocksUDPRemoteProxyRealIPReplyMapsBackToFirstFakeDNS(t *testing.T) {
	realServerIP := stdnet.ParseIP("142.250.1.1")
	unsolicited := net.UDPDestination(net.ParseAddress("198.51.100.9"), 51234)
	remotePort := startRealIPReportingProxy(t, realServerIP, &unsolicited)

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
			ProxySettings: serial.ToTypedMessage(&socks.ServerConfig{AuthType: socks.AuthType_NO_AUTH, UdpEnabled: true, UdpSocketFlows: true}),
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
	})

	t.Run("IPv6 FakeDNS with IPv4 real server reply", func(t *testing.T) {
		app := associate(t, server)
		fakeDst := net.UDPDestination(fakeV6, 443)
		app.send(t, fakeDst, "quic-v6")
		from, payload := app.receive(t)
		if from != fakeDst || payload != "quic-v6" {
			t.Fatalf("reply = (%v, %q), want (%v, %q)", from, payload, fakeDst, "quic-v6")
		}
	})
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
	if port := app.ask(t, otherPeer); port == socketPort {
		t.Errorf("literal IP routed to other left from socket port %s", port)
	}

	// Blocked ATYP domain must go to block, never reaching the server.
	blockedDomain := net.UDPDestination(net.DomainAddress("blocked.test"), blockedDomainServer.Port)
	for range 2 {
		app.send(t, blockedDomain, "blocked-domain")
		if tag := f.outboundOf(t, "blocked.test"); tag != "block" {
			t.Fatalf("blocked ATYP domain went to %q, want block", tag)
		}
	}

	// ATYP domain routed to "other" must leave from a different port.
	elsewhereDomain := net.UDPDestination(net.DomainAddress("elsewhere.test"), elsewhereDomainServer.Port)
	if _, port := app.exchange(t, elsewhereDomain); port == socketPort {
		t.Errorf("ATYP domain routed to other left from socket port %s", port)
	}
	if tag := f.outboundOf(t, "elsewhere.test"); tag != "other" {
		t.Errorf("ATYP domain went to %q, want other", tag)
	}

	if n := gotBlockedPeer.Load(); n != 0 {
		t.Errorf("%d datagrams reached blocked literal IP", n)
	}
	if n := gotBlockedDomain.Load(); n != 0 {
		t.Errorf("%d datagrams reached blocked ATYP domain", n)
	}
}
