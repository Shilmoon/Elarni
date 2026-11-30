package tun

import (
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/proxyman"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/proxy/freedom"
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

// reflector answers each datagram with the address it came from, as a STUN server does.
func reflector(t *testing.T, address string) net.Destination {
	conn, err := stdnet.ListenPacket("udp4", stdnet.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		data := make([]byte, 2048)
		for {
			_, peer, err := conn.ReadFrom(data)
			if err != nil {
				return
			}
			_, _ = conn.WriteTo([]byte(peer.String()), peer)
		}
	}()
	return net.DestinationFromAddr(conn.LocalAddr())
}

// An app asks two STUN servers by name for its public address and then talks to a peer, all from one
// socket (a WebRTC call, a TeamSpeak stream). With FakeDNS both names are fake addresses. Through a whole
// core with the app's settings (sniffing, the direct outbound's strategies) the socket must leave from
// one port, each server must get its datagram, and each answer must come from the address the app sent to.
func TestUDPSocketKeepsOnePortForFakeNamesAndPeers(t *testing.T) {
	other := otherLocalAddress(t)
	first, second, peer := reflector(t, "127.0.0.1"), reflector(t, other), reflector(t, other)
	hosts := func(name, address string) *dnsapp.Config_HostMapping {
		rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
		if err != nil {
			t.Fatal(err)
		}
		return &dnsapp.Config_HostMapping{Domain: rule, Ip: [][]byte{stdnet.ParseIP(address).To4()}}
	}
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			serial.ToTypedMessage(&dnsapp.Config{StaticHosts: []*dnsapp.Config_HostMapping{hosts("first.test", "127.0.0.1"), hosts("second.test", other)}}),
			serial.ToTypedMessage(&fakedns.FakeDnsPoolMulti{Pools: []*fakedns.FakeDnsPool{{IpPool: "198.18.0.0/15", LruSize: 65535}}}),
		},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag:            "direct",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_FORCE_IP4}),
			ProxySettings:  serial.ToTypedMessage(&freedom.Config{DomainStrategy: internet.DomainStrategy_FORCE_IP4}),
		}},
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

	type reply struct {
		from     net.Destination
		reported string
	}
	replies := make(chan reply, 8)
	flows := make(chan net.Destination, 8)
	udp := newUdpConnectionHandler(func(conn net.Conn, dst net.Destination) {
		flows <- dst
		handler.HandleConnection(conn, dst)
	}, func(data []byte, src, _ net.Destination) error {
		replies <- reply{src, string(data)}
		return nil
	})
	udp.fake, udp.real = handler.fakeAddress, handler.realAddress
	t.Cleanup(udp.Close)

	// What the app's lookups got from FakeDNS.
	engine := instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
	fake := func(name string, port net.Port) net.Destination {
		return net.UDPDestination(engine.GetFakeIPForDomain(name)[0], port)
	}
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	ports := map[string]bool{}
	for _, dst := range []net.Destination{fake("first.test", first.Port), fake("second.test", second.Port), peer, fake("second.test", second.Port), fake("first.test", first.Port)} {
		udp.HandlePacket(src, dst, buf.FromBytes([]byte("binding request")))
		select {
		case r := <-replies:
			if r.from != dst {
				t.Errorf("the answer to a datagram for %v reached the app from %v", dst, r.from)
			}
			_, port, err := stdnet.SplitHostPort(r.reported)
			if err != nil {
				t.Fatalf("the server at %v reported %q", dst, r.reported)
			}
			ports[port] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("no answer to the datagram for %v", dst)
		}
	}
	if len(ports) != 1 {
		t.Errorf("the servers and the peer saw the socket at ports %v, want one port", ports)
	}
	if len(flows) != 1 {
		t.Errorf("%d flows for one socket, want 1", len(flows))
	}
}
