package tun

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	stdnet "net"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/mux"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	quic_proto "github.com/xtls/xray-core/common/protocol/quic"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/udp"
)

// quicHello returns the datagrams that a QUIC client sends for the server name until its ClientHello is
// whole: one, or two when curve makes a large key share.
func quicHello(t *testing.T, name string, curve tls.CurveID) (datagrams [][]byte) {
	server, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go quic.Dial(ctx, client, server.LocalAddr(), &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{curve}}, nil)
	want := 1
	if curve == tls.X25519MLKEM768 {
		want = 2
	}
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	for len(datagrams) < want {
		packet := make([]byte, 2048)
		n, _, err := server.ReadFrom(packet)
		if err != nil {
			t.Fatal(err)
		}
		datagrams = append(datagrams, packet[:n])
	}
	if want > 1 {
		if header, err := quic_proto.SniffQUIC(bytes.Clone(datagrams[0])); err == nil {
			t.Fatalf("the first datagram alone names %q", header.Domain())
		}
	}
	return datagrams
}

// leftDatagram is what an outbound sent: the port it left from, and where the server was told to send it.
type leftDatagram struct {
	from string
	to   net.Destination
	data []byte
}

// twoWays is a core with an outbound to a Shadowsocks server and a Direct one, and a socket of an app on it.
type twoWays struct {
	*fakeNameCore
	ctx  context.Context // of the socket
	send func(dst net.Destination, data []byte)
	left map[string]chan leftDatagram // by outbound: "server", "fallback"
}

// socketPaths are the ways an app's socket reaches the core: the TUN, the Apple packet bridge, and the
// association of a SOCKS inbound, which is handed the dispatcher in a mux server.
var socketPaths = []string{"TUN", "Apple packet bridge", "SOCKS association"}

// openSocket opens an app's socket on f by path, whose inbound sniffs as sniff says, and returns its context and
// what sends a datagram from it.
func openSocket(t *testing.T, f *fakeNameCore, path string, sniff []string) (ctx context.Context, send func(dst net.Destination, data []byte)) {
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	ctx = context.WithValue(context.Background(), core.XrayKey(1), f.instance)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "socks", Source: src})
	request := session.SniffingRequest{Enabled: len(sniff) != 0, RouteOnly: true, OverrideDestinationForProtocol: sniff}
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: request})
	switch path {
	case "TUN":
		f.handler.sniffingRequest = request
		send = func(dst net.Destination, data []byte) { f.udp.HandlePacket(src, dst, buf.FromBytes(bytes.Clone(data))) }
	case "Apple packet bridge":
		socket := NewSocketFlows(ctx).Open(ctx, src, func(ctx context.Context, dst net.Destination, link *transport.Link) {
			_ = f.dispatcher.DispatchLink(session.SubContextFromMuxInbound(ctx), dst, link)
		}, func([]byte, net.Destination) {})
		t.Cleanup(socket.Close)
		send = func(dst net.Destination, data []byte) { socket.Send(dst, buf.FromBytes(bytes.Clone(data))) }
	case "SOCKS association":
		association := udp.NewDispatcher(mux.NewServer(ctx), func(_ context.Context, packet *udp_proto.Packet) { packet.Payload.Release() })
		t.Cleanup(association.RemoveRay)
		var first net.Destination
		send = func(dst net.Destination, data []byte) {
			if !first.IsValid() {
				first = dst
			}
			b := buf.FromBytes(bytes.Clone(data))
			b.UDP = &dst
			association.Dispatch(ctx, first, b)
		}
	}
	return ctx, send
}

func newTwoWays(t *testing.T, path string, fakeDNS bool, sniff []string, rules ...*router.RoutingRule) *twoWays {
	started := startFakeNameCore(t, internet.DomainStrategy_FORCE_IP4, nil, &router.Config{Rule: rules}, fakeDNS)
	f := &twoWays{fakeNameCore: started, left: map[string]chan leftDatagram{}}
	user := &protocol.User{Account: serial.ToTypedMessage(&shadowsocks.Account{Password: "test", CipherType: shadowsocks.CipherType_AES_128_GCM})}
	account, err := user.ToMemoryUser()
	if err != nil {
		t.Fatal(err)
	}
	keys := new(shadowsocks.Validator)
	if err := keys.Add(account); err != nil {
		t.Fatal(err)
	}
	for _, tag := range []string{"server", "fallback"} {
		conn, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		at := net.DestinationFromAddr(conn.LocalAddr())
		endpoint := &protocol.ServerEndpoint{Address: net.NewIPOrDomain(at.Address), Port: uint32(at.Port), User: user}
		settings := serial.ToTypedMessage(&freedom.Config{DestinationOverride: &freedom.DestinationOverride{Server: endpoint}})
		if tag == "server" {
			settings = serial.ToTypedMessage(&shadowsocks.ClientConfig{Server: endpoint})
		}
		if err := core.AddOutboundHandler(f.instance, &core.OutboundHandlerConfig{Tag: tag, ProxySettings: settings}); err != nil {
			t.Fatal(err)
		}
		left := make(chan leftDatagram, 256)
		f.left[tag] = left
		go func() {
			for {
				packet := buf.New()
				n, from, err := conn.ReadFrom(packet.Extend(buf.Size))
				if err != nil {
					packet.Release()
					return
				}
				packet.Resize(0, int32(n))
				datagram := leftDatagram{from: from.String()}
				if tag == "server" {
					request, data, err := shadowsocks.DecodeUDPPacket(keys, packet)
					if err != nil {
						continue
					}
					datagram.to, packet = request.Destination(), data
				}
				datagram.data = bytes.Clone(packet.Bytes())
				packet.Release()
				left <- datagram
			}
		}()
	}

	f.ctx, f.send = openSocket(t, f.fakeNameCore, path, sniff)
	return f
}

// expect takes the next datagram that left by the outbound tag, which must be data, and returns the port.
func (f *twoWays) expect(t *testing.T, tag string, data []byte) string {
	t.Helper()
	select {
	case got := <-f.left[tag]:
		if !bytes.Equal(got.data, data) {
			t.Fatalf("another datagram left by %s: %d bytes, want %d", tag, len(got.data), len(data))
		}
		return got.from
	case <-time.After(5 * time.Second):
		t.Fatalf("a datagram of %d bytes did not leave by %s", len(data), tag)
		return ""
	}
}

// expectNothing fails when a datagram left by one of the outbounds within wait.
func (f *twoWays) expectNothing(t *testing.T, wait time.Duration, tags ...string) {
	t.Helper()
	time.Sleep(wait)
	for _, tag := range tags {
		if n := len(f.left[tag]); n != 0 {
			t.Errorf("%d datagrams left by %s", n, tag)
		}
	}
}

// closeFlow ends the flow that the socket opened in the TUN to dst.
func (f *twoWays) closeFlow(dst net.Destination) {
	f.udp.RLock()
	flow := f.udp.udpConns[flowKey(session.InboundFromContext(f.ctx).Source, dst)]
	f.udp.RUnlock()
	flow.Close()
}

var (
	quicSniffing = []string{"fakedns", "http", "tls", "quic"}
	quicSite     = net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	stunServer   = net.UDPDestination(net.ParseAddress("203.0.113.20"), 3478)
	shortHeader  = append([]byte{0x40}, bytes.Repeat([]byte{7}, 60)...)
	stunRequest  = []byte("binding request")
	// a client sends 0-RTT data after its ClientHello, and only a server sends a Retry
	earlyData   = append([]byte{0xd3, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0, 0x40, 100}, make([]byte, 100)...)
	serverRetry = append([]byte{0xf0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 4, 5, 6, 7, 8}, make([]byte, 40)...)
)

func toOutbound(rule *router.RoutingRule, tag string) *router.RoutingRule {
	rule.TargetTag = &router.RoutingRule_Tag{Tag: tag}
	if len(rule.Domain) == 0 && rule.PortList == nil {
		rule.Networks = []net.Network{net.Network_UDP}
	}
	return rule
}

// An app's socket has a flow already when it opens a QUIC connection to a new peer. The rules route that
// connection by the name in its ClientHello, which may come in several datagrams and in any order, and none
// of them may leave with the flow that the peer's address belongs in. Through a whole core, for each way a
// socket reaches it.
func TestANewQUICPeerOfASocketIsRoutedByItsName(t *testing.T) {
	whole := quicHello(t, "video.test", tls.X25519)
	split := quicHello(t, "video.test", tls.X25519MLKEM768)
	nameless, splitNameless := quicHello(t, "", tls.X25519), quicHello(t, "", tls.X25519MLKEM768)
	name := func(tag string) *router.RoutingRule {
		return toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, tag)
	}
	quicOnly := func(tag string) *router.RoutingRule {
		return toOutbound(&router.RoutingRule{Protocol: []string{"quic"}}, tag)
	}
	rest := func(tag string) *router.RoutingRule { return toOutbound(&router.RoutingRule{}, tag) }
	for _, path := range socketPaths {
		for _, c := range []struct {
			name        string
			rules       []*router.RoutingRule
			fakeDNS     bool // the app knows the peer by a FakeDNS address
			hello       [][]byte
			first, want string
		}{
			{"a server's name after a Direct flow", []*router.RoutingRule{name("server"), rest("fallback")}, false, whole, "fallback", "server"},
			{"in two datagrams", []*router.RoutingRule{name("server"), rest("fallback")}, false, split, "fallback", "server"},
			{"in two datagrams, the last one first", []*router.RoutingRule{name("server"), rest("fallback")}, false, [][]byte{split[1], split[0]}, "fallback", "server"},
			{"a Direct name after a server's flow", []*router.RoutingRule{name("fallback"), rest("server")}, false, whole, "server", "fallback"},
			{"a blocked name after a server's flow", []*router.RoutingRule{name("block"), rest("server")}, false, whole, "server", "block"},
			{"a blocked name in two datagrams", []*router.RoutingRule{name("block"), rest("server")}, false, split, "server", "block"},
			{"QUIC itself to a server", []*router.RoutingRule{quicOnly("server"), rest("fallback")}, false, whole, "fallback", "server"},
			{"QUIC itself without a name", []*router.RoutingRule{quicOnly("server"), rest("fallback")}, false, nameless, "fallback", "server"},
			{"QUIC itself without a name in two datagrams", []*router.RoutingRule{quicOnly("server"), rest("fallback")}, false, splitNameless, "fallback", "server"},
			{"QUIC itself to a server by a FakeDNS address", []*router.RoutingRule{quicOnly("server"), rest("fallback")}, true, whole, "fallback", "server"},
			{"a FakeDNS address", []*router.RoutingRule{name("server"), rest("fallback")}, true, whole, "fallback", "server"},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				f, site := newTwoWays(t, path, c.fakeDNS, quicSniffing, c.rules...), quicSite
				if c.fakeDNS {
					site = f.fake("video.test", 443)
				}
				f.send(stunServer, stunRequest)
				f.expect(t, c.first, stunRequest)
				sent := append(append([][]byte{}, c.hello...), shortHeader)
				for _, datagram := range sent {
					f.send(site, datagram)
				}
				if c.want == "block" {
					if tag := f.outboundOf(t, "video.test"); tag != "block" {
						t.Errorf("the connection went to %s", tag)
					}
					f.expectNothing(t, 50*time.Millisecond, "server", "fallback")
					return
				}
				for _, datagram := range sent {
					f.expect(t, c.want, datagram)
				}
				f.expectNothing(t, 50*time.Millisecond, c.first)
				// the socket's first flow still has its peer
				f.send(stunServer, stunRequest)
				f.expect(t, c.first, stunRequest)
			})
		}
	}
}

// The peers of a peer-to-peer app must see its socket at one port. A QUIC peer that the rules send the way of
// the socket's flow stays in it, by its name, without one, and when nothing asks for the names.
func TestAQUICPeerThatGoesTheSameWaySharesTheSocketsPort(t *testing.T) {
	other := stunServer
	other.Port++
	for _, path := range socketPaths {
		for _, c := range []struct {
			name   string
			sniff  []string
			server string
			hello  [][]byte
			atOnce bool // nothing to wait for in the datagram
		}{
			{"by a name", quicSniffing, "", quicHello(t, "peer.test", tls.X25519), true},
			{"by a name in two datagrams", quicSniffing, "", quicHello(t, "peer.test", tls.X25519MLKEM768), false},
			{"without a name", quicSniffing, "", quicHello(t, "", tls.X25519), true},
			{"without a name in two datagrams", quicSniffing, "", quicHello(t, "", tls.X25519MLKEM768), false},
			{"QUIC names not asked for", []string{"fakedns", "http", "tls"}, "video.test", quicHello(t, "video.test", tls.X25519MLKEM768)[:1], true},
			{"sniffing off", nil, "video.test", quicHello(t, "video.test", tls.X25519MLKEM768)[:1], true},
			{"a QUIC server's Retry to a client", quicSniffing, "", [][]byte{serverRetry}, true},
			{"not QUIC", quicSniffing, "", [][]byte{append([]byte{0xc3, 0, 0, 0, 9}, make([]byte, 1200)...)}, true},
		} {
			t.Run(path+"/"+c.name, func(t *testing.T) {
				rules := []*router.RoutingRule{toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, "server"), toOutbound(&router.RoutingRule{}, "fallback")}
				f := newTwoWays(t, path, true, c.sniff, rules...)
				f.send(stunServer, stunRequest)
				port := f.expect(t, "fallback", stunRequest)
				began := time.Now()
				for _, datagram := range c.hello {
					f.send(quicSite, datagram)
				}
				for _, datagram := range c.hello {
					if got := f.expect(t, "fallback", datagram); got != port {
						t.Errorf("the QUIC peer saw the socket at %s, the STUN server at %s", got, port)
					}
				}
				if waited := time.Since(began); c.atOnce && waited > 150*time.Millisecond {
					t.Errorf("a datagram that needs no other one waited %v", waited)
				}
				f.send(other, stunRequest)
				if got := f.expect(t, "fallback", stunRequest); got != port {
					t.Errorf("the next peer saw the socket at %s, the STUN server at %s", got, port)
				}
				f.expectNothing(t, 0, "server")
			})
		}
	}
}

// A ClientHello whose rest does not come tells no name, and 0-RTT data without one neither: what came leaves by
// no outbound, is not kept, and does not stand in the way when the client repeats the ClientHello whole.
func TestANewQUICPeerWithHalfAClientHelloDoesNotLeave(t *testing.T) {
	split := quicHello(t, "video.test", tls.X25519MLKEM768)
	for _, path := range socketPaths {
		for part, half := range [][]byte{split[0], split[1], earlyData} {
			t.Run(path+"/"+[]string{"first half", "second half", "0-RTT data"}[part], func(t *testing.T) {
				f := newTwoWays(t, path, true, quicSniffing,
					toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, "server"), toOutbound(&router.RoutingRule{}, "fallback"))
				f.send(stunServer, stunRequest)
				f.expect(t, "fallback", stunRequest)
				f.send(quicSite, half)
				f.send(quicSite, shortHeader)
				f.expectNothing(t, 400*time.Millisecond, "server", "fallback")
				for _, datagram := range split {
					f.send(quicSite, datagram)
				}
				for _, datagram := range split {
					f.expect(t, "server", datagram)
				}
				f.expectNothing(t, 50*time.Millisecond, "server", "fallback")
			})
		}
	}
}

// A client that lost half of its ClientHello may send 0-RTT data before it repeats it. A flow opened for that data
// by the address would keep the connection. So would one opened by the name that another connection of the socket
// had at the address.
func TestEarlyDataWaitsForTheClientHello(t *testing.T) {
	split := quicHello(t, "video.test", tls.X25519MLKEM768)
	former := quicHello(t, "plain.test", tls.X25519)[0]
	for _, path := range socketPaths {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/known by another name %v", path, known), func(t *testing.T) {
				f := newTwoWays(t, path, true, quicSniffing,
					toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, "server"), toOutbound(&router.RoutingRule{}, "fallback"))
				f.send(stunServer, stunRequest)
				f.expect(t, "fallback", stunRequest)
				if known {
					f.dispatcher.NoteQUICPeer(f.ctx, quicSite, buf.MultiBuffer{buf.FromBytes(former)})
				}
				f.send(quicSite, split[0])
				f.expectNothing(t, 400*time.Millisecond, "server", "fallback")
				sent := [][]byte{earlyData, split[0], split[1], earlyData}
				for _, datagram := range sent {
					f.send(quicSite, datagram)
					f.expectNothing(t, 10*time.Millisecond, "fallback") // time to decide on this one alone
				}
				for _, datagram := range sent {
					f.expect(t, "server", datagram)
				}
				f.expectNothing(t, 50*time.Millisecond, "fallback")
			})
		}
	}
}

// An app connects from one socket to one address twice, for two sites, and the flow of the first connection has
// ended. The second one goes by its own name, also when the socket has a flow to another peer.
func TestASecondSiteAtOneAddressIsRoutedByItsOwnName(t *testing.T) {
	first, second := quicHello(t, "plain.test", tls.X25519)[0], quicHello(t, "video.test", tls.X25519)[0]
	for _, busy := range []bool{false, true} {
		t.Run(fmt.Sprintf("another flow %v", busy), func(t *testing.T) {
			f := newTwoWays(t, "TUN", false, quicSniffing,
				toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, "server"), toOutbound(&router.RoutingRule{}, "fallback"))
			f.send(quicSite, first)
			f.expect(t, "fallback", first)
			f.closeFlow(quicSite)
			if busy {
				f.send(stunServer, stunRequest)
				f.expect(t, "fallback", stunRequest)
			}
			f.send(quicSite, second)
			f.expect(t, "server", second)
			f.expectNothing(t, 50*time.Millisecond, "fallback")
		})
	}
}

// A QUIC peer joined the socket's flow by its name. When that flow has ended, the connection's next datagram has
// no name to read, and still must not leave with the flow that the socket has by then.
func TestAQUICPeerThatJoinedAFlowKeepsItsRouteAfterIt(t *testing.T) {
	hello := quicHello(t, "video.test", tls.X25519)[0]
	relay := net.UDPDestination(net.ParseAddress("203.0.113.30"), 3479)
	f := newTwoWays(t, "TUN", false, quicSniffing,
		toOutbound(&router.RoutingRule{Domain: named(t, "video.test")}, "server"),
		toOutbound(&router.RoutingRule{PortList: &net.PortList{Range: []*net.PortRange{{From: 3479, To: 3479}}}}, "server"),
		toOutbound(&router.RoutingRule{}, "fallback"))
	f.send(relay, stunRequest)
	port := f.expect(t, "server", stunRequest)
	f.send(quicSite, hello)
	if got := f.expect(t, "server", hello); got != port {
		t.Errorf("the QUIC peer left from %s, the socket's flow is at %s", got, port)
	}
	f.closeFlow(relay)
	f.send(stunServer, stunRequest)
	f.expect(t, "fallback", stunRequest)
	f.send(quicSite, shortHeader)
	f.expect(t, "server", shortHeader)
	f.expectNothing(t, 50*time.Millisecond, "fallback")
}

// A rule for the protocol of a socket's QUIC connection, with a server name or without, is no rule for the
// socket's other peers.
func TestAPeerOfAQUICSocketIsNotQUICItself(t *testing.T) {
	for name, hello := range map[string][][]byte{
		"a name":                   quicHello(t, "video.test", tls.X25519),
		"no name":                  quicHello(t, "", tls.X25519),
		"no name in two datagrams": quicHello(t, "", tls.X25519MLKEM768),
	} {
		for _, path := range socketPaths {
			t.Run(path+"/"+name, func(t *testing.T) {
				f := newTwoWays(t, path, true, quicSniffing,
					toOutbound(&router.RoutingRule{Protocol: []string{"quic"}}, "fallback"), toOutbound(&router.RoutingRule{}, "server"))
				connect := func(to net.Destination) (port string) {
					for _, datagram := range hello {
						f.send(to, datagram)
					}
					for _, datagram := range hello {
						port = f.expect(t, "fallback", datagram)
					}
					return port
				}
				port := connect(quicSite)
				f.send(stunServer, stunRequest)
				f.expect(t, "server", stunRequest)
				if got := connect(net.UDPDestination(net.ParseAddress("203.0.113.11"), 443)); got != port {
					t.Errorf("a second QUIC peer saw the socket at %s, the first one at %s", got, port)
				}
			})
		}
	}
}
