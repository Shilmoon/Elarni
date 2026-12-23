package socks_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	stdnet "net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/core"
	featuredns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// A server gives a UDP flow that comes with an id it knows the socket it kept for that id, and ends the flow
// that had it (XUDP): so a flow that lost its connection finds its port again. An app socket can have several
// flows at a time, behind the Apple packet bridge (proxy/tun/udp_moves.go) and behind an ordinary SOCKS inbound
// (transport/internet/udp/moves.go), and each needs an id of its own.

// idCores are a client and the server it goes through, both whole cores, with a relay between them that can cut
// their connections.
type idCores struct {
	mux, bridge bool // the client uses Mux, and serves the packet bridge
	socks       string
	engine      featuredns.FakeDNSEngine

	sync.Mutex
	conns  []stdnet.Conn
	opened int
}

const idUser = "00000000-0000-4000-8000-000000000001"

// eachIDCore runs test behind the Apple packet bridge and an ordinary SOCKS inbound, through a server of each
// protocol that sends the ids, without and with Mux.
func eachIDCore(t *testing.T, test func(t *testing.T, cores *idCores)) {
	made, _ := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	certificate, key := made.ToPEM()
	pin := sha256.Sum256(made.Certificate)
	lines := func(pem []byte) string {
		list, err := json.Marshal(strings.Split(strings.TrimSpace(string(pem)), "\n"))
		if err != nil {
			t.Fatal(err)
		}
		return string(list)
	}
	const vless = `{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + idUser + `","encryption":"none"`
	for _, row := range []struct{ name, protocol, server, client string }{
		{
			"VLESS", "vless",
			`"settings":{"clients":[{"id":"` + idUser + `"}],"decryption":"none"}`,
			`"settings":` + vless + `}]}]}`,
		},
		{
			"VLESS Vision", "vless",
			`"settings":{"clients":[{"id":"` + idUser + `","flow":"xtls-rprx-vision"}],"decryption":"none"},"streamSettings":{"security":"tls",
				"tlsSettings":{"certificates":[{"certificate":` + lines(certificate) + `,"key":` + lines(key) + `}]}}`,
			`"settings":` + vless + `,"flow":"xtls-rprx-vision"}]}]},"streamSettings":{"security":"tls",
				"tlsSettings":{"serverName":"localhost","pinnedPeerCertSha256":"` + hex.EncodeToString(pin[:]) + `"}}`,
		},
		{
			"VMess", "vmess",
			`"settings":{"clients":[{"id":"` + idUser + `"}]}`,
			`"settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"` + idUser + `","security":"aes-128-gcm"}]}]}`,
		},
	} {
		for _, mux := range []bool{false, true} {
			for _, bridge := range []bool{false, true} {
				name := row.name
				if mux {
					name += " with Mux"
				}
				if bridge {
					name += " behind the packet bridge"
				}
				t.Run(name, func(t *testing.T) {
					test(t, newIDCores(t, row.protocol, row.server, row.client, mux, bridge))
				})
			}
		}
	}
}

func newIDCores(t *testing.T, protocol, server, client string, mux, bridge bool) *idCores {
	t.Helper()
	serverPort := lowPort(t)
	startIDCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"dns":{"hosts":{"first.test":"127.0.0.1","second.test":"127.0.0.1","third.test":"127.0.0.1","fourth.test":"127.0.0.1","far.test":"127.0.0.2"}},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"%s",%s}],
		"outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIP","finalRules":[{"action":"allow"}]}}]}`,
		serverPort, protocol, server))
	// A name that a flow's later datagrams go to is looked up by the client's DNS, also in the server: it is the one
	// that the process made last. It has no address for two of the names, whatever the DNS of the machine says.
	socksPort := lowPort(t) // now that the server holds its own
	cores := &idCores{mux: mux, bridge: bridge, socks: fmt.Sprintf("127.0.0.1:%d", socksPort)}
	relay := cores.relay(t, fmt.Sprintf("127.0.0.1:%d", serverPort))
	instance := startIDCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"fakedns":[{"ipPool":"198.18.0.0/15","poolSize":65535}],
		"dns":{"hosts":{"first.test":"#3","second.test":"#3","third.test":"127.0.0.1","fourth.test":"127.0.0.1","far.test":"127.0.0.2"}},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"udp":true,"udpSocketFlows":%t},
			"sniffing":{"enabled":true,"destOverride":["fakedns","http","tls","quic"],"routeOnly":true}}],
		"outbounds":[{"protocol":"%s",%s,"mux":{"enabled":%t}}]}`,
		socksPort, bridge, protocol, fmt.Sprintf(client, relay), mux))
	cores.engine = instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)
	return cores
}

func startIDCore(t *testing.T, config string) *core.Instance {
	t.Helper()
	parsed, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := core.New(parsed)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return instance
}

// lowPort picks a port below the ephemeral ranges: one that the system handed out could go to another process
// before the core listens on it.
func lowPort(t *testing.T) int {
	t.Helper()
	for range 64 {
		port := 20000 + rand.IntN(12000)
		if listener, err := stdnet.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			listener.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

func (c *idCores) relay(t *testing.T, server string) int {
	t.Helper()
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close(); c.cut() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := stdnet.Dial("tcp4", server)
			if err != nil {
				conn.Close()
				continue
			}
			c.Lock()
			c.conns = append(c.conns, conn)
			c.opened++
			c.Unlock()
			go func() { io.Copy(out, conn); out.Close() }()
			go func() { io.Copy(conn, out); conn.Close() }()
		}
	}()
	return listener.Addr().(*stdnet.TCPAddr).Port
}

// cut ends every connection to the server.
func (c *idCores) cut() {
	c.Lock()
	defer c.Unlock()
	for _, conn := range c.conns {
		conn.Close()
	}
	c.conns = nil
}

func (c *idCores) connections() int {
	c.Lock()
	defer c.Unlock()
	return c.opened
}

func (c *idCores) fake(name string, port net.Port) net.Destination {
	return net.UDPDestination(c.engine.GetFakeIPForDomain(name)[0], port)
}

// idPeers are pairs of peers that one flow cannot serve.
var idPeers = []struct {
	name  string
	named bool
	pair  func(t *testing.T, cores *idCores) (first, second net.Destination)
}{
	{"two names", true, func(t *testing.T, cores *idCores) (first, second net.Destination) {
		// the client cannot know that their servers are on one host, so each name has a flow
		a, _ := reflector(t, "127.0.0.1")
		b, _ := reflector(t, "127.0.0.1")
		return cores.fake("first.test", a.Port), cores.fake("second.test", b.Port)
	}},
	{"IPv4 and IPv6", false, func(t *testing.T, cores *idCores) (first, second net.Destination) {
		if probe, err := stdnet.ListenPacket("udp6", "[::1]:0"); err != nil {
			t.Skipf("no IPv6 loopback: %v", err)
		} else {
			probe.Close()
		}
		first, _ = reflector(t, "127.0.0.1")
		second, _ = reflector(t, "::1")
		return first, second
	}},
}

// askBoth sends a datagram to each of the two before it takes an answer, and returns the port each saw the socket at.
func (s *appSocket) askBoth(t *testing.T, first, second net.Destination) (ports [2]string) {
	t.Helper()
	s.send(t, first, "binding request")
	s.send(t, second, "binding request")
	for range 2 {
		from, reported := s.receive(t)
		notePort(t, &ports, from, reported, first, second)
	}
	return ports
}

// askAgain asks the two until each has answered, first the one named first: a datagram that goes into a flow whose
// connection is lost is lost with it.
func (s *appSocket) askAgain(t *testing.T, first, second net.Destination) (ports [2]string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ports[0] == "" || ports[1] == ""; {
		if time.Now().After(deadline) {
			t.Fatalf("no answer after the connection was lost: %v", ports)
		}
		for i, dst := range []net.Destination{first, second} {
			if ports[i] == "" {
				s.send(t, dst, "binding request")
			}
		}
		for {
			from, reported, err := s.receiveWithin(t, 100*time.Millisecond)
			if err != nil {
				break
			}
			notePort(t, &ports, from, reported, first, second)
		}
	}
	return ports
}

func notePort(t *testing.T, ports *[2]string, from net.Destination, reported string, first, second net.Destination) {
	t.Helper()
	_, port, err := stdnet.SplitHostPort(reported)
	if err != nil {
		t.Fatalf("%v answered %q", from, reported)
	}
	switch from {
	case first:
		ports[0] = port
	case second:
		ports[1] = port
	default:
		t.Fatalf("an answer from %v, the app sent to %v and %v", from, first, second)
	}
}

// A socket that talks to two peers over two flows gets every answer of both, each peer sees one port, and the
// flows stay as they are: no datagram opens another connection to the server.
func TestTwoFlowsOfASocketDoNotTakeEachOthersPlaceAtTheServer(t *testing.T) {
	for _, peers := range idPeers {
		t.Run(peers.name, func(t *testing.T) {
			eachIDCore(t, func(t *testing.T, cores *idCores) {
				first, second := peers.pair(t, cores)
				app := associate(t, cores.socks)
				ports := [2]string{app.ask(t, first), app.ask(t, second)}
				for range 10 {
					if again := app.askBoth(t, first, second); again != ports {
						t.Fatalf("the peers saw the socket at %v, then at %v", ports, again)
					}
				}
				if opened := cores.connections(); opened > 2 {
					t.Errorf("%d connections to the server for two flows", opened)
				}
			})
		})
	}
}

// The connection to the server is lost, and with it both flows. The peers find the socket at the ports they
// know, in whatever order the app sends to them again.
func TestTheFlowsOfASocketComeBackToTheirOwnPorts(t *testing.T) {
	for _, peers := range idPeers {
		t.Run(peers.name, func(t *testing.T) {
			eachIDCore(t, func(t *testing.T, cores *idCores) {
				if peers.named && cores.mux {
					t.Skip("the first frame of a Mux flow whose address the core replaced carries no datagram, and so no id")
				}
				if peers.named && !cores.bridge {
					t.Skip("an outbound that fails does not end the association's link when the core replaced its address")
				}
				first, second := peers.pair(t, cores)
				app := associate(t, cores.socks)
				ports := [2]string{app.ask(t, first), app.ask(t, second)}
				for range 3 {
					cores.cut()
					if back := app.askAgain(t, second, first); back != [2]string{ports[1], ports[0]} {
						t.Fatalf("the peers saw the socket at %v, after the connection was lost at %s and %s", ports, back[1], back[0])
					}
				}
			})
		})
	}
}

// quietPeer answers only when the test says so.
type quietPeer struct {
	stdnet.PacketConn
	at net.Destination // as the app knows it
}

func quietPeerAt(t *testing.T, address string) *quietPeer {
	t.Helper()
	conn, err := stdnet.ListenPacket("udp4", address)
	if err != nil {
		t.Skipf("no peer at %s: %v", address, err)
	}
	t.Cleanup(func() { conn.Close() })
	return &quietPeer{conn, net.DestinationFromAddr(conn.LocalAddr())}
}

// hear sends the peer datagrams of the app until it gets one, and returns where from.
func (p *quietPeer) hear(t *testing.T, app *appSocket) stdnet.Addr {
	t.Helper()
	for deadline, data := time.Now().Add(20*time.Second), make([]byte, 2048); time.Now().Before(deadline); {
		app.send(t, p.at, "datagram")
		p.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, from, err := p.ReadFrom(data); err == nil {
			return from
		}
	}
	t.Fatalf("%v gets nothing", p.at)
	return nil
}

// reach sends datagrams to where the peer saw the app until the app gets one of them: a server that gives its socket
// to another flow can lose one. Each that the app gets must be from the peer that sent it.
func (p *quietPeer) reach(t *testing.T, app *appSocket, to stdnet.Addr) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if _, err := p.WriteTo([]byte(p.at.String()), to); err != nil {
			t.Fatal(err)
		}
		for {
			from, sender, err := app.receiveWithin(t, 100*time.Millisecond)
			if err != nil {
				break
			}
			if from.String() != sender {
				t.Fatalf("the app gets a datagram of %v from %v", sender, from)
			}
			if from == p.at {
				return
			}
		}
	}
	t.Fatalf("the app gets nothing from %v", p.at)
}

// The connection to the server is lost while a peer goes on sending, and the app sends to another peer first: the
// server gives the new flow the socket it kept, and with it what the peer of the lost flow sends.
func TestAPeerOfALostFlowIsNotTakenForTheNewOne(t *testing.T) {
	for _, row := range []struct {
		name          string
		first, second string // the FakeDNS name the app knows the peer by, or none
	}{
		{name: "both by address"},
		{name: "a name, then an address", first: "first.test"},
		{name: "two names", first: "first.test", second: "third.test"},
		{name: "an address, then a name", second: "third.test"},
	} {
		t.Run(row.name, func(t *testing.T) {
			eachIDCore(t, func(t *testing.T, cores *idCores) {
				if named := row.first != "" || row.second != ""; named && cores.mux {
					t.Skip("the first frame of a Mux flow whose address the core replaced carries no datagram, and so no id")
				} else if named && !cores.bridge {
					t.Skip("an outbound that fails does not end the association's link when the core replaced its address")
				}
				second, at := quietPeerAt(t, "127.0.0.1:0"), "127.0.0.1:0"
				if row.first == "" && row.second != "" {
					// at the same port, where an answer from an address could be the name's
					at = fmt.Sprintf("127.0.0.2:%d", second.at.Port)
				}
				first := quietPeerAt(t, at)
				if row.first != "" {
					first.at = cores.fake(row.first, first.at.Port)
				}
				if row.second != "" {
					second.at = cores.fake(row.second, second.at.Port)
				}
				app := associate(t, cores.socks)
				old := first.hear(t, app)
				first.reach(t, app, old)
				cores.cut()
				now := second.hear(t, app)
				if now.(*stdnet.UDPAddr).Port != old.(*stdnet.UDPAddr).Port {
					t.Fatalf("the socket was at %v and is at %v", old, now)
				}
				first.reach(t, app, old)
				second.reach(t, app, now)
				first.reach(t, app, first.hear(t, app))
				first.reach(t, app, old)
			})
		})
	}
}

// Two names on two hosts, as of a STUN and a TURN server, share the flow that is lost: the second goes to the server by
// the address that the client looked up, and the server says no name with its answers. Both share the next flow again.
func TestTwoNamesOfALostFlowKeepTheirAnswers(t *testing.T) {
	eachIDCore(t, func(t *testing.T, cores *idCores) {
		if cores.mux {
			t.Skip("the first frame of a Mux flow whose address the core replaced carries no datagram, and so no id")
		} else if !cores.bridge {
			t.Skip("an outbound that fails does not end the association's link when the core replaced its address")
		}
		first := quietPeerAt(t, "127.0.0.1:0")
		second := quietPeerAt(t, fmt.Sprintf("127.0.0.2:%d", first.at.Port))
		first.at, second.at = cores.fake("third.test", first.at.Port), cores.fake("far.test", second.at.Port)
		app := associate(t, cores.socks)
		at := first.hear(t, app)
		ask := func(peer *quietPeer) {
			t.Helper()
			if now := peer.hear(t, app); now.(*stdnet.UDPAddr).Port != at.(*stdnet.UDPAddr).Port {
				t.Fatalf("the socket was at %v and is at %v", at, now)
			}
			peer.reach(t, app, at) // a flow takes a second name once the first has answered
		}
		ask(first)
		ask(second)
		for _, peers := range [][2]*quietPeer{{first, second}, {second, first}} {
			cores.cut()
			if now := peers[0].hear(t, app); now.(*stdnet.UDPAddr).Port != at.(*stdnet.UDPAddr).Port {
				t.Fatalf("the socket was at %v and is at %v", at, now)
			}
			peers[1].reach(t, app, at)
			ask(peers[0])
			ask(peers[1])
		}
	})
}

// Two names on one host share a flow, and a server that looked the first up gives every answer from the host its name.
// The second name's are its own all the same, while a port of the host that no other name stands for is the first's.
func TestASecondNameOnTheHostGetsItsAnswers(t *testing.T) {
	for _, row := range []struct{ name, second, host string }{
		{name: "on the host", second: "fourth.test", host: "127.0.0.1"},
		{name: "elsewhere", second: "far.test", host: "127.0.0.2"},
	} {
		t.Run(row.name, func(t *testing.T) {
			eachIDCore(t, func(t *testing.T, cores *idCores) {
				first, second := quietPeerAt(t, "127.0.0.1:0"), quietPeerAt(t, row.host+":0")
				first.at, second.at = cores.fake("third.test", first.at.Port), cores.fake(row.second, second.at.Port)
				app := associate(t, cores.socks)
				at := first.hear(t, app)
				first.reach(t, app, at) // a flow takes a second name once the first has answered
				now := second.hear(t, app)
				if cores.bridge && now.(*stdnet.UDPAddr).Port != at.(*stdnet.UDPAddr).Port {
					t.Fatalf("the socket was at %v and is at %v", at, now)
				}
				second.reach(t, app, now)
				first.reach(t, app, at)
				if row.host != "127.0.0.1" {
					other := quietPeerAt(t, fmt.Sprintf("127.0.0.1:%d", second.at.Port))
					other.at = net.UDPDestination(first.at.Address, second.at.Port)
					other.reach(t, app, at)
				}
			})
		})
	}
}

// A SOCKS server gets no ids: the app sent to an address in a flow that is over, and what comes from there now is the
// answer of the name it sent to since.
func TestAnAddressOfAnEndedFlowIsTheNamesBehindASOCKSOutbound(t *testing.T) {
	for _, bridge := range []bool{false, true} {
		t.Run(fmt.Sprintf("packet bridge %t", bridge), func(t *testing.T) {
			address := net.UDPDestination(net.ParseAddress("192.0.2.1"), 3478)
			proxy, ended := startRealIPReportingProxy(t, address.Address.IP(), nil)
			socksPort := lowPort(t)
			instance := startIDCore(t, fmt.Sprintf(`{"log":{"loglevel":"none"},"fakedns":[{"ipPool":"198.18.0.0/15","poolSize":65535}],
				"policy":{"levels":{"0":{"connIdle":1}}},
				"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"udp":true,"udpSocketFlows":%t,"userLevel":1},
					"sniffing":{"enabled":true,"destOverride":["fakedns"],"routeOnly":true}}],
				"outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}]}`, socksPort, bridge, proxy))
			cores := &idCores{engine: instance.GetFeature((*featuredns.FakeDNSEngine)(nil)).(featuredns.FakeDNSEngine)}
			app := associate(t, fmt.Sprintf("127.0.0.1:%d", socksPort))
			for i, peer := range []net.Destination{address, cores.fake("first.test", address.Port)} {
				if i > 0 {
					<-ended
				}
				app.send(t, peer, "binding request")
				if from, _ := app.receive(t); from != peer {
					t.Errorf("the answer to a datagram for %v reached the app from %v", peer, from)
				}
			}
		})
	}
}
