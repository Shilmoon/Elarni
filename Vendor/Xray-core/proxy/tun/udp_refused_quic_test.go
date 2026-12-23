package tun

import (
	"bytes"
	"context"
	"crypto/tls"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	udp_proto "github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/vless"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/udp"
)

// quicInitial returns the first datagram a QUIC client sends for the server name.
func quicInitial(t *testing.T, name string) []byte {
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
	go quic.Dial(ctx, client, server.LocalAddr(), &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h3"}, CurvePreferences: []tls.CurveID{tls.X25519}}, nil)
	packet := make([]byte, 2048)
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := server.ReadFrom(packet)
	if err != nil {
		t.Fatal(err)
	}
	return packet[:n]
}

// Vision refuses QUIC, which ends the flow, and the app goes on sending until it falls back to TCP. The rules
// send the connection to the Vision server by its name and as QUIC, which its first datagram tells, or its
// address (FakeDNS, a SOCKS domain) and that datagram together, and everything else Direct. Its
// next datagrams, most of them without a readable name, must be refused as well, also when the app's socket has
// a Direct flow to another peer by then: by its address alone the connection would belong in that flow. Through
// a whole core, for the TUN, the sockets of the Apple packet bridge and the association of a SOCKS inbound.
func TestARefusedQUICConnectionNeverLeavesAnotherWay(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	site := net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	peer := net.UDPDestination(net.ParseAddress("203.0.113.20"), 3478)
	initial, binding := quicInitial(t, "video.test"), []byte("binding request")
	short := append([]byte{0x40}, bytes.Repeat([]byte{7}, 60)...)
	unreadable := bytes.Clone(initial)
	unreadable[len(unreadable)-1] ^= 1

	address := func(*fakeNameCore) net.Destination { return site }
	fake := func(f *fakeNameCore) net.Destination { return f.fake("video.test", 443) }
	domain := func(*fakeNameCore) net.Destination { return net.UDPDestination(net.DomainAddress("video.test"), 443) }
	type sender func(dst net.Destination, b *buf.Buffer)
	// what an inbound tells the dispatcher of the app's socket
	inbound := func(f *fakeNameCore) context.Context {
		ctx := context.WithValue(context.Background(), core.XrayKey(1), f.instance)
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "socks", Source: src})
		return session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"fakedns", "http", "tls", "quic"},
		}})
	}
	for _, path := range []struct {
		name string
		open func(t *testing.T, f *fakeNameCore) sender
	}{
		{"TUN", func(_ *testing.T, f *fakeNameCore) sender {
			return func(dst net.Destination, b *buf.Buffer) { f.udp.HandlePacket(src, dst, b) }
		}},
		{"Apple packet bridge", func(t *testing.T, f *fakeNameCore) sender {
			ctx := inbound(f)
			socket := NewSocketFlows(ctx).Open(ctx, src, func(ctx context.Context, dst net.Destination, link *transport.Link) {
				_ = f.dispatcher.DispatchLink(session.SubContextFromMuxInbound(ctx), dst, link)
			}, func([]byte, net.Destination) {})
			t.Cleanup(socket.Close)
			return socket.Send
		}},
		{"SOCKS association", func(t *testing.T, f *fakeNameCore) sender {
			ctx := inbound(f)
			association := udp.NewDispatcher(f.dispatcher, func(_ context.Context, packet *udp_proto.Packet) { packet.Payload.Release() })
			t.Cleanup(association.RemoveRay)
			return func(dst net.Destination, b *buf.Buffer) {
				b.UDP = &dst
				association.Dispatch(ctx, site, b)
			}
		}},
	} {
		for _, c := range []struct {
			name string
			busy bool
			site func(f *fakeNameCore) net.Destination
		}{
			{"only this connection", false, address},
			{"with a Direct flow", true, address},
			{"FakeDNS, only this connection", false, fake},
			{"FakeDNS, with a Direct flow", true, fake},
			{"a domain, only this connection", false, domain},
			{"a domain, with a Direct flow", true, domain},
		} {
			if path.name == "SOCKS association" && strings.HasPrefix(c.name, "FakeDNS") {
				continue // the refused flow stays open there and takes the rest until it is idle
			}
			t.Run(path.name+"/"+c.name, func(t *testing.T) {
				// Direct sends everything here, wherever the app sent it.
				direct, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer direct.Close()
				left := make(chan []byte, 256)
				go func() {
					for {
						data := make([]byte, 2048)
						n, _, err := direct.ReadFrom(data)
						if err != nil {
							return
						}
						left <- data[:n]
					}
				}()
				f := newFakeNameCore(t, nil,
					&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "vision"}, Domain: named(t, "video.test"), Protocol: []string{"quic"}},
					&router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: "fallback"}, Networks: []net.Network{net.Network_UDP}})
				at := net.DestinationFromAddr(direct.LocalAddr())
				for tag, settings := range map[string]*serial.TypedMessage{
					"vision": serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(net.LocalHostIP), Port: 9,
						User: &protocol.User{Account: serial.ToTypedMessage(&vless.Account{Id: "66ad4540-b58c-4ad2-9926-ea63445a9b57", Flow: vless.XRV, Encryption: "none"})},
					}}),
					"fallback": serial.ToTypedMessage(&freedom.Config{DestinationOverride: &freedom.DestinationOverride{
						Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(at.Address), Port: uint32(at.Port)},
					}}),
				} {
					if err := core.AddOutboundHandler(f.instance, &core.OutboundHandlerConfig{Tag: tag, ProxySettings: settings}); err != nil {
						t.Fatal(err)
					}
				}
				send, site, busy := path.open(t, f), c.site(f), c.busy
				flows := func(outbound string) (n int) {
					_, _, entries := f.dispatcher.RecentConnections(0)
					for _, entry := range entries {
						if entry.Outbound == outbound {
							n++
						}
					}
					return n
				}
				// refused sends a datagram of the connection until Vision has refused one more flow: one that
				// arrives while the flow before it ends goes with that flow.
				refused := func(what string, data []byte) {
					t.Helper()
					before := flows("vision")
					for deadline := time.Now().Add(5 * time.Second); flows("vision") == before; {
						send(site, buf.FromBytes(bytes.Clone(data)))
						select {
						case <-left:
							t.Fatalf("%s left Direct", what)
						case <-time.After(20 * time.Millisecond):
						}
						if time.Now().After(deadline) {
							t.Fatalf("%s was not routed", what)
						}
					}
				}
				toPeer := func() {
					t.Helper()
					send(peer, buf.FromBytes(bytes.Clone(binding)))
					select {
					case data := <-left:
						if !bytes.Equal(data, binding) {
							t.Fatal("a datagram of the refused connection left Direct")
						}
					case <-time.After(5 * time.Second):
						t.Fatal("the socket's other peer was not reached")
					}
				}
				refused("the first datagram", initial)
				if busy {
					toPeer()
				}
				refused("a short header", short)
				refused("an Initial without a readable name", unreadable)
				refused("the first datagram again", initial)
				if busy {
					toPeer()
					if n := flows("fallback"); n != 1 {
						t.Errorf("the socket's other peer had %d flows, want 1", n)
					}
				}
			})
		}
	}
}

// A QUIC connection whose flow ended goes on in the flow its socket has to another peer by then, when the rules
// send its name there too: both servers see the socket at one port.
func TestAResumedQUICConnectionSharesTheFlowOfItsRoute(t *testing.T) {
	first, _ := reflector(t, "127.0.0.1")
	second, _ := reflector(t, "127.0.0.1")
	f := newFakeNameCore(t, nil)
	src := net.UDPDestination(net.ParseAddress("198.51.100.254"), 40000)
	f.udp.HandlePacket(src, first, buf.FromBytes(quicInitial(t, "video.test")))
	select {
	case <-f.replies:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer to the first datagram")
	}
	f.udp.RLock()
	flow := f.udp.udpConns[flowKey(src, first)]
	f.udp.RUnlock()
	flow.Close()
	port := f.ask(t, src, second)
	if resumed := f.ask(t, src, first); resumed != port {
		t.Errorf("the connection went on from port %s, the socket's flow is at %s", resumed, port)
	}
}
