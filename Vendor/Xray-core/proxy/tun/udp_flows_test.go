package tun

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	appstats "github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

type udpRoundTripDispatcher struct {
	routing.Dispatcher
	dispatch func(*transport.Link) error
}

func (d *udpRoundTripDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	return d.dispatch(link)
}

// Accounting must preserve the peer of each datagram when one browser socket
// talks to multiple destinations, including the source of each returning packet.
func TestUDPStatsPreservePacketDestinations(t *testing.T) {
	t.Run("small", func(t *testing.T) { testUDPStatsPreservePacketDestinations(t, []byte{42}) })
	t.Run("large", func(t *testing.T) { testUDPStatsPreservePacketDestinations(t, bytes.Repeat([]byte{42}, 32768)) })
}

func testUDPStatsPreservePacketDestinations(t *testing.T, payload []byte) {
	for _, withStats := range []bool{false, true} {
		name := "without_stats"
		if withStats {
			name = "with_stats"
		}
		t.Run(name, func(t *testing.T) {
			source := net.UDPDestination(net.ParseAddress("198.18.0.2"), 40000)
			peers := []net.Destination{
				net.UDPDestination(net.ParseAddress("198.18.0.3"), 50000),
				net.UDPDestination(net.ParseAddress("198.18.0.4"), 60000),
			}
			observed := make(chan *net.Destination, 2)
			replies := make(chan net.Destination, 2)
			done := make(chan struct{})
			var up, down, sessions appstats.Counter
			dispatcher := &udpRoundTripDispatcher{dispatch: func(link *transport.Link) error {
				for i := range peers {
					data, err := link.Reader.ReadMultiBuffer()
					if err != nil {
						return err
					}
					observed <- data[0].UDP
					// Supply the actual peer independently of the received metadata.
					data[0].UDP = &peers[i]
					if err := link.Writer.WriteMultiBuffer(data); err != nil {
						return err
					}
				}
				return nil
			}}
			handler := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: dispatcher, udpSessions: &sessions}
			if withStats {
				handler.uplinkCounter, handler.downlinkCounter = &up, &down
			}
			udp := newUdpConnectionHandler(func(conn net.Conn, destination net.Destination) {
				defer close(done)
				handler.HandleConnection(conn, destination)
			}, func(data []byte, src, dst net.Destination) error {
				if !bytes.Equal(data, payload) || dst != source {
					return errors.New("reply payload or client changed")
				}
				replies <- src
				return nil
			})
			t.Cleanup(func() { udp.Close(); <-done })
			for _, peer := range peers {
				udp.HandlePacket(source, peer, buf.FromBytes(payload))
				select {
				case got := <-observed:
					if got == nil || *got != peer {
						t.Errorf("outgoing packet peer = %v, want %v", got, peer)
					}
				case <-time.After(time.Second):
					t.Fatal("outgoing packet stalled")
				}
				select {
				case got := <-replies:
					if got != peer {
						t.Errorf("reply peer = %v, want %v", got, peer)
					}
				case <-time.After(time.Second):
					t.Fatal("reply stalled")
				}
			}
			<-done
			if sessions.Value() != 0 {
				t.Fatal("completed roundtrip retained its session")
			}
			if want := int64(2 * len(payload)); withStats && (up.Value() != want || down.Value() != want) {
				t.Fatalf("byte counters = %d/%d, want %d/%d", up.Value(), down.Value(), want, want)
			}
		})
	}
}

// fakeFlows is a flow table whose FakeDNS pool is 198.18.0.0/15 and whose names are looked up by real.
func fakeFlows(t *testing.T, real func(net.Address) (net.Address, error), write func(data []byte, src, dst net.Destination)) (*udpConnectionHandler, chan *udpConn) {
	started := make(chan *udpConn, 4)
	handler := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
		started <- conn.(*udpConn)
	}, func(data []byte, src, dst net.Destination) error {
		if write != nil {
			write(data, src, dst)
		}
		return nil
	})
	handler.fake = func(address net.Address) bool {
		if !address.Family().IsIP() {
			return false
		}
		ip := address.IP()
		return len(ip) == 4 && ip[0] == 198 && ip[1]&0xfe == 18
	}
	if real != nil {
		handler.real = func(_ context.Context, fake net.Address) (net.Address, error) { return real(fake) }
	}
	t.Cleanup(handler.Close)
	return handler, started
}

func startedFlow(t *testing.T, started chan *udpConn) *udpConn {
	t.Helper()
	select {
	case conn := <-started:
		return conn
	case <-time.After(time.Second):
		t.Fatal("no flow started")
		return nil
	}
}

// sent reads n datagrams the flow hands its outbound, as "payload to destination".
func sent(t *testing.T, conn *udpConn, n int) []string {
	t.Helper()
	var got []string
	for len(got) < n {
		read := make(chan buf.MultiBuffer, 1)
		go func() {
			mb, _ := conn.ReadMultiBuffer()
			read <- mb
		}()
		select {
		case mb := <-read:
			for _, b := range mb {
				got = append(got, b.String()+" to "+b.UDP.NetAddr())
				b.Release()
			}
		case <-time.After(time.Second):
			t.Fatalf("the outbound got %q, want %d datagrams", got, n)
		}
	}
	return got
}

// One socket that talks to several FakeDNS addresses and to peers (a STUN check of a few servers and then
// the call itself, a game's region probes) is one flow: a flow per fake address left by an outbound socket
// per name, so each STUN server reported another public port and the peer's packets to it were dropped.
// Each name but the first is turned into its address here, and back on the way to the app.
func TestUDPSocketKeepsOneFlowForSeveralFakeAddresses(t *testing.T) {
	type reply struct {
		payload string
		from    net.Destination
	}
	replies := make(chan reply, 8)
	var lookups atomic.Int32
	handler, started := fakeFlows(t, func(fake net.Address) (net.Address, error) {
		lookups.Add(1)
		if fake.String() != "198.18.0.6" {
			return nil, errors.New("no such name")
		}
		return net.ParseAddress("203.0.113.6"), nil
	}, func(data []byte, src, _ net.Destination) {
		replies <- reply{string(data), src}
	})
	udp := func(address string, port net.Port) net.Destination {
		return net.UDPDestination(net.ParseAddress(address), port)
	}
	src := udp("10.0.0.2", 40000)
	first, second, peer := udp("198.18.0.5", 3478), udp("198.18.0.6", 3478), udp("203.0.113.7", 50000)
	handler.HandlePacket(src, first, buf.FromBytes([]byte("a")))
	conn := startedFlow(t, started)
	if got := sent(t, conn, 1); got[0] != "a to 198.18.0.5:3478" {
		t.Fatalf("the first destination changed: %q", got)
	}
	// The name is looked up once; later datagrams to it, on any port, use the answer at once.
	handler.HandlePacket(src, second, buf.FromBytes([]byte("b")))
	if got := sent(t, conn, 1); got[0] != "b to 203.0.113.6:3478" {
		t.Fatalf("the second name reached the outbound as %q", got)
	}
	for payload, dst := range map[string]net.Destination{"c": first, "d": peer, "e": second, "f": udp("198.18.0.6", 3479)} {
		handler.HandlePacket(src, dst, buf.FromBytes([]byte(payload)))
	}
	got := sent(t, conn, 4)
	slices.Sort(got)
	if want := []string{"c to 198.18.0.5:3478", "d to 203.0.113.7:50000", "e to 203.0.113.6:3478", "f to 203.0.113.6:3479"}; !slices.Equal(got, want) {
		t.Fatalf("the outbound got %q, want %q", got, want)
	}
	if n := lookups.Load(); n != 1 {
		t.Fatalf("%d lookups, want 1", n)
	}
	select {
	case extra := <-started:
		t.Fatalf("an extra flow started for %v", extra.dst)
	case <-time.After(50 * time.Millisecond):
	}

	// An answer reaches the app from the address it sent to. A peer at another port of a name's address,
	// which the app learned without the name, keeps its own.
	for _, c := range []struct{ from, want net.Destination }{
		{udp("203.0.113.6", 3478), second},
		{udp("203.0.113.6", 3479), udp("198.18.0.6", 3479)},
		{udp("203.0.113.6", 9), udp("203.0.113.6", 9)},
		{peer, peer},
		{first, first},
	} {
		b := buf.FromBytes([]byte("r"))
		b.UDP = &c.from
		if err := conn.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			t.Fatal(err)
		}
		if r := <-replies; r.from != c.want {
			t.Errorf("a reply from %v reached the app from %v, want %v", c.from, r.from, c.want)
		}
	}
}

// Datagrams sent while a name is looked up wait for the answer and keep their order; a name that is not
// found drops them and is asked again by the next one.
func TestUDPToFakeAddressWaitsForItsName(t *testing.T) {
	answers := make(chan error)
	var lookups atomic.Int32
	handler, started := fakeFlows(t, func(net.Address) (net.Address, error) {
		lookups.Add(1)
		if err := <-answers; err != nil {
			return nil, err
		}
		return net.ParseAddress("203.0.113.6"), nil
	}, nil)
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	peer := net.UDPDestination(net.ParseAddress("203.0.113.7"), 50000)
	named := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478)
	handler.HandlePacket(src, peer, buf.FromBytes([]byte("p")))
	conn := startedFlow(t, started)
	sent(t, conn, 1)

	handler.HandlePacket(src, named, buf.FromBytes([]byte("lost")))
	answers <- errors.New("no such name")
	for dropped := false; !dropped; time.Sleep(time.Millisecond) {
		names := conn.names.Load()
		names.Lock()
		dropped = len(names.waiting) == 0
		names.Unlock()
	}
	for i := range fakeNameBacklog + 3 {
		handler.HandlePacket(src, named, buf.FromBytes([]byte{byte('A' + i)}))
	}
	// The flow's other traffic does not wait for the lookup.
	handler.HandlePacket(src, peer, buf.FromBytes([]byte("q")))
	if got := sent(t, conn, 1); got[0] != "q to 203.0.113.7:50000" {
		t.Fatalf("the outbound got %q while the name was looked up", got)
	}
	answers <- nil
	got := sent(t, conn, fakeNameBacklog)
	for i, datagram := range got {
		if want := string(rune('A'+i)) + " to 203.0.113.6:3478"; datagram != want {
			t.Fatalf("datagram %d is %q, want %q", i, datagram, want)
		}
	}
	if n := lookups.Load(); n != 2 {
		t.Fatalf("%d lookups, want one for the lost datagram and one more", n)
	}
	handler.HandlePacket(src, named, buf.FromBytes([]byte("z")))
	if got := sent(t, conn, 1); got[0] != "z to 203.0.113.6:3478" {
		t.Fatalf("after the backlog the outbound got %q", got)
	}
}

// A flow that ends while a name is looked up takes nothing more, and the socket's next datagram to that
// fake address starts a flow of its own for it, as a first destination.
func TestUDPFlowEndsWhileAFakeNameIsLookedUp(t *testing.T) {
	answers := make(chan struct{})
	handler, started := fakeFlows(t, func(net.Address) (net.Address, error) {
		<-answers
		return net.ParseAddress("203.0.113.6"), nil
	}, nil)
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	named := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478)
	handler.HandlePacket(src, net.UDPDestination(net.ParseAddress("203.0.113.7"), 50000), buf.FromBytes([]byte("p")))
	conn := startedFlow(t, started)
	handler.HandlePacket(src, named, buf.FromBytes([]byte("held")))
	conn.Close()
	close(answers)
	handler.HandlePacket(src, named, buf.FromBytes([]byte("n")))
	next := startedFlow(t, started)
	if next == conn || next.dst != named {
		t.Fatalf("the next flow is for %v", next.dst)
	}
	if got := sent(t, next, 1); got[0] != "n to 198.18.0.6:3478" {
		t.Fatalf("the new flow's outbound got %q", got)
	}
}

// A name the rules send another way than the socket's flow went gets a flow of its own: the datagrams that
// waited for the answer start it, in order, and the later ones follow without another question, also
// after that flow ended. A name the rules send the socket's way stays in the socket's flow. So does none
// over the number of names a flow keeps: each of those gets a flow of its own instead of being dropped.
func TestUDPToAFakeNameWithAnotherRouteStartsItsOwnFlow(t *testing.T) {
	handler, started := fakeFlows(t, func(net.Address) (net.Address, error) {
		return net.ParseAddress("203.0.113.6"), nil
	}, nil)
	asked := make(chan net.Destination, fakeNameLimit+4)
	answers := make(chan bool)
	handler.alike = func(_ context.Context, _ *routing_session.FlowRoute, dst net.Destination) bool {
		asked <- dst
		return <-answers
	}
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	peer := net.UDPDestination(net.ParseAddress("203.0.113.7"), 50000)
	apart := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478)
	shared := net.UDPDestination(net.ParseAddress("198.18.0.7"), 3478)
	handler.HandlePacket(src, peer, buf.FromBytes([]byte("p")))
	socket := startedFlow(t, started)
	if socket.route == nil {
		t.Fatal("the socket's flow has nowhere to note its route")
	}
	sent(t, socket, 1)

	for _, payload := range []string{"1", "2", "3"} {
		handler.HandlePacket(src, apart, buf.FromBytes([]byte(payload)))
	}
	answers <- false
	own := startedFlow(t, started)
	if own.dst != apart || own.route != nil {
		t.Fatalf("the name's flow is for %v, route %v", own.dst, own.route)
	}
	if got := sent(t, own, 3); !slices.Equal(got, []string{"1 to 198.18.0.6:3478", "2 to 198.18.0.6:3478", "3 to 198.18.0.6:3478"}) {
		t.Fatalf("the name's flow got %q", got)
	}
	handler.HandlePacket(src, apart, buf.FromBytes([]byte("4")))
	if got := sent(t, own, 1); got[0] != "4 to 198.18.0.6:3478" {
		t.Fatalf("the name's flow then got %q", got)
	}
	own.Close()
	handler.HandlePacket(src, apart, buf.FromBytes([]byte("5")))
	if again := startedFlow(t, started); again == own || again.dst != apart {
		t.Fatalf("after its flow ended the name's datagram started a flow for %v", again.dst)
	}

	handler.HandlePacket(src, shared, buf.FromBytes([]byte("s")))
	answers <- true
	if got := sent(t, socket, 1); got[0] != "s to 203.0.113.6:3478" {
		t.Fatalf("the socket's flow got %q for a name the rules send its way", got)
	}
	if got := []net.Destination{<-asked, <-asked}; len(asked) != 0 || got[0] != apart || got[1] != shared {
		t.Fatalf("the rules were asked about %v and %d more", got, len(asked))
	}

	// The flow keeps fakeNameLimit names; two are kept already.
	for i := range fakeNameLimit - 2 {
		handler.HandlePacket(src, net.UDPDestination(net.IPAddress([]byte{198, 18, 1 + byte(i/250), byte(i % 250)}), 3478), buf.FromBytes([]byte("n")))
		answers <- true
	}
	sent(t, socket, fakeNameLimit-2)
	over := net.UDPDestination(net.ParseAddress("198.18.9.9"), 3478)
	handler.HandlePacket(src, over, buf.FromBytes([]byte("o")))
	extra := startedFlow(t, started)
	if got := sent(t, extra, 1); extra.dst != over || got[0] != "o to 198.18.9.9:3478" {
		t.Fatalf("the name over the limit started a flow for %v that got %q", extra.dst, got)
	}
}

// A flow that ended before it was routed tells nothing about its names: the ones that waited start flows
// of their own, which are routed by their own names.
func TestUDPFakeNameOfAFlowThatWasNeverRoutedStartsItsOwnFlow(t *testing.T) {
	handler, started := fakeFlows(t, func(net.Address) (net.Address, error) {
		return net.ParseAddress("203.0.113.6"), nil
	}, nil)
	// As the dispatcher answers: once the flow is routed or over.
	handler.alike = func(_ context.Context, flow *routing_session.FlowRoute, _ net.Destination) bool {
		_, _, _, routed := flow.WaitOwnership()
		return routed
	}
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	named := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478)
	handler.HandlePacket(src, net.UDPDestination(net.ParseAddress("203.0.113.7"), 50000), buf.FromBytes([]byte("p")))
	socket := startedFlow(t, started)
	handler.HandlePacket(src, named, buf.FromBytes([]byte("held")))
	socket.route.End()
	own := startedFlow(t, started)
	if got := sent(t, own, 1); own.dst != named || got[0] != "held to 198.18.0.6:3478" {
		t.Fatalf("the flow for %v got %q", own.dst, got)
	}
}

func TestUDPClosingOldSessionPreservesReusedSource(t *testing.T) {
	connections := make(chan net.Conn, 3)
	handler := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
		connections <- conn
	}, func([]byte, net.Destination, net.Destination) error { return nil })
	src := net.UDPDestination(net.LocalHostIP, 40000)
	dst := net.UDPDestination(net.LocalHostIP, 50000)
	open := func() net.Conn {
		handler.HandlePacket(src, dst, buf.FromBytes([]byte("first")))
		select {
		case conn := <-connections:
			var data [16]byte
			if _, err := conn.Read(data[:]); err != nil {
				t.Fatal(err)
			}
			return conn
		case <-time.After(time.Second):
			t.Fatal("session did not start")
			return nil
		}
	}
	old := open()
	old.Close()
	current := open()
	defer current.Close()
	old.Close() // Outbound cleanup and Handler's deferred Close can both run.
	handler.HandlePacket(src, dst, buf.FromBytes([]byte("next")))
	var data [16]byte
	n, err := current.Read(data[:])
	if err != nil || string(data[:n]) != "next" {
		t.Fatalf("old Close interrupted replacement session: %q, %v", data[:n], err)
	}
}

func TestUDPWriteReportsDeviceFailure(t *testing.T) {
	want := errors.New("device closed")
	conn := &udpConn{handler: newUdpConnectionHandler(nil,
		func([]byte, net.Destination, net.Destination) error { return want })}
	if n, err := conn.Write([]byte("reply")); n != 0 || !errors.Is(err, want) {
		t.Fatalf("Write = %d, %v; want 0, device error", n, err)
	}
}

type udpTestDispatcher struct {
	routing.Dispatcher
	link chan *transport.Link
	done chan struct{}
}

func (d *udpTestDispatcher) DispatchLink(_ context.Context, _ net.Destination, link *transport.Link) error {
	defer close(d.done)
	d.link <- link
	for {
		data, err := link.Reader.ReadMultiBuffer()
		buf.ReleaseMulti(data)
		if err != nil {
			return err
		}
	}
}

// Stopping the stack must end UDP sessions whose outbound still waits for packets (Elarni): they would
// otherwise hold their goroutines and slots until the connection idle timeout.
func TestStackShutdownClosesUDPReader(t *testing.T) {
	dispatcher := &udpTestDispatcher{link: make(chan *transport.Link, 1), done: make(chan struct{})}
	handler := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: dispatcher}
	l := newLink()
	l.out = func([]byte) {}
	s := newTestStack(t, l, handler.HandleConnection)
	l.in <- udpPacket(netip.MustParseAddrPort("198.18.0.2:40000"), netip.MustParseAddrPort("198.18.0.3:50000"), []byte{1})
	select {
	case link := <-dispatcher.link:
		t.Cleanup(func() { common.Close(link.Writer) })
	case <-time.After(time.Second):
		t.Fatal("UDP session did not reach dispatcher")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dispatcher.done:
	case <-time.After(time.Second):
		t.Fatal("closed stack retained a blocked UDP session")
	}
}

// Routing hijacks port 53 to the DNS outbound, which drops anything else. One app socket that sends DNS
// and other traffic must reach each through its own flow, routed by its own destination, whichever
// comes first; other destinations still share the socket's flow (full cone).
func TestUDPSocketGetsSeparateFlowForDNS(t *testing.T) {
	for _, dnsFirst := range []bool{true, false} {
		type arrival struct{ flow, peer net.Destination }
		arrivals := make(chan arrival, 8)
		handler := &Handler{ctx: context.Background(), config: &Config{}}
		handler.dispatcher = &udpRoundTripDispatcher{dispatch: func(link *transport.Link) error {
			var flow net.Destination
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				if err != nil {
					return err
				}
				for _, b := range mb {
					if !flow.IsValid() {
						flow = *b.UDP
					}
					arrivals <- arrival{flow, *b.UDP}
				}
				buf.ReleaseMulti(mb)
			}
		}}
		udp := newUdpConnectionHandler(handler.HandleConnection, func([]byte, net.Destination, net.Destination) error { return nil })
		source := net.UDPDestination(net.ParseAddress("198.18.0.2"), 40000)
		dns := net.UDPDestination(net.ParseAddress("198.18.0.3"), 53)
		web := net.UDPDestination(net.ParseAddress("198.18.0.4"), 443)
		peer := net.UDPDestination(net.ParseAddress("198.18.0.5"), 3478)
		order := []net.Destination{web, dns, peer, web, dns}
		want := map[net.Destination]net.Destination{dns: dns, web: web, peer: web}
		if dnsFirst {
			order = []net.Destination{dns, web, peer, dns, web}
		}
		for _, dst := range order {
			udp.HandlePacket(source, dst, buf.FromBytes([]byte("x")))
			select {
			case got := <-arrivals:
				if got.peer != dst || got.flow != want[dst] {
					t.Errorf("DNS first %v: datagram to %v went to the flow of %v", dnsFirst, dst, got.flow)
				}
			case <-time.After(time.Second):
				t.Fatalf("DNS first %v: datagram to %v reached no flow", dnsFirst, dst)
			}
		}
		udp.Close()
	}
}
