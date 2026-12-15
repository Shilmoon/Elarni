package xdns

import (
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestNewDOHResolverRejectsUnsupportedCongestionAndExcessWorkers(t *testing.T) {
	// Unsupported congestion ("brutal" instead of "force-brutal") must return error, never panic.
	if _, err := NewDOHResolver(&ResolverProto{
		Worker:    1,
		TlsConfig: &tls.Config{NextProtocol: []string{"h3"}},
		QuicConfig: &internet.QuicParams{
			Congestion: "brutal",
		},
	}, nil); err == nil {
		t.Fatal("expected unsupported congestion control to fail")
	}

	// Excess worker count must be rejected before spawning goroutines.
	if _, err := NewDOHResolver(&ResolverProto{
		Worker:    maxResolverWorkers + 1,
		TlsConfig: &tls.Config{},
	}, nil); err == nil {
		t.Fatal("expected excessive DOH worker count to fail")
	}
}

func TestNewTCPResolverRejectsExcessWorkers(t *testing.T) {
	if _, err := NewTCPResolver(&ResolverProto{
		Worker: maxResolverWorkers + 1,
	}, nil); err == nil {
		t.Fatal("expected excessive TCP worker count to fail")
	}
}

// The socket of a UDP resolver is not connected, so any host can send to it: only datagrams from the
// resolver's address are answers. A dialerProxy stream, which has one peer, comes with a placeholder address.
func TestUDPResolverTakesDatagramsFromItsResolverOnly(t *testing.T) {
	listen := func() gonet.PacketConn {
		conn, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	server, stranger := listen(), listen()
	for _, tc := range []struct {
		name  string
		dest  gonet.Addr
		first string
	}{
		{"resolver address", server.LocalAddr(), "from the resolver"},
		{"placeholder of a dialerProxy stream", &gonet.UDPAddr{IP: []byte{0, 0, 0, 0}}, "from a stranger"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var local gonet.PacketConn
			dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
				local = listen()
				return &net.PacketConnWrapper{PacketConn: local, Dest: tc.dest}, nil
			}}
			resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: server.LocalAddr().String()}, dialer)
			if err != nil {
				t.Fatal(err)
			}
			defer resolver.Close()
			for _, from := range []struct {
				conn gonet.PacketConn
				text string
			}{{stranger, "from a stranger"}, {server, "from the resolver"}} {
				if _, err := from.conn.WriteTo([]byte(from.text), local.LocalAddr()); err != nil {
					t.Fatal(err)
				}
			}
			read := make(chan string, 1)
			go func() {
				b := make([]byte, 4096)
				n, _ := resolver.Read(b)
				read <- string(b[:n])
			}()
			select {
			case got := <-read:
				if got != tc.first {
					t.Fatalf("the first datagram read is %q, want %q", got, tc.first)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no datagram read")
			}
		})
	}
}

// enteredResolver tells of every Send before it passes it on.
type enteredResolver struct {
	Resolver
	entered chan struct{}
}

func (r *enteredResolver) Send(p []byte) {
	r.entered <- struct{}{}
	r.Resolver.Send(p)
}

// closeEndsABlockedWrite has the one worker of resolver wait for an answer that never comes, blocks a second
// write on it, and closes the client: Close returns, and the write with it.
func closeEndsABlockedWrite(t *testing.T, resolver Resolver, queried <-chan struct{}) {
	t.Helper()
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{}, 8)
	c := newClient([]*Domain{domain}, []Resolver{&enteredResolver{resolver, entered}}, 0)
	if _, err := c.WriteTo([]byte("first"), nil); err != nil {
		t.Fatal(err)
	}
	await(t, entered, "the first write never reached the resolver")
	await(t, queried, "the first query never reached the server")
	blocked := make(chan error, 1)
	go func() {
		_, err := c.WriteTo([]byte("second"), nil)
		blocked <- err
	}()
	await(t, entered, "the second write never reached the resolver")

	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	await(t, closed, "Close waits for the write its busy resolver blocks")
	select {
	case err := <-blocked:
		if err != io.ErrClosedPipe {
			t.Fatalf("the blocked write returned %v, want %v", err, io.ErrClosedPipe)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the blocked write outlived Close")
	}
}

func TestClientCloseEndsAWriteBlockedOnABusyTCPResolver(t *testing.T) {
	server := newSilentDNSOverTCP(t, func(int) bool { return false })
	resolver, err := newTCPResolver(&ResolverProto{Type: "tcp", Addr: server.addr, Worker: 1}, loopbackTCPDialer(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	closeEndsABlockedWrite(t, resolver, server.queried)
}

func TestClientCloseEndsAWriteBlockedOnABusyDOHResolver(t *testing.T) {
	queried, release := make(chan struct{}, 8), make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		queried <- struct{}{}
		<-release
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	resolver, err := NewDOHResolver(&ResolverProto{
		Type:      "https",
		Addr:      server.URL + "/dns-query",
		Worker:    1,
		TlsConfig: &tls.Config{AllowInsecure: true},
	}, loopbackTCPDialer())
	if err != nil {
		t.Fatal(err)
	}
	closeEndsABlockedWrite(t, resolver, queried)
}

// notedPacketConn reads nothing until Close and tells of each Close, WriteTo and ReadFrom call.
type notedPacketConn struct {
	inertPacketConn
	closed chan struct{}
	wrote  chan struct{}
	reads  atomic.Int32
}

func newNotedPacketConn() *notedPacketConn {
	return &notedPacketConn{
		inertPacketConn: inertPacketConn{done: make(chan struct{})},
		closed:          make(chan struct{}, 8),
		wrote:           make(chan struct{}, 8),
	}
}

func (c *notedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.reads.Add(1)
	return c.inertPacketConn.ReadFrom(p)
}

func (c *notedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.wrote <- struct{}{}
	return c.inertPacketConn.WriteTo(p, addr)
}

func (c *notedPacketConn) Close() error {
	err := c.inertPacketConn.Close()
	c.closed <- struct{}{}
	return err
}

// die closes the socket under the resolver and returns once the resolver has dropped it: its receive loop
// closes the socket once more as it ends.
func (c *notedPacketConn) die(t *testing.T) {
	t.Helper()
	c.Close()
	await(t, c.closed, "the socket was not closed")
	await(t, c.closed, "the resolver did not drop its dead socket")
}

// The redial of a dead socket ran under the lock Close takes, so Close waited for the dial. It does not now,
// and the socket of a dial that ends after Close is closed without a reader.
func TestUDPResolverCloseDoesNotWaitForARedial(t *testing.T) {
	first, second := newNotedPacketConn(), newNotedPacketConn()
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	dialing, release := make(chan struct{}), make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free)
	var dials atomic.Int32
	dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
		}
		close(dialing)
		<-release
		return &net.PacketConnWrapper{PacketConn: second, Dest: dest}, nil
	}}
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	first.die(t)
	sent := make(chan struct{})
	go func() {
		resolver.Send([]byte("query"))
		close(sent)
	}()
	await(t, dialing, "a send on a dead socket did not redial")

	closed := make(chan struct{})
	go func() {
		resolver.Close()
		close(closed)
	}()
	await(t, closed, "Close waits for the redial")
	free()
	await(t, sent, "the send outlived its redial")
	await(t, second.closed, "the socket of a redial that ended after Close is still open")
	if second.reads.Load() != 0 || len(second.wrote) != 0 {
		t.Errorf("the socket of a redial that ended after Close was read %d times and written %d times", second.reads.Load(), len(second.wrote))
	}
}

// The client's Close waited for a redial that one of its sends was in: for the poll loop's, which Close
// joins, with the write behind it. The wait of a send for a redial ends with the resolver now.
func TestClientCloseDoesNotWaitForAUDPRedial(t *testing.T) {
	for _, owner := range []string{"a write", "the poll loop"} {
		t.Run("of "+owner, func(t *testing.T) {
			first, second := newNotedPacketConn(), newNotedPacketConn()
			dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
			dialing, release := make(chan struct{}), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			t.Cleanup(free)
			var dials atomic.Int32
			dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
				}
				close(dialing)
				<-release
				return &net.PacketConnWrapper{PacketConn: second, Dest: dest}, nil
			}}
			resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, dialer)
			if err != nil {
				t.Fatal(err)
			}
			domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
			if err != nil {
				t.Fatal(err)
			}
			c := newClient([]*Domain{domain}, []Resolver{resolver}, 0)
			first.die(t)
			wrote := make(chan error, 1)
			if owner == "a write" {
				go func() {
					_, err := c.WriteTo([]byte("ping"), nil)
					wrote <- err
				}()
			} else {
				// the poll loop starts on the first wakeup and sends on the second
				wrote <- io.ErrClosedPipe
				c.poolCh <- struct{}{}
				c.poolCh <- struct{}{}
			}
			await(t, dialing, "a send on a dead socket did not redial")

			closed := make(chan struct{})
			go func() {
				c.Close()
				close(closed)
			}()
			await(t, closed, "Close waits for the redial")
			select {
			case err := <-wrote:
				if err != io.ErrClosedPipe {
					t.Fatalf("the write in the redial returned %v, want %v", err, io.ErrClosedPipe)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the write waits for the redial after Close")
			}
			free()
			await(t, second.closed, "the socket of a redial that ended after Close is still open")
			if second.reads.Load() != 0 || len(second.wrote) != 0 {
				t.Errorf("the socket of a redial that ended after Close was read %d times and written %d times", second.reads.Load(), len(second.wrote))
			}
		})
	}
}

// A send on a dead socket dials a new one and goes out on it, to the address of the new dial. The receive
// loop of the client asks for the address meanwhile, with no lock of its own.
func TestUDPResolverRedialsADeadSocket(t *testing.T) {
	first, second := newNotedPacketConn(), newNotedPacketConn()
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	moved := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 54), Port: 53}
	var dials atomic.Int32
	dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
		}
		return &net.PacketConnWrapper{PacketConn: second, Dest: moved}, nil
	}}
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				resolver.Addr()
			}
		}
	}()
	first.die(t)
	resolver.Send([]byte("query"))
	await(t, second.wrote, "the query did not go out on the new socket")
	close(stop)
	<-stopped
	if addr := resolver.Addr(); addr.String() != moved.String() || dials.Load() != 2 {
		t.Fatalf("address %v after %d dials, want %v after 2", addr, dials.Load(), moved)
	}
}

// Close returns when the client's goroutines have ended: a read after it fails at once.
func TestClientCloseJoinsItsGoroutines(t *testing.T) {
	before := runtime.NumGoroutine()
	h := newClientHarness(t, 2, TypeTXT)
	h.roundTrip("ping") // the first answer starts the poll loop
	if err := h.c.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case _, open := <-h.c.readCh:
		if open {
			t.Fatal("a packet after Close")
		}
	default:
		t.Fatal("Close returned before the receive loops ended")
	}
	if _, _, err := h.c.ReadFrom(make([]byte, 16)); err != io.ErrClosedPipe {
		t.Fatalf("a read after Close returned %v, want %v", err, io.ErrClosedPipe)
	}
	if err := h.c.Close(); err != nil {
		t.Fatal(err)
	}
	await(t, h.readEnded, "ReadFrom still waits after Close")
	for deadline := time.Now().Add(2 * time.Second); runtime.NumGoroutine() > before; runtime.Gosched() {
		if time.Now().After(deadline) {
			t.Fatalf("%d goroutines after Close, %d before the client", runtime.NumGoroutine(), before)
		}
	}
}
