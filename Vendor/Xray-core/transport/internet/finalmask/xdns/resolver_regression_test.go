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

func (r *enteredResolver) Send(p []byte, deadline time.Time, depart func() error) error {
	r.entered <- struct{}{}
	return r.Resolver.Send(p, deadline, depart)
}

// atOnce is the turn to leave of a query that no account holds back.
func atOnce() error { return nil }

// closeEndsABlockedWrite has the one worker of resolver wait for an answer that never comes and blocks the
// send of a second write on it, with a third write queued behind. The writes themselves did not wait. The
// questions expire all the same, the one in the blocked send too, and return their credits; Close then returns,
// with the pacer that was in that send, and returns the credits that are left, each once: those of another
// client of the resolver stay out. A write after Close fails.
func closeEndsABlockedWrite(t *testing.T, resolver Resolver, queried <-chan struct{}) {
	t.Helper()
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// the clock is the real one, which the resolver has, moved ahead by what the test adds
	clock := &testClock{t: time.Now()}
	a := newAccount(roomy(), clock.now)
	a.sweepEvery = time.Millisecond
	entered := make(chan struct{}, 8)
	c := newTestClient(a, domain, 0, &enteredResolver{resolver, entered})
	silent := &fakeResolver{addr: &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}, answers: make(chan []byte), closeCh: make(chan struct{})}
	other := newTestClient(a, domain, 0, silent)
	defer other.Close()
	ask := func(c *xdnsClient, payload string) {
		t.Helper()
		if _, err := c.WriteTo([]byte(payload), nil); err != nil {
			t.Fatal(err)
		}
	}
	unanswered := func(want int, why string) {
		t.Helper()
		eventually(t, why, func() bool { return a.stats().inFlight == want })
	}
	ask(c, "first")
	await(t, entered, "the first write never reached the resolver")
	await(t, queried, "the first query never reached the server")
	ask(c, "second")
	await(t, entered, "the second write never reached the resolver")
	ask(c, "third")
	ask(other, "fourth")
	eventually(t, "the question of the other client was not sent", func() bool { return silent.sends() == 1 })
	unanswered(4, "the four questions do not have their credits")

	clock.advance(pendingTTL)
	unanswered(0, "questions keep their credits past their expiry while the pacer is in a blocked send")
	ask(c, "fifth")
	ask(other, "sixth")
	ask(other, "seventh")
	eventually(t, "the questions of the other client were not sent", func() bool { return silent.sends() == 3 })

	closed := make(chan struct{})
	go func() {
		c.Close()
		close(closed)
	}()
	await(t, closed, "Close waits for the send its busy resolver blocks")
	if _, err := c.WriteTo([]byte("late"), nil); err != io.ErrClosedPipe {
		t.Fatalf("a write after Close returned %v, want %v", err, io.ErrClosedPipe)
	}
	if s := a.stats(); s.queued != 0 || s.inFlight != 2 || s.clients != 1 || s.reserved != 7 || s.released != 5 {
		t.Fatalf("after Close: %+v, want 5 of 7 credits back, the two of the other client out, and that client", s)
	}
	other.Close()
	if s := a.stats(); s.queued != 0 || s.inFlight != 0 || s.clients != 0 || s.released != 7 {
		t.Fatalf("after Close of both clients: %+v, want no question unanswered and no client", s)
	}
}

// A question that its resolver did not send waits for no answer and returns its credit at once: sends that
// fail do not use up the room of a resolver.
func TestQuestionThatDidNotLeaveReturnsItsCredit(t *testing.T) {
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	for name, dialer := range map[string]func(t *testing.T) (*finalmask.Dialer, func()){
		"after a redial that failed": func(t *testing.T) (*finalmask.Dialer, func()) {
			first := newNotedPacketConn()
			var dials atomic.Int32
			return &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
				}
				return nil, io.ErrUnexpectedEOF
			}}, func() { first.die(t) }
		},
		"after a write that failed": func(*testing.T) (*finalmask.Dialer, func()) {
			return &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
				return &net.PacketConnWrapper{PacketConn: &refusingPacketConn{closed: make(chan struct{})}, Dest: dest}, nil
			}}, func() {}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dialer, breakSocket := dialer(t)
			resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, dialer)
			if err != nil {
				t.Fatal(err)
			}
			domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
			if err != nil {
				t.Fatal(err)
			}
			l := roomy()
			l.InFlight, l.EndpointInFlight = 2, 2
			a := newAccount(l, time.Now)
			c := newTestClient(a, domain, 0, resolver)
			defer c.Close()
			breakSocket()
			for k := range 6 {
				if k%2 == 0 {
					eventually(t, "the questions that were not sent keep their credits", func() bool {
						s := a.stats()
						return s.queued == 0 && s.inFlight == 0
					})
				}
				if _, err := c.WriteTo([]byte("ping"), nil); err != nil {
					t.Fatalf("write %d, with room for two unanswered questions and none sent: %v", k, err)
				}
			}
			c.Close()
			if s := a.stats(); s.queued != 0 || s.inFlight != 0 || s.reserved != 6 || s.released != 6 {
				t.Fatalf("after Close: %+v, want 6 credits taken and returned", s)
			}
		})
	}
}

// busyResolvers are a TCP and a DoH resolver whose one worker gets no answer to its query, and what tells of
// each query that reaches the server.
var busyResolvers = map[string]func(t *testing.T) (Resolver, <-chan struct{}){
	"TCP": func(t *testing.T) (Resolver, <-chan struct{}) {
		server := newSilentDNSOverTCP(t, func(int) bool { return false })
		resolver, err := newTCPResolver(&ResolverProto{Type: "tcp", Addr: server.addr, Worker: 1}, loopbackTCPDialer(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		return resolver, server.queried
	},
	"DoH": func(t *testing.T) (Resolver, <-chan struct{}) {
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
		return resolver, queried
	},
}

func TestClientCloseEndsAWriteBlockedOnABusyTCPResolver(t *testing.T) {
	resolver, queried := busyResolvers["TCP"](t)
	closeEndsABlockedWrite(t, resolver, queried)
}

func TestClientCloseEndsAWriteBlockedOnABusyDOHResolver(t *testing.T) {
	resolver, queried := busyResolvers["DoH"](t)
	closeEndsABlockedWrite(t, resolver, queried)
}

// A resolver takes no query whose deadline has passed, with a worker that waits for one either; one whose
// workers are busy takes a query until its deadline and no longer; and none takes one after Close.
func TestResolverTakesNoQueryAfterItsDeadline(t *testing.T) {
	for name, busy := range busyResolvers {
		t.Run(name, func(t *testing.T) {
			resolver, queried := busy(t)
			time.Sleep(10 * time.Millisecond) // the worker has started and waits for a query
			for range 20 {
				if err := resolver.Send([]byte("expired"), time.Now().Add(-time.Second), atOnce); err != errSendDeadline {
					t.Fatalf("a query past its deadline, with a worker that waits for one, returned %v, want %v", err, errSendDeadline)
				}
			}
			if err := resolver.Send([]byte("held"), time.Time{}, atOnce); err != nil {
				t.Fatal(err)
			}
			await(t, queried, "the first query never reached the server")
			if err := resolver.Send([]byte("late"), time.Now().Add(10*time.Millisecond), atOnce); err != errSendDeadline {
				t.Fatalf("a query to a busy resolver returned %v, want %v", err, errSendDeadline)
			}
			resolver.Close()
			if err := resolver.Send([]byte("after Close"), time.Time{}, atOnce); err != io.ErrClosedPipe || len(queried) != 0 {
				t.Fatalf("a query after Close returned %v, and %d more queries reached the server", err, len(queried))
			}
		})
	}
}

// A UDP resolver tells of a query that did not leave: past its deadline, without a socket after a redial that
// failed, when a redial outlasts the deadline, when the write fails, and after Close. The query takes its turn
// to leave only when all that is left is the write.
func TestUDPResolverTellsOfAQueryThatDidNotLeave(t *testing.T) {
	turns := 0
	turn := func() error {
		turns++
		return nil
	}
	first := newNotedPacketConn()
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	release := make(chan struct{})
	var dials atomic.Int32
	dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		switch dials.Add(1) {
		case 1:
			return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
		case 2:
			return nil, io.ErrUnexpectedEOF
		}
		<-release
		return &net.PacketConnWrapper{PacketConn: &refusingPacketConn{closed: make(chan struct{})}, Dest: dest}, nil
	}}
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	if err := resolver.Send([]byte("query"), time.Now().Add(-time.Second), turn); err != errSendDeadline || len(first.wrote) != 0 {
		t.Fatalf("a query past its deadline returned %v and %d were written, want %v and none", err, len(first.wrote), errSendDeadline)
	}
	first.die(t)
	if err := resolver.Send([]byte("query"), time.Time{}, turn); err != errNoSocket {
		t.Fatalf("a query after a redial that failed returned %v, want %v", err, errNoSocket)
	}
	if err := resolver.Send([]byte("query"), time.Now().Add(10*time.Millisecond), turn); err != errSendDeadline {
		t.Fatalf("a query during a redial that outlasts its deadline returned %v, want %v", err, errSendDeadline)
	}
	if turns != 0 {
		t.Fatalf("%d queries that had no socket, or no time, took their turn to leave", turns)
	}
	close(release)
	if err := resolver.Send([]byte("query"), time.Time{}, turn); err == nil || err.Error() != "refused" {
		t.Fatalf("a query whose write failed returned %v, want the error of the write", err)
	}
	resolver.Close()
	if err := resolver.Send([]byte("query"), time.Time{}, turn); err != io.ErrClosedPipe || turns != 1 {
		t.Fatalf("a query after Close returned %v, want %v, and %d queries took their turn, want the one that was written", err, io.ErrClosedPipe, turns)
	}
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
		resolver.Send([]byte("query"), time.Time{}, atOnce)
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

// The client's Close waited for a redial that one of its sends was in. The pacer, which Close joins, sends
// what a write and the poll loop queue: its wait for a redial ends with the resolver.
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
			c := newTestClient(newAccount(roomy(), time.Now), domain, 0, resolver)
			first.die(t)
			if owner == "a write" {
				if _, err := c.WriteTo([]byte("ping"), nil); err != nil {
					t.Fatal(err)
				}
			} else {
				// the poll loop starts on the first wakeup and sends on the second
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
			if _, err := c.WriteTo([]byte("late"), nil); err != io.ErrClosedPipe {
				t.Fatalf("a write after Close returned %v, want %v", err, io.ErrClosedPipe)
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
	resolver.Send([]byte("query"), time.Time{}, atOnce)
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

// heldPacketConn holds every write until release or Close, as the full pipe of a dialerProxy stream does,
// and its write deadline does nothing, as theirs. A write that ends with release tells of it on wrote.
type heldPacketConn struct {
	*notedPacketConn
	entered chan struct{}
	release chan struct{}
}

func newHeldPacketConn() *heldPacketConn {
	return &heldPacketConn{newNotedPacketConn(), make(chan struct{}, 8), make(chan struct{})}
}

func (c *heldPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.entered <- struct{}{}
	select {
	case <-c.release:
		c.wrote <- struct{}{}
		return len(p), nil
	case <-c.done:
		return 0, io.ErrClosedPipe
	}
}

// A write that its socket holds past the deadline of the query, on a socket whose write deadline does nothing,
// ends at the deadline and does not send the query: the socket is closed then, and the next query goes out
// on a new one. Close ends a held write too.
func TestUDPResolverEndsAWriteHeldPastItsDeadline(t *testing.T) {
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	conns := make(chan *heldPacketConn, 4)
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		c := newHeldPacketConn()
		conns <- c
		return &net.PacketConnWrapper{PacketConn: c, Dest: dest}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	send := func(payload string, deadline time.Time) <-chan error {
		done := make(chan error, 1)
		go func() { done <- resolver.Send([]byte(payload), deadline, atOnce) }()
		return done
	}
	first := <-conns
	defer close(first.release)
	done := send("late", time.Now().Add(50*time.Millisecond))
	await(t, first.entered, "the query did not reach its socket")
	select {
	case err := <-done:
		if err != errSendDeadline {
			t.Fatalf("a write held past its deadline returned %v, want %v", err, errSendDeadline)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a write held past its deadline is still under way 2 s after it")
	}
	// closed at the deadline, and once more as the resolver drops it
	await(t, first.closed, "the socket was not closed at the deadline")
	await(t, first.closed, "the resolver did not drop the socket closed at the deadline")
	if len(first.wrote) != 0 {
		t.Fatal("the query held past its deadline was written")
	}

	done = send("next", time.Time{})
	var second *heldPacketConn
	select {
	case second = <-conns:
	case <-time.After(5 * time.Second):
		t.Fatal("the query after a write cut off at its deadline did not redial")
	}
	close(second.release)
	if err := <-done; err != nil || len(second.wrote) != 1 {
		t.Fatalf("the query after a held write returned %v and %d were written on the new socket, want it written", err, len(second.wrote))
	}

	second.release = make(chan struct{})
	done = send("at Close", time.Now().Add(time.Minute))
	await(t, second.entered, "the query did not reach its socket")
	closed := make(chan struct{})
	go func() {
		resolver.Close()
		close(closed)
	}()
	await(t, closed, "Close waits for a held write")
	select {
	case err := <-done:
		if err == nil || len(second.wrote) != 1 {
			t.Fatalf("a write that Close ended returned %v, and %d queries were written, want an error and 1", err, len(second.wrote))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a held write outlived Close")
	}
}

// A question whose write its socket holds past the deadline of the question is not sent, and returns its
// place in the queue, its turn and its credit, each once.
func TestWriteHeldPastItsDeadlineReturnsItsCreditOnce(t *testing.T) {
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	conn := newHeldPacketConn()
	defer close(conn.release)
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		return &net.PacketConnWrapper{PacketConn: conn, Dest: dest}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// the question was admitted long enough ago that its deadline is 100 ms on
	clock := &testClock{t: time.Now().Add(100*time.Millisecond - pendingTTL)}
	a := newAccount(paced(100, 1), clock.now)
	a.sweepEvery = time.Millisecond
	c := newTestClient(a, domain, 0, resolver)
	defer c.Close()
	if _, err := c.WriteTo([]byte("held"), nil); err != nil {
		t.Fatal(err)
	}
	await(t, conn.entered, "the question did not reach its socket")
	eventually(t, "the question held past its deadline keeps its credit", func() bool {
		s := a.stats()
		return s.queued == 0 && s.inFlight == 0 && s.released == 1
	})
	c.Close()
	if s := a.stats(); s.queued != 0 || s.writing != 0 || s.inFlight != 0 || s.reserved != 1 || s.released != 1 || s.dispatched != 1 || len(conn.wrote) != 0 {
		t.Fatalf("after Close: %+v and %d written, want the one credit back once and nothing written", s, len(conn.wrote))
	}
}

// workerQueue is where Send of a resolver with workers hands its queries over.
func workerQueue(t *testing.T, resolver Resolver) chan *query {
	switch r := resolver.(type) {
	case *TCPResolver:
		return r.sendCh
	case *DOHResolver:
		return r.sendCh
	}
	t.Fatalf("%T has no workers", resolver)
	return nil
}

// Send may find a free worker and the deadline of its query both at once, and hand the query over as the
// deadline passes: the worker sends no such query, nor one whose deadline passes while it waits for its
// turn, and Send tells of it. The query takes no turn it does not use, and the worker goes on.
func TestWorkerSendsNoQueryPastItsDeadline(t *testing.T) {
	for name, busy := range busyResolvers {
		t.Run(name, func(t *testing.T) {
			resolver, queried := busy(t)
			defer resolver.Close()
			turns := 0
			// as the select of Send hands it over when it picks the worker
			q := &query{p: []byte("expired"), deadline: time.Now().Add(-time.Millisecond), left: make(chan error, 1), depart: func() error {
				turns++
				return nil
			}}
			workerQueue(t, resolver) <- q
			if err := <-q.left; err != errSendDeadline || turns != 0 {
				t.Fatalf("a worker that got a query past its deadline told %v, and %d turns were taken, want %v and none", err, turns, errSendDeadline)
			}
			late := func() error {
				time.Sleep(40 * time.Millisecond)
				return nil
			}
			if err := resolver.Send([]byte("turn too late"), time.Now().Add(20*time.Millisecond), late); err != errSendDeadline {
				t.Fatalf("a query whose turn came after its deadline returned %v, want %v", err, errSendDeadline)
			}
			if err := resolver.Send([]byte("in time"), time.Now().Add(2*time.Second), atOnce); err != nil {
				t.Fatalf("a query in time after the expired ones: %v", err)
			}
			await(t, queried, "the query in time never reached the server")
			if len(queried) != 0 {
				t.Fatalf("%d expired queries reached the server", len(queried))
			}
		})
	}
}

// Close of the client ends the wait of a worker for the turn of a query, which a worker now takes: the query
// is not sent, and returns its place in the queue and its credit, each once.
func TestClientCloseEndsATurnAWorkerWaitsFor(t *testing.T) {
	for name, busy := range busyResolvers {
		t.Run(name, func(t *testing.T) {
			resolver, queried := busy(t)
			domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
			if err != nil {
				t.Fatal(err)
			}
			clock := &testClock{t: time.Now()}
			a := newAccount(paced(100, 1), clock.now)
			// a question of another client has just left: the next turn is 10 ms on, and the clock stands still
			a.depart("test:0", nil)
			a.wrote("test:0", nil)
			c := newTestClient(a, domain, 0, resolver)
			defer c.Close()
			if _, err := c.WriteTo([]byte("waits"), nil); err != nil {
				t.Fatal(err)
			}
			eventually(t, "the question was not handed to its resolver", func() bool {
				table := &c.pending[0]
				table.mu.Lock()
				defer table.mu.Unlock()
				return len(table.m) == 1
			})
			time.Sleep(20 * time.Millisecond) // the worker waits for the turn meanwhile
			closed := make(chan struct{})
			go func() {
				c.Close()
				close(closed)
			}()
			await(t, closed, "Close waits for a worker that waits for a turn")
			if s := a.stats(); s.queued != 0 || s.writing != 0 || s.inFlight != 0 || s.reserved != 1 || s.released != 1 || s.dispatched != 1 || len(queried) != 0 {
				t.Fatalf("after Close: %+v and %d queries sent, want the credit back once and nothing sent", s, len(queried))
			}
		})
	}
}
