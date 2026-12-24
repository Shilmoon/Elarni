package xdns

import (
	"errors"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/dns/dnsmessage"
)

// countsAre waits until the counts of the owner are want, Handlers 1 aside, and checks that they stay so over
// a few sweeps of a millisecond.
func countsAre(t *testing.T, c *counts, want Counters) {
	t.Helper()
	want.Handlers = 1
	var got Counters
	for deadline := time.Now().Add(5 * time.Second); got != want; time.Sleep(time.Millisecond) {
		got = Counters{}
		AddCounters(&got, []finalmask.UDPMask{&Mask{counts: c}})
		if time.Now().After(deadline) {
			t.Fatalf("counts %+v, want %+v", got, want)
		}
	}
	time.Sleep(10 * time.Millisecond)
	got = Counters{}
	if AddCounters(&got, []finalmask.UDPMask{&Mask{counts: c}}); got != want {
		t.Fatalf("counts went on to %+v from %+v", got, want)
	}
}

// tapLogs records every log message, of every level, until the test ends.
func tapLogs(t *testing.T) func() string {
	var mu sync.Mutex
	var lines []string
	log.SetTap(func(m log.Message) {
		mu.Lock()
		defer mu.Unlock()
		lines = append(lines, m.String())
	}, func() log.Severity { return log.Severity_Debug })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	return func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(lines, "\n")
	}
}

func sweptAccount(l Limits) (*account, *testClock) {
	clock := &testClock{t: time.Now()}
	a := newAccount(l, clock.now)
	a.sweepEvery = time.Millisecond
	return a, clock
}

// A question counts as sent once a UDP socket took its write. One whose write failed counts apart, and only a
// question that left can expire.
func TestCountsTellUDPWritesFromFailedSends(t *testing.T) {
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	dest := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 53), Port: 53}
	on := func(conn net.PacketConn) Resolver {
		r, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
			return &net.PacketConnWrapper{PacketConn: conn, Dest: dest}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a, clock := sweptAccount(roomy())
	sent := newTestClient(a, domain, 0, on(&inertPacketConn{done: make(chan struct{})}))
	failed := newTestClient(a, domain, 0, on(&refusingPacketConn{closed: make(chan struct{})}))
	for _, c := range []*xdnsClient{sent, failed} {
		if _, err := c.WriteTo([]byte("question"), nil); err != nil {
			t.Fatal(err)
		}
	}
	countsAre(t, sent.counts, Counters{Clients: 1, Sent: 1})
	countsAre(t, failed.counts, Counters{Clients: 1, SendFailed: 1})
	clock.advance(pendingTTL)
	countsAre(t, sent.counts, Counters{Clients: 1, Sent: 1, Expired: 1})
	countsAre(t, failed.counts, Counters{Clients: 1, SendFailed: 1})
	sent.Close()
	failed.Close()
	countsAre(t, sent.counts, Counters{Sent: 1, Expired: 1})
}

// A question without credit is refused and never queued, one behind another waits for its turn, and one that
// never took its turn is unsent: at Close, or at its deadline while its resolver held it. None of those
// expires, and neither do the questions still unanswered at Close.
func TestCountsTellRefusedDelayedAndUnsentQuestions(t *testing.T) {
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	fake := func(gate chan struct{}) *fakeResolver {
		return &fakeResolver{addr: &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}, gate: gate, answers: make(chan []byte), closeCh: make(chan struct{})}
	}
	// one question a second and a second of wait: the second control question waits for its turn, the third
	// would wait too long
	a, _ := sweptAccount(paced(1, 1))
	c := newTestClient(a, domain, 0, fake(nil))
	for _, payload := range []string{"first", "second", "third"} {
		if _, err := c.WriteTo([]byte(payload), nil); payload != "third" && err != nil || payload == "third" && !errors.Is(err, finalmask.ErrBackpressure) {
			t.Fatalf("write of %q: %v", payload, err)
		}
	}
	countsAre(t, c.counts, Counters{Clients: 1, Refused: 1, Delayed: 1, HandedOver: 1})
	c.Close()
	countsAre(t, c.counts, Counters{Refused: 1, Delayed: 1, HandedOver: 1, Unsent: 1})

	b, clock := sweptAccount(roomy())
	held := fake(make(chan struct{}))
	c = newTestClient(b, domain, 0, held)
	defer c.Close()
	if _, err := c.WriteTo([]byte("held"), nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the question did not reach its resolver", func() bool {
		held.mu.Lock()
		defer held.mu.Unlock()
		return held.calls == 1
	})
	clock.advance(pendingTTL)
	eventually(t, "the sweep kept the question past its deadline", func() bool {
		table := &c.pending[0]
		table.mu.Lock()
		defer table.mu.Unlock()
		return len(table.m) == 0
	})
	close(held.gate)
	countsAre(t, c.counts, Counters{Clients: 1, Unsent: 1})
}

// udpLoopback is a client over a UDP resolver on loopback, with a clock the test moves: the test reads each
// question on the resolver's socket and answers it there. While held, the client's socket keeps a write that
// went out until release or Close, as the window between a write and the return of Send (Elarni).
type udpLoopback struct {
	t      *testing.T
	c      *xdnsClient
	clock  *testClock
	domain *Domain
	server gonet.PacketConn
	peer   gonet.Addr
	gate   atomic.Pointer[chan struct{}]
	closed chan struct{}
	once   sync.Once
}

type gatedPacketConn struct {
	gonet.PacketConn
	f *udpLoopback
}

func (c *gatedPacketConn) WriteTo(p []byte, addr gonet.Addr) (int, error) {
	// read before the datagram leaves: the test may hold the next write once this one has arrived
	gate := c.f.gate.Load()
	n, err := c.PacketConn.WriteTo(p, addr)
	if gate != nil {
		select {
		case <-*gate:
		case <-c.f.closed:
		}
	}
	return n, err
}

func (c *gatedPacketConn) Close() error {
	c.f.once.Do(func() { close(c.f.closed) })
	return c.PacketConn.Close()
}

func newUDPLoopback(t *testing.T, sweepEvery time.Duration) *udpLoopback {
	t.Helper()
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	server, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	f := &udpLoopback{t: t, clock: &testClock{t: time.Now()}, domain: domain, server: server, closed: make(chan struct{})}
	resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: server.LocalAddr().String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		conn, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		return &net.PacketConnWrapper{PacketConn: &gatedPacketConn{PacketConn: conn, f: f}, Dest: server.LocalAddr()}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	a := newAccount(roomy(), f.clock.now)
	a.sweepEvery = sweepEvery
	f.c = newTestClient(a, domain, 0, resolver)
	t.Cleanup(func() { f.c.Close() })
	return f
}

func (f *udpLoopback) hold() {
	gate := make(chan struct{})
	f.gate.Store(&gate)
}

func (f *udpLoopback) release() { close(*f.gate.Swap(nil)) }

// write sends payload through the client and returns its question once it reached the resolver's socket.
func (f *udpLoopback) write(payload string) dnsmessage.Message {
	f.t.Helper()
	if _, err := f.c.WriteTo([]byte(payload), nil); err != nil {
		f.t.Fatal(err)
	}
	_ = f.server.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 512)
	for {
		n, peer, err := f.server.ReadFrom(b)
		if err != nil {
			f.t.Fatalf("the question of %q did not arrive: %v", payload, err)
		}
		var msg dnsmessage.Message
		var data [255]byte
		if msg.Unpack(b[:n]) == nil && len(msg.Questions) == 1 {
			if n := f.domain.Decode(&data, msg.Questions[0].Name); n > 12 && data[8] == 3 && string(data[12:n]) == payload {
				f.peer = peer
				return msg
			}
		}
	}
}

// answer sends the server's answer without a packet to query, changed by change.
func (f *udpLoopback) answer(query dnsmessage.Message, change func(*dnsmessage.Message)) {
	f.t.Helper()
	b := NewResp(query, f.domain, 0).Encode(make([]byte, 0, 4096), nil)
	if change != nil {
		var msg dnsmessage.Message
		if err := msg.Unpack(b); err != nil {
			f.t.Fatal(err)
		}
		change(&msg)
		var err error
		if b, err = msg.Pack(); err != nil {
			f.t.Fatal(err)
		}
	}
	f.send(b)
}

func (f *udpLoopback) send(b []byte) {
	f.t.Helper()
	if _, err := f.server.WriteTo(b, f.peer); err != nil {
		f.t.Fatal(err)
	}
}

// waiting is the number of questions the resolver is still to answer.
func (f *udpLoopback) waiting() int {
	table := &f.c.pending[0]
	table.mu.Lock()
	defer table.mu.Unlock()
	return len(table.m)
}

// Each question that a UDP socket wrote and that got no answer in time expires once, whether the sweep or its
// late answer finds it first. Only a valid answer to a question that waits counts as answered: a late one, one
// to no question, a second one, a malformed one and one with an error code count as rejected. The logs name
// no resolver and no domain.
func TestCountsTellAnswersFromRejectedRepliesAndExpiries(t *testing.T) {
	logs := tapLogs(t)
	f := newUDPLoopback(t, time.Millisecond)
	f.answer(f.write("answered"), nil)
	late := f.write("late")
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 2, Answered: 1})
	f.clock.advance(pendingTTL)
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 2, Answered: 1, Expired: 1})
	f.answer(late, nil)
	stale := f.write("stale")
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 3, Answered: 1, Expired: 1, Rejected: 1})
	f.clock.advance(pendingTTL)
	f.answer(stale, nil)
	failed := f.write("failed")
	f.answer(failed, func(m *dnsmessage.Message) { m.Header.RCode = dnsmessage.RCodeNameError })
	f.answer(failed, nil)
	f.answer(failed, func(m *dnsmessage.Message) { m.Questions[0].Name = f.domain.Encode([]byte("a name nobody asked for")) })
	f.send([]byte("not a DNS message"))
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 4, Answered: 1, Expired: 2, Rejected: 6})
	if text := logs(); strings.Contains(text, f.server.LocalAddr().String()) || strings.Contains(text, "example") {
		t.Fatalf("the logs name the resolver or the domain:\n%s", text)
	}
}

// A question handed to a TCP or HTTPS worker may never leave: the worker's dial may fail, or a DoH cooldown
// drop it. It counts as handed over and does not expire, as only a UDP write is known to leave (Elarni).
func TestHandedOverQuestionsDoNotExpire(t *testing.T) {
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var dials atomic.Int32
	tcp, err := newTCPResolver(&ResolverProto{Type: "tcp", Addr: "127.0.0.1:53", Worker: 1}, &finalmask.Dialer{DialTCP: func(net.Destination) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("refused")
	}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	queried := make(chan struct{}, 8)
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { queried <- struct{}{} }))
	defer server.Close()
	doh, err := NewDOHResolver(&ResolverProto{Type: "https", Addr: server.URL + "/dns-query", Worker: 1, TlsConfig: &tls.Config{AllowInsecure: true}}, loopbackTCPDialer())
	if err != nil {
		t.Fatal(err)
	}
	doh.(*DOHResolver).cooldown(time.Now().Add(time.Hour))
	for name, resolver := range map[string]Resolver{"TCP": tcp, "DoH": doh} {
		t.Run(name, func(t *testing.T) {
			a, clock := sweptAccount(roomy())
			c := newTestClient(a, domain, 0, resolver)
			defer c.Close()
			if _, err := c.WriteTo([]byte("question"), nil); err != nil {
				t.Fatal(err)
			}
			countsAre(t, c.counts, Counters{Clients: 1, HandedOver: 1})
			clock.advance(pendingTTL)
			eventually(t, "the sweep kept the question past its deadline", func() bool {
				table := &c.pending[0]
				table.mu.Lock()
				defer table.mu.Unlock()
				return len(table.m) == 0
			})
			countsAre(t, c.counts, Counters{Clients: 1, HandedOver: 1})
		})
	}
	if dials.Load() != 1 || len(queried) != 0 {
		t.Fatalf("%d TCP dials and %d DoH queries, want the dial that failed and no query", dials.Load(), len(queried))
	}
}

// A written question that the sweep finds past its deadline before Send has returned expires once Send tells
// that it left; one answered in time meanwhile does not (Elarni).
func TestCountsTellAnExpiryWhileTheWriteReturns(t *testing.T) {
	f := newUDPLoopback(t, time.Millisecond)
	f.hold()
	f.answer(f.write("timely"), nil)
	countsAre(t, f.c.counts, Counters{Clients: 1, Answered: 1})
	f.release()
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 1, Answered: 1})

	f.hold()
	f.write("swept")
	f.clock.advance(pendingTTL)
	eventually(t, "the sweep kept the question past its deadline", func() bool { return f.waiting() == 0 })
	f.release()
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 2, Answered: 1, Expired: 1})
	f.clock.advance(pendingTTL)
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 2, Answered: 1, Expired: 1})
}

// Close counts the written questions that are past their deadline and unanswered, which no sweep found yet,
// once each, and no other: not one answered, one within its deadline, or one never sent (Elarni).
func TestCloseCountsTheExpiriesNoSweepFound(t *testing.T) {
	f := newUDPLoopback(t, time.Hour)
	f.write("past")
	f.answer(f.write("answered"), nil)
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 2, Answered: 1})
	f.clock.advance(pendingTTL / 2)
	f.write("within")
	f.hold()
	f.write("held")
	if _, err := f.c.WriteTo([]byte("queued"), nil); err != nil {
		t.Fatal(err)
	}
	f.clock.advance(pendingTTL / 2)
	countsAre(t, f.c.counts, Counters{Clients: 1, Sent: 3, Answered: 1})
	f.c.Close()
	countsAre(t, f.c.counts, Counters{Sent: 4, Unsent: 1, Answered: 1, Expired: 1})
}

// A client that does not start says only that, while errors.Is still finds the error of the resolver's dial;
// a client the account has no place for is counted and keeps its own error. A TCP resolver's failed query is
// logged without its error, which names the resolver.
func TestErrorsAndLogsOfTheClientNameNoResolver(t *testing.T) {
	logs := tapLogs(t)
	dialFailed := errors.New("dial udp 192.0.2.53:53: network is unreachable")
	mask := (&Config{Domains: ownershipConfig().Domains, Resolvers: []*ResolverProto{{Type: "udp", Addr: "192.0.2.53:53"}}}).Owned().(*Mask)
	_, err := mask.WrapPacketConnClient(nil, nil, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) { return nil, dialFailed }})
	if err == nil || strings.Contains(err.Error(), "192.0.2.53") || !errors.Is(err, dialFailed) {
		t.Fatalf("the error of a client that did not start: %v", err)
	}
	l := roomy()
	l.Clients = 1
	a, _ := sweptAccount(l)
	a.admit()
	if _, err := newClientOn(a, mask, nil, mask.counts); !errors.Is(err, errTooManyClients) {
		t.Fatalf("a client without a place: %v", err)
	}
	countsAre(t, mask.counts, Counters{ClientsRefused: 1})

	resolver, err := newTCPResolver(&ResolverProto{Type: "tcp", Addr: "192.0.2.54:53", Worker: 1}, &finalmask.Dialer{DialTCP: func(net.Destination) (net.Conn, error) {
		return nil, errors.New("dial tcp 192.0.2.54:53: connection refused")
	}}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	if err := resolver.Send([]byte("query"), time.Time{}, atOnce); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the failed query was not logged", func() bool { return strings.Contains(logs(), "xdns: a query to a resolver failed") })
	if text := logs(); strings.Contains(text, "192.0.2.54") {
		t.Fatalf("the log names the resolver:\n%s", text)
	}
}
