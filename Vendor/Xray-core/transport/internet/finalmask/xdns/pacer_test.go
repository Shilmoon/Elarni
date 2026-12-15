package xdns

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"golang.org/x/net/dns/dnsmessage"
)

// sentTo tells what resolver i was sent, in order: "poll", the place of a fragment, or the payload of a packet.
func (h *clientHarness) sentTo(i int) []string {
	f := h.resolvers[i]
	f.mu.Lock()
	defer f.mu.Unlock()
	var kinds []string
	for _, b := range f.sent {
		var msg dnsmessage.Message
		if err := msg.Unpack(b); err != nil {
			h.t.Fatal(err)
		}
		var data [255]byte
		switch n := h.domain.Decode(&data, msg.Questions[0].Name); data[8] {
		case 8:
			kinds = append(kinds, "poll")
		case 3 | 0xC0:
			kinds = append(kinds, fmt.Sprintf("fragment %d of %d", data[13], data[14]))
		default:
			kinds = append(kinds, string(data[12:n]))
		}
	}
	return kinds
}

// The questions leave in the order they were written.
func TestPacerSendsInOrder(t *testing.T) {
	h := newHarnessOn(t, newAccount(paced(1000, 1), time.Now), nil, 0, 1, TypeTXT)
	var want []string
	for k := range 20 {
		want = append(want, fmt.Sprintf("p%02d", k))
		if _, err := h.c.WriteTo([]byte(want[k]), nil); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the 20 questions were not sent", func() bool { return h.resolvers[0].sends() == 20 })
	if got := h.sentTo(0); !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}

// requireRate fails unless every interval has at most burst + rate x interval of the times.
func requireRate(t *testing.T, what string, at []time.Time, rate float64, burst int) {
	t.Helper()
	slices.SortFunc(at, time.Time.Compare)
	// f(j) - f(i) <= burst - 1 for f(k) = k - rate x at[k]
	lowest := math.Inf(1)
	for k, sent := range at {
		f := float64(k) - rate*sent.Sub(at[0]).Seconds()
		if lowest = min(lowest, f); f-lowest > float64(burst-1)+1e-6 {
			t.Errorf("%s at %v/s burst %d: question %d of %d left %.3f questions over the bound", what, rate, burst, k, len(at), f-lowest-float64(burst-1))
			return
		}
	}
}

// stampedPacketConn tells of each write.
type stampedPacketConn struct {
	inertPacketConn
	wrote func()
}

func (c *stampedPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.wrote()
	return len(p), nil
}

// heldClients are two clients of an account whose resolvers hold their questions up before they send them, with
// what tells when, by the clock of the account, the questions to each of two resolvers and all of them were
// sent, what tells that a resolver holds a question, and what has the resolvers go on.
var heldClients = map[string]func(t *testing.T, a *account) (clients []*xdnsClient, wrote func() [3][]time.Time, holds func() bool, release func()){
	"by a gate": func(t *testing.T, a *account) ([]*xdnsClient, func() [3][]time.Time, func() bool, func()) {
		gate := make(chan struct{})
		var clients []*xdnsClient
		var resolvers []*fakeResolver
		for range 2 {
			h := newHarnessOn(t, a, nil, 0, 2, TypeTXT)
			for _, f := range h.resolvers {
				f.gate = gate
			}
			clients, resolvers = append(clients, h.c), append(resolvers, h.resolvers...)
		}
		return clients, func() (at [3][]time.Time) {
				for i, f := range resolvers {
					f.mu.Lock()
					at[i%2], at[2] = append(at[i%2], f.wrote...), append(at[2], f.wrote...)
					f.mu.Unlock()
				}
				return at
			}, func() bool {
				return slices.ContainsFunc(resolvers, func(f *fakeResolver) bool {
					f.mu.Lock()
					defer f.mu.Unlock()
					return f.calls > 0
				})
			}, func() { close(gate) }
	},
	"by a UDP redial": func(t *testing.T, a *account) ([]*xdnsClient, func() [3][]time.Time, func() bool, func()) {
		domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
		if err != nil {
			t.Fatal(err)
		}
		dest := &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}
		held := make(chan struct{})
		release := sync.OnceFunc(func() { close(held) })
		t.Cleanup(release)
		var mu sync.Mutex
		var at []time.Time
		stamp := func() {
			mu.Lock()
			defer mu.Unlock()
			at = append(at, a.now())
		}
		var clients []*xdnsClient
		var redials atomic.Int32
		for range 2 {
			first := newNotedPacketConn()
			var dials atomic.Int32
			resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
				if dials.Add(1) == 1 {
					return &net.PacketConnWrapper{PacketConn: first, Dest: dest}, nil
				}
				redials.Add(1)
				<-held
				return &net.PacketConnWrapper{PacketConn: &stampedPacketConn{inertPacketConn{done: make(chan struct{})}, stamp}, Dest: dest}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			first.die(t)
			c := newTestClient(a, domain, 0, resolver)
			t.Cleanup(func() { c.Close() })
			clients = append(clients, c)
		}
		return clients, func() (w [3][]time.Time) {
			mu.Lock()
			defer mu.Unlock()
			w[0], w[2] = slices.Clone(at), slices.Clone(at)
			return w
		}, func() bool { return redials.Load() > 0 }, release
	},
}

// Questions that their resolvers held up, for a socket that a redial brings say, leave at the rate, in total
// and to each resolver, by the time of the write itself: the pacers of two clients send no batch to catch up.
func TestHeldQuestionsLeaveAtTheRate(t *testing.T) {
	for name, hold := range heldClients {
		t.Run(name, func(t *testing.T) {
			l := paced(200, 1)
			l.EndpointRate = 100
			clock := &testClock{t: time.Now()}
			a := newAccount(l, clock.now)
			clients, wrote, holds, release := hold(t, a)
			count := func() int { return len(wrote()[2]) }
			// step moves the clock while no question is between its turn to leave and its write, and has
			// the pacers look at it
			step := func(d time.Duration) {
				eventually(t, "a question took its turn to leave and was not written", func() bool {
					a.mu.Lock()
					defer a.mu.Unlock()
					if uint64(count()) != a.dispatched.Load() {
						return false
					}
					clock.advance(d)
					return true
				})
				for _, c := range clients {
					select {
					case c.wake <- struct{}{}:
					default:
					}
				}
			}
			for _, c := range clients {
				for k := range 6 {
					if _, err := c.WriteTo([]byte(fmt.Sprint("p", k)), nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			// the resolvers hold the first question of each client while the turns of all the others pass
			eventually(t, "no resolver holds a question", holds)
			clock.advance(200 * time.Millisecond)
			release()
			eventually(t, "no question left after the resolvers let go", func() bool { return count() >= 1 })
			time.Sleep(5 * time.Millisecond)
			if n := count(); n != 1 {
				t.Fatalf("with the clock standing still %d of the 12 late questions left, want 1", n)
			}
			eventually(t, "the 12 questions did not leave", func() bool {
				if count() == 12 {
					return true
				}
				step(5 * time.Millisecond)
				return false
			})
			at := wrote()
			requireRate(t, "all questions", at[2], l.Rate, l.Burst)
			requireRate(t, "the questions to the first resolver", at[0], l.EndpointRate, l.EndpointBurst)
			requireRate(t, "the questions to the second resolver", at[1], l.EndpointRate, l.EndpointBurst)
		})
	}
}

// A question that waited pendingTTL since it was admitted is not sent: neither the one that its resolver held
// up nor the one behind it in the queue. Both return their credits.
func TestExpiredQuestionIsNotSent(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	f := h.resolvers[0]
	f.gate = make(chan struct{})
	for _, payload := range []string{"first", "second"} {
		if _, err := h.c.WriteTo([]byte(payload), nil); err != nil {
			t.Fatal(err)
		}
	}
	given := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.calls
	}
	eventually(t, "the resolver did not get the first question", func() bool { return given() == 1 })
	h.clock.advance(pendingTTL)
	close(f.gate)
	eventually(t, "the expired questions keep their credits", func() bool {
		s := h.acct.stats()
		return s.queued == 0 && s.inFlight == 0
	})
	if s := h.acct.stats(); f.sends() != 0 || s.dispatched != 0 || s.released != 2 {
		t.Fatalf("%d questions were sent after they had expired: %+v", f.sends(), s)
	}
	// the one that expired in the queue never reaches its resolver
	if n := given(); n != 1 {
		t.Fatalf("the resolver was given %d questions, want only the one it held", n)
	}
}

// Whatever becomes of a question, its place in the queue and its credit return once: with its expiry, when its
// resolver has no socket, fails to write it or runs out of time, with its answer, and at Close for the one
// that waits for an answer, the one in a send and the one in the queue. Another client of the resolver keeps
// what it has.
func TestEveryCreditReturnsOnce(t *testing.T) {
	clock := &testClock{t: accountStart}
	a := newAccount(roomy(), clock.now)
	a.sweepEvery = time.Millisecond
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	f := h.resolvers[0]
	f.fail = func(n int) (error, bool) {
		switch n {
		case 1:
			return errNoSocket, false
		case 2:
			return errors.New("write failed"), true
		case 3:
			return errSendDeadline, false
		case 6:
			<-f.closeCh
			return io.ErrClosedPipe, false
		}
		return nil, false
	}
	state := func(why string, queued, unanswered int) {
		t.Helper()
		eventually(t, why, func() bool {
			s := a.stats()
			return s.queued == queued && s.inFlight == unanswered
		})
	}
	h.write("expires")
	clock.advance(pendingTTL)
	state("the expired question keeps its credit", 0, 0)
	// the other client has one question in a send that its resolver holds up, and two in its queue
	other := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	other.resolvers[0].gate = make(chan struct{})
	for k, payload := range []string{"held", "held", "held", "no socket", "write fails", "out of time"} {
		if _, err := []*xdnsClient{other.c, h.c}[k/3].WriteTo([]byte(payload), nil); err != nil {
			t.Fatal(err)
		}
	}
	state("the questions that were not sent keep their credits", 3, 3)
	i, query := h.write("answered")
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
	h.write("waits for an answer")
	for _, payload := range []string{"in a send", "in the queue"} {
		if _, err := h.c.WriteTo([]byte(payload), nil); err != nil {
			t.Fatal(err)
		}
	}
	state("the last three questions do not have their credits", 5, 6)
	h.c.Close()
	// the poll loop, which the answer started, may have asked a question of its own
	if s := a.stats(); s.queued != 3 || s.inFlight != 3 || s.clients != 1 || s.reserved < 11 || s.released != s.reserved-3 {
		t.Fatalf("after Close: %+v, want every credit back but the three of the other client", s)
	}
	other.c.Close()
	if s := a.stats(); s.queued != 0 || s.writing != 0 || s.inFlight != 0 || s.clients != 0 || s.released != s.reserved {
		t.Fatalf("after Close of both clients: %+v, want every credit back", s)
	}
}

// A write without credit is refused at once and sends nothing. The queue holds what the account admitted, no
// more, and Close returns the credits of the questions still in it.
func TestRefusedWriteSendsNothingAndCloseReturnsEveryCredit(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	admitted := 0
	for ; admitted <= 1000; admitted++ {
		n, err := h.c.WriteTo([]byte("ping"), nil)
		if err == nil {
			continue
		}
		if n != 0 || !errors.Is(err, finalmask.ErrBackpressure) {
			t.Fatalf("the write without credit returned %d, %v", n, err)
		}
		break
	}
	if admitted != 101 { // behind 0, 1, ... 100 others: 1 s of sending
		t.Fatalf("%d writes admitted, want 101", admitted)
	}
	// the clock stands still: the pacer sends the first question and keeps the others for their turns
	eventually(t, "the first question was not sent", func() bool { return h.resolvers[0].sends() == 1 })
	if s := a.stats(); s.queued != 100 || s.inFlight != 101 {
		t.Fatalf("%+v, want 100 questions queued, 1 s of sending", s)
	}
	start := time.Now()
	h.c.Close()
	h.c.Close()
	if took := time.Since(start); took > time.Second {
		t.Errorf("Close with queued questions took %v", took)
	}
	want := accountStats{reserved: 101, refused: 1, dispatched: 1, released: 101}
	if s := a.stats(); s != want || h.resolvers[0].sends() != 1 {
		t.Fatalf("after Close: %+v and %d questions sent, want %+v and 1", s, h.resolvers[0].sends(), want)
	}
}

// A packet takes the credit of all its fragments or none; an extra poll without credit is left out.
func TestWriteReservesAllItsQuestionsOrNone(t *testing.T) {
	l := paced(100, 1)
	l.InFlight, l.EndpointInFlight = 5, 5
	a, clock := testAccount(l)
	h := newHarnessOn(t, a, clock, 2, 1, TypeTXT)
	six := bytes.Repeat([]byte{'x'}, 6*(h.domain.cap-15))
	if n, err := h.c.WriteTo(six, nil); n != 0 || !errors.Is(err, finalmask.ErrBackpressure) {
		t.Fatalf("a packet of six fragments with credit for five returned %d, %v", n, err)
	}
	if s := a.stats(); s.queued != 0 || s.inFlight != 0 || s.refused != 6 {
		t.Fatalf("after the refused packet: %+v", s)
	}
	four := six[:4*(h.domain.cap-15)]
	if n, err := h.c.WriteTo(four, nil); n != len(four) || err != nil {
		t.Fatalf("a packet of four fragments returned %d, %v", n, err)
	}
	if s := a.stats(); s.inFlight != 5 || s.reserved != 5 || s.refused != 7 {
		t.Fatalf("after the packet and its two extra polls: %+v, want 5 reserved and one poll refused", s)
	}
	// the turns to leave are 10 ms apart
	for sent := 1; sent <= 5; sent++ {
		eventually(t, fmt.Sprintf("question %d was not sent", sent), func() bool { return h.resolvers[0].sends() == sent })
		clock.advance(10 * time.Millisecond)
		h.c.wake <- struct{}{}
	}
	want := []string{"fragment 0 of 4", "fragment 1 of 4", "fragment 2 of 4", "fragment 3 of 4", "poll"}
	if got := h.sentTo(0); !slices.Equal(got, want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
}

// An mKCP data segment, whose third byte is 1, may wait three quarters of MaxWait; an ACK or a ping goes after.
func TestDataWriteIsRefusedWhileControlStillGoes(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	segments := 0
	for ; segments <= 1000; segments++ {
		if _, err := h.c.WriteTo([]byte{0, 7, 1, 0, byte(segments)}, nil); err != nil {
			break
		}
	}
	if segments != 76 {
		t.Fatalf("%d data segments admitted, want 76", segments)
	}
	for _, command := range []byte{0, 2, 3} {
		if _, err := h.c.WriteTo([]byte{0, 7, command, 0}, nil); err != nil {
			t.Fatalf("a segment with command %d after the data: %v", command, err)
		}
	}
}

// The credit of a question returns once: when it expires, when a full table drops it, or with its answer.
func TestClientReturnsEachCreditOnce(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	unanswered := func() int { return h.acct.stats().inFlight }
	i, query := h.write("late")
	if unanswered() != 1 {
		t.Fatalf("%d questions unanswered after one query", unanswered())
	}
	h.clock.advance(pendingTTL)
	h.resolvers[i].answer(t, h.answer(query, "too late", nil))
	if unanswered() != 0 {
		t.Fatalf("%d questions unanswered after a late answer", unanswered())
	}
	for n := range maxPending + 3 {
		i, query = h.write(fmt.Sprint("packet ", n))
	}
	if unanswered() != maxPending {
		t.Fatalf("%d questions unanswered with a full table, want %d", unanswered(), maxPending)
	}
	answer := h.answer(query, "pong", nil)
	h.resolvers[i].answer(t, answer)
	h.expect("pong")
	h.resolvers[i].answer(t, answer)
	if unanswered() != maxPending-1 {
		t.Fatalf("%d questions unanswered after an answer and its copy, want %d", unanswered(), maxPending-1)
	}
	h.c.Close()
	// the poll loop, which the answer started, may have asked a question of its own
	if s := h.acct.stats(); s.inFlight != 0 || s.clients != 0 || s.reserved < maxPending+4 || s.released != s.reserved || s.dispatched != s.reserved {
		t.Fatalf("after Close: %+v, want %d questions or more, each sent and its credit returned", s, maxPending+4)
	}
}

// A client that sends nothing still returns the credits of the questions that expire.
func TestIdleClientReturnsTheCreditsOfExpiredQuestions(t *testing.T) {
	clock := &testClock{t: accountStart}
	a := newAccount(roomy(), clock.now)
	a.sweepEvery = time.Millisecond
	h := newHarnessOn(t, a, clock, 0, 2, TypeTXT)
	h.write("one")
	h.write("two")
	clock.advance(pendingTTL - time.Nanosecond)
	time.Sleep(5 * time.Millisecond)
	if n := a.stats().inFlight; n != 2 {
		t.Fatalf("%d questions unanswered before they expire, want 2", n)
	}
	clock.advance(time.Nanosecond)
	eventually(t, "the expired questions keep their credits", func() bool { return a.stats().inFlight == 0 })
	if n := h.waiting(0) + h.waiting(1); n != 0 {
		t.Fatalf("%d expired questions still wait", n)
	}
}

// A poll without credit is left out; the next one goes when there is credit.
func TestPollWithoutCreditIsSkipped(t *testing.T) {
	l := paced(100, 1)
	l.InFlight, l.EndpointInFlight = 1, 1
	a, clock := testAccount(l)
	h := newHarnessOn(t, a, clock, 0, 1, TypeTXT)
	i, query := h.write("ping")
	h.c.poolCh <- struct{}{} // starts the poll loop
	h.c.poolCh <- struct{}{} // a poll
	eventually(t, "the poll loop did not ask for credit", func() bool { return a.stats().refused >= 1 })
	if s := a.stats(); s.reserved != 1 || h.resolvers[0].sends() != 1 {
		t.Fatalf("after the refused poll: %+v, %d questions sent", s, h.resolvers[0].sends())
	}
	// the answer returns the credit and wakes the poll loop
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
	eventually(t, "no poll after the answer", func() bool { return a.stats().reserved == 2 })
}

// stall holds the first write on any of its sockets until release, and tells by the clock of the account when
// each write ended, to each of two resolvers and in all.
type stall struct {
	mu      sync.Mutex
	now     func() time.Time
	held    bool
	entered chan struct{}
	release chan struct{}
	wrote   [3][]time.Time
}

func (s *stall) writes() [3][]time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return [3][]time.Time{slices.Clone(s.wrote[0]), slices.Clone(s.wrote[1]), slices.Clone(s.wrote[2])}
}

// stallingPacketConn is a socket to resolver i of a stall.
type stallingPacketConn struct {
	inertPacketConn
	s *stall
	i int
}

func (c *stallingPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	s := c.s
	s.mu.Lock()
	first := !s.held
	s.held = true
	s.mu.Unlock()
	if first {
		close(s.entered)
		select {
		case <-s.release:
		case <-c.done:
			return 0, io.ErrClosedPipe
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.now()
	s.wrote[c.i], s.wrote[2] = append(s.wrote[c.i], at), append(s.wrote[2], at)
	return len(p), nil
}

// A write that its socket holds up while five turns pass, the clock going on, sends no batch to catch up when
// it ends: the next turn is counted from the end of the write, in total and to each resolver, with one client
// and with two. The clock moves at any time after, during writes too.
func TestStalledWriteSendsNoCatchUpBurst(t *testing.T) {
	for _, clients := range []int{1, 2} {
		t.Run(fmt.Sprint(clients, " clients"), func(t *testing.T) {
			l := paced(200, 1)
			l.EndpointRate = 100
			clock := &testClock{t: time.Now()}
			a := newAccount(l, clock.now)
			domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 0)
			if err != nil {
				t.Fatal(err)
			}
			s := &stall{now: a.now, entered: make(chan struct{}), release: make(chan struct{})}
			release := sync.OnceFunc(func() { close(s.release) })
			t.Cleanup(release)
			dest := &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}
			var cs []*xdnsClient
			for range clients {
				var resolvers []Resolver
				for i := range 2 {
					conn := &stallingPacketConn{inertPacketConn{done: make(chan struct{})}, s, i}
					resolver, err := NewUDPResolver(&ResolverProto{Type: "udp", Addr: dest.String()}, &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
						return &net.PacketConnWrapper{PacketConn: conn, Dest: dest}, nil
					}})
					if err != nil {
						t.Fatal(err)
					}
					resolvers = append(resolvers, resolver)
				}
				c := newTestClient(a, domain, 0, resolvers...)
				t.Cleanup(func() { c.Close() })
				cs = append(cs, c)
			}
			wake := func() {
				for _, c := range cs {
					select {
					case c.wake <- struct{}{}:
					default:
					}
				}
			}
			for _, c := range cs {
				for k := range 6 {
					if _, err := c.WriteTo([]byte(fmt.Sprint("p", k)), nil); err != nil {
						t.Fatal(err)
					}
				}
			}
			await(t, s.entered, "no write reached a socket")
			// five turns of a resolver pass while the socket holds the write
			clock.advance(50 * time.Millisecond)
			wake()
			time.Sleep(20 * time.Millisecond)
			release()
			eventually(t, "the held write did not end", func() bool { return len(s.writes()[2]) >= 1 })
			wake()
			time.Sleep(20 * time.Millisecond)
			if n := len(s.writes()[2]); n != 1 {
				t.Fatalf("with the clock standing still %d writes ended after the socket let go of the held one, want 1", n)
			}
			want := 6 * clients
			eventually(t, fmt.Sprintf("the %d questions did not leave", want), func() bool {
				if len(s.writes()[2]) == want {
					return true
				}
				clock.advance(time.Millisecond)
				wake()
				time.Sleep(50 * time.Microsecond)
				return false
			})
			at := s.writes()
			requireRate(t, "all questions", at[2], l.Rate, l.Burst)
			requireRate(t, "the questions to the first resolver", at[0], l.EndpointRate, l.EndpointBurst)
			requireRate(t, "the questions to the second resolver", at[1], l.EndpointRate, l.EndpointBurst)
		})
	}
}
