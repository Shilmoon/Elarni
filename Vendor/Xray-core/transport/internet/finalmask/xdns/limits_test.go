package xdns

import (
	"context"
	"errors"
	"fmt"
	"math"
	mrand "math/rand"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

var accountStart = time.Unix(1_700_000_000, 0)

const resolverA, resolverB = "udp:192.0.2.53:53", "udp:192.0.2.54:53"

// paced has the rate and burst in total and for each resolver, and room for everything else.
func paced(rate float64, burst int) Limits {
	return Limits{Rate: rate, Burst: burst, EndpointRate: rate, EndpointBurst: burst,
		InFlight: 1 << 20, EndpointInFlight: 1 << 20, Clients: 1 << 10, MaxWait: time.Second}
}

func testAccount(l Limits) (*account, *testClock) {
	clock := &testClock{t: accountStart}
	return newAccount(l, clock.now), clock
}

// reserver is a client that only reserves: it runs nothing.
func reserver(endpoints ...string) *xdnsClient {
	return &xdnsClient{endpoints: endpoints, resolverSends: make([]atomic.Uint32, len(endpoints))}
}

// one has the account admit a question of c, and tells whether it did.
func one(a *account, c *xdnsClient, cl class) bool {
	_, ok := a.reserve(c, 1, cl)
	return ok
}

// leaves has a queued question to endpoint leave as soon as the account lets it, as a pacer that is never
// late does and a write that takes no time, and returns how long after the start of the account that is.
func leaves(a *account, clock *testClock, endpoint string) time.Duration {
	for wait := a.depart(endpoint, nil); wait > 0; wait = a.depart(endpoint, nil) {
		clock.advance(wait)
	}
	a.wrote(endpoint, nil)
	return clock.now().Sub(accountStart)
}

// state prints all that a reservation changes.
func state(a *account, c *xdnsClient) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := fmt.Sprint(a.next, a.queued, a.inFlight, c.resolverIndex.Load())
	for i, endpoint := range c.endpoints {
		if e := a.endpoints[endpoint]; e != nil {
			s += fmt.Sprint(" ", e.next, e.queued, e.inFlight)
		}
		s += fmt.Sprint(" ", c.resolverSends[i].Load())
	}
	return s
}

func TestAccountSpacesQuestions(t *testing.T) {
	for _, burst := range []int{1, 4} {
		for _, together := range []bool{false, true} {
			a, clock := testAccount(paced(100, burst))
			c := reserver(resolverA)
			if together {
				a.reserve(c, 20, control)
			} else {
				for range 20 {
					one(a, c, control)
				}
			}
			if s := a.stats(); s.reserved != 20 || s.queued != 20 || s.inFlight != 20 || s.refused != 0 {
				t.Fatalf("burst %d: %+v after 20 questions", burst, s)
			}
			for k := range 20 {
				want := time.Duration(max(0, k-burst+1)) * 10 * time.Millisecond
				if got := leaves(a, clock, resolverA); got != want {
					t.Errorf("burst %d, together %v: question %d leaves after %v, want %v", burst, together, k, got, want)
				}
			}
			if s := a.stats(); s.queued != 0 || s.inFlight != 20 || s.dispatched != 20 {
				t.Errorf("burst %d: %+v after the 20 questions left", burst, s)
			}
		}
	}
}

func TestAccountRefusalChangesNothing(t *testing.T) {
	l := paced(100, 2)
	l.InFlight, l.EndpointInFlight = 80, 60
	a, _ := testAccount(l)
	c := reserver(resolverA, resolverB)
	if _, ok := a.reserve(c, 50, data); !ok { // the last one behind 49 others, 490 ms of sending
		t.Fatal("50 questions refused")
	}
	before := state(a, c)
	for _, tc := range []struct {
		n   int
		cl  class
		why string
	}{{31, control, "over the unanswered cap"}, {27, data, "past the wait of a data question"}} {
		if tickets, ok := a.reserve(c, tc.n, tc.cl); ok || tickets != nil {
			t.Fatalf("%d more questions admitted, %s", tc.n, tc.why)
		}
		if after := state(a, c); after != before {
			t.Fatalf("a refusal of %d questions changed the account:\n%s\n%s", tc.n, before, after)
		}
	}
	if s := a.stats(); s.reserved != 50 || s.refused != 58 || s.queued != 50 || s.inFlight != 50 {
		t.Errorf("%+v, want 50 reserved, 58 refused, 50 queued and unanswered", s)
	}
	if _, ok := a.reserve(c, 26, data); !ok || state(a, c) == before {
		t.Fatal("26 more questions, which fit, refused")
	}
}

// Data may wait three quarters of MaxWait; the rest is for ACKs, pings and polls.
func TestAccountKeepsTheLastQuarterForControl(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	c := reserver(resolverA)
	count := func(cl class) (n int) {
		for one(a, c, cl) {
			n++
		}
		return n
	}
	if n := count(data); n != 76 { // behind 0, 1, ... 75 others: 750 ms of sending
		t.Fatalf("%d data questions admitted, want 76", n)
	}
	if n := count(control); n != 25 { // behind 76 ... 100 others
		t.Fatalf("%d control questions admitted after the data, want 25", n)
	}
	// time alone makes no room: a question has to leave
	clock.advance(10 * time.Millisecond)
	if one(a, c, control) {
		t.Error("a control question admitted behind 101 others")
	}
	if leaves(a, clock, resolverA); one(a, c, control) {
		t.Error("a control question admitted behind 100 others right after one left")
	}
	clock.advance(10 * time.Millisecond)
	if one(a, c, data) || !one(a, c, control) {
		t.Error("behind 100 others whose turn has come a data question is admitted, or a control question is not")
	}
}

// A poll only lets the server answer, and every answer asks for one: polls that queued without end
// held the ACKs of the data they brought a whole MaxWait behind them, so the server sent its window
// again and again and nothing new came through (§13.3 d128). A poll waits a quarter of MaxWait at most.
func TestAccountAdmitsAPollOnlyBehindAShortQueue(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	c := reserver(resolverA)
	count := func(cl class) (n int) {
		for one(a, c, cl) {
			n++
		}
		return n
	}
	if n := count(poll); n != 26 { // behind 0, 1, ... 25 others: 250 ms of sending
		t.Fatalf("%d polls admitted, want 26", n)
	}
	// the ACKs and the data still have their room behind them
	if n := count(data); n != 50 {
		t.Fatalf("%d data questions admitted after the polls, want 50", n)
	}
	if n := count(control); n != 25 {
		t.Fatalf("%d control questions admitted after the polls and the data, want 25", n)
	}
	for range 76 {
		leaves(a, clock, resolverA)
		clock.advance(10 * time.Millisecond)
	}
	// 25 still queued: 250 ms of sending, as far as a poll may wait
	if !one(a, c, poll) || one(a, c, poll) {
		t.Error("a poll is refused behind 25 others, or admitted behind 26")
	}
}

func TestAccountSharesAResolverBetweenClients(t *testing.T) {
	l := paced(1000, 1)
	l.EndpointRate, l.EndpointInFlight = 100, 3
	a, clock := testAccount(l)
	first, second, other := reserver(resolverA), reserver(resolverA), reserver(resolverB)
	if !one(a, first, control) || !one(a, second, control) || !one(a, first, control) {
		t.Fatal("three questions to the shared resolver refused")
	}
	if one(a, second, control) {
		t.Fatal("a fourth unanswered question to a resolver that takes three")
	}
	// the other resolver has its own bucket and cap, under the total rate
	if !one(a, other, control) {
		t.Fatal("a question to the other resolver refused")
	}
	for k, want := range []time.Duration{0, 10 * time.Millisecond, 20 * time.Millisecond} {
		if d := leaves(a, clock, resolverA); d != want {
			t.Fatalf("question %d to the shared resolver leaves after %v, want %v", k, d, want)
		}
	}
	if d := leaves(a, clock, resolverB); d != 21*time.Millisecond {
		t.Fatalf("the question to the other resolver leaves after %v, want 21ms", d)
	}
	a.release(resolverA, 1)
	if !one(a, second, control) {
		t.Fatal("a question to the shared resolver refused after an answer")
	}
	if d := leaves(a, clock, resolverA); d != 30*time.Millisecond {
		t.Fatalf("after an answer the shared resolver's next question leaves after %v, want 30ms", d)
	}
}

func TestAccountCapsUnansweredQuestionsInTotal(t *testing.T) {
	l := paced(1000, 1)
	l.InFlight, l.EndpointInFlight = 4, 3
	a, _ := testAccount(l)
	// a full resolver is passed over for the next one in the selector's order
	if _, ok := a.reserve(reserver(resolverA), 3, control); !ok {
		t.Fatal("three questions refused")
	}
	c := reserver(resolverA, resolverB)
	tickets, ok := a.reserve(c, 1, control)
	if !ok || tickets[0].resolver != 1 || c.resolverSends[0].Load() != 0 || c.resolverSends[1].Load() != 1 {
		t.Fatalf("%v %v: the question did not go to the resolver with room", tickets, ok)
	}
	if one(a, c, control) {
		t.Fatal("a fifth unanswered question under a total of four")
	}
	a.release(resolverA, 2)
	if _, ok := a.reserve(c, 3, control); ok {
		t.Fatal("three questions admitted with room for two")
	}
	if _, ok := a.reserve(c, 2, control); !ok {
		t.Fatal("two questions refused with room for two")
	}
	if s := a.stats(); s.inFlight != 4 {
		t.Errorf("%d questions unanswered, want 4", s.inFlight)
	}
}

func TestAccountNeverCountsBelowZero(t *testing.T) {
	a, _ := testAccount(paced(100, 1))
	c := reserver(resolverA)
	a.reserve(c, 3, control)
	a.release(resolverA, 2)
	a.release(resolverA, 5)
	a.release(resolverB, 1)
	a.unqueue(resolverA, 5, nil)
	a.unqueue(resolverB, 1, nil)
	a.dismiss()
	if s := a.stats(); s.queued != 0 || s.inFlight != 0 || s.released != 3 || s.clients != 0 {
		t.Fatalf("%+v, want nothing queued or unanswered, 3 released and no clients", s)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.endpoints[resolverA]; e.queued != 0 || e.inFlight != 0 {
		t.Fatalf("%d questions queued and %d unanswered at the resolver", e.queued, e.inFlight)
	}
}

func TestAccountGivesOnlyItsBurstAfterIdle(t *testing.T) {
	a, clock := testAccount(paced(100, 4))
	c := reserver(resolverA)
	a.reserve(c, 30, control)
	for range 30 {
		leaves(a, clock, resolverA)
	}
	clock.advance(10 * time.Second)
	idle := clock.now().Sub(accountStart)
	a.reserve(c, 10, control)
	for k := range 10 {
		if d, want := leaves(a, clock, resolverA)-idle, time.Duration(max(0, k-3))*10*time.Millisecond; d != want {
			t.Fatalf("question %d after the idle time leaves after %v, want %v", k, d, want)
		}
	}
}

func TestAccountAdmitsClientsUpToItsCap(t *testing.T) {
	l := paced(100, 1)
	l.Clients = 2
	a, _ := testAccount(l)
	var dials atomic.Int32
	fail := false
	dialer := &internet.MaskDialer{DialUDP: func(_ context.Context, _ net.Destination) (net.PacketConn, net.Addr, error) {
		if dials.Add(1); fail {
			return nil, nil, errors.New("no socket")
		}
		return &inertPacketConn{done: make(chan struct{})}, &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}, nil
	}}
	config := ownershipConfig("192.0.2.53:53")
	first, err := newClientOn(context.Background(), a, config.newMask(), dialer, new(counts))
	if err != nil {
		t.Fatal(err)
	}
	second, err := newClientOn(context.Background(), a, config.newMask(), dialer, new(counts))
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := newClientOn(context.Background(), a, config.newMask(), dialer, new(counts)); !errors.Is(err, errTooManyClients) || dials.Load() != 2 {
		t.Fatalf("a third client: %v after %d dials, want %v after 2", err, dials.Load(), errTooManyClients)
	}
	first.Close()
	first.Close()
	if n := a.stats().clients; n != 1 {
		t.Fatalf("%d clients after one of two closed twice, want 1", n)
	}
	// a client that fails to start gives its place back
	fail = true
	if _, err := newClientOn(context.Background(), a, config.newMask(), dialer, new(counts)); err == nil || errors.Is(err, errTooManyClients) {
		t.Fatalf("a client without a socket: %v", err)
	}
	fail = false
	third, err := newClientOn(context.Background(), a, config.newMask(), dialer, new(counts))
	if err != nil {
		t.Fatalf("a client after a Close and a failed start: %v", err)
	}
	third.Close()
}

// Whatever is admitted, by whom and when, and whenever the questions ask to leave: any interval has at most
// burst + floor(rate x interval) departures, in total and at each resolver, and the questions queued are no
// more than leave within MaxWait at the rate.
func TestAccountBoundsEveryInterval(t *testing.T) {
	for seed := range int64(6) {
		r := mrand.New(mrand.NewSource(seed))
		l := paced([]float64{7, 50, 100, 333}[r.Intn(4)], 1+r.Intn(5))
		l.EndpointRate, l.EndpointBurst = l.Rate/float64(1+r.Intn(3)), 1+r.Intn(l.Burst)
		a, clock := testAccount(l)
		interval, _ := spacing(l.Rate, l.Burst)
		endpoints := []string{resolverA, resolverB, "tcp:192.0.2.55:53"}
		clients := []*xdnsClient{reserver(endpoints...), reserver(endpoints[1:]...), reserver(endpoints[0])}
		left := map[string][]time.Time{}
		var queue []string
		for range 1500 {
			c := clients[r.Intn(len(clients))]
			tickets, _ := a.reserve(c, 1+r.Intn(12), class(r.Intn(2)))
			for _, ticket := range tickets {
				queue = append(queue, c.endpoints[ticket.resolver])
			}
			if s := a.stats(); s.queued != len(queue) || time.Duration(s.queued-1)*interval > l.MaxWait {
				t.Fatalf("seed %d: %d questions queued, the account has %d, with a wait of %v at %v apart", seed, len(queue), s.queued, l.MaxWait, interval)
			}
			if r.Intn(3) > 0 {
				clock.advance(time.Duration(r.Intn(40)) * time.Millisecond)
			} else if r.Intn(20) == 0 {
				clock.advance(time.Duration(r.Intn(5)) * time.Second)
			}
			// the pacer comes when it comes, and sends what may leave then
			for len(queue) > 0 && a.depart(queue[0], nil) == 0 {
				a.wrote(queue[0], nil)
				left[""] = append(left[""], clock.now())
				left[queue[0]] = append(left[queue[0]], clock.now())
				a.release(queue[0], 1)
				queue = queue[1:]
			}
		}
		for endpoint, at := range left {
			if endpoint == "" {
				requireRate(t, fmt.Sprint("seed ", seed, ", all questions"), at, l.Rate, l.Burst)
			} else {
				requireRate(t, fmt.Sprint("seed ", seed, ", ", endpoint), at, l.EndpointRate, l.EndpointBurst)
			}
		}
		if len(left[""]) < 100 {
			t.Fatalf("seed %d: only %d questions left", seed, len(left[""]))
		}
	}
}

// A pacer that is 30% late at every question, under writes at the full rate: the account refuses writes, the
// queue stays within MaxWait of sending, and no question waits until it expires.
func TestLateDeparturesGrowNoBacklog(t *testing.T) {
	l := paced(100, 1)
	a, clock := testAccount(l)
	c := reserver(resolverA)
	var admitted []time.Time
	wake := 0
	for ms := 0; ms < 60_000; ms++ {
		now := clock.now()
		if len(admitted) > 0 && ms >= wake && a.depart(resolverA, nil) == 0 {
			a.wrote(resolverA, nil)
			if waited := now.Sub(admitted[0]); waited >= pendingTTL {
				t.Fatalf("after %d ms a question left %v after it was admitted: it had expired", ms, waited)
			}
			admitted = admitted[1:]
			a.release(resolverA, 1)
			wake = ms + 13
		}
		if ms%10 == 0 && one(a, c, control) {
			admitted = append(admitted, now)
		}
		if s := a.stats(); s.queued != len(admitted) || time.Duration(s.queued-1)*10*time.Millisecond > l.MaxWait {
			t.Fatalf("after %d ms %d questions are queued, the account has %d, with a wait of %v at most", ms, len(admitted), s.queued, l.MaxWait)
		}
		clock.advance(time.Millisecond)
	}
	if s := a.stats(); s.refused == 0 || s.dispatched < 4000 {
		t.Fatalf("%+v: want writes refused, and the questions that a late pacer can send sent", s)
	}
}

// One question an hour is the slowest rate an account keeps. A slower one, which it would exceed, is refused.
func TestAccountKeepsTheSlowestRateItAccepts(t *testing.T) {
	hourly := paced(1.0/3600, 1)
	hourly.MaxWait = 2 * time.Hour
	if err := hourly.validate(); err != nil {
		t.Fatalf("one question an hour: %v", err)
	}
	a, _ := testAccount(hourly)
	c := reserver(resolverA)
	if !one(a, c, control) || !one(a, c, control) || a.depart(resolverA, nil) != 0 || a.depart(resolverA, nil) != time.Hour {
		t.Fatal("at one question an hour two questions are not admitted, or do not leave an hour apart")
	}
	for _, rate := range []float64{math.Nextafter(1.0/3600, 0), 0.0001} {
		slow := hourly
		slow.EndpointRate = rate
		if err := slow.validate(); err == nil {
			t.Errorf("a rate of %v questions a second for a resolver is accepted", rate)
		}
		if slow.Rate = rate; slow.validate() == nil {
			t.Errorf("a rate of %v questions a second is accepted", rate)
		}
	}
}

func TestProcessAccountStartsWithThePlatformLimits(t *testing.T) {
	mobile := runtime.GOOS == "android" || runtime.GOOS == "ios"
	if process.lim != DefaultLimits(mobile) {
		t.Fatalf("the process account has %+v, want %+v", process.lim, DefaultLimits(mobile))
	}
	// A phone gets half the clients of a desktop.
	if phone, desktop := DefaultLimits(true).Clients, DefaultLimits(false).Clients; phone != 4 || desktop != 8 {
		t.Fatalf("a phone gets %d clients and a desktop %d, want 4 and 8", phone, desktop)
	}
	defer SetLimits(process.lim)
	for name, change := range map[string]func(*Limits){
		"no rate":                         func(l *Limits) { l.Rate = 0 },
		"a rate that is not a number":     func(l *Limits) { l.EndpointRate = math.NaN() },
		"no burst":                        func(l *Limits) { l.EndpointBurst = 0 },
		"no clients":                      func(l *Limits) { l.Clients = 0 },
		"no wait":                         func(l *Limits) { l.MaxWait = 0 },
		"a resolver rate over the total":  func(l *Limits) { l.EndpointRate = l.Rate + 1 },
		"a resolver burst over the total": func(l *Limits) { l.EndpointBurst = l.Burst + 1 },
		"a resolver cap over the total":   func(l *Limits) { l.EndpointInFlight = l.InFlight + 1 },
	} {
		l := DefaultLimits(mobile)
		change(&l)
		if err := SetLimits(l); err == nil || process.lim != DefaultLimits(mobile) {
			t.Errorf("limits with %s: error %v, the account has %+v", name, err, process.lim)
		}
	}
	l := paced(50, 2)
	if err := SetLimits(l); err != nil || process.lim != l {
		t.Fatalf("valid limits: error %v, the account has %+v", err, process.lim)
	}
}
