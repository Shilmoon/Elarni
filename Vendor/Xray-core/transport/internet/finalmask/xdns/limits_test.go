package xdns

import (
	"errors"
	"fmt"
	"math"
	mrand "math/rand"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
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

// one reserves a question and returns how long after the clock its slot is, or -1 when it is refused.
func one(a *account, c *xdnsClient, cl class) time.Duration {
	tickets, ok := a.reserve(c, 1, cl)
	if !ok {
		return -1
	}
	return tickets[0].slot.Sub(a.now())
}

// state prints all that a reservation changes.
func state(a *account, c *xdnsClient) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := fmt.Sprint(a.tat, a.inFlight, c.resolverIndex.Load())
	for i, endpoint := range c.endpoints {
		if e := a.endpoints[endpoint]; e != nil {
			s += fmt.Sprint(" ", e.tat, e.inFlight)
		}
		s += fmt.Sprint(" ", c.resolverSends[i].Load())
	}
	return s
}

func TestAccountSpacesQuestions(t *testing.T) {
	for _, burst := range []int{1, 4} {
		for _, together := range []bool{false, true} {
			a, _ := testAccount(paced(100, burst))
			c := reserver(resolverA)
			var tickets []ticket
			if together {
				tickets, _ = a.reserve(c, 20, control)
			} else {
				for range 20 {
					one, _ := a.reserve(c, 1, control)
					tickets = append(tickets, one...)
				}
			}
			if len(tickets) != 20 {
				t.Fatalf("burst %d: %d of 20 questions admitted", burst, len(tickets))
			}
			for k, ticket := range tickets {
				want := time.Duration(max(0, k-burst+1)) * 10 * time.Millisecond
				if got := ticket.slot.Sub(accountStart); got != want {
					t.Errorf("burst %d, together %v: question %d goes after %v, want %v", burst, together, k, got, want)
				}
			}
			if s := a.stats(); s.reserved != 20 || s.inFlight != 20 || s.refused != 0 {
				t.Errorf("burst %d: %+v after 20 questions", burst, s)
			}
		}
	}
}

func TestAccountRefusalChangesNothing(t *testing.T) {
	l := paced(100, 2)
	l.InFlight, l.EndpointInFlight = 80, 60
	a, _ := testAccount(l)
	c := reserver(resolverA, resolverB)
	if _, ok := a.reserve(c, 50, data); !ok { // slots 0, 0, 10, ... 480 ms
		t.Fatal("50 questions refused")
	}
	before := state(a, c)
	for _, tc := range []struct {
		n   int
		cl  class
		why string
	}{{31, control, "over the unanswered cap"}, {28, data, "past the wait of a data question"}} {
		if tickets, ok := a.reserve(c, tc.n, tc.cl); ok || tickets != nil {
			t.Fatalf("%d more questions admitted, %s", tc.n, tc.why)
		}
		if after := state(a, c); after != before {
			t.Fatalf("a refusal of %d questions changed the account:\n%s\n%s", tc.n, before, after)
		}
	}
	if s := a.stats(); s.reserved != 50 || s.refused != 59 || s.inFlight != 50 {
		t.Errorf("%+v, want 50 reserved, 59 refused, 50 unanswered", s)
	}
	if _, ok := a.reserve(c, 27, data); !ok || state(a, c) == before {
		t.Fatal("27 more questions, which fit, refused")
	}
}

// Data may wait three quarters of MaxWait; the rest is for ACKs, pings and polls.
func TestAccountKeepsTheLastQuarterForControl(t *testing.T) {
	a, clock := testAccount(paced(100, 1))
	c := reserver(resolverA)
	count := func(cl class) (n int) {
		for one(a, c, cl) >= 0 {
			n++
		}
		return n
	}
	if n := count(data); n != 76 { // slots 0, 10, ... 750 ms
		t.Fatalf("%d data questions admitted, want 76", n)
	}
	if n := count(control); n != 25 { // slots 760 ... 1000 ms
		t.Fatalf("%d control questions admitted after the data, want 25", n)
	}
	clock.advance(10 * time.Millisecond)
	if d := one(a, c, data); d != -1 {
		t.Errorf("a data question admitted %v ahead", d)
	}
	if d := one(a, c, control); d != time.Second {
		t.Errorf("a control question goes after %v, want 1s", d)
	}
}

func TestAccountSharesAResolverBetweenClients(t *testing.T) {
	l := paced(1000, 1)
	l.EndpointRate, l.EndpointInFlight = 100, 3
	a, _ := testAccount(l)
	first, second, other := reserver(resolverA), reserver(resolverA), reserver(resolverB)
	for k, c := range []*xdnsClient{first, second, first} {
		if d, want := one(a, c, control), time.Duration(k)*10*time.Millisecond; d != want {
			t.Fatalf("question %d to the shared resolver goes after %v, want %v", k, d, want)
		}
	}
	if d := one(a, second, control); d != -1 {
		t.Fatal("a fourth unanswered question to a resolver that takes three")
	}
	// the other resolver has its own bucket and cap, under the total rate
	if d := one(a, other, control); d != 21*time.Millisecond {
		t.Fatalf("the question to the other resolver goes after %v, want 21ms", d)
	}
	a.release(resolverA, 1)
	if d := one(a, second, control); d != 30*time.Millisecond {
		t.Fatalf("after an answer the shared resolver's next question goes after %v, want 30ms", d)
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
	if d := one(a, c, control); d != -1 {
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
	a.dismiss()
	if s := a.stats(); s.inFlight != 0 || s.released != 3 || s.clients != 0 {
		t.Fatalf("%+v, want nothing unanswered, 3 released and no clients", s)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := a.endpoints[resolverA]; e.inFlight != 0 {
		t.Fatalf("%d questions unanswered at the resolver", e.inFlight)
	}
}

func TestAccountGivesOnlyItsBurstAfterIdle(t *testing.T) {
	a, clock := testAccount(paced(100, 4))
	c := reserver(resolverA)
	a.reserve(c, 30, control)
	clock.advance(10 * time.Second)
	for k := range 10 {
		if d, want := one(a, c, control), time.Duration(max(0, k-3))*10*time.Millisecond; d != want {
			t.Fatalf("question %d after the idle time goes after %v, want %v", k, d, want)
		}
	}
}

func TestAccountAdmitsClientsUpToItsCap(t *testing.T) {
	l := paced(100, 1)
	l.Clients = 2
	a, _ := testAccount(l)
	var dials atomic.Int32
	fail := false
	dialer := &finalmask.Dialer{DialUDP: func(net.Destination) (net.Conn, error) {
		if dials.Add(1); fail {
			return nil, errors.New("no socket")
		}
		return &net.PacketConnWrapper{PacketConn: &inertPacketConn{done: make(chan struct{})}, Dest: &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}}, nil
	}}
	config := ownershipConfig("192.0.2.53:53")
	first, err := newClientOn(a, config, dialer)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newClientOn(a, config, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := newClientOn(a, config, dialer); !errors.Is(err, errTooManyClients) || dials.Load() != 2 {
		t.Fatalf("a third client: %v after %d dials, want %v after 2", err, dials.Load(), errTooManyClients)
	}
	first.Close()
	first.Close()
	if n := a.stats().clients; n != 1 {
		t.Fatalf("%d clients after one of two closed twice, want 1", n)
	}
	// a client that fails to start gives its place back
	fail = true
	if _, err := newClientOn(a, config, dialer); err == nil || errors.Is(err, errTooManyClients) {
		t.Fatalf("a client without a socket: %v", err)
	}
	fail = false
	third, err := newClientOn(a, config, dialer)
	if err != nil {
		t.Fatalf("a client after a Close and a failed start: %v", err)
	}
	third.Close()
}

// Whatever is reserved, by whom and when: any interval has at most burst + floor(rate x interval) slots, in
// total and at each resolver, and no question waits longer than MaxWait.
func TestAccountBoundsEveryInterval(t *testing.T) {
	for seed := range int64(6) {
		r := mrand.New(mrand.NewSource(seed))
		l := paced([]float64{7, 50, 100, 333}[r.Intn(4)], 1+r.Intn(5))
		l.EndpointRate, l.EndpointBurst = l.Rate/float64(1+r.Intn(3)), 1+r.Intn(l.Burst)
		a, clock := testAccount(l)
		endpoints := []string{resolverA, resolverB, "tcp:192.0.2.55:53"}
		clients := []*xdnsClient{reserver(endpoints...), reserver(endpoints[1:]...), reserver(endpoints[0])}
		slots := map[string][]time.Time{}
		for range 1500 {
			c := clients[r.Intn(len(clients))]
			now := clock.now()
			tickets, _ := a.reserve(c, 1+r.Intn(12), class(r.Intn(2)))
			for _, ticket := range tickets {
				if ticket.slot.Before(now) || ticket.slot.After(now.Add(l.MaxWait)) {
					t.Fatalf("seed %d: a slot %v after its reservation", seed, ticket.slot.Sub(now))
				}
				slots[""] = append(slots[""], ticket.slot)
				slots[c.endpoints[ticket.resolver]] = append(slots[c.endpoints[ticket.resolver]], ticket.slot)
			}
			if r.Intn(3) > 0 {
				clock.advance(time.Duration(r.Intn(40)) * time.Millisecond)
			} else if r.Intn(20) == 0 {
				clock.advance(time.Duration(r.Intn(5)) * time.Second)
			}
		}
		for endpoint, at := range slots {
			rate, burst := l.EndpointRate, l.EndpointBurst
			if endpoint == "" {
				rate, burst = l.Rate, l.Burst
			}
			slices.SortFunc(at, time.Time.Compare)
			// slots i..j are at most burst + rate x (at[j] - at[i]) for every i <= j, which is to say that
			// f(j) - f(i) <= burst - 1 for f(k) = k - rate x at[k]
			lowest := math.Inf(1)
			for k, slot := range at {
				f := float64(k) - rate*slot.Sub(accountStart).Seconds()
				if lowest = min(lowest, f); f-lowest > float64(burst-1)+1e-6 {
					t.Fatalf("seed %d, %q at %v/s burst %d: slot %d of %d is %.3f questions over the bound", seed, endpoint, rate, burst, k, len(at), f-lowest-float64(burst-1))
				}
			}
		}
		if len(slots[""]) < 100 {
			t.Fatalf("seed %d: only %d questions admitted", seed, len(slots[""]))
		}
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
	if first, second := one(a, c, control), one(a, c, control); first != 0 || second != time.Hour {
		t.Fatalf("at one question an hour the slots are %v and %v ahead, want 0 and 1h", first, second)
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
	if want := DefaultLimits(mobile); process.lim != want || want.Clients != map[bool]int{true: 4, false: 8}[mobile] {
		t.Fatalf("the process account has %+v, want %+v", process.lim, want)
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
