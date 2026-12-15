package xdns

import (
	"errors"
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// Limits bound the DNS questions of all the XDNS clients of a process: data, ACKs, pings and polls alike
// (Elarni). The rates are in questions per second.
type Limits struct {
	// Rate and Burst are for all the questions, EndpointRate and EndpointBurst for those to one resolver:
	// any interval has at most burst + rate x interval of them
	Rate          float64
	Burst         int
	EndpointRate  float64
	EndpointBurst int
	// InFlight and EndpointInFlight cap the questions that have no answer yet
	InFlight         int
	EndpointInFlight int
	// Clients caps the clients that live at a time
	Clients int
	// MaxWait is how far ahead a question may get its turn; a write that would wait longer is refused
	MaxWait time.Duration
}

// DefaultLimits are the limits a process starts with.
func DefaultLimits(mobile bool) Limits {
	l := Limits{Rate: 100, Burst: 1, EndpointRate: 100, EndpointBurst: 1, InFlight: 128, EndpointInFlight: 64, Clients: 8, MaxWait: time.Second}
	if mobile {
		l.Clients = 4
	}
	return l
}

// maxInterval is the longest time between two questions that an account keeps: SetLimits refuses a rate below
// one question in it, which the questions would exceed.
const maxInterval = time.Hour

func (l Limits) validate() error {
	rate := func(r float64) bool { return r >= float64(time.Second)/float64(maxInterval) && !math.IsInf(r, 0) }
	if !rate(l.Rate) || !rate(l.EndpointRate) || l.Burst <= 0 || l.EndpointBurst <= 0 || l.InFlight <= 0 ||
		l.EndpointInFlight <= 0 || l.Clients <= 0 || l.MaxWait <= 0 {
		return errors.New("xdns: every limit must be above zero, and a rate at one question an hour or above")
	}
	if l.EndpointRate > l.Rate || l.EndpointBurst > l.Burst || l.EndpointInFlight > l.InFlight {
		return errors.New("xdns: a limit of one resolver is above the total")
	}
	return nil
}

// SetLimits replaces the limits of the process. Questions that have their turn keep it.
func SetLimits(l Limits) error {
	if err := l.validate(); err != nil {
		return err
	}
	process.mu.Lock()
	defer process.mu.Unlock()
	process.lim = l
	return nil
}

var errTooManyClients = errors.New("xdns: too many clients")

// process is the account of every client NewClient makes.
var process = newAccount(DefaultLimits(runtime.GOOS == "android" || runtime.GOOS == "ios"), time.Now)

// class tells the questions that may use the last quarter of MaxWait from those that may not.
type class uint8

const (
	control class = iota // an mKCP ACK or ping, a poll
	data                 // an mKCP data segment
)

// ticket is the credit of one question: the resolver of the client that gets it, and when.
type ticket struct {
	resolver int
	slot     time.Time
}

// bucket has the rate state of one resolver, by its type and address, and its unanswered questions.
type bucket struct {
	tat      time.Time
	inFlight int
	// sent is as tat, for the questions that left
	sent time.Time
	// what tat and inFlight become if the reservation under way is admitted
	newTat      time.Time
	newInFlight int
}

type accountStats struct {
	reserved, refused, dispatched, released uint64
	inFlight, clients                       int
}

// account gives the questions of its clients their turns (Elarni). The rate is kept as in GCRA: tat is when
// the next question may go at the earliest if none goes before its turn, and a burst lets a question go up
// to burst-1 intervals before that. tat never trails the clock by more, so idle time earns no more than the
// burst.
type account struct {
	mu  sync.Mutex
	now func() time.Time
	// sweepEvery is how often a client looks for expired questions while it sends nothing
	sweepEvery time.Duration
	lim        Limits
	tat        time.Time
	// sent is as tat, for the questions that left: they keep the rate and the burst as their slots do, so
	// that late ones leave in no batch
	sent      time.Time
	inFlight  int
	clients   int
	endpoints map[string]*bucket

	reserved, refused, dispatched, released atomic.Uint64
}

// newAccount is an account on a monotonic clock.
func newAccount(l Limits, now func() time.Time) *account {
	return &account{now: now, sweepEvery: time.Second, lim: l, endpoints: make(map[string]*bucket)}
}

// spacing is the time between two questions at rate, and how far ahead of it a burst may go.
func spacing(rate float64, burst int) (interval, tolerance time.Duration) {
	interval = time.Duration(min(math.Ceil(float64(time.Second)/rate), float64(maxInterval)))
	if int64(burst-1) > math.MaxInt64/int64(interval) {
		return interval, math.MaxInt64
	}
	return interval, time.Duration(burst-1) * interval
}

func latest(t time.Time, others ...time.Time) time.Time {
	for _, other := range others {
		if other.After(t) {
			t = other
		}
	}
	return t
}

// reserve gives the n questions of one packet of c their turns, or none of them and changes nothing. Each
// question goes to the resolver the stock selector is at, or to the first after it that has room and a slot
// within the wait of the class.
func (a *account) reserve(c *xdnsClient, n int, cl class) ([]ticket, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, lim := a.now(), a.lim
	deadline := now.Add(lim.MaxWait)
	if cl == data {
		deadline = now.Add(lim.MaxWait * 3 / 4)
	}
	interval, tolerance := spacing(lim.Rate, lim.Burst)
	endpointInterval, endpointTolerance := spacing(lim.EndpointRate, lim.EndpointBurst)

	// what each resolver of the client has, and gets here
	type resolver struct {
		*bucket
		sends, taken uint32
	}
	resolvers := make([]resolver, len(c.endpoints))
	for i, endpoint := range c.endpoints {
		b := a.endpoints[endpoint]
		if b == nil {
			b = &bucket{}
			a.endpoints[endpoint] = b
		}
		b.newTat, b.newInFlight = b.tat, b.inFlight
		resolvers[i] = resolver{bucket: b, sends: c.resolverSends[i].Load()}
	}
	index, tat := int(c.resolverIndex.Load()), a.tat
	tickets := make([]ticket, 0, n)
	for a.inFlight+n <= lim.InFlight && len(tickets) < n {
		chosen, slot := -1, time.Time{}
		for k := range resolvers {
			i := (index + k) % len(resolvers)
			if resolvers[i].newInFlight >= lim.EndpointInFlight {
				continue
			}
			if slot = latest(now, tat.Add(-tolerance), resolvers[i].newTat.Add(-endpointTolerance)); !slot.After(deadline) {
				chosen = i
				break
			}
		}
		if chosen < 0 {
			break
		}
		r := &resolvers[chosen]
		tat, r.newTat = latest(tat, slot).Add(interval), latest(r.newTat, slot).Add(endpointInterval)
		r.newInFlight++
		r.taken++
		// the stock selector: a resolver keeps its turn until it has sent more than the next one
		r.sends++
		for index = (chosen + 1) % len(resolvers); index != chosen && r.sends <= resolvers[index].sends; {
			index = (index + 1) % len(resolvers)
		}
		tickets = append(tickets, ticket{resolver: chosen, slot: slot})
	}
	if len(tickets) < n {
		a.refused.Add(uint64(n))
		return nil, false
	}
	for i, r := range resolvers {
		r.tat, r.inFlight = r.newTat, r.newInFlight
		c.resolverSends[i].Add(r.taken)
	}
	c.resolverIndex.Store(uint32(index))
	a.tat, a.inFlight = tat, a.inFlight+n
	a.reserved.Add(uint64(n))
	return tickets, true
}

// depart takes the turn of a question to endpoint to leave now, and returns 0, or tells how long the question
// still has to wait for it. The slot of the question has come: this keeps the rate when questions leave later
// than their slots.
func (a *account) depart(endpoint string) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	interval, tolerance := spacing(a.lim.Rate, a.lim.Burst)
	endpointInterval, endpointTolerance := spacing(a.lim.EndpointRate, a.lim.EndpointBurst)
	b := a.endpoints[endpoint]
	if b == nil {
		b = &bucket{}
		a.endpoints[endpoint] = b
	}
	if wait := latest(now, a.sent.Add(-tolerance), b.sent.Add(-endpointTolerance)).Sub(now); wait > 0 {
		return wait
	}
	a.sent, b.sent = latest(a.sent, now).Add(interval), latest(b.sent, now).Add(endpointInterval)
	a.dispatched.Add(1)
	return 0
}

// release returns the credit of n questions to endpoint that are answered, expired or never sent. It never
// returns more than are out.
func (a *account) release(endpoint string, n int) {
	if n <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.endpoints[endpoint]
	if b == nil {
		return
	}
	n = min(n, b.inFlight, a.inFlight)
	b.inFlight -= n
	a.inFlight -= n
	a.released.Add(uint64(n))
}

// admit takes the place of one client, if there is one.
func (a *account) admit() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clients >= a.lim.Clients {
		return false
	}
	a.clients++
	// a resolver with no question out and its rate unused is as one never seen: it is forgotten, so that the
	// resolvers of clients long gone do not add up
	now := a.now()
	for endpoint, b := range a.endpoints {
		if b.inFlight == 0 && !b.tat.After(now) && !b.sent.After(now) {
			delete(a.endpoints, endpoint)
		}
	}
	return true
}

// dismiss returns the place of a client.
func (a *account) dismiss() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.clients > 0 {
		a.clients--
	}
}

func (a *account) stats() accountStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	return accountStats{a.reserved.Load(), a.refused.Load(), a.dispatched.Load(), a.released.Load(), a.inFlight, a.clients}
}
