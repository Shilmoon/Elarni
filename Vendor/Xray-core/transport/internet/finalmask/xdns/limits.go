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
	// MaxWait is how long a question may wait in the queue for its turn to leave, as far as the account can
	// tell when it admits it; a write that would wait longer is refused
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
	process.configure(l)
	return nil
}

var errTooManyClients = errors.New("xdns: too many clients")

// process is the account of every client NewClient makes.
var process = newProcessAccount(runtime.GOOS == "android" || runtime.GOOS == "ios", time.Now)

// A budget belongs to one outbound, shared by every socket it opens. The
// legacy budget is shared by all outbounds that omit queriesPerSecond.
// The process account mutex protects these fields along with its own.
type queryBudget struct {
	interval        time.Duration
	next            time.Time
	queued, writing int
}

func (b *queryBudget) wait(now time.Time, extra int) time.Duration {
	if b == nil || b.interval == 0 {
		return 0
	}
	return delay(b.next, 0, b.interval, b.writing, extra, now)
}

func newProcessAccount(mobile bool, now func() time.Time) *account {
	a := newAccount(DefaultLimits(mobile), now)
	a.configure(a.lim)
	return a
}

// A host override remains an upper bound even for a provider profile.
// Restoring platform defaults restores both the shared legacy budget and
// the higher ceiling available to explicitly configured profiles.
func (a *account) configure(l Limits) {
	a.lim, a.ceiling = l, l
	a.legacy.interval = 0
	if l == DefaultLimits(true) || l == DefaultLimits(false) {
		a.legacy.interval, _ = spacing(l.Rate, 1)
		a.ceiling.Rate, a.ceiling.EndpointRate = MaxQueriesPerSecond, MaxQueriesPerSecond
	}
}

// class is how long a question may wait at most: an ACK or ping all of MaxWait, a data segment three quarters
// of it, and a poll, which only lets the server answer, one quarter, so polls never hold up ACKs.
type class uint8

const (
	control class = iota // an mKCP ACK or ping
	data                 // an mKCP data segment
	poll                 // an empty question that only lets the server answer
)

// ticket is the credit of one question: the resolver of the client that gets it, and when it was admitted. A
// question is sent within pendingTTL of that or not at all.
type ticket struct {
	resolver int
	admitted time.Time
}

// bucket has what one resolver, by its type and address, has of the account: next is, as in GCRA, when the
// next question may leave at the earliest if none leaves before its turn; queued are the questions admitted
// that have not taken their turn; writing are those that took it and whose write has not ended; inFlight are
// those admitted that have no answer and did not expire or fail.
type bucket struct {
	next     time.Time
	queued   int
	writing  int
	inFlight int
	// what queued and inFlight become if the reservation under way is admitted
	newQueued   int
	newInFlight int
}

type accountStats struct {
	reserved, refused, dispatched, released uint64
	queued, writing, inFlight, clients      int
}

// account admits the questions of its clients and gives them their turns to leave (Elarni). There is one
// state, of the questions that actually left: next, queued, writing and inFlight as in a bucket, for all the
// resolvers. A question leaves when its write ends, which may be long after its turn: a write under way
// counts as one that ends now, and next goes on from the end of each write. A burst lets a question leave up
// to burst-1 intervals before next, and next never trails the clock by more, so idle time earns no more than
// the burst. A question is admitted while those queued before it leave within MaxWait at the rate, so a pacer
// that is late makes the account refuse writes and the queue grow no longer.
type account struct {
	mu  sync.Mutex
	now func() time.Time
	// sweepEvery is how often a client looks for expired questions
	sweepEvery time.Duration
	lim        Limits // host settings, including the default legacy rate
	ceiling    Limits // absolute process and endpoint bounds
	legacy     queryBudget
	next       time.Time
	queued     int
	writing    int
	inFlight   int
	clients    int
	endpoints  map[string]*bucket

	reserved, refused, dispatched, released atomic.Uint64
}

// newAccount is an account on a monotonic clock.
func newAccount(l Limits, now func() time.Time) *account {
	return &account{now: now, sweepEvery: time.Second, lim: l, ceiling: l, endpoints: make(map[string]*bucket)}
}

// spacing is the time between two questions at rate, and how far ahead of it a burst may go.
func spacing(rate float64, burst int) (interval, tolerance time.Duration) {
	interval = time.Duration(min(math.Ceil(float64(time.Second)/rate), float64(maxInterval)))
	if int64(burst-1) > math.MaxInt64/int64(interval) {
		return interval, math.MaxInt64
	}
	return interval, time.Duration(burst-1) * interval
}

// delay is how long from now a question admitted behind queued others is in leaving, by next, the writes under
// way, each as one that ends now, and the rate.
func delay(next time.Time, tolerance, interval time.Duration, writing, queued int, now time.Time) time.Duration {
	ahead := max(0, next.Sub(now))
	if int64(writing+queued) > int64(math.MaxInt64-ahead)/int64(interval) {
		return math.MaxInt64
	}
	return max(0, ahead+time.Duration(writing)*interval-tolerance) + time.Duration(queued)*interval
}

// bucket is the bucket of endpoint, under mu.
func (a *account) bucket(endpoint string) *bucket {
	b := a.endpoints[endpoint]
	if b == nil {
		b = &bucket{}
		a.endpoints[endpoint] = b
	}
	return b
}

func (l Limits) dataWait() time.Duration { return l.MaxWait * 3 / 4 }

// reserve admits the n questions of one packet of c, or none of them and changes nothing. Each question goes
// to the resolver the stock selector is at, or to the first after it that has room and where it would leave
// within the wait of the class.
func (a *account) reserve(c *xdnsClient, n int, cl class) ([]ticket, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, lim := a.now(), a.ceiling
	budget := lim.MaxWait
	switch cl {
	case data:
		budget = lim.dataWait()
	case poll:
		budget = lim.MaxWait / 4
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
		b := a.bucket(endpoint)
		b.newQueued, b.newInFlight = b.queued, b.inFlight
		resolvers[i] = resolver{bucket: b, sends: c.resolverSends[i].Load()}
	}
	if b := c.budget; b != nil && b.wait(now, b.queued+n-1) > budget {
		a.refused.Add(uint64(n))
		return nil, false
	}
	index, queued := int(c.resolverIndex.Load()), a.queued
	tickets := make([]ticket, 0, n)
	for a.inFlight+n <= lim.InFlight && len(tickets) < n {
		chosen := -1
		for k := range resolvers {
			i := (index + k) % len(resolvers)
			if r := &resolvers[i]; r.newInFlight < lim.EndpointInFlight &&
				max(delay(a.next, tolerance, interval, a.writing, queued, now), delay(r.next, endpointTolerance, endpointInterval, r.writing, r.newQueued, now)) <= budget {
				chosen = i
				break
			}
		}
		if chosen < 0 {
			break
		}
		r := &resolvers[chosen]
		queued++
		r.newQueued++
		r.newInFlight++
		r.taken++
		// the stock selector: a resolver keeps its turn until it has sent more than the next one
		r.sends++
		for index = (chosen + 1) % len(resolvers); index != chosen && r.sends <= resolvers[index].sends; {
			index = (index + 1) % len(resolvers)
		}
		tickets = append(tickets, ticket{resolver: chosen, admitted: now})
	}
	if len(tickets) < n {
		a.refused.Add(uint64(n))
		return nil, false
	}
	for i, r := range resolvers {
		r.queued, r.inFlight = r.newQueued, r.newInFlight
		c.resolverSends[i].Add(r.taken)
	}
	c.resolverIndex.Store(uint32(index))
	a.queued, a.inFlight = queued, a.inFlight+n
	if c.budget != nil {
		c.budget.queued += n
	}
	a.reserved.Add(uint64(n))
	return tickets, true
}

// depart takes the turn of a queued question to endpoint to leave now, and returns 0, or tells how long the
// question still has to wait for it. Its write is under way from then on, until wrote. The questions that
// leave keep the rate and the burst, in total and to each resolver, by the end of their writes, whenever they
// ask and however long their writes take.
func (a *account) depart(endpoint string, budget *queryBudget) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, b := a.now(), a.bucket(endpoint)
	interval, tolerance := spacing(a.ceiling.Rate, a.ceiling.Burst)
	endpointInterval, endpointTolerance := spacing(a.ceiling.EndpointRate, a.ceiling.EndpointBurst)
	if wait := max(budget.wait(now, 0), delay(a.next, tolerance, interval, a.writing, 0, now), delay(b.next, endpointTolerance, endpointInterval, b.writing, 0, now)); wait > 0 {
		return wait
	}
	a.writing, b.writing = a.writing+1, b.writing+1
	a.queued, b.queued = max(a.queued-1, 0), max(b.queued-1, 0)
	if budget != nil {
		budget.queued--
		budget.writing++
	}
	a.dispatched.Add(1)
	return 0
}

// wrote tells that the write of a question to endpoint that took its turn has ended, whether it sent the
// question or not: the question left now, and the next turns are counted from here.
func (a *account) wrote(endpoint string, budget *queryBudget) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now, b := a.now(), a.bucket(endpoint)
	interval, _ := spacing(a.ceiling.Rate, a.ceiling.Burst)
	endpointInterval, _ := spacing(a.ceiling.EndpointRate, a.ceiling.EndpointBurst)
	if a.next.Before(now) {
		a.next = now
	}
	if b.next.Before(now) {
		b.next = now
	}
	a.next, b.next = a.next.Add(interval), b.next.Add(endpointInterval)
	if budget != nil {
		budget.writing--
		budget.next = now.Add(budget.interval)
	}
	a.writing, b.writing = max(a.writing-1, 0), max(b.writing-1, 0)
}

// unqueue takes n questions to endpoint that will not leave out of the queued ones.
func (a *account) unqueue(endpoint string, n int, budget *queryBudget) {
	a.mu.Lock()
	defer a.mu.Unlock()
	b := a.bucket(endpoint)
	a.queued, b.queued = max(a.queued-n, 0), max(b.queued-n, 0)
	if budget != nil {
		budget.queued -= n
	}
}

// release returns the credit of n questions to endpoint that are answered, expired or not sent. It never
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
		if b.inFlight == 0 && b.queued == 0 && b.writing == 0 && !b.next.After(now) {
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
	return accountStats{a.reserved.Load(), a.refused.Load(), a.dispatched.Load(), a.released.Load(), a.queued, a.writing, a.inFlight, a.clients}
}
