package outbound

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Elarni: failover inside the core (libXray's failover.go) judges a server by the connections its
// outbound opens to it, so a server that died is noticed by the traffic that waits for it, not by
// the next scheduled probe. A handler keeps this account from the first call of Health on; one
// nobody asked keeps none.
//
// Each connection waits on its own. A path that lets the first packets of every connection
// through and drops the rest answers new connections while the older ones hang, so bytes on one
// connection say nothing about the request another still waits for.

// ContextWithProbe marks what is dialed with ctx as a probe of the server, by whoever reads the
// account: its bytes prove the server alive, and are neither an app's use of the server nor, when
// it hangs or is given up, an app's evidence against it.
func ContextWithProbe(ctx context.Context) context.Context {
	return session.ContextWithProbe(ctx)
}

// IsProbe reports whether ctx carries the failover probe marker set by ContextWithProbe.
func IsProbe(ctx context.Context) bool {
	return session.IsProbe(ctx)
}

// RecoveryHealthOwner returns the logical health owner key for a global Recovery balancer.
func RecoveryHealthOwner(balancer string) routing.FlowOwnerKey {
	return routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: balancer}
}

// PolicyGroupHealthOwner returns the logical health owner key for a managed policy group balancer.
func PolicyGroupHealthOwner(balancer string) routing.FlowOwnerKey {
	return routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: balancer}
}

// ownerHealth keeps per-logical-owner counters so two owners sharing an outbound tag (for example
// two policy groups sharing one client handler) never leak health or stall signals across owners.
type ownerHealth struct {
	heard    atomic.Int64
	used     atomic.Int64
	gaveUp   atomic.Pointer[givenUp]
	failures int   // under Health.mu
	failedAt int64 // under Health.mu
}

func (o *ownerHealth) left(began int64) {
	if waited, longest := healthNow()-began, o.gaveUp.Load(); longest == nil || waited > longest.waited {
		o.gaveUp.Store(&givenUp{asked: began, waited: waited})
	}
}

// Health is what an outbound's connections to its server say about the server.
type Health struct {
	// When the server last sent bytes, on any connection, in Unix nanoseconds; 0 before the first.
	heard atomic.Int64
	// When the server was last used: a connection that is no probe was given to it (Dispatch), or
	// received bytes.
	used atomic.Int64
	// The longest wait that was given up since the server was last heard: a dial its connection
	// abandoned, or a connection closed while it waited; nil without one. Written under mu and
	// cleared without it, so it is one value: its two parts are never read apart.
	gaveUp atomic.Pointer[givenUp]

	mu sync.Mutex
	// The dials in flight and the open connections; none of a probe.
	dialing map[uint64]dialInFlight
	next    uint64
	open    map[*watched]struct{}
	owners  map[routing.FlowOwnerKey]*ownerHealth
	// The dials that failed in a row, and when the first of them failed.
	failures int
	failedAt int64
}

// dialInFlight is a dial in flight: when it began, its logical owner, and what ends it.
type dialInFlight struct {
	began  int64
	owner  routing.FlowOwnerKey
	cancel context.CancelFunc
}

// givenUp is a wait that was given up: when it began and how long it lasted, in nanoseconds.
type givenUp struct{ asked, waited int64 }

// watched is one open connection to the server.
type watched struct {
	health     *Health
	owner      routing.FlowOwnerKey
	ownerState *ownerHealth
	connection stat.Connection
	probe      bool
	// Protects waiting and readSeq so a write completion that runs after the peer's reply has
	// already been read cannot leave waiting stuck non-zero.
	mu      sync.Mutex
	waiting int64
	readSeq uint64
	// When it last received bytes, or was opened.
	heard atomic.Int64
}

func (w *watched) waitingTicks() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.waiting
}

// HealthView is a server's account at one moment.
type HealthView struct {
	// Asked is when the server began to owe an answer it still owes: when the oldest dial in
	// flight began, or when an open connection sent the first bytes since it last received any.
	// Zero while it owes none.
	Asked time.Time
	// Left is when the longest wait that was given up began, and LeftFor how long it lasted: a
	// dial its connection abandoned, or a connection closed while it waited. Zero once the server
	// was heard again.
	Left    time.Time
	LeftFor time.Duration
	// DialFailures is how many dials failed in a row, FailedAt when the first of them did.
	DialFailures int
	FailedAt     time.Time
	// Heard is when the server last sent bytes, on any connection, and Used when a connection
	// that is no probe was last given to it or received bytes; zero before the first.
	Heard time.Time
	Used  time.Time
}

var healthEpoch = time.Now()

const healthBase int64 = 1 << 60

func healthNow() int64 {
	return healthBase + int64(time.Since(healthEpoch))
}

func healthTicks(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return healthBase + int64(t.Sub(healthEpoch))
}

func moment(ticks int64) time.Time {
	if ticks == 0 {
		return time.Time{}
	}
	return healthEpoch.Add(time.Duration(ticks - healthBase))
}

// View reads the account. A wait that began at or before after is left out: the caller has seen
// the server answer since, and what still hangs from before says nothing new.
func (h *Health) View(after time.Time) HealthView {
	var seen, asked int64
	if !after.IsZero() {
		seen = healthTicks(after)
	}
	oldest := func(began int64) {
		if began != 0 && began > seen && (asked == 0 || began < asked) {
			asked = began
		}
	}
	h.mu.Lock()
	for _, dial := range h.dialing {
		oldest(dial.began)
	}
	for connection := range h.open {
		if waiting := connection.waitingTicks(); waiting != 0 {
			oldest(waiting)
		}
	}
	view := HealthView{DialFailures: h.failures, FailedAt: moment(h.failedAt)}
	if left := h.gaveUp.Load(); left != nil && left.asked != 0 && left.asked > seen {
		view.Left, view.LeftFor = moment(left.asked), time.Duration(left.waited)
	}
	h.mu.Unlock()
	view.Asked, view.Heard, view.Used = moment(asked), moment(h.heard.Load()), moment(h.used.Load())
	return view
}

// ViewOwner reads the account scoped strictly to observations attributed to filter. When filter is
// zero it returns the handler-wide View.
func (h *Health) ViewOwner(filter routing.FlowOwnerKey, after time.Time) HealthView {
	if filter.IsZero() {
		return h.View(after)
	}
	var seen, asked, failedAt, heard, used int64
	var dialFailures int
	var bestLeft *givenUp
	if !after.IsZero() {
		seen = healthTicks(after)
	}
	oldest := func(began int64) {
		if began != 0 && began > seen && (asked == 0 || began < asked) {
			asked = began
		}
	}
	h.mu.Lock()
	for _, entry := range h.dialing {
		if filter.Matches(entry.owner) {
			oldest(entry.began)
		}
	}
	for connection := range h.open {
		if !filter.Matches(connection.owner) {
			continue
		}
		if waiting := connection.waitingTicks(); waiting != 0 {
			oldest(waiting)
		}
	}
	for owner, os := range h.owners {
		if !filter.Matches(owner) {
			continue
		}
		dialFailures += os.failures
		if os.failedAt != 0 && (failedAt == 0 || os.failedAt < failedAt) {
			failedAt = os.failedAt
		}
		if left := os.gaveUp.Load(); left != nil && left.asked != 0 && left.asked > seen {
			if bestLeft == nil || left.waited > bestLeft.waited {
				bestLeft = left
			}
		}
		if t := os.heard.Load(); t > heard {
			heard = t
		}
		if t := os.used.Load(); t > used {
			used = t
		}
	}
	h.mu.Unlock()
	view := HealthView{
		Asked:        moment(asked),
		DialFailures: dialFailures,
		FailedAt:     moment(failedAt),
		Heard:        moment(heard),
		Used:         moment(used),
	}
	if bestLeft != nil {
		view.Left, view.LeftFor = moment(bestLeft.asked), time.Duration(bestLeft.waited)
	}
	return view
}

// CloseStalled closes the open connections that wait for an answer since before since and, with
// idle set, those that received nothing since, and ends the dials in flight since before since.
// It returns how many.
func (h *Health) CloseStalled(since time.Time, idle bool) int {
	return h.closeStalledCutoff(routing.FlowOwnerKey{}, healthTicks(since), idle)
}

// CloseStalledOlderThan closes open connections waiting or idle longer than olderThan relative
// to now, and ends the dials in flight that long, keeping the comparison on the monotonic clock
// even when now-olderThan precedes boot.
func (h *Health) CloseStalledOlderThan(now time.Time, olderThan time.Duration, idle bool) int {
	return h.closeStalledCutoff(routing.FlowOwnerKey{}, healthTicks(now)-int64(olderThan), idle)
}

// CloseStalledForOwner closes stalled (and optionally idle) open connections attributed strictly
// to filter, leaving connections owned by any other logical owner untouched.
func (h *Health) CloseStalledForOwner(filter routing.FlowOwnerKey, since time.Time, idle bool) int {
	return h.closeStalledCutoff(filter, healthTicks(since), idle)
}

// CloseStalledOlderThanForOwner is CloseStalledOlderThan scoped strictly to filter.
func (h *Health) CloseStalledOlderThanForOwner(filter routing.FlowOwnerKey, now time.Time, olderThan time.Duration, idle bool) int {
	return h.closeStalledCutoff(filter, healthTicks(now)-int64(olderThan), idle)
}

func (h *Health) closeStalledCutoff(filter routing.FlowOwnerKey, cutoff int64, idle bool) int {
	var stalled []*watched
	var dials []context.CancelFunc
	h.mu.Lock()
	// Out of the account here, so a dial that connects meanwhile is ended by its Dial (dialEnded),
	// and one that connected before is not reached.
	for name, dial := range h.dialing {
		if dial.began < cutoff && (filter.IsZero() || filter.Matches(dial.owner)) {
			delete(h.dialing, name)
			dials = append(dials, dial.cancel)
		}
	}
	for connection := range h.open {
		if !filter.IsZero() && !filter.Matches(connection.owner) {
			continue
		}
		waiting := connection.waitingTicks()
		heard := connection.heard.Load()
		if waiting != 0 && waiting < cutoff || idle && heard != 0 && heard < cutoff {
			stalled = append(stalled, connection)
		}
	}
	h.mu.Unlock()
	// The dials first: a Close may wait to say goodbye to a server that is gone.
	for _, cancel := range dials {
		cancel()
	}
	for _, connection := range stalled {
		// Out of the account now: its owner closes it only when it sees the error.
		connection.closed()
		_ = connection.connection.Close()
	}
	return len(stalled) + len(dials)
}

func (h *Health) ownerStateLocked(owner routing.FlowOwnerKey) *ownerHealth {
	if h.owners == nil {
		h.owners = map[routing.FlowOwnerKey]*ownerHealth{}
	}
	state := h.owners[owner]
	if state == nil {
		state = &ownerHealth{}
		h.owners[owner] = state
	}
	return state
}

// noteDispatch marks the outbound handler (and the flow's logical owner) as used for non-probe traffic.
func (h *Health) noteDispatch(ctx context.Context) {
	if session.IsProbe(ctx) {
		return
	}
	now := healthNow()
	h.used.Store(now)
	owner, _ := routing.FlowOwnerFromContext(ctx)
	h.mu.Lock()
	os := h.ownerStateLocked(owner)
	h.mu.Unlock()
	os.used.Store(now)
}

// left notes a wait that was given up, under mu.
func (h *Health) left(began int64) {
	if waited, longest := healthNow()-began, h.gaveUp.Load(); longest == nil || waited > longest.waited {
		h.gaveUp.Store(&givenUp{asked: began, waited: waited})
	}
}

// dialBegan puts a dial of ctx's logical owner among the ones in flight, with what ends it, and
// returns its name there; 0 for a probe's, which is not put there.
func (h *Health) dialBegan(ctx context.Context, probe bool, cancel context.CancelFunc) uint64 {
	if probe {
		return 0
	}
	owner, _ := routing.FlowOwnerFromContext(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dialing == nil {
		h.dialing = map[uint64]dialInFlight{}
	}
	h.next++
	h.dialing[h.next] = dialInFlight{began: healthNow(), owner: owner, cancel: cancel}
	return h.next
}

// dialEnded takes a dial out of the ones in flight. said is false for a dial its own connection
// gave up, which says nothing about the server but how long it was waited for. It reports false
// for a dial the failover gave up meanwhile (closeStalledCutoff), which says nothing either.
func (h *Health) dialEnded(dial uint64, said, connected bool) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	inFlight, found := h.dialing[dial]
	if dial != 0 && !found {
		return false
	}
	began := inFlight.began // 0 for a probe's
	delete(h.dialing, dial)
	// Active probes never mutate passive per-owner health observations (ViewOwner).
	var os *ownerHealth
	if dial != 0 {
		os = h.ownerStateLocked(inFlight.owner)
	}
	switch {
	case !said:
		if began != 0 {
			h.left(began)
			if os != nil {
				os.left(began)
			}
		}
	case connected:
		h.failures, h.failedAt = 0, 0
		if os != nil {
			os.failures, os.failedAt = 0, 0
		}
	default:
		now := healthNow()
		if h.failures == 0 {
			h.failedAt = now
		}
		h.failures++
		if os != nil {
			if os.failures == 0 {
				os.failedAt = now
			}
			os.failures++
		}
	}
	return true
}

// watch counts a connection's bytes into the account, and into the handler's own counters after
// it. The result is the type the raw copy of proxy.CopyRawConnIfExist looks through, with its
// counters. For a probe, the physical connection is also bound to ctx so an expiring probe closes
// a stalled outbound handshake (such as an HTTP CONNECT that never replies). ended, when set, is
// called once the connection is closed.
func (h *Health) watch(ctx context.Context, connection stat.Connection, downlink, uplink stats.Counter, probe bool, ended func()) stat.Connection {
	owner, _ := routing.FlowOwnerFromContext(ctx)
	h.mu.Lock()
	var os *ownerHealth
	if !probe {
		os = h.ownerStateLocked(owner)
	}
	state := &watched{health: h, owner: owner, ownerState: os, connection: connection, probe: probe}
	state.heard.Store(healthNow())
	if !probe {
		if h.open == nil {
			h.open = map[*watched]struct{}{}
		}
		h.open[state] = struct{}{}
	}
	h.mu.Unlock()
	var release func() bool
	if probe {
		release = context.AfterFunc(ctx, func() { _ = connection.Close() })
	}
	return &stat.CounterConnection{
		Connection:   connection,
		ReadCounter:  heardCounter{connection: state, next: downlink},
		WriteCounter: askedCounter{connection: state, next: uplink},
		Closed: func() {
			if release != nil {
				release()
			}
			if !probe {
				state.closed()
			}
			if ended != nil {
				ended()
			}
		},
	}
}

// closed takes the connection out of the account; a wait it still had was given up.
func (w *watched) closed() {
	h := w.health
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, open := h.open[w]; !open {
		return
	}
	delete(h.open, w)
	if waiting := w.waitingTicks(); waiting != 0 {
		h.left(waiting)
		if w.ownerState != nil {
			w.ownerState.left(waiting)
		}
	}
}

// heardCounter notes that the server sent bytes on a connection: it owes this one nothing more.
type heardCounter struct {
	connection *watched
	next       stats.Counter
}

// EachRead keeps the raw copy (proxy.CopyRawConnIfExist) from splicing the connection: the kernel
// would then move the server's bytes unseen, they would be counted when the connection ends, and
// a server that sends for an hour would have been silent for that hour.
func (heardCounter) EachRead() {}

func (c heardCounter) Value() int64 {
	if c.next == nil {
		return 0
	}
	return c.next.Value()
}

func (c heardCounter) Set(value int64) int64 {
	if c.next == nil {
		return 0
	}
	return c.next.Set(value)
}

func (c heardCounter) Add(bytes int64) int64 {
	if bytes > 0 {
		now, health := healthNow(), c.connection.health
		c.connection.heard.Store(now)
		c.connection.mu.Lock()
		c.connection.readSeq++
		c.connection.waiting = 0
		c.connection.mu.Unlock()
		health.heard.Store(now)
		if !c.connection.probe {
			health.used.Store(now)
		}
		if health.gaveUp.Load() != nil {
			health.gaveUp.Store(nil)
		}
		if !c.connection.probe {
			if os := c.connection.ownerState; os != nil {
				os.heard.Store(now)
				os.used.Store(now)
				if os.gaveUp.Load() != nil {
					os.gaveUp.Store(nil)
				}
			}
		}
	}
	if c.next == nil {
		return 0
	}
	return c.next.Add(bytes)
}

// askedCounter notes the first bytes a connection sent since it last received any.
type askedCounter struct {
	connection *watched
	next       stats.Counter
}

func (c askedCounter) Value() int64 {
	if c.next == nil {
		return 0
	}
	return c.next.Value()
}

func (c askedCounter) Set(value int64) int64 {
	if c.next == nil {
		return 0
	}
	return c.next.Set(value)
}

func (c askedCounter) BeginWrite() uint64 {
	c.connection.mu.Lock()
	defer c.connection.mu.Unlock()
	return c.connection.readSeq
}

func (c askedCounter) AddAfter(seq uint64, bytes int64) int64 {
	c.UncountedAfter(seq, bytes)
	if c.next == nil {
		return 0
	}
	return c.next.Add(bytes)
}

func (c askedCounter) UncountedAfter(seq uint64, bytes int64) {
	if bytes <= 0 {
		return
	}
	c.connection.mu.Lock()
	if c.connection.readSeq == seq && c.connection.waiting == 0 {
		c.connection.waiting = healthNow()
	}
	c.connection.mu.Unlock()
}

func (c askedCounter) Add(bytes int64) int64 {
	c.Uncounted(bytes)
	if c.next == nil {
		return 0
	}
	return c.next.Add(bytes)
}

// Uncounted notes bytes that were sent past the traffic count: a proxy's header and the first of
// an app's bytes, which buf.BufferedWriter flushes that way. A TLS hello or a small request is
// sent whole in them, and the server owes an answer to it as to any other.
func (c askedCounter) Uncounted(bytes int64) {
	if bytes <= 0 {
		return
	}
	c.connection.mu.Lock()
	if c.connection.waiting == 0 {
		c.connection.waiting = healthNow()
	}
	c.connection.mu.Unlock()
}
