package main

import (
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/libxray/xray"
)

// pathChange is what one notification said: whether it took a default route or an address away,
// and where: the lost address's interface or the interfaces of the lost route's next hops (none:
// not told), the lost route's routing table (0: not told), and its gateway(s) (none: not told).
// What is not told counts on any path.
type pathChange struct {
	loss       bool
	interfaces []uint32
	table      int
	gateways   []netip.Addr
}

// pathScope is where the last path read lies: its interfaces, its gateways, and the routing tables
// its read consulted (nil: tables are not told apart). A loss elsewhere leaves that path as it was.
type pathScope struct {
	interfaces []uint32
	tables     []int
	gateways   []netip.Addr
}

// lost tells whether a change took away part of the path in scope; before any read, every loss does.
func (s *pathScope) lost(change pathChange) bool {
	switch {
	case !change.loss:
		return false
	case s == nil:
		return true
	case len(change.interfaces) > 0 && !slices.ContainsFunc(change.interfaces, func(index uint32) bool { return slices.Contains(s.interfaces, index) }):
		// Elarni: a default route on interfaces the path does not use (a standby default) is no loss of it.
		return false
	case change.table != 0 && s.tables != nil && !slices.Contains(s.tables, change.table):
		return false
	case len(change.gateways) > 0 && len(s.gateways) > 0 && !slices.ContainsFunc(change.gateways, func(gw netip.Addr) bool { return slices.Contains(s.gateways, gw) }):
		// Elarni: a standby default on the same link via another gateway (e.g. a second IPv6 RA router) is no loss.
		return false
	}
	return true
}

func normalizeGatewayAddr(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() {
		return netip.Addr{}, false
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}

// pathEvents is what route and address notifications said since the watcher last read the path.
// Notifications only record here: a burst costs one read, after the network settles, and an edge
// the settled read cannot see (a default route deleted and added back) is kept as a loss.
type pathEvents struct {
	wake    chan struct{}
	changes atomic.Uint64 // notifications so far
	lost    atomic.Bool   // a default route or an address of the path went away
	resumed atomic.Bool   // the system resumed from sleep
	down    atomic.Int32  // subscriptions not running: the watcher polls meanwhile
	// Elarni: where the last path read lies, published by each read, so a callback tells a loss
	// of that path from one on an interface or in a table it does not use.
	scope atomic.Pointer[pathScope]
}

// pathLost tells the live core's selector at once of a loss of the path in scope, which the
// watcher's settled read and move follow (xray.FailoverPathLost): what it checked on the path before
// counts for nothing from then on. It only counts, as a notification callback may.
var pathLost = xray.FailoverPathLost

func newPathEvents() *pathEvents { return &pathEvents{wake: make(chan struct{}, 1)} }

func (e *pathEvents) record(change pathChange) {
	e.changes.Add(1)
	if e.scope.Load().lost(change) {
		e.lost.Store(true)
		pathLost()
	}
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// publish keeps where the path just read lies, for the notifications that follow.
func (e *pathEvents) publish(scope pathScope) { e.scope.Store(&scope) }

// resume reopens long-lived sockets after a sleep even when the routes look the same.
func (e *pathEvents) resume() {
	e.resumed.Store(true)
	e.record(pathChange{})
}

// watchPath turns notifications and resumes from sleep into one moved call per burst, after the
// network settles: when the path read changed, a loss was seen meanwhile even if the path read is
// the one it started with, or the system resumed (pooled connections may have died meanwhile).
// While a subscription is down it also reads every poll. It ends when done or the wake channel closes.
func watchPath[T comparable](events *pathEvents, done <-chan struct{}, last T, settle, poll time.Duration, read func() T, moved func()) {
	for {
		var timer *time.Timer
		var polled <-chan time.Time
		if events.down.Load() > 0 {
			timer = time.NewTimer(poll)
			polled = timer.C
		}
		select {
		case <-done:
			return
		case _, open := <-events.wake:
			if !open {
				return
			}
		case <-polled:
		}
		if timer != nil {
			timer.Stop()
		}
		// An adapter change or a resume arrives as a burst of notifications.
		select {
		case <-done:
			return
		case <-time.After(settle):
		}
		current := read()
		// Taken after the read: a loss recorded after it is reported now, and its wake reads again.
		lost := events.lost.Swap(false)
		woke := events.resumed.Swap(false)
		if current != last || lost || woke {
			last = current
			moved()
		}
	}
}

// pathSubscribe registers one notification source: notify is called for each notification, with
// what it took away and where. ended closes when the subscription stopped by itself (nil: it
// cannot); cancel removes it.
type pathSubscribe func(notify func(pathChange)) (ended <-chan struct{}, cancel func(), err error)

// keepSubscribed keeps one subscription up until done: one that fails or ends is retried after
// backoff, and counts as down meanwhile. The caller counted it down before the first try.
// status, when set, is called once per state transition (nil when subscribed, err when failing).
func keepSubscribed(events *pathEvents, done <-chan struct{}, subscribe pathSubscribe, notify func(pathChange), backoff func(failures int) time.Duration, status func(error)) {
	if done == nil {
		// Go 1.27 can end the whole process in a select whose channels are all nil ("shrinkstack at
		// bad time"), and ended is nil too for a subscription that cannot end by itself.
		done = make(chan struct{})
	}
	failures := 0
	var reported, lastFailed bool
	for {
		ended, cancel, err := subscribe(notify)
		if err == nil {
			failures = 0
			events.down.Add(-1)
			if status != nil && (!reported || lastFailed) {
				reported, lastFailed = true, false
				status(nil)
			}
			// Reconciles the path sampled before this subscription with the one after it.
			notify(pathChange{})
			select {
			case <-done:
				cancel()
				return
			case <-ended:
			}
			cancel()
			events.down.Add(1)
			// Compare a fresh read against the last path instead of forcing a synthetic move on
			// every buffer overflow under heavy unrelated route churn.
			notify(pathChange{})
		} else {
			failures++
			if status != nil && (!reported || !lastFailed) {
				reported, lastFailed = true, true
				status(err)
			}
		}
		select {
		case <-done:
			return
		case <-time.After(backoff(failures)):
		}
	}
}

// subscriptionBackoff waits 1 s after the first failure, doubling up to 30 s.
func subscriptionBackoff(failures int) time.Duration {
	return min(time.Second<<min(max(failures-1, 0), 5), 30*time.Second)
}

// pathSource is how one platform reads its path signature and hears it change.
type pathSource[T comparable] struct {
	read          func() T
	scope         func(T) pathScope // where a path read lies; nil: a loss anywhere counts
	subscriptions []pathSubscribe
	suspended     func() time.Duration // the time spent suspended so far; nil: resumes are not watched
}

type pathTiming struct {
	settle, poll, resumeCheck time.Duration
	backoff                   func(failures int) time.Duration
}

var defaultPathTiming = pathTiming{settle: time.Second, poll: 5 * time.Second, resumeCheck: time.Second, backoff: subscriptionBackoff}

// observePath watches a path for one owner, the live proxy core, until stop: it samples the path
// before subscribing, keeps each subscription up on its own, polls while one is down and notices resumes.
func observePath[T comparable](source pathSource[T], timing pathTiming, moved func()) (stop func()) {
	_, stop = startPathObserver(source, timing, moved)
	return stop
}

// startPathObserver is observePath that also hands out its events, whose down count tells a
// subscription that is not running.
func startPathObserver[T comparable](source pathSource[T], timing pathTiming, moved func()) (*pathEvents, func()) {
	events := newPathEvents()
	done := make(chan struct{})
	var group sync.WaitGroup
	read := source.read
	if source.scope != nil {
		// Each read publishes where its path lies before the watcher compares it.
		read = func() T {
			path := source.read()
			events.publish(source.scope(path))
			return path
		}
	}
	start := read()
	events.down.Add(int32(len(source.subscriptions)))
	for _, subscribe := range source.subscriptions {
		group.Go(func() { keepSubscribed(events, done, subscribe, events.record, timing.backoff, nil) })
	}
	group.Go(func() { watchPath(events, done, start, timing.settle, timing.poll, read, moved) })
	if source.suspended != nil {
		group.Go(func() {
			sleep := newResumeClock(source.suspended)
			ticker := time.NewTicker(timing.resumeCheck)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					if sleep.resumed() {
						events.resume()
					}
				}
			}
		})
	}
	var once sync.Once
	return events, func() {
		once.Do(func() {
			close(done)
			group.Wait()
		})
	}
}

// observeThenStart starts a path observer, then start, which may wait for a reserve policy's first
// verdict: a change of the path meanwhile reaches it. The caller stops the observer, whether or
// not start worked.
func observeThenStart[T any](observe func() (T, func()), start func() bool) (observed T, stop func(), started bool) {
	observed, stop = observe()
	return observed, stop, start()
}

// resumeClock tells a resume from sleep: the time the system spent suspended
// grew between two checks. Wall clock steps do not count.
type resumeClock struct {
	suspended func() time.Duration
	last      time.Duration
}

func newResumeClock(suspended func() time.Duration) *resumeClock {
	return &resumeClock{suspended: suspended, last: suspended()}
}

func (c *resumeClock) resumed() bool {
	now := c.suspended()
	grew := now-c.last > 2*time.Second // far above Windows' 16 ms tick jitter; a shorter sleep ages nothing
	c.last = now
	return grew
}
