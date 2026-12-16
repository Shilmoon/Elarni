package main

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The C1 producer: one signal per burst, only when the physical path moved or the
// system resumed, since consumers verify every pooled connection on each signal.
func TestSocketPathSignalsOncePerMoveOrResume(t *testing.T) {
	for _, test := range []struct {
		name          string
		paths         []int // read after each settled wake
		resumeOnRead  int   // a resume noticed while this read settles (-1: none)
		notifications int   // queued before the watcher runs; the wake holds one
		moves         int
	}{
		{"unchanged path", []int{0}, -1, 1, 0},
		{"burst of notifications", []int{1}, -1, 5, 1},
		{"moved then settled", []int{1, 1}, -1, 2, 1},
		{"moved and back", []int{1, 0}, -1, 2, 2},
		{"resume on an unchanged path", []int{0}, 0, 1, 1},
		{"resume and a move together", []int{1}, 0, 1, 1},
		{"resume is reported once", []int{0, 0}, 0, 2, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			wake := make(chan struct{}, len(test.paths))
			for range test.notifications {
				select {
				case wake <- struct{}{}:
				default:
				}
			}
			if test.notifications > len(test.paths) && len(wake) != len(test.paths) {
				t.Fatal("the fixture queued the wrong number of wakes")
			}
			close(wake)
			events := &pathEvents{wake: wake}
			reads, moves := 0, 0
			watchPath(events, nil, 0, time.Millisecond, time.Hour, func() int {
				if reads == test.resumeOnRead {
					events.resumed.Store(true)
				}
				reads++
				return test.paths[reads-1]
			}, func() { moves++ })
			if reads != len(test.paths) || moves != test.moves {
				t.Fatalf("%d reads and %d moves, want %d and %d", reads, moves, len(test.paths), test.moves)
			}
			if events.resumed.Load() {
				t.Fatal("a reported resume stayed pending")
			}
		})
	}
}

func TestResumeClockCountsOnlyTimeSpentSuspended(t *testing.T) {
	suspended := time.Duration(0)
	clock := newResumeClock(func() time.Duration { return suspended })
	for _, step := range []struct {
		grew    time.Duration
		resumed bool
	}{
		{0, false},
		{16 * time.Millisecond, false}, // tick jitter
		{2 * time.Second, false},
		{30 * time.Second, true},
		{0, false}, // reported once
		{time.Hour, true},
	} {
		suspended += step.grew
		if clock.resumed() != step.resumed {
			t.Fatalf("after %v more suspended time, resumed is not %v", step.grew, step.resumed)
		}
	}
}

// testRoute is a signature with the parts a Linux path has: the link, the gateway and the source.
type testRoute struct {
	link            int
	gateway, source string
}

// fakePath is a path an observer reads and a notification source it subscribes to, both driven by a test.
type fakePath struct {
	mu        sync.Mutex
	current   testRoute
	reads     int
	notify    func(pathChange)
	ended     chan struct{}
	subscribe func() error // nil: subscribing works
	cancels   atomic.Int32
}

func (p *fakePath) read() testRoute {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	return p.current
}

func (p *fakePath) set(route testRoute) {
	p.mu.Lock()
	p.current = route
	p.mu.Unlock()
}

// event sends one notification, as a route or address callback does, of a loss whose place it does not tell.
func (p *fakePath) event(loss bool) { p.change(pathChange{loss: loss}) }

// change sends one notification that says what went away where.
func (p *fakePath) change(change pathChange) {
	p.mu.Lock()
	notify := p.notify
	p.mu.Unlock()
	notify(change)
}

func (p *fakePath) subscription(notify func(pathChange)) (<-chan struct{}, func(), error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.subscribe != nil {
		if err := p.subscribe(); err != nil {
			return nil, nil, err
		}
	}
	p.notify = notify
	p.ended = make(chan struct{})
	return p.ended, func() { p.cancels.Add(1) }, nil
}

// end closes the subscription, as a netlink socket that overflowed or failed does.
func (p *fakePath) end() {
	p.mu.Lock()
	close(p.ended)
	p.mu.Unlock()
}

func (p *fakePath) subscribed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.notify != nil
}

// testRouteScope is where a test path lies: its link, its gateway, and the main table (254) with
// the one its lookup answered from (100 here).
func testRouteScope(route testRoute) pathScope {
	scope := pathScope{interfaces: []uint32{uint32(route.link)}, tables: []int{254, 100}}
	if gw, err := netip.ParseAddr(route.gateway); err == nil {
		if gw, ok := normalizeGatewayAddr(gw); ok {
			scope.gateways = []netip.Addr{gw}
		}
	}
	return scope
}

// Short waits: the tests read the settled path within milliseconds, never a production second.
var testPathTiming = pathTiming{settle: 5 * time.Millisecond, poll: 20 * time.Millisecond, resumeCheck: 5 * time.Millisecond,
	backoff: func(int) time.Duration { return 5 * time.Millisecond }}

func observeFake(t *testing.T, path *fakePath, suspended func() time.Duration) (moves chan struct{}, stop func()) {
	t.Helper()
	moves = make(chan struct{}, 16)
	stop = observePath(pathSource[testRoute]{read: path.read, scope: testRouteScope, subscriptions: []pathSubscribe{path.subscription}, suspended: suspended},
		testPathTiming, func() { moves <- struct{}{} })
	t.Cleanup(stop)
	return moves, stop
}

func waitSubscribed(t *testing.T, path *fakePath) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !path.subscribed(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the observer never subscribed")
		}
	}
}

func expectMove(t *testing.T, moves chan struct{}, why string) {
	t.Helper()
	select {
	case <-moves:
	case <-time.After(5 * time.Second):
		t.Fatal("no path change was reported: " + why)
	}
}

func expectNoMove(t *testing.T, moves chan struct{}, why string) {
	t.Helper()
	select {
	case <-moves:
		t.Fatal("a path change was reported: " + why)
	case <-time.After(100 * time.Millisecond):
	}
}

// settled waits until the observer has read the path since the subscription reconciled its first sample.
func settled(t *testing.T, path *fakePath, moves chan struct{}) {
	t.Helper()
	waitSubscribed(t, path)
	expectNoMove(t, moves, "nothing changed since the first sample")
}

// R11: the default route's next hop moved, on the same link with the same source address.
func TestPathWatchSeesAGatewayOnlyChange(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	moves, _ := observeFake(t, path, nil)
	settled(t, path, moves)
	path.set(testRoute{2, "192.0.2.254", "192.0.2.10"})
	path.event(false)
	expectMove(t, moves, "the gateway changed")
}

func TestPathWatchSeesAnAddressChange(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	moves, _ := observeFake(t, path, nil)
	settled(t, path, moves)
	path.set(testRoute{2, "192.0.2.1", "192.0.2.11"})
	path.event(false)
	expectMove(t, moves, "the source address changed")
}

// R11: a loss and its return before the watcher reads leave the signature it started with;
// the connections opened on the lost route may be dead all the same.
func TestPathWatchSeesALossThatReturnsInsideTheSettle(t *testing.T) {
	start := testRoute{2, "192.0.2.1", "192.0.2.10"}
	path := &fakePath{current: start}
	moves, _ := observeFake(t, path, nil)
	settled(t, path, moves)
	path.set(testRoute{})
	path.event(true) // the default route was deleted
	path.set(start)
	path.event(false) // and added back, before the settle ended
	expectMove(t, moves, "a default route was lost inside the settle")
	expectNoMove(t, moves, "one loss is reported once")
}

func TestPathWatchBurstEndingAtTheStartSignature(t *testing.T) {
	start := testRoute{2, "192.0.2.1", "192.0.2.10"}
	t.Run("with a loss", func(t *testing.T) {
		path := &fakePath{current: start}
		moves, _ := observeFake(t, path, nil)
		settled(t, path, moves)
		for i := range 20 {
			path.event(i == 7) // one row of the burst deleted an address
		}
		expectMove(t, moves, "the burst lost an address")
		expectNoMove(t, moves, "one burst is reported once")
	})
	t.Run("without a loss", func(t *testing.T) {
		path := &fakePath{current: start}
		moves, _ := observeFake(t, path, nil)
		settled(t, path, moves)
		for range 20 {
			path.event(false) // routes added and changed elsewhere
		}
		expectNoMove(t, moves, "nothing was lost and the path is the same")
	})
}

// A subscription that cannot be made, or that ends, leaves the watcher polling until it is back.
func TestPathWatchPollsWhileASubscriptionIsDown(t *testing.T) {
	start := testRoute{2, "192.0.2.1", "192.0.2.10"}
	t.Run("never subscribed", func(t *testing.T) {
		path := &fakePath{current: start, subscribe: func() error { return errors.New("refused") }}
		moves, _ := observeFake(t, path, nil)
		expectNoMove(t, moves, "polls of an unchanged path")
		path.set(testRoute{3, "198.51.100.1", "198.51.100.10"})
		expectMove(t, moves, "a poll read the change no notification announced")
	})
	t.Run("ended", func(t *testing.T) {
		path := &fakePath{current: start}
		var refuse atomic.Bool
		path.subscribe = func() error {
			if refuse.Load() {
				return errors.New("refused")
			}
			return nil
		}
		moves, _ := observeFake(t, path, nil)
		settled(t, path, moves)
		refuse.Store(true)
		path.end()
		// A subscription ending on an unchanged path (e.g. netlink ENOBUFS under unrelated churn)
		// triggers a fresh read instead of forcing a synthetic move.
		expectNoMove(t, moves, "an ended subscription with an unchanged path does not force a move")
		path.set(testRoute{3, "198.51.100.1", "198.51.100.10"})
		expectMove(t, moves, "a poll read the change no notification announced")
		if path.cancels.Load() != 1 {
			t.Fatalf("the ended subscription was cancelled %d times, want once", path.cancels.Load())
		}
	})
	t.Run("ended with path change", func(t *testing.T) {
		path := &fakePath{current: start}
		moves, _ := observeFake(t, path, nil)
		settled(t, path, moves)
		path.set(testRoute{3, "198.51.100.1", "198.51.100.10"})
		path.end()
		expectMove(t, moves, "fresh read after subscription end caught the path change")
	})
}

// The first sample is taken before subscribing: a change in between is read once the subscription is up.
func TestPathWatchReconcilesTheFirstSample(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	path.subscribe = func() error {
		path.current = testRoute{3, "198.51.100.1", "198.51.100.10"} // under path.mu
		return nil
	}
	moves, _ := observeFake(t, path, nil)
	expectMove(t, moves, "the path changed while subscribing")
}

// The proxy core has no tunnel loop to tell it about a sleep: the observer notices one itself.
func TestPathWatchSeesAResume(t *testing.T) {
	var suspended atomic.Int64
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	moves, _ := observeFake(t, path, func() time.Duration { return time.Duration(suspended.Load()) })
	settled(t, path, moves)
	suspended.Add(int64(30 * time.Second))
	expectMove(t, moves, "the system resumed on an unchanged path")
	expectNoMove(t, moves, "one resume is reported once")
}

func TestPathObserverStopsWithItsOwner(t *testing.T) {
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	moves, stop := observeFake(t, path, nil)
	settled(t, path, moves)
	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the observer did not stop")
	}
	if path.cancels.Load() != 1 {
		t.Fatalf("the subscription was cancelled %d times, want once", path.cancels.Load())
	}
	path.mu.Lock()
	reads := path.reads
	path.mu.Unlock()
	path.set(testRoute{3, "198.51.100.1", "198.51.100.10"})
	path.event(true)
	expectNoMove(t, moves, "the observer stopped")
	path.mu.Lock()
	defer path.mu.Unlock()
	if path.reads != reads {
		t.Fatal("the stopped observer read the path")
	}
}

// Review 2, finding 18: an address deleted on interface B, or a default route deleted in a table the
// path's lookup does not consult or on interfaces it does not use, leaves the path on A as it was; an address of A that goes and
// comes back before the watcher reads still moves it.
func TestPathWatchCountsOnlyLossesOfThePathRead(t *testing.T) {
	start := testRoute{2, "192.0.2.1", "192.0.2.10"}
	path := &fakePath{current: start}
	moves, _ := observeFake(t, path, nil)
	settled(t, path, moves)
	on := func(links ...uint32) []uint32 { return links }
	path.change(pathChange{loss: true, interfaces: on(3)})                                                                       // an address of B
	path.change(pathChange{loss: true, table: 200})                                                                              // a default route of another table
	path.change(pathChange{interfaces: on(2)})                                                                                   // an address of A that was added
	path.change(pathChange{loss: true, table: 254, interfaces: on(3)})                                                           // standby default on B
	path.change(pathChange{loss: true, table: 254, interfaces: on(3, 4)})                                                        // a multipath default on B and C
	path.change(pathChange{loss: true, table: 254, interfaces: on(2), gateways: []netip.Addr{netip.MustParseAddr("192.0.2.2")}}) // standby default on A via another gateway
	expectNoMove(t, moves, "nothing of the path on A went away")
	for _, lost := range []pathChange{
		{loss: true, interfaces: on(2)},             // an address of A
		{loss: true, table: 254},                    // the main table's default route
		{loss: true, table: 100},                    // the default route of the table the lookup answered from
		{loss: true, table: 254, interfaces: on(2)}, // the main table's default on A (unknown gateway)
		{loss: true, table: 254, interfaces: on(2), gateways: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}, // active gateway on A
		{loss: true, table: 254, interfaces: on(3, 2)},                                                        // a multipath default with a next hop on A
		{loss: true}, // a loss whose place is not known
	} {
		path.set(testRoute{})
		path.change(lost)
		path.set(start)
		path.change(pathChange{}) // and back, before the settle ended
		expectMove(t, moves, fmt.Sprintf("%+v went away and came back inside the settle", lost))
		expectNoMove(t, moves, "one loss is reported once")
	}
	// A loss that also moves the path is read through its signature, wherever it was.
	path.set(testRoute{3, "198.51.100.1", "198.51.100.10"})
	path.change(pathChange{loss: true, interfaces: on(9)})
	expectMove(t, moves, "the path moved to B")
	// The read published B's link: an address of A is now another interface's.
	path.change(pathChange{loss: true, interfaces: on(2)})
	expectNoMove(t, moves, "an address of A, which the path left")
}

// A loss of the path in scope is told at once (pathLost), before the watcher reads the settled path
// and moves the core's sockets; a loss on another link, and a notification without a loss, are not.
func TestPathLossIsToldBeforeTheSettledMove(t *testing.T) {
	var told atomic.Int32
	previous := pathLost
	pathLost = func() { told.Add(1) }
	defer func() { pathLost = previous }()
	path := &fakePath{current: testRoute{2, "192.0.2.1", "192.0.2.10"}}
	timing := testPathTiming
	timing.settle = time.Hour
	moves := make(chan struct{}, 4)
	stop := observePath(pathSource[testRoute]{read: path.read, scope: testRouteScope, subscriptions: []pathSubscribe{path.subscription}},
		timing, func() { moves <- struct{}{} })
	defer stop()
	for deadline := time.Now().Add(3 * time.Second); !path.subscribed(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not subscribed")
		}
	}
	path.change(pathChange{loss: true, interfaces: []uint32{7}})
	path.event(false)
	if n := told.Load(); n != 0 {
		t.Fatalf("told of %d losses that took nothing of the path", n)
	}
	path.change(pathChange{loss: true, interfaces: []uint32{2}})
	if n := told.Load(); n != 1 {
		t.Fatalf("told of %d losses at once", n)
	}
	select {
	case <-moves:
		t.Fatal("moved before the path settled")
	default:
	}
}
