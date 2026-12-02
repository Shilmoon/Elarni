package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// pathEvents is what route and address notifications said since the watcher last read the path.
// Notifications only record here: a burst costs one read, after the network settles, and an edge
// the settled read cannot see (a default route deleted and added back) is kept as a loss.
type pathEvents struct {
	wake    chan struct{}
	changes atomic.Uint64 // notifications so far
	lost    atomic.Bool   // a default route or an address went away
	resumed atomic.Bool   // the system resumed from sleep
	down    atomic.Int32  // subscriptions not running: the watcher polls meanwhile
}

func newPathEvents() *pathEvents { return &pathEvents{wake: make(chan struct{}, 1)} }

func (e *pathEvents) record(loss bool) {
	e.changes.Add(1)
	if loss {
		e.lost.Store(true)
	}
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// resume reopens long-lived sockets after a sleep even when the routes look the same.
func (e *pathEvents) resume() {
	e.resumed.Store(true)
	e.record(false)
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
// whether it lost a default route or an address. ended closes when the subscription stopped by itself
// (nil: it cannot); cancel removes it.
type pathSubscribe func(notify func(loss bool)) (ended <-chan struct{}, cancel func(), err error)

// keepSubscribed keeps one subscription up until done: one that fails or ends is retried after
// backoff, and counts as down meanwhile. The caller counted it down before the first try.
func keepSubscribed(events *pathEvents, done <-chan struct{}, subscribe pathSubscribe, notify func(loss bool), backoff func(failures int) time.Duration, failed func(error)) {
	failures := 0
	for {
		ended, cancel, err := subscribe(notify)
		if err == nil {
			failures = 0
			events.down.Add(-1)
			// Reconciles the path sampled before this subscription with the one after it.
			notify(false)
			select {
			case <-done:
				cancel()
				return
			case <-ended:
			}
			cancel()
			events.down.Add(1)
			// It may have dropped notifications (a netlink socket that overflowed), a loss among them.
			notify(true)
		} else {
			failures++
			if failed != nil {
				failed(err)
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
	start := source.read()
	events.down.Add(int32(len(source.subscriptions)))
	for _, subscribe := range source.subscriptions {
		group.Go(func() { keepSubscribed(events, done, subscribe, events.record, timing.backoff, nil) })
	}
	group.Go(func() { watchPath(events, done, start, timing.settle, timing.poll, source.read, moved) })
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
