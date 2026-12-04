package internet

import (
	"context"
	"sync"
	"time"
)

// Elarni: after a network change, a long-lived carrier (a QUIC connection that many flows share, an
// HTTP/2 connection) is checked: one that answers keeps its flows (on Linux and Android its socket follows
// the routes to the new network), one whose path is there but dead is closed so that its flows end at once,
// and one with no route at all, in the seconds without any network, waits for the next one: its own idle
// timeout ends it if none comes.

// CarrierProbe is what a CarrierWatch needs of a carrier.
type CarrierProbe struct {
	// Probe sends something the server answers; false when nothing could be sent now. It may block: the
	// watch runs it on a goroutine of its own, never two at once, and does not wait for it past a tick.
	Probe func() bool
	// Received counts what arrived from the server (packets, bytes).
	Received func() uint64
	// Route reports whether the carrier's server can be reached now (RouteStateOf of its socket).
	Route func() RouteState
	// Done is closed when the carrier closes.
	Done <-chan struct{}
	// Fail closes the carrier: its path is there and does not answer.
	Fail func()
	// StallFails makes a window in which no probe could be sent (and nothing was received) a failure:
	// a write that stays blocked on a stream socket, or a QUIC carrier whose congestion window/PTO
	// backoff prevented its PING from leaving while its route is available; otherwise such a carrier
	// is kept as unprobed, for its idle timeout to decide.
	StallFails bool
}

// CarrierState is where a carrier's check stands.
type CarrierState int

const (
	CarrierUnchecked CarrierState = iota
	CarrierChecking               // a route is there; the answer window runs
	CarrierOffline                // no route to the server: waiting for a network, no window
	CarrierAnswered               // answered after the change of its generation
	CarrierUnprobed               // nothing could be sent to it in a whole window: kept, not proof
	CarrierFailed                 // closed by its check
)

func (s CarrierState) String() string {
	return [...]string{"unchecked", "checking", "offline", "answered", "unprobed", "failed"}[s]
}

// CarrierWatch runs one check at a time of one carrier. The zero value is ready.
type CarrierWatch struct {
	mu      sync.Mutex
	state   CarrierState
	gen     uint64 // the path generation the state is about
	want    uint64 // the latest generation a check was asked for
	running bool
	done    <-chan struct{}
	changed chan struct{} // closed and replaced at each change of state

	probing chan probeResult // the result of the probe in flight, or nil
}

// probeResult is what a probe ended with, and when.
type probeResult struct {
	sent bool
	at   time.Time
}

// carrierTick is how often a check reads the route and probes; a fifth of the answer window, as before.
func carrierTick(bound time.Duration) time.Duration { return bound / 5 }

// Check asks for a check of the carrier after the latest network change. A check already running takes the
// newer change over: an answer it saw before it does not count, and a window that ends without an answer
// starts again for the newer change instead of closing (the carrier may have moved with the routes); the
// carrier's idle timeout bounds a storm of changes. bound is the answer window.
func (w *CarrierWatch) Check(p CarrierProbe, bound time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.latestLocked()
	if w.done == nil {
		w.done = p.Done
	}
	if w.running {
		// Elarni: what it found so far is about an earlier change; until it measured this one, it has no verdict.
		if w.gen < w.want {
			w.setLocked(CarrierChecking, w.want)
		}
		return
	}
	if w.state == CarrierFailed {
		return
	}
	w.running = true
	w.setLocked(CarrierChecking, w.want)
	go w.run(p, bound)
}

// State returns the state and the generation it is about.
func (w *CarrierWatch) State() (CarrierState, uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state, w.gen
}

// Proven reports a carrier that answered after the latest network change.
func (w *CarrierWatch) Proven() bool {
	state, gen := w.State()
	return state == CarrierAnswered && gen == PathGeneration()
}

// Offline reports a carrier waiting for a network since the latest change. One that waited before it no
// longer does: the next network's change came with a route, on which it has not answered yet.
func (w *CarrierWatch) Offline() bool {
	state, gen := w.State()
	return state == CarrierOffline && gen == PathGeneration()
}

// Usable reports whether new flows may go to the carrier while a fresh one cannot be had: it answered after
// the latest change, or it waits for a network as a fresh one would, both measured after that change. While
// its check runs without such a verdict, it waits for one, until ctx ends.
func (w *CarrierWatch) Usable(ctx context.Context) bool {
	for {
		w.mu.Lock()
		state, gen, changed, done, running := w.state, w.gen, w.changed, w.done, w.running
		if changed == nil {
			w.changed = make(chan struct{})
			changed = w.changed
		}
		w.mu.Unlock()
		switch {
		case gen == PathGeneration() && (state == CarrierAnswered || state == CarrierOffline):
			return true
		case state == CarrierUnprobed, state == CarrierFailed, !running:
			// no verdict is coming: not checked since an earlier change (it carried nothing then)
			return false
		}
		select {
		case <-changed:
		case <-done:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// setLocked needs mu.
func (w *CarrierWatch) setLocked(state CarrierState, gen uint64) {
	if w.state == state && w.gen == gen {
		return
	}
	w.state, w.gen = state, gen
	if w.changed != nil {
		close(w.changed)
		w.changed = nil
	}
}

// latestLocked notes the latest network change, which a check takes over even before its carrier's owner
// asks for one. It needs mu.
func (w *CarrierWatch) latestLocked() {
	if gen := PathGeneration(); gen > w.want {
		w.want = gen
	}
}

// newer returns the generation of a change that came after gen, or 0.
func (w *CarrierWatch) newer(gen uint64) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.latestLocked()
	if w.want > gen {
		return w.want
	}
	return 0
}

// set records what the run measured about gen. A newer change makes it no verdict: the run takes that change
// over at its next step.
func (w *CarrierWatch) set(state CarrierState, gen uint64) {
	w.mu.Lock()
	w.latestLocked()
	if w.want > gen {
		state, gen = CarrierChecking, w.want
	}
	w.setLocked(state, gen)
	w.mu.Unlock()
}

// finish ends the run with state, unless a newer change came meanwhile; then it reports that generation.
func (w *CarrierWatch) finish(state CarrierState, gen uint64) (again uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.latestLocked()
	if w.want > gen {
		w.setLocked(CarrierChecking, w.want)
		return w.want
	}
	w.setLocked(state, gen)
	w.running = false
	return 0
}

// probe starts p.Probe unless one is in flight and reports whether a probe went out by the end of tick.
// Elarni: a probe that went out before since, the start of the current window, is about an earlier check
// (its write was held past that check's window): it is discarded and a fresh probe starts at once, so that
// the window's answer timer starts only with a probe sent on its own path.
func (w *CarrierWatch) probe(p CarrierProbe, since time.Time, tick time.Duration) bool {
	timeout := time.After(tick)
	for {
		if w.probing == nil {
			result := make(chan probeResult, 1)
			w.probing = result
			go func() {
				sent := p.Probe()
				result <- probeResult{sent, time.Now()}
			}()
		}
		select {
		case r := <-w.probing:
			w.probing = nil
			if r.at.Before(since) {
				continue
			}
			return r.sent
		case <-timeout:
			return false
		case <-p.Done:
			return false
		}
	}
}

func (w *CarrierWatch) run(p CarrierProbe, bound time.Duration) {
	tick := carrierTick(bound)
	_, gen := w.State()
	for {
		// No route: wait for one, re-reading it each tick; a newer change only moves the generation. The
		// generation is taken before the route is read, so that a wait is about the change it was read after.
		for {
			if newer := w.newer(gen); newer != 0 {
				gen = newer
			}
			if p.Route() != RouteMissing {
				break
			}
			w.set(CarrierOffline, gen)
			select {
			case <-p.Done:
				w.end(CarrierFailed, gen)
				return
			case <-time.After(tick):
			}
		}
		w.set(CarrierChecking, gen)
		switch verdict := w.window(p, bound, tick); verdict {
		case windowOffline:
			continue
		case windowClosed:
			w.end(CarrierFailed, gen)
			return
		default:
			if again := w.finish(CarrierState(verdict), gen); again != 0 {
				gen = again
				continue
			}
			if CarrierState(verdict) == CarrierFailed {
				p.Fail()
			}
			return
		}
	}
}

// What an answer window ended with: a CarrierState, or one of these.
const (
	windowOffline = -1 - iota // the route went away
	windowClosed              // the carrier closed
)

// window runs one answer window: the carrier answered if what it received grew after the window's first
// tick (what arrived in that tick may still come from the old path). Elarni: what arrives counts whether
// or not the probe went out yet, as a download that keeps arriving while the probe's write waits behind a
// busy link shows the path works. Without an answer, the window ends bound after the first probe went out;
// a probe that cannot go out within bound fails the carrier only when StallFails.
func (w *CarrierWatch) window(p CarrierProbe, bound, tick time.Duration) int {
	start := time.Now()
	var opened time.Time // when the first probe went out
	received := p.Received()
	for ticks := 1; ; ticks++ {
		sent := w.probe(p, start, tick)
		if closed(p.Done) {
			return windowClosed
		}
		if opened.IsZero() && sent {
			opened = time.Now()
		}
		select {
		case <-p.Done:
			return windowClosed
		case <-time.After(tick):
		}
		if p.Route() == RouteMissing {
			return windowOffline
		}
		count := p.Received()
		if ticks > 1 && count != received {
			return int(CarrierAnswered)
		}
		received = count
		switch {
		case !opened.IsZero():
			if time.Since(opened) >= bound {
				return int(CarrierFailed)
			}
		case time.Since(start) >= bound:
			if p.StallFails {
				return int(CarrierFailed)
			}
			return int(CarrierUnprobed)
		}
	}
}

func closed(done <-chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

// end ends the run: the carrier closed.
func (w *CarrierWatch) end(state CarrierState, gen uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.setLocked(state, gen)
	w.running = false
}

// PathGeneration counts the network changes reported through SocketPathChanged.
func PathGeneration() uint64 { return pathGeneration.Load() }
