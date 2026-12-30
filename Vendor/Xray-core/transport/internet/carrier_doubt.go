package internet

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Elarni: a pooled connection (a carrier) can stop passing packets while new connections to the same server
// work: a censor froze the flow, a NAT entry was lost, the server's process restarted. No network change tells
// of it, and every new flow went to that carrier until a timer far away ended it. CarrierDoubt notices, and
// CarrierReplacement gives new flows another carrier. The old one is not closed: its flows go on if it is heard
// again, else its own timers end them.

// AnotherCarrierRoundTrip is the round trip from which XHTTP and gRPC open another connection to a server that has one,
// for downloads. At 100 ms and 1 % loss it gave them 2 to 5 %, and a call beside them waited 255 instead of 104 ms with
// XHTTP and 491 instead of 335 ms with gRPC. At 300 ms and 1 % loss they are 1.5 to 1.7 times as fast with it, and the
// call waits 394 instead of 328 ms and 799 instead of 708 ms.
const AnotherCarrierRoundTrip = 150 * time.Millisecond

// carrierSilence is how long a carrier may owe an answer before it is asked, and carrierPatience how long the
// answer to that may take. Both grow with the round trip, where that is long.
var carrierSilence, carrierPatience atomic.Int64

func init() { SetCarrierDoubtTimes(2*time.Second, 2*time.Second) }

// SetCarrierDoubtTimes sets both times, for tests that cannot wait seconds. The result restores them.
func SetCarrierDoubtTimes(silence, patience time.Duration) (restore func()) {
	oldSilence, oldPatience := carrierSilence.Swap(int64(silence)), carrierPatience.Swap(int64(patience))
	return func() { carrierSilence.Store(oldSilence); carrierPatience.Store(oldPatience) }
}

const (
	silenceRoundTrips  = 3
	patienceRoundTrips = 6 // a TCP carrier may have to send the question three times
	maxDoubtRoundTrip  = 2 * time.Second
	doubtProbes        = 4 // in one patience

	doubtFollow = 30 * time.Second // how long a frozen carrier is asked on, for the flows it has

	resumePings = 24 // see resume
	resumePace  = 50 * time.Millisecond
)

// CarrierDoubt watches one carrier for silence. Its owner reports what it sends (Sent); if nothing at all has
// arrived since, for carrierSilence, the carrier is asked with its probe, which a healthy server answers at once
// however slow the sites behind it are. Only one that leaves this unanswered too is frozen. A carrier that owes
// nothing has no timer. A nil CarrierDoubt never doubts.
type CarrierDoubt struct {
	probe CarrierProbe
	rtt   func() time.Duration

	mark   atomic.Uint64 // what had arrived at the latest send
	since  atomic.Int64  // when the first send after that arrival was, on doubtClock
	armed  atomic.Bool   // the timer or a question runs
	frozen atomic.Bool
	ended  atomic.Bool

	silent atomic.Uint64 // of a frozen carrier: what had arrived before the question it left unanswered

	mu     sync.Mutex
	timer  *time.Timer
	asking bool          // of a frozen carrier: questions run
	heard  chan struct{} // of a frozen carrier: closed when it is heard again
}

// doubtClock is the start of the monotonic clock of CarrierDoubt.since.
var doubtClock = time.Now()

// NewCarrierDoubt returns the watch of the carrier behind probe. Its Fail is not used, and Route may be nil. rtt is the
// carrier's round trip; 0 if it does not know.
func NewCarrierDoubt(probe CarrierProbe, rtt func() time.Duration) *CarrierDoubt {
	return &CarrierDoubt{probe: probe, rtt: rtt}
}

func (d *CarrierDoubt) bound(least *atomic.Int64, roundTrips time.Duration) time.Duration {
	return max(time.Duration(least.Load()), roundTrips*min(d.rtt(), maxDoubtRoundTrip))
}

// Sent notes that something the server reacts to is about to be sent. It is called for every write.
func (d *CarrierDoubt) Sent() {
	if d == nil || d.ended.Load() || d.frozen.Load() {
		return
	}
	received := d.probe.Received()
	if d.armed.Load() && d.mark.Load() == received {
		return
	}
	d.since.Store(int64(time.Since(doubtClock))) // before mark: due reads them the other way round
	d.mark.Store(received)
	d.arm()
}

func (d *CarrierDoubt) arm() {
	if !d.armed.CompareAndSwap(false, true) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ended.Load() {
		return
	}
	d.timer = time.AfterFunc(d.bound(&carrierSilence, silenceRoundTrips), d.due)
}

// answered reports whether anything arrived after the latest send.
func (d *CarrierDoubt) answered() bool { return d.mark.Load() != d.probe.Received() }

// settle ends the timer's round: the next send starts one, and so does one that came just now.
func (d *CarrierDoubt) settle() {
	d.armed.Store(false)
	if !d.answered() && !d.ended.Load() {
		d.arm()
	}
}

// due runs when the oldest debt may be old enough.
func (d *CarrierDoubt) due() {
	if d.ended.Load() {
		return
	}
	received := d.probe.Received()
	if d.mark.Load() != received {
		d.settle()
		return
	}
	silence := d.bound(&carrierSilence, silenceRoundTrips)
	if owed := time.Since(doubtClock) - time.Duration(d.since.Load()); owed < silence {
		d.mu.Lock()
		if !d.ended.Load() {
			d.timer.Reset(silence - owed)
		}
		d.mu.Unlock()
		return
	}
	switch d.ask(received) {
	case doubtHeard:
		d.settle()
	case doubtOpen:
		d.armed.Store(false) // the next send starts again
	case doubtFrozen:
		d.mu.Lock()
		d.heard = make(chan struct{})
		d.silent.Store(received)
		d.frozen.Store(true)
		d.followLocked()
		d.mu.Unlock()
		d.armed.Store(false)
	}
}

type doubtVerdict int

const (
	doubtOpen   doubtVerdict = iota // nothing could be learned
	doubtHeard                      // something arrived
	doubtFrozen                     // the question went unanswered
)

// routed reports whether the carrier's server can be reached, as far as can be told.
func (d *CarrierDoubt) routed() bool { return d.probe.Route == nil || d.probe.Route() != RouteMissing }

// ask asks the carrier until more than received has arrived, at most for the patience from the first question that
// went out. The mark is no measure of that: a flow that goes on sending moves it past each answer. Without a route,
// and across a network change, silence says nothing about the carrier.
func (d *CarrierDoubt) ask(received uint64) doubtVerdict {
	generation := PathGeneration()
	if !d.routed() {
		return doubtOpen
	}
	pace := d.bound(&carrierPatience, patienceRoundTrips) / doubtProbes
	ticker := time.NewTicker(pace)
	defer ticker.Stop()
	asked := make(chan bool, 1)
	probe := func() { asked <- d.probe.Probe() }
	waiting, out := true, false
	go probe()
	for left, last := doubtProbes, time.Now(); ; {
		select {
		case <-d.probe.Done:
			return doubtOpen
		case sent := <-asked:
			waiting = false
			if sent && !out {
				out, left = true, doubtProbes
			}
			continue
		case <-ticker.C:
		}
		switch {
		case d.ended.Load():
			return doubtOpen
		case d.probe.Received() != received:
			return doubtHeard
		case PathGeneration() != generation:
			return doubtOpen
		}
		now := time.Now()
		if now.Sub(last) > 2*pace { // the process slept: an answer may not have been read yet
			left = doubtProbes
		}
		last = now
		if left--; left > 0 {
			if !waiting {
				waiting = true
				go probe()
			}
			continue
		}
		if !out && !d.probe.StallFails || !d.routed() {
			return doubtOpen
		}
		return doubtFrozen
	}
}

// Frozen reports whether the carrier stopped passing packets: new flows should go elsewhere. It is false again
// once anything arrives; for that each call sees to it that the carrier is being asked.
func (d *CarrierDoubt) Frozen() bool {
	if d == nil || !d.frozen.Load() {
		return false
	}
	if d.probe.Received() != d.silent.Load() { // not the mark: a send may have moved it just before the verdict
		d.thaw()
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.followLocked()
	return true
}

// followLocked has the frozen carrier asked on, for doubtFollow or until it is heard. New flows go elsewhere, so
// without this its open ones would hear only at a late retransmission that the path is back, or that the server has
// forgotten the connection.
func (d *CarrierDoubt) followLocked() {
	if d.asking || d.ended.Load() {
		return
	}
	d.asking = true
	received := d.silent.Load()
	go func() {
		verdict := d.ask(received)
		for end := time.Now().Add(doubtFollow); verdict == doubtFrozen && time.Now().Before(end); {
			verdict = d.ask(received)
		}
		if verdict == doubtHeard {
			d.thaw()
			d.resume()
		}
		d.mu.Lock()
		d.asking = false
		d.mu.Unlock()
	}()
}

// resume has the server of a QUIC carrier that was just heard again go on with what it was sending. Its window is
// full of packets that got lost, and it learns that only from an acknowledgement: of its next probe, up to 10 s away,
// or of the PING it adds to every 20th packet that only acknowledges. It sends one of those per question, if the
// questions are further apart than the 25 ms it may wait to answer two at once.
func (d *CarrierDoubt) resume() {
	if !d.probe.Quic {
		return
	}
	pace := time.NewTicker(resumePace)
	defer pace.Stop()
	for range resumePings {
		if d.ended.Load() || !d.probe.Probe() {
			return
		}
		select {
		case <-pace.C:
		case <-d.probe.Done:
			return
		}
	}
}

func (d *CarrierDoubt) thaw() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.frozen.CompareAndSwap(true, false) {
		close(d.heard)
	}
}

// Stop ends the watch: the carrier closed or takes no new flows any more.
func (d *CarrierDoubt) Stop() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ended.Store(true)
	if d.timer != nil {
		d.timer.Stop()
	}
}

// Elarni: a censor cuts an address off after a burst of handshakes (see RedialBackoff), and some freeze every
// connection after a while. So the replacements of one server's carriers keep a distance: replaceGap from the
// start of one that worked, replaceRetry from the end of one that failed, doubled each time another follows
// within replaceForget, up to replaceForget.
var (
	replaceGap    = 5 * time.Second
	replaceRetry  = 15 * time.Second
	replaceForget = time.Minute
)

// CarrierReplacement dials the carriers that take over from frozen ones, for one server. The zero value is ready.
type CarrierReplacement struct {
	mu      sync.Mutex
	running chan struct{} // closed when the dial that runs ends
	next    time.Time     // none starts earlier
	streak  int           // replacements that followed each other closely
}

// Do has the carrier of old replaced, for a flow that found it frozen. dial makes another one, puts it in the
// pool and returns; it runs once for all flows that wait, on a goroutine of its own, and must end by itself. Do
// returns when that ended, old was heard again or ctx ended, and at once when it is too early for another
// dial. The flow then takes what the pool has, which may still be old: it fares there as without a replacement.
func (r *CarrierReplacement) Do(ctx context.Context, old *CarrierDoubt, dial func() error) {
	if !old.Frozen() {
		return
	}
	running := r.start(dial)
	if running == nil {
		return
	}
	old.mu.Lock()
	heard := old.heard
	old.mu.Unlock()
	again := time.NewTicker(time.Duration(carrierPatience.Load()))
	defer again.Stop()
	for old.Frozen() {
		select {
		case <-running:
			return
		case <-heard:
			return
		case <-ctx.Done():
			return
		case <-again.C: // Frozen has old asked again
		}
	}
}

func (r *CarrierReplacement) start(dial func() error) (running <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running != nil {
		return r.running
	}
	if !r.allowLocked() {
		return nil
	}
	done := make(chan struct{})
	r.running = done
	go func() {
		err := dial()
		r.mu.Lock()
		if err != nil {
			r.next = time.Now().Add(r.gapLocked(replaceRetry))
		}
		r.running = nil
		r.mu.Unlock()
		close(done)
	}()
	return done
}

// Allow is for a pool whose flows dial by themselves: it reports whether one may replace a frozen carrier now,
// and counts that replacement as begun.
func (r *CarrierReplacement) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.allowLocked()
}

func (r *CarrierReplacement) allowLocked() bool {
	now := time.Now()
	if now.Before(r.next) {
		return false
	}
	if now.Sub(r.next) > replaceForget {
		r.streak = 0
	} else {
		r.streak++
	}
	r.next = now.Add(r.gapLocked(replaceGap))
	return true
}

func (r *CarrierReplacement) gapLocked(gap time.Duration) time.Duration {
	return min(gap<<min(r.streak, 8), replaceForget)
}
