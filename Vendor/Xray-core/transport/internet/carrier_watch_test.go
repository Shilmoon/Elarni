package internet

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// stubCarrier is a carrier whose answers, route and probes a test sets.
type stubCarrier struct {
	received atomic.Uint64
	missing  atomic.Bool
	failed   atomic.Bool
	done     chan struct{}
	probe    func() bool
}

func newStubCarrier() *stubCarrier {
	return &stubCarrier{done: make(chan struct{}), probe: func() bool { return true }}
}

func (s *stubCarrier) probes(stallFails bool) CarrierProbe {
	return CarrierProbe{
		Probe:    func() bool { return s.probe() },
		Received: s.received.Load,
		Route: func() RouteState {
			if s.missing.Load() {
				return RouteMissing
			}
			return RouteAvailable
		},
		Done:       s.done,
		Fail:       func() { s.failed.Store(true) },
		StallFails: stallFails,
	}
}

// answering makes the carrier receive something every few milliseconds until stop is closed.
func (s *stubCarrier) answering(stop <-chan struct{}) {
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				s.received.Add(1)
			}
		}
	}()
}

func waitState(t *testing.T, w *CarrierWatch, want CarrierState, bound time.Duration) {
	t.Helper()
	for deadline := time.Now().Add(bound); ; time.Sleep(5 * time.Millisecond) {
		if state, _ := w.State(); state == want {
			return
		}
		if time.Now().After(deadline) {
			state, _ := w.State()
			t.Fatalf("state %v, want %v", state, want)
		}
	}
}

const testBound = 300 * time.Millisecond

// A carrier that answered after an earlier change and was not checked again (it carries nothing) has no
// verdict coming: a new flow must not wait for one.
func TestUsableDoesNotWaitForACheckThatIsNotRunning(t *testing.T) {
	var w CarrierWatch
	s := newStubCarrier()
	stop := make(chan struct{})
	defer close(stop)
	s.answering(stop)
	w.Check(s.probes(false), testBound)
	waitState(t, &w, CarrierAnswered, 2*testBound)
	pathGeneration.Add(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*testBound)
	defer cancel()
	started := time.Now()
	if w.Usable(ctx) {
		t.Fatal("a verdict about an earlier change counted for the latest one")
	}
	if elapsed := time.Since(started); elapsed > testBound/3 {
		t.Fatalf("Usable waited %v for a check that was not running", elapsed)
	}
}

// While its check runs, a new flow waits for the verdict.
func TestUsableWaitsForTheVerdictOfARunningCheck(t *testing.T) {
	var w CarrierWatch
	s := newStubCarrier()
	stop := make(chan struct{})
	defer close(stop)
	w.Check(s.probes(false), testBound)
	time.AfterFunc(testBound/2, func() { s.answering(stop) })
	ctx, cancel := context.WithTimeout(context.Background(), 3*testBound)
	defer cancel()
	if !w.Usable(ctx) {
		t.Fatal("a carrier that answered within its window was not usable")
	}
}

// A probe that cannot go out (a full queue, a blocked write) is no answer and no failure: the carrier is kept
// as unprobed for its idle timeout, unless its probes are writes on a stream socket.
func TestACarrierThatCouldNotBeProbedIsKeptUnlessStallsFail(t *testing.T) {
	for _, stallFails := range []bool{false, true} {
		var w CarrierWatch
		s := newStubCarrier()
		block := make(chan struct{})
		s.probe = func() bool { <-block; return true }
		w.Check(s.probes(stallFails), testBound)
		want := CarrierUnprobed
		if stallFails {
			want = CarrierFailed
		}
		waitState(t, &w, want, 3*testBound)
		if s.failed.Load() != stallFails {
			t.Fatalf("stallFails %v: carrier failed %v", stallFails, s.failed.Load())
		}
		close(block)
	}
}

// Without a route the carrier waits, past any window, and gets a whole window once the route is back.
func TestOfflineCarrierWaitsAndGetsAFreshWindow(t *testing.T) {
	var w CarrierWatch
	s := newStubCarrier()
	s.missing.Store(true)
	w.Check(s.probes(false), testBound)
	waitState(t, &w, CarrierOffline, testBound)
	time.Sleep(3 * testBound)
	if state, _ := w.State(); state != CarrierOffline || s.failed.Load() {
		t.Fatalf("state %v, failed %v: an offline carrier did not wait", state, s.failed.Load())
	}
	s.missing.Store(false)
	time.Sleep(testBound * 8 / 10)
	stop := make(chan struct{})
	defer close(stop)
	s.answering(stop)
	waitState(t, &w, CarrierAnswered, testBound)
	if s.failed.Load() {
		t.Fatal("the carrier failed")
	}
}

// The route comes back with the next network, whose change moves the generation on: the wait for a network
// was a verdict about the gap, not about the restored route. Taken as one, it handed new flows to a carrier
// that had not answered there; only an answer on the restored route makes it usable.
func TestAnOfflineVerdictDoesNotOutliveItsGeneration(t *testing.T) {
	for _, answers := range []bool{false, true} {
		var w CarrierWatch
		s := newStubCarrier()
		s.missing.Store(true)
		w.Check(s.probes(false), testBound)
		waitState(t, &w, CarrierOffline, testBound)
		s.missing.Store(false)
		pathGeneration.Add(1)
		w.Check(s.probes(false), testBound)
		if w.Offline() {
			t.Fatalf("answers %v: the offline verdict of the gap counted after the next change", answers)
		}
		stop := make(chan struct{})
		if answers {
			s.answering(stop)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*testBound)
		usable := w.Usable(ctx)
		cancel()
		close(stop)
		if usable != answers {
			t.Fatalf("answers %v: usable %v", answers, usable)
		}
		if answers {
			if s.failed.Load() {
				t.Fatal("a carrier that answered on the restored route failed")
			}
			continue
		}
		for deadline := time.Now().Add(testBound); !s.failed.Load(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("a carrier silent on the restored route was not failed")
			}
		}
	}
}

// Elarni: the write of check A's probe was held past A's window, which ended unprobed; it went out and was
// answered before the next change. Check B took A's buffered completion as its own probe going out and
// started its answer timer while its own write was still held: a carrier closed before the new path had
// been probed. Only a probe that went out after B's window started counts for B.
func TestAnEarlierCheckProbeDoesNotStartALaterWindow(t *testing.T) {
	var w CarrierWatch
	s := newStubCarrier()
	gateA, gateB := make(chan struct{}), make(chan struct{})
	defer close(gateB)
	var calls atomic.Int32
	s.probe = func() bool {
		if calls.Add(1) == 1 {
			<-gateA
		} else {
			<-gateB
		}
		return true
	}
	w.Check(s.probes(false), testBound)
	waitState(t, &w, CarrierUnprobed, 3*testBound)
	close(gateA)
	// A's probe went out and its completion waits for a reader; then the server answers it.
	for deadline := time.Now().Add(testBound); len(w.probing) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("A's probe did not complete")
		}
	}
	s.received.Add(1)

	pathGeneration.Add(1)
	w.Check(s.probes(false), testBound)
	for deadline := time.Now().Add(3 * testBound); ; time.Sleep(time.Millisecond) {
		state, _ := w.State()
		if state == CarrierFailed || s.failed.Load() {
			t.Fatalf("check B failed the carrier while its own probe was still held (state %v)", state)
		}
		if state == CarrierUnprobed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("check B ended in state %v, want %v", state, CarrierUnprobed)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d probes started, want 2: B's own", n)
	}
}

// A carrier that closes ends its check without a Fail of its own.
func TestClosedCarrierEndsItsCheck(t *testing.T) {
	var w CarrierWatch
	s := newStubCarrier()
	w.Check(s.probes(false), testBound)
	close(s.done)
	waitState(t, &w, CarrierFailed, testBound)
	if s.failed.Load() {
		t.Fatal("the check failed a carrier that had closed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), testBound)
	defer cancel()
	if w.Usable(ctx) {
		t.Fatal("a closed carrier was usable")
	}
}
