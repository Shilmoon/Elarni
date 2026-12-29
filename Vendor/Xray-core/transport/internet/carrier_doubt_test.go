package internet

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const (
	testSilence  = 2 * time.Second
	testPatience = 2 * time.Second
)

// doubted is a stub carrier with its doubt; it counts the questions it was asked.
type doubted struct {
	*stubCarrier
	*CarrierDoubt
	asked atomic.Int32
}

func newDoubted(stallFails bool, rtt time.Duration) *doubted {
	d := &doubted{stubCarrier: newStubCarrier()}
	d.stubCarrier.probe = func() bool { d.asked.Add(1); return true }
	d.CarrierDoubt = NewCarrierDoubt(d.probes(stallFails), func() time.Duration { return rtt })
	return d
}

// inBubble runs test on a clock of its own, and ends the carrier so that no goroutine stays.
func inBubble(t *testing.T, stallFails bool, rtt time.Duration, test func(t *testing.T, d *doubted)) {
	synctest.Test(t, func(t *testing.T) {
		d := newDoubted(stallFails, rtt)
		defer func() { d.Stop(); close(d.done) }()
		test(t, d)
	})
}

func (d *doubted) isFrozen() bool { return d.frozen.Load() }

func TestASilentCarrierIsFrozenAfterItsSilenceAndPatience(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.Sent()
		time.Sleep(testSilence + testPatience - time.Millisecond)
		if d.isFrozen() {
			t.Fatal("frozen before its time")
		}
		time.Sleep(time.Second)
		if !d.isFrozen() {
			t.Fatal("not frozen")
		}
		if d.failed.Load() {
			t.Fatal("the carrier was closed: its flows may still go on")
		}
	})
}

// A slow site sends nothing, but its server answers the question at once.
func TestASlowSiteDoesNotFreezeItsCarrier(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.stubCarrier.probe = func() bool { d.asked.Add(1); d.received.Add(1); return true }
		for range 20 {
			d.Sent()
			time.Sleep(3 * time.Second)
			if d.isFrozen() {
				t.Fatal("a carrier that answered its question is frozen")
			}
		}
		if n := d.asked.Load(); n == 0 || n > 20 {
			t.Fatalf("%d questions for 20 silences", n)
		}
	})
}

// In an upload the next send follows each answer before the doubt looks: the answer counts all the same.
func TestAnAnswerCountsAlthoughASendFollowsIt(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.stubCarrier.probe = func() bool {
			d.asked.Add(1)
			d.received.Add(1)
			d.Sent()
			return true
		}
		d.Sent()
		for start := time.Now(); time.Since(start) < time.Minute; time.Sleep(100 * time.Millisecond) {
			if d.isFrozen() {
				t.Fatalf("a carrier that answered %d questions is frozen", d.asked.Load())
			}
		}
		if d.asked.Load() < 5 {
			t.Fatalf("%d questions in a minute", d.asked.Load())
		}
	})
}

// The same at the last moment, between the last look and the verdict.
func TestAnAnswerAtTheVerdictCountsAlthoughASendFollowsIt(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		var late atomic.Bool
		start := time.Now()
		d.CarrierDoubt.probe.Route = func() RouteState { // read last before the verdict
			if time.Since(start) > testSilence+testPatience/2 && late.CompareAndSwap(false, true) {
				d.received.Add(1)
				d.Sent()
			}
			return RouteAvailable
		}
		d.Sent()
		time.Sleep(testSilence + testPatience + time.Millisecond)
		if !late.Load() || d.Frozen() {
			t.Fatalf("the answer came %v, frozen %v", late.Load(), d.isFrozen())
		}
	})
}

func TestACarrierThatOwesNothingIsNotAsked(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		time.Sleep(time.Hour)
		d.Sent()
		d.received.Add(1) // the answer; from here on the carrier is idle
		time.Sleep(time.Hour)
		if n := d.asked.Load(); n != 0 || d.armed.Load() {
			t.Fatalf("an idle carrier was asked %d times, timer %v", n, d.armed.Load())
		}
	})
}

// The path freezes right after an answered request, while the timer of that one still runs.
func TestASendAfterAnAnswerCountsFromItsOwnTime(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.Sent()
		d.received.Add(1)
		time.Sleep(testSilence - 100*time.Millisecond)
		d.Sent()
		time.Sleep(testSilence - time.Millisecond)
		if d.asked.Load() != 0 {
			t.Fatal("asked before the second send was old enough")
		}
		time.Sleep(testPatience + 10*time.Millisecond)
		if !d.isFrozen() {
			t.Fatal("the second send was forgotten")
		}
	})
}

func TestWithoutARouteOrAcrossANetworkChangeThereIsNoVerdict(t *testing.T) {
	inBubble(t, true, 0, func(t *testing.T, d *doubted) {
		d.missing.Store(true)
		d.Sent()
		time.Sleep(time.Minute)
		if d.isFrozen() || d.asked.Load() != 0 {
			t.Fatal("no network was taken for a frozen carrier")
		}
		d.missing.Store(false)
		d.Sent()
		time.Sleep(testSilence + testPatience/2)
		pathGeneration.Add(1)
		time.Sleep(time.Minute)
		if d.isFrozen() {
			t.Fatal("silence across a network change was taken for a frozen carrier")
		}
	})
}

// A question that cannot leave (a full send buffer) says something only of a carrier that says so.
func TestAQuestionThatCannotLeave(t *testing.T) {
	for _, stallFails := range []bool{true, false} {
		inBubble(t, stallFails, 0, func(t *testing.T, d *doubted) {
			d.stubCarrier.probe = func() bool { <-d.done; return false }
			d.Sent()
			time.Sleep(testSilence + testPatience + 10*time.Millisecond)
			if d.isFrozen() != stallFails {
				t.Fatalf("frozen %v, want %v", !stallFails, stallFails)
			}
		})
	}
}

// Its new flows go elsewhere, so nothing else is sent on it: only the questions tell its open flows soon that the
// path is back, or that the server has forgotten the connection.
func TestAFrozenCarrierIsAskedOnForAWhile(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.Sent()
		time.Sleep(testSilence + testPatience + 10*time.Second)
		before := d.asked.Load()
		time.Sleep(testPatience)
		if d.asked.Load() == before {
			t.Fatal("a frozen carrier is not asked any more after 10 s")
		}
		time.Sleep(doubtFollow)
		before = d.asked.Load()
		time.Sleep(time.Hour)
		if d.asked.Load() != before {
			t.Fatal("a frozen carrier that takes no flows is asked for ever")
		}
	})
}

func TestAFrozenCarrierThatIsHeardAgainTakesFlows(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.Sent()
		time.Sleep(testSilence + 2*testPatience)
		if !d.Frozen() {
			t.Fatal("not frozen")
		}
		before := d.asked.Load()
		time.Sleep(testPatience / 2)
		if d.asked.Load() == before {
			t.Fatal("a flow that wants the frozen carrier did not have it asked again")
		}
		time.Sleep(time.Hour)
		before = d.asked.Load()
		time.Sleep(time.Hour)
		if d.asked.Load() != before {
			t.Fatal("a frozen carrier that nobody wants is still asked")
		}
		d.received.Add(1)
		if d.Frozen() {
			t.Fatal("still frozen after it was heard")
		}
		d.Sent()
		time.Sleep(testSilence + 2*testPatience)
		if !d.Frozen() {
			t.Fatal("a second freeze went unnoticed")
		}
	})
}

// A server whose window filled up with lost packets answers with bare acknowledgements, which the carrier does not
// acknowledge in turn; only every 20th carries a PING. A TCP carrier needs no such run, and its server may object.
func TestAQUICCarrierThatIsHeardAgainIsAskedInARun(t *testing.T) {
	for _, quic := range []bool{true, false} {
		inBubble(t, true, 0, func(t *testing.T, d *doubted) {
			d.CarrierDoubt.probe.Quic = quic
			d.Sent()
			time.Sleep(testSilence + testPatience + 5*time.Second)
			d.received.Add(1)
			before := d.asked.Load()
			time.Sleep(testPatience)
			if n := d.asked.Load() - before; quic != (n > 20) || !quic && n > 1 {
				t.Errorf("QUIC %v: %d questions in the %v after it was heard", quic, n, testPatience)
			}
			before = d.asked.Load()
			time.Sleep(time.Hour)
			if d.asked.Load() != before {
				t.Error("the run does not end")
			}
		})
	}
}

func TestTheTimesGrowWithALongRoundTrip(t *testing.T) {
	inBubble(t, false, time.Second, func(t *testing.T, d *doubted) {
		d.Sent()
		time.Sleep((silenceRoundTrips+patienceRoundTrips)*time.Second - time.Millisecond)
		if d.isFrozen() {
			t.Fatal("frozen before the time of a one-second round trip")
		}
		time.Sleep(10 * time.Millisecond)
		if !d.isFrozen() {
			t.Fatal("not frozen")
		}
	})
}

func TestAStoppedDoubtStaysQuiet(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		d.Sent()
		time.Sleep(testSilence / 2)
		d.Stop()
		d.Sent()
		time.Sleep(time.Hour)
		if d.asked.Load() != 0 || d.isFrozen() {
			t.Fatal("a carrier out of use was asked")
		}
	})
	var none *CarrierDoubt
	none.Sent()
	none.Stop()
	if none.Frozen() {
		t.Fatal("a carrier without a doubt is frozen")
	}
}

func freeze(t *testing.T, d *doubted) {
	t.Helper()
	d.Sent()
	time.Sleep(testSilence + 2*testPatience)
	if !d.Frozen() {
		t.Fatal("not frozen")
	}
}

func TestFlowsShareOneReplacementAndWaitForIt(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		freeze(t, d)
		var r CarrierReplacement
		var dials atomic.Int32
		start, waits := time.Now(), make(chan time.Duration, 5)
		for range cap(waits) {
			go func() {
				r.Do(t.Context(), d.CarrierDoubt, func() error { dials.Add(1); time.Sleep(3 * time.Second); return nil })
				waits <- time.Since(start)
			}()
		}
		for range cap(waits) {
			if wait := <-waits; wait != 3*time.Second {
				t.Errorf("a flow waited %v for a dial of 3 s", wait)
			}
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("%d dials", n)
		}
	})
}

// The server was away for a while: its old carrier works again before the new one is up.
func TestAFlowStopsWaitingOnceTheOldCarrierIsHeard(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		var back atomic.Bool
		d.stubCarrier.probe = func() bool {
			if back.Load() {
				d.received.Add(1)
			}
			return true
		}
		freeze(t, d)
		var r CarrierReplacement
		start := time.Now()
		time.AfterFunc(5*time.Second, func() { back.Store(true) })
		r.Do(t.Context(), d.CarrierDoubt, func() error { time.Sleep(20 * time.Second); return errors.New("late") })
		if wait := time.Since(start); wait > 5*time.Second+testPatience {
			t.Fatalf("waited %v", wait)
		}
		if d.Frozen() {
			t.Fatal("still frozen")
		}
		time.Sleep(20 * time.Second)
	})
}

func TestAFlowThatGaveUpDoesNotWait(t *testing.T) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		freeze(t, d)
		var r CarrierReplacement
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		r.Do(ctx, d.CarrierDoubt, func() error { time.Sleep(10 * time.Second); return nil })
		if wait := time.Since(start); wait != time.Second {
			t.Fatalf("waited %v", wait)
		}
		time.Sleep(10 * time.Second)
	})
}

// dialTimes are the seconds at which an app that asks four times a second gets a replacement dialed.
func dialTimes(t *testing.T, during time.Duration, dial func() error) (at []time.Duration) {
	inBubble(t, false, 0, func(t *testing.T, d *doubted) {
		freeze(t, d)
		var r CarrierReplacement
		for start := time.Now(); time.Since(start) < during; time.Sleep(250 * time.Millisecond) {
			r.Do(t.Context(), d.CarrierDoubt, func() error { at = append(at, time.Since(start)); return dial() })
		}
	})
	return at
}

func TestADeadServerSeesFewReplacements(t *testing.T) {
	at := dialTimes(t, 5*time.Minute, func() error { time.Sleep(10 * time.Second); return errors.New("silent") })
	for i := 1; i < len(at); i++ {
		if gap, least := at[i]-at[i-1], min(replaceRetry<<(i-1), replaceForget); gap < least {
			t.Errorf("dial %d came %v after the one before, want at least %v", i, gap, least)
		}
	}
	if len(at) < 3 || len(at) > 7 {
		t.Fatalf("%d dials in 5 minutes: %v", len(at), at)
	}
}

func TestCarriersThatFreezeOneAfterAnotherAreReplacedMoreAndMoreSlowly(t *testing.T) {
	at := dialTimes(t, 3*time.Minute, func() error { return nil })
	if len(at) < 4 || len(at) > 8 || at[1]-at[0] < replaceGap || at[len(at)-1]-at[len(at)-2] < 30*time.Second {
		t.Fatalf("dials at %v", at)
	}
}
