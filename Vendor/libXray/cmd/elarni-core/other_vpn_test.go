package main

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

func TestOtherVPNAdapters(t *testing.T) {
	const tunnel = 7
	vpn := networkAdapter{luid: 20, name: "Tailscale", up: true, addressed: true}
	for _, test := range []struct {
		name   string
		change func(*networkAdapter)
		counts bool
	}{
		{"a split-tunnel VPN's adapter", func(*networkAdapter) {}, true},
		{"a network card", func(a *networkAdapter) { a.hardware = true }, false},
		{"an adapter that carries a default route", func(a *networkAdapter) { a.defaultRoute = true }, false},
		{"an adapter that is down", func(a *networkAdapter) { a.up = false }, false},
		{"an adapter without an address yet", func(a *networkAdapter) { a.addressed = false }, false},
		{"IPv6 carried by the physical network", func(a *networkAdapter) { a.transition = true }, false},
		{"the loopback interface", func(a *networkAdapter) { a.loopback = true }, false},
		{"the tunnel itself", func(a *networkAdapter) { a.luid = tunnel }, false},
		{"another Elarni adapter", func(a *networkAdapter) { a.name = "Elarni-TUN-2" }, false},
	} {
		adapter := vpn
		test.change(&adapter)
		got := otherVPNAdapters([]networkAdapter{{luid: 1, name: "Ethernet", up: true, hardware: true, addressed: true, defaultRoute: true}, adapter}, tunnel)
		if counts := len(got) == 1 && got[0] == adapter.luid; counts != test.counts {
			t.Errorf("%s: got %v, counts as another VPN's = %v, want %v", test.name, got, counts, test.counts)
		}
	}
}

func TestOtherVPNAdaptersAreSortedAndCapped(t *testing.T) {
	var adapters []networkAdapter
	for luid := uint64(40); luid > 0; luid-- {
		adapters = append(adapters, networkAdapter{luid: luid, name: "vpn", up: true, addressed: true})
	}
	got := otherVPNAdapters(adapters, 0)
	if len(got) != maxOtherVPNAdapters || got[0] != 1 || got[len(got)-1] != maxOtherVPNAdapters {
		t.Fatalf("got %v, want the %d lowest in order", got, maxOtherVPNAdapters)
	}
}

func TestSettledAdapters(t *testing.T) {
	start := time.Unix(1000, 0)
	at := func(seconds float64) time.Time { return start.Add(time.Duration(seconds * float64(time.Second))) }
	settled := settledAdapters{settle: 2 * time.Second}
	for _, step := range []struct {
		name       string
		at         float64
		qualifying []uint64
		passed     []uint64
		changed    bool
	}{
		{"first seen", 0, []uint64{20}, nil, false},
		{"not long enough", 1, []uint64{20}, nil, false},
		{"settled", 2, []uint64{20}, []uint64{20}, true},
		{"no change", 3, []uint64{20}, []uint64{20}, false},
		{"a second adapter waits its own time", 4, []uint64{20, 30}, []uint64{20}, false},
		{"the first one got a default route: gone at once", 5, []uint64{30}, nil, true},
		{"the second one settled", 6, []uint64{30}, []uint64{30}, true},
		{"the first one is back and starts again", 7, []uint64{20, 30}, []uint64{30}, false},
		{"it flaps", 8, []uint64{30}, []uint64{30}, false},
		{"and waits the whole time again", 9.5, []uint64{20, 30}, []uint64{30}, false},
		{"still waiting", 11, []uint64{20, 30}, []uint64{30}, false},
		{"both", 11.5, []uint64{20, 30}, []uint64{20, 30}, true},
		{"none left", 12, nil, nil, true},
	} {
		passed, changed := settled.update(at(step.at), step.qualifying)
		if !reflect.DeepEqual(passed, step.passed) || changed != step.changed {
			t.Fatalf("%s: passed %v, changed %v; want %v, %v", step.name, passed, changed, step.passed, step.changed)
		}
		if pending := len(step.qualifying) > len(step.passed); settled.pending() != pending {
			t.Fatalf("%s: pending %v, want %v", step.name, settled.pending(), pending)
		}
	}
}

// watchedPC is the PC an otherVPNWatch looks at: its adapters, what reading them answers, and
// what the watch did to the guard.
type watchedPC struct {
	adapters []networkAdapter
	readErr  error
	applyErr error
	changes  uint64
	reads    int
	applied  [][]uint64
	warnings []string
	start    time.Time
	watch    *otherVPNWatch
}

func newWatchedPC(adapters ...networkAdapter) *watchedPC {
	pc := &watchedPC{adapters: adapters, start: time.Unix(1000, 0)}
	pc.watch = &otherVPNWatch{
		tunnel:  1,
		settled: settledAdapters{settle: 2 * time.Second},
		changes: func() uint64 { return pc.changes },
		read: func() ([]networkAdapter, error) {
			pc.reads++
			return pc.adapters, pc.readErr
		},
		apply: func(others []uint64) error {
			if pc.applyErr != nil {
				return pc.applyErr
			}
			pc.applied = append(pc.applied, others)
			return nil
		},
		report: func(warning bool, line string) {
			if warning {
				pc.warnings = append(pc.warnings, line)
			}
		},
	}
	pc.watch.start(pc.start)
	return pc
}

func (pc *watchedPC) tick(seconds int) {
	pc.watch.tick(pc.start.Add(time.Duration(seconds) * time.Second))
}

// permits is what the guard permits now: the last list that was applied.
func (pc *watchedPC) permits() []uint64 {
	if len(pc.applied) == 0 {
		return nil
	}
	return pc.applied[len(pc.applied)-1]
}

func splitVPN(luid uint64) networkAdapter {
	return networkAdapter{luid: luid, name: "vpn", up: true, addressed: true}
}

func TestOtherVPNWatchFollowsTheAdapters(t *testing.T) {
	pc := newWatchedPC(splitVPN(20))
	pc.tick(1)
	if len(pc.applied) != 0 {
		t.Fatalf("permitted before the settle time: %v", pc.applied)
	}
	pc.tick(2)
	if !reflect.DeepEqual(pc.applied, [][]uint64{{20}}) {
		t.Fatalf("applied %v, want one permit for 20", pc.applied)
	}
	reads := pc.reads
	for second := 3; second < 12; second++ {
		pc.tick(second)
	}
	if pc.reads != reads || len(pc.applied) != 1 {
		t.Fatalf("%d reads and %d applies while nothing changed, want none within %v", pc.reads-reads, len(pc.applied)-1, otherVPNReadEvery)
	}
	pc.tick(12)
	if pc.reads != reads+1 || len(pc.applied) != 1 {
		t.Fatalf("after %v: %d reads, %d applies, want one read and no apply", otherVPNReadEvery, pc.reads-reads, len(pc.applied)-1)
	}
	// It becomes a full tunnel: Windows announces the route, the next tick takes the permit away.
	pc.adapters[0].defaultRoute = true
	pc.changes++
	pc.tick(13)
	if len(pc.applied) != 2 || len(pc.permits()) != 0 {
		t.Fatalf("applied %v, want the permit gone with the default route", pc.applied)
	}
	if len(pc.warnings) != 0 {
		t.Fatalf("warnings: %v", pc.warnings)
	}
}

func TestOtherVPNWatchKeepsNoPermitWhenTheAdaptersCannotBeRead(t *testing.T) {
	pc := newWatchedPC(splitVPN(20))
	pc.tick(1)
	pc.tick(2)
	if !reflect.DeepEqual(pc.permits(), []uint64{20}) {
		t.Fatalf("permits %v, want 20", pc.permits())
	}
	pc.readErr = errors.New("no table")
	pc.changes++
	pc.tick(3)
	if len(pc.applied) != 2 || len(pc.permits()) != 0 {
		t.Fatalf("applied %v, want every permit gone when the adapters are unknown", pc.applied)
	}
	// It reads again with every tick, without a notification, and says so once.
	reads := pc.reads
	pc.tick(4)
	pc.tick(5)
	if pc.reads != reads+2 || len(pc.applied) != 2 || len(pc.warnings) != 1 {
		t.Fatalf("%d reads, %d applies, warnings %v; want 2 reads, no apply, one warning", pc.reads-reads, len(pc.applied)-2, pc.warnings)
	}
	// Readable again: the adapter waits out its settle time like a new one.
	pc.readErr = nil
	pc.tick(6)
	pc.tick(7)
	if len(pc.permits()) != 0 {
		t.Fatalf("permits %v one second after the adapters could be read again, want none", pc.permits())
	}
	pc.tick(8)
	if !reflect.DeepEqual(pc.permits(), []uint64{20}) {
		t.Fatalf("permits %v, want 20 back", pc.permits())
	}
}

func TestOtherVPNWatchAppliesAgainAfterAFailure(t *testing.T) {
	pc := newWatchedPC(splitVPN(20))
	pc.applyErr = errors.New("busy")
	pc.tick(1)
	pc.tick(2)
	pc.tick(3)
	if len(pc.applied) != 0 || len(pc.warnings) != 1 {
		t.Fatalf("applied %v, warnings %v; want no permit and one warning", pc.applied, pc.warnings)
	}
	pc.applyErr = nil
	pc.tick(4)
	if !reflect.DeepEqual(pc.applied, [][]uint64{{20}}) {
		t.Fatalf("applied %v, want the permit for 20 on the next tick", pc.applied)
	}
}
