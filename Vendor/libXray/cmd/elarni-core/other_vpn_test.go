package main

import (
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
