package main

import (
	"slices"
	"strings"
	"time"
)

// networkAdapter is what the helper reads about one Windows adapter to tell another VPN's
// adapter from the networks the tunnel exists to cover. It has no build tag, so its tests
// run on every platform.
type networkAdapter struct {
	luid         uint64
	name         string
	description  string // of the device, as its driver names it
	kind         uint32 // the interface type Windows gives it
	full         bool   // its routes take all traffic: a default route or both halves of one
	up           bool
	loopback     bool
	hardware     bool // a device on a bus: Ethernet, Wi-Fi, a modem, a virtual machine's network card
	transition   bool // Teredo, 6to4 or ISATAP: IPv6 that the physical network carries
	addressed    bool // has an address that is not link-local
	defaultRoute bool // holds a default route, IPv4 or IPv6
}

// The DNS guard gets four filters for each; a PC has a handful.
const maxOtherVPNAdapters = 16

// otherVPNAdapters are the adapters whose own DNS servers stay reachable beside the tunnel:
// another VPN's (Tailscale, WireGuard, OpenVPN, a company client) and a virtual machine
// network on this PC. Such an adapter is software, has an address and carries no default
// route, so no lookup sent through it reaches the network the tunnel covers. A network card,
// a dialled or bridged connection that carries the default route, and another VPN that takes
// all traffic are left out: lookups through them stay blocked.
func otherVPNAdapters(adapters []networkAdapter, tunnel uint64) []uint64 {
	var others []uint64
	for _, adapter := range adapters {
		if adapter.luid == tunnel || !adapter.up || adapter.loopback || adapter.hardware || adapter.transition ||
			!adapter.addressed || adapter.defaultRoute || strings.HasPrefix(strings.ToLower(adapter.name), "elarni-") {
			continue
		}
		others = append(others, adapter.luid)
	}
	slices.Sort(others)
	if len(others) > maxOtherVPNAdapters {
		others = others[:maxOtherVPNAdapters]
	}
	return others
}

// settledAdapters lets an adapter through once it has qualified for the settle time without a
// break, and drops it at once when it no longer does. A connection that is being set up shows
// its address a moment before its default route.
type settledAdapters struct {
	settle time.Duration
	since  map[uint64]time.Time
	passed []uint64
}

func (s *settledAdapters) update(now time.Time, qualifying []uint64) (passed []uint64, changed bool) {
	since := make(map[uint64]time.Time, len(qualifying))
	for _, luid := range qualifying {
		first, seen := s.since[luid]
		if !seen {
			first = now
		}
		since[luid] = first
		if now.Sub(first) >= s.settle {
			passed = append(passed, luid)
		}
	}
	s.since = since
	changed = !slices.Equal(passed, s.passed)
	s.passed = passed
	return passed, changed
}

// pending tells that an adapter is waiting out its settle time: the next read is due without
// a notification from Windows.
func (s *settledAdapters) pending() bool {
	return len(s.since) > len(s.passed)
}

// otherVPNWatch keeps the DNS guard's permits for other VPNs' adapters in step with the
// adapters and routes of this PC, from the tunnel's one-second loop.
type otherVPNWatch struct {
	tunnel  uint64
	settled settledAdapters
	changes func() uint64 // route and adapter notifications from Windows so far
	read    func() ([]networkAdapter, error)
	apply   func(others []uint64) error
	report  func(warning bool, line string)
	seen    uint64    // changes at the last read
	readAt  time.Time // of the last read
	unread  bool      // the last read failed: the next tick reads again
	failed  bool      // the last apply failed: the next tick applies again
}

// A route or adapter change that Windows did not announce is still picked up.
const otherVPNReadEvery = 10 * time.Second

// start takes the first reading, before the guard is in place. An adapter that is already there
// passes with a later reading of the loop, after its settle time.
func (w *otherVPNWatch) start(now time.Time) {
	w.seen, w.readAt = w.changes(), now
	adapters, err := w.read()
	w.unread = err != nil
	w.settled.update(now, otherVPNAdapters(adapters, w.tunnel))
}

func (w *otherVPNWatch) tick(now time.Time) {
	changes := w.changes()
	if changes == w.seen && !w.settled.pending() && !w.unread && !w.failed && now.Sub(w.readAt) < otherVPNReadEvery {
		return
	}
	w.seen, w.readAt = changes, now
	adapters, err := w.read()
	if err != nil {
		// What the adapters are now is unknown, so no permit stays on what they were: one of
		// them may carry the default route by now.
		if adapters = nil; !w.unread {
			w.report(true, "this PC's adapters could not be read; DNS servers of another VPN stay blocked until they can: "+err.Error())
		}
	}
	w.unread = err != nil
	others, changed := w.settled.update(now, otherVPNAdapters(adapters, w.tunnel))
	if !changed && !w.failed {
		return
	}
	if err := w.apply(others); err != nil {
		// The guard stays as it was until the next tick installs it again.
		if !w.failed {
			w.report(true, "the DNS guard could not follow a change of this PC's adapters; names of another VPN may not resolve: "+err.Error())
		}
		w.failed = true
		return
	}
	w.failed = false
	var names []string
	for _, luid := range others {
		for _, adapter := range adapters {
			if adapter.luid == luid {
				names = append(names, adapter.name)
			}
		}
	}
	w.report(false, otherVPNLine(names))
}

func otherVPNLine(names []string) string {
	if len(names) == 0 {
		return "no other VPN's adapter is up: DNS lookups leave through the tunnel only"
	}
	line := "DNS servers of these adapters stay reachable beside the tunnel:"
	for i, name := range names {
		if i > 0 {
			line += ","
		}
		line += " " + name
	}
	return line
}
