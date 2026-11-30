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
