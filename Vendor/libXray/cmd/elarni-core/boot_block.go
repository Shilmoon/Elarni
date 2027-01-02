package main

import (
	"net/netip"

	"go4.org/netipx"
)

// Block internet until connected: with the option on, this computer starts with the internet
// blocked, and only a VPN that is up lifts the block, until the next start. The kill switch's own
// guard begins with a tunnel and does not outlive a restart. The local network stays open.

// bootBlockLocal are the addresses the block leaves alone. Loopback is not among them: each
// system's rules name it themselves.
var bootBlockLocal = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// The Windows filters follow. They have no build tag, so their tests run on every platform.

// bootBlockedPrefixes are all addresses but loopback and bootBlockLocal.
func bootBlockedPrefixes() []netip.Prefix {
	var set netipx.IPSetBuilder
	for _, everything := range []string{"0.0.0.0/0", "::/0"} {
		set.AddPrefix(netip.MustParsePrefix(everything))
	}
	for _, loopback := range loopbackDNS {
		set.RemovePrefix(loopback)
	}
	for _, local := range bootBlockLocal {
		set.RemovePrefix(local)
	}
	blocked, _ := set.IPSet() // The constants above are valid.
	return blocked.Prefixes()
}

// bootBlockFilters are the DNS guard's with every internet address protected, for the time no
// tunnel exists: whatever the interface, only the helper's programs pass. A name must not be asked
// of the local network either, whose router passes it on.
func bootBlockFilters(programs int) []guardFilter {
	filters := guardFilters(programs, 0, bootBlockedPrefixes())
	for i := range filters {
		filters[i].offLink = false
	}
	return filters
}

// bootTimeGeneration numbers what bootTimeFilters returns: raise it with every change of them. Each
// generation has keys of its own, so the new one is in place before the old one goes.
const bootTimeGeneration = 1

// bootTimeFilters hold until Windows' filtering service runs and applies bootBlockFilters. They
// name no program or account: nothing of Elarni runs that early.
func bootTimeFilters() []guardFilter {
	var filters []guardFilter
	for _, v6 := range []bool{false, true} {
		for _, protocol := range []uintptr{6, 17} {
			filters = append(filters, guardFilter{v6: v6, weight: weightBlock, dns: protocol})
		}
	}
	for _, prefix := range bootBlockedPrefixes() {
		filters = append(filters, guardFilter{v6: !prefix.Addr().Is4(), weight: weightBlock, remote: prefix})
	}
	return filters
}

// bootLiftFilters let everything past bootBlockFilters.
func bootLiftFilters() []guardFilter {
	return []guardFilter{{permit: true, weight: weightPermit + 1}, {v6: true, permit: true, weight: weightPermit + 1}}
}
