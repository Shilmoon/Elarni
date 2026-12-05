package geodata

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"go4.org/netipx"
)

func mustBuildHeuristicMatcher(t *testing.T, cidrs ...string) *HeuristicIPMatcher {
	t.Helper()
	var b4, b6 netipx.IPSetBuilder
	max4 := uint8(0xff)
	max6 := uint8(0xff)
	for _, s := range cidrs {
		p := netip.MustParsePrefix(s)
		if p.Addr().Is4() {
			b4.AddPrefix(p)
			if max4 == 0xff || uint8(p.Bits()) > max4 {
				max4 = uint8(p.Bits())
			}
		} else {
			b6.AddPrefix(p)
			if max6 == 0xff || uint8(p.Bits()) > max6 {
				max6 = uint8(p.Bits())
			}
		}
	}
	s4, err := b4.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	s6, err := b6.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	return &HeuristicIPMatcher{
		ipset: &IPSet{
			ipv4: s4,
			ipv6: s6,
			max4: max4,
			max6: max6,
		},
	}
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

func TestHeuristicMultiIPMatcherFilterIPsMixedCoarseAndFine(t *testing.T) {
	// Matcher 0: coarse IPv4 (/24) and coarse IPv6 (/64)
	coarse := mustBuildHeuristicMatcher(t, "10.1.2.0/24", "2001:db8:1::/64")
	// Matcher 1: fine IPv4 (/32) overlapping coarse + distinct fine /32, and fine IPv6 (/128)
	fine := mustBuildHeuristicMatcher(t, "10.1.2.1/32", "10.1.3.9/32", "2001:db8:2::9/128")

	// Test both matcher orders (coarse->fine and fine->coarse) to ensure neither panics
	// nor leaks already-matched IPs into unmatched.
	inputs := []net.IP{
		net.ParseIP("10.1.2.1"),       // matches coarse & fine
		net.ParseIP("10.1.2.2"),       // matches coarse (same /24 bucket as .1)
		net.ParseIP("10.1.2.1"),       // duplicate
		net.ParseIP("10.1.3.9"),       // matches fine only
		net.ParseIP("10.1.3.10"),      // unmatched
		net.ParseIP("2001:db8:1::1"),  // matches coarse v6
		net.ParseIP("2001:db8:1::2"),  // matches coarse v6 (same /64 bucket)
		net.ParseIP("2001:db8:2::9"),  // matches fine v6 only
		net.ParseIP("2001:db8:2::10"), // unmatched v6
		net.IP{1, 2},                  // invalid IP silently dropped
	}
	wantMatched := []string{
		"10.1.2.1",
		"10.1.2.2",
		"10.1.2.1",
		"10.1.3.9",
		"2001:db8:1::1",
		"2001:db8:1::2",
		"2001:db8:2::9",
	}
	wantUnmatched := []string{
		"10.1.3.10",
		"2001:db8:2::10",
	}

	for name, matchers := range map[string][]*HeuristicIPMatcher{
		"coarse_then_fine": {coarse, fine},
		"fine_then_coarse": {fine, coarse},
	} {
		t.Run(name, func(t *testing.T) {
			mm := &HeuristicMultiIPMatcher{matchers: matchers}
			matched, unmatched := mm.FilterIPs(inputs)
			if got := ipStrings(matched); !slices.Equal(got, wantMatched) {
				t.Fatalf("matched = %v, want %v", got, wantMatched)
			}
			if got := ipStrings(unmatched); !slices.Equal(got, wantUnmatched) {
				t.Fatalf("unmatched = %v, want %v", got, wantUnmatched)
			}
		})
	}
}
