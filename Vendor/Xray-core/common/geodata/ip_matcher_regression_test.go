package geodata

import (
	"slices"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
)

func mustBuildHeuristicMatcher(cidrs ...string) *HeuristicIPMatcher {
	rules := common.Must2(ParseIPRules(cidrs))
	return common.Must2(buildOptimizedIPMatcher(newIPSetFactory(), rules)).(*HeuristicIPMatcher)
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
	coarse := mustBuildHeuristicMatcher("10.1.2.0/24", "2001:db8:1::/64")
	// Matcher 1: fine IPv4 (/32) overlapping coarse + distinct fine /32, and fine IPv6 (/128)
	fine := mustBuildHeuristicMatcher("10.1.2.1/32", "10.1.3.9/32", "2001:db8:2::9/128")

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
