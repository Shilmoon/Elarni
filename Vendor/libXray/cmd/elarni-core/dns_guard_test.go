package main

import (
	"net/netip"
	"reflect"
	"testing"
)

func TestDNSGuardFilterList(t *testing.T) {
	loopback4, loopback6 := netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")
	server := netip.MustParsePrefix("2001:db8::/32")
	var want []guardFilter
	for family, v6 := range []bool{false, true} {
		want = append(want,
			guardFilter{v6: v6, permit: true, weight: 2, program: 1},
			guardFilter{v6: v6, permit: true, weight: 2, program: 2})
		for _, protocol := range []uintptr{6, 17} {
			want = append(want,
				guardFilter{v6: v6, permit: true, weight: 2, dns: protocol, program: 1},
				guardFilter{v6: v6, permit: true, weight: 2, dns: protocol, remote: [2]netip.Prefix{loopback4, loopback6}[family]},
				guardFilter{v6: v6, weight: 1, dns: protocol, offLink: true})
		}
	}
	want = append(want, guardFilter{v6: true, weight: 1, remote: server, offLink: true})
	if got := guardFilters(2, 0, []netip.Prefix{server}); !reflect.DeepEqual(got, want) {
		t.Fatalf("filters:\n got %+v\nwant %+v", got, want)
	}
	// Without protected routes no program needs a filter of its own beyond the helper's DNS permit.
	if got := guardFilters(2, 0, nil); len(got) != 12 {
		t.Fatalf("got %d filters without protected routes, want 12: %+v", len(got), got)
	}
	// Protected routes promise that nothing leaves outside the tunnel: another VPN's adapter gets no permit.
	if got := guardFilters(2, 3, []netip.Prefix{server}); !reflect.DeepEqual(got, want) {
		t.Fatalf("filters with protected routes beside other adapters:\n got %+v\nwant %+v", got, want)
	}
}

// guardDecision is what the guard's sublayer decides for a connection: the matching
// filter with the highest weight, or no decision (the connection goes on) when none matches.
// adapter is 1 + the index of the other VPN's adapter the connection leaves through, 0 for any other interface.
func guardDecision(filters []guardFilter, program int, protocol uintptr, remote netip.AddrPort, onTunnel bool, adapter int) (permit, matched bool) {
	var weight uintptr
	for _, filter := range filters {
		if filter.v6 != remote.Addr().Is6() || filter.program != 0 && filter.program != program ||
			filter.adapter != 0 && filter.adapter != adapter ||
			filter.dns != 0 && (filter.dns != protocol || remote.Port() != 53) ||
			filter.remote.IsValid() && !filter.remote.Contains(remote.Addr()) || filter.offLink && onTunnel {
			continue
		}
		if !matched || filter.weight > weight {
			permit, matched, weight = filter.permit, true, filter.weight
		}
	}
	return permit, matched
}

func TestDNSGuardLetsLoopbackResolversThrough(t *testing.T) {
	filters := guardFilters(1, 0, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})
	const app = 3 // a program the guard does not name
	for _, test := range []struct {
		name     string
		program  int
		protocol uintptr
		remote   string
		onTunnel bool
		permit   bool
		matched  bool
	}{
		{"a resolver on IPv4 loopback", app, 17, "127.0.0.1:53", false, true, true},
		{"a resolver on another loopback address", app, 6, "127.0.0.53:53", false, true, true},
		{"a resolver on IPv6 loopback", app, 17, "[::1]:53", false, true, true},
		{"a resolver on IPv6 loopback over TCP", app, 6, "[::1]:53", false, true, true},
		{"a LAN resolver", app, 17, "192.168.1.1:53", false, false, true},
		{"a LAN resolver over TCP", app, 6, "192.168.1.1:53", false, false, true},
		{"a public resolver", app, 17, "198.51.100.53:53", false, false, true},
		{"an IPv6 link-local resolver", app, 17, "[fe80::1]:53", false, false, true},
		{"the helper's own lookup", 1, 17, "198.51.100.53:53", false, true, true},
		{"a lookup through the tunnel", app, 17, "198.51.100.53:53", true, false, false},
		{"loopback on another port", app, 17, "127.0.0.1:5353", false, false, false},
		{"a protected route off the tunnel", app, 6, "192.0.2.7:443", false, false, true},
		{"a protected route from the helper", 1, 6, "192.0.2.7:443", false, true, true},
	} {
		permit, matched := guardDecision(filters, test.program, test.protocol, netip.MustParseAddrPort(test.remote), test.onTunnel, 0)
		if permit != test.permit || matched != test.matched {
			t.Errorf("%s: permit %v, matched %v; want %v, %v", test.name, permit, matched, test.permit, test.matched)
		}
	}
}

// Another VPN's own resolver stays reachable through that VPN's adapter; the networks the tunnel
// covers keep their block.
func TestDNSGuardLetsAnotherVPNsResolverThrough(t *testing.T) {
	filters := guardFilters(1, 2, nil)
	if len(filters) != 12+2*4 {
		t.Fatalf("got %d filters for two other adapters, want 20: %+v", len(filters), filters)
	}
	const app = 3
	for _, test := range []struct {
		name     string
		protocol uintptr
		remote   string
		onTunnel bool
		adapter  int
		permit   bool
		matched  bool
	}{
		{"the first VPN's resolver through its adapter", 17, "100.100.100.100:53", false, 1, true, true},
		{"its IPv6 resolver", 17, "[fd7a:115c:a1e0::53]:53", false, 1, true, true},
		{"over TCP", 6, "100.100.100.100:53", false, 1, true, true},
		{"the second VPN's resolver through its adapter", 17, "10.77.0.53:53", false, 2, true, true},
		{"a LAN resolver through the network card", 17, "192.168.1.1:53", false, 0, false, true},
		{"a public resolver through the network card", 6, "198.51.100.53:53", false, 0, false, true},
		{"a lookup through the tunnel", 17, "198.51.100.53:53", true, 0, false, false},
		{"another port through the other VPN", 6, "10.77.0.10:443", false, 1, false, false},
	} {
		permit, matched := guardDecision(filters, app, test.protocol, netip.MustParseAddrPort(test.remote), test.onTunnel, test.adapter)
		if permit != test.permit || matched != test.matched {
			t.Errorf("%s: permit %v, matched %v; want %v, %v", test.name, permit, matched, test.permit, test.matched)
		}
	}
}

// XDNS sends its tunnel as DNS questions from the helper to the provider's resolvers on UDP
// port 53, off the tunnel. The helper's own port 53 permit carries them in both families,
// also when a protected route covers the resolver; the guard has no filter for a resolver, so
// no other program reaches one off the tunnel, and a resolver IP gets no permit of its own.
func TestDNSGuardCarriesXDNSQueriesOnlyForTheHelper(t *testing.T) {
	const helper, app = 1, 3
	resolvers := []string{"198.51.100.53:53", "[2001:db8::53]:53"}
	protected := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	for _, routes := range [][]netip.Prefix{nil, protected} {
		filters := guardFilters(1, 0, routes)
		for _, filter := range filters {
			if filter.permit && filter.remote.IsValid() && filter.remote != loopbackDNS[0] && filter.remote != loopbackDNS[1] {
				t.Errorf("a permit names remote addresses beyond loopback: %+v", filter)
			}
		}
		for _, resolver := range resolvers {
			remote := netip.MustParseAddrPort(resolver)
			for _, test := range []struct {
				name     string
				program  int
				onTunnel bool
				permit   bool
				matched  bool
			}{
				{"the helper's question off the tunnel", helper, false, true, true},
				{"an app's question off the tunnel", app, false, false, true},
				{"an app's question through the tunnel", app, true, false, false},
			} {
				permit, matched := guardDecision(filters, test.program, 17, remote, test.onTunnel, 0)
				if permit != test.permit || matched != test.matched {
					t.Errorf("%s to %s (protected routes %v): permit %v, matched %v; want %v, %v",
						test.name, resolver, routes, permit, matched, test.permit, test.matched)
				}
			}
		}
	}
}
