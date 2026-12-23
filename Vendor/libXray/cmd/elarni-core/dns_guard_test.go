package main

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

func TestDNSGuardFilterList(t *testing.T) {
	loopback4, loopback6 := netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")
	server := netip.MustParsePrefix("2001:db8::/32")
	var want []guardFilter
	for family, v6 := range []bool{false, true} {
		want = append(want,
			guardFilter{v6: v6, permit: true, weight: weightPermit, program: 1},
			guardFilter{v6: v6, permit: true, weight: weightPermit, program: 2})
		for _, protocol := range []uintptr{6, 17} {
			want = append(want,
				guardFilter{v6: v6, permit: true, weight: weightPermit, dns: protocol, program: 1},
				guardFilter{v6: v6, permit: true, weight: weightPermit, dns: protocol, remote: [2]netip.Prefix{loopback4, loopback6}[family]},
				guardFilter{v6: v6, weight: weightBlock, dns: protocol, offLink: true})
		}
		want = append(want,
			guardFilter{v6: v6, permit: true, weight: weightPermit, service: true, remote: [2]netip.Prefix{loopback4, loopback6}[family]},
			guardFilter{v6: v6, weight: weightServiceBlock, service: true, offLink: true})
	}
	want = append(want, guardFilter{v6: true, weight: weightBlock, remote: server, offLink: true})
	if got := guardFilters(2, 0, []netip.Prefix{server}); !reflect.DeepEqual(got, want) {
		t.Fatalf("filters:\n got %+v\nwant %+v", got, want)
	}
	// Without protected routes no program needs a filter of its own beyond the helper's DNS permit.
	if got := guardFilters(2, 0, nil); len(got) != 16 {
		t.Fatalf("got %d filters without protected routes, want 16: %+v", len(got), got)
	}
	// Protected routes promise that nothing leaves outside the tunnel: another VPN's adapter gets no permit.
	if got := guardFilters(2, 3, []netip.Prefix{server}); !reflect.DeepEqual(got, want) {
		t.Fatalf("filters with protected routes beside other adapters:\n got %+v\nwant %+v", got, want)
	}
}

// dnsClient is the DNS Client service as guardDecision's program.
const dnsClient = 4

// guardDecision is what the guard's sublayer decides for a connection: the matching
// filter with the highest weight, or no decision (the connection goes on) when none matches.
// adapter is 1 + the index of the other VPN's adapter the connection leaves through, 0 for any other interface.
func guardDecision(filters []guardFilter, program int, protocol uintptr, remote netip.AddrPort, onTunnel bool, adapter int) (permit, matched bool) {
	var weight uintptr
	for _, filter := range filters {
		if filter.v6 != remote.Addr().Is6() || filter.program != 0 && filter.program != program ||
			filter.service && (program != dnsClient || protocol != 6) ||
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
	if len(filters) != 16+2*6 {
		t.Fatalf("got %d filters for two other adapters, want 28: %+v", len(filters), filters)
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

// Windows asks the servers of every adapter at once, those with DoH or DoT over TCP to other ports
// than 53. Only the DNS Client service is held to the tunnel: the rules route every other program.
func TestDNSGuardHoldsWindowsEncryptedDNSToTheTunnel(t *testing.T) {
	const helper, app = 1, 3
	filters := guardFilters(1, 2, nil)
	for _, test := range []struct {
		name     string
		program  int
		protocol uintptr
		remote   string
		onTunnel bool
		adapter  int
		permit   bool
		matched  bool
	}{
		{"DoH through the network card", dnsClient, 6, "198.51.100.53:443", false, 0, false, true},
		{"DoH over IPv6", dnsClient, 6, "[2001:db8::53]:443", false, 0, false, true},
		{"DoT through the network card", dnsClient, 6, "198.51.100.53:853", false, 0, false, true},
		{"DoH to a port of the server's own", dnsClient, 6, "198.51.100.53:8443", false, 0, false, true},
		{"DoH to a router", dnsClient, 6, "192.168.1.1:443", false, 0, false, true},
		{"DoH through the tunnel", dnsClient, 6, "198.51.100.53:443", true, 0, false, false},
		{"DoH to a resolver on this PC", dnsClient, 6, "127.0.0.1:3443", false, 0, true, true},
		{"DoH to a resolver on this PC over IPv6", dnsClient, 6, "[::1]:3443", false, 0, true, true},
		{"DoH to another VPN's resolver", dnsClient, 6, "10.77.0.53:443", false, 2, true, true},
		{"a plain question over TCP", dnsClient, 6, "198.51.100.53:53", false, 0, false, true},
		{"mDNS", dnsClient, 17, "224.0.0.251:5353", false, 0, false, false},
		{"LLMNR", dnsClient, 17, "[ff02::1:3]:5355", false, 0, false, false},
		{"a browser's own DoH", app, 6, "198.51.100.53:443", false, 0, false, false},
		{"the helper's connection to a server", helper, 6, "198.51.100.7:443", false, 0, false, false},
	} {
		permit, matched := guardDecision(filters, test.program, test.protocol, netip.MustParseAddrPort(test.remote), test.onTunnel, test.adapter)
		if permit != test.permit || matched != test.matched {
			t.Errorf("%s: permit %v, matched %v; want %v, %v", test.name, permit, matched, test.permit, test.matched)
		}
	}
	// While System DNS asks, the service gets out through the adapter asked, and nowhere else.
	const network = 1
	asking := append(guardFilters(1, 0, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}), askingFilters()...)
	for _, test := range []struct {
		name    string
		program int
		remote  string
		adapter int
		permit  bool
		matched bool
	}{
		{"DoH through the adapter asked", dnsClient, "198.51.100.53:443", network, true, true},
		{"DoH over IPv6 through the adapter asked", dnsClient, "[2001:db8::53]:443", network, true, true},
		{"DoH through another adapter", dnsClient, "198.51.100.53:443", 0, false, true},
		{"DoH to a protected route", dnsClient, "192.0.2.53:443", network, false, true},
		{"a plain question over TCP", dnsClient, "198.51.100.53:53", network, false, true},
		{"an app's connection to a protected route", app, "192.0.2.53:443", network, false, true},
	} {
		permit, matched := guardDecision(asking, test.program, 6, netip.MustParseAddrPort(test.remote), false, test.adapter)
		if permit != test.permit || matched != test.matched {
			t.Errorf("while System DNS asks, %s: permit %v, matched %v; want %v, %v", test.name, permit, matched, test.permit, test.matched)
		}
	}
}

// guardChanges records what a tunnelDNSGuard does to the guard in place.
type guardChanges struct {
	calls  []string
	err    error
	opened int
	reused map[uint32]uint64 // the indexes that name another adapter now; else the LUID is the index
}

func (r *guardChanges) guard() *tunnelDNSGuard {
	return &tunnelDNSGuard{
		install: func(luid uint64, others []uint64, protected, named []netip.Prefix) error {
			r.calls = append(r.calls, fmt.Sprintf("install %d %v %v %v", luid, others, protected, named))
			if r.opened > 0 {
				return errors.New("in use") // As Windows does.
			}
			return r.err
		},
		luid: func(index uint32, _ string) (uint64, error) {
			if luid, ok := r.reused[index]; ok {
				return luid, nil
			}
			return uint64(index), nil
		},
		open: func(luid uint64) (func(), error) {
			r.calls = append(r.calls, fmt.Sprintf("open %d", luid))
			if r.err != nil {
				return nil, r.err
			}
			r.opened++
			return func() {
				r.opened--
				r.calls = append(r.calls, fmt.Sprintf("close %d", luid))
			}, nil
		},
	}
}

func (r *guardChanges) want(t *testing.T, step string, want ...string) {
	t.Helper()
	if !slices.Equal(r.calls, want) {
		t.Fatalf("%s: the guard changed by %q, want %q", step, r.calls, want)
	}
	r.calls = nil
}

func TestTunnelDNSGuardLetsWindowsOutOnlyWhileSystemDNSAsks(t *testing.T) {
	routes, named := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}
	ask := func(t *testing.T, guard *tunnelDNSGuard, index uint32) func() {
		t.Helper()
		done, err := guard.ask(index, "")
		if err != nil {
			t.Fatal(err)
		}
		return done
	}
	const start = "install 7 [] [192.0.2.0/24] [0.0.0.0/1]"
	placed := func(t *testing.T) (*tunnelDNSGuard, *guardChanges) {
		t.Helper()
		changes := &guardChanges{}
		guard := changes.guard()
		if err := guard.protect(7, nil, routes, named); err != nil {
			t.Fatal(err)
		}
		changes.want(t, "the start", start)
		return guard, changes
	}

	t.Run("questions that overlap", func(t *testing.T) {
		guard, changes := placed(t)
		first := ask(t, guard, 3)
		changes.want(t, "the first question", "open 3")
		second := ask(t, guard, 3)
		first()
		first()
		changes.want(t, "a question left")
		third := ask(t, guard, 4)
		second()
		changes.want(t, "a question on another network", "open 4", "close 3")
		third()
		changes.want(t, "the last answer", "close 4")
	})
	t.Run("another VPN comes up meanwhile", func(t *testing.T) {
		guard, changes := placed(t)
		done := ask(t, guard, 3)
		if err := guard.protect(7, []uint64{9}, nil, named); err != nil {
			t.Fatal(err)
		}
		done()
		changes.want(t, "the answer", "open 3", "close 3", "install 7 [9] [] [0.0.0.0/1]", "open 3", "close 3")
	})
	t.Run("Windows gives the index to another adapter meanwhile", func(t *testing.T) {
		guard, changes := placed(t)
		done := ask(t, guard, 3)
		changes.reused = map[uint32]uint64{3: 8}
		if err := guard.protect(7, []uint64{9}, nil, named); err != nil {
			t.Fatal(err)
		}
		changes.want(t, "the new guard", "open 3", "close 3", "install 7 [9] [] [0.0.0.0/1]", "open 3")
		second := ask(t, guard, 3)
		done()
		second()
		changes.want(t, "a question on the new adapter", "open 8", "close 3", "close 8")
	})
	t.Run("before the guard", func(t *testing.T) {
		changes := &guardChanges{}
		guard := changes.guard()
		done := ask(t, guard, 3)
		changes.want(t, "a question without a guard")
		if err := guard.protect(7, nil, routes, named); err != nil {
			t.Fatal(err)
		}
		done()
		changes.want(t, "the answer", start, "open 3", "close 3")
	})
	t.Run("a change that fails", func(t *testing.T) {
		guard, changes := placed(t)
		changes.err = errors.New("busy")
		if _, err := guard.ask(3, ""); err == nil {
			t.Fatal("a question was asked through a guard that blocks it")
		}
		changes.want(t, "the refused question", "open 3")
		changes.err = nil
		done := ask(t, guard, 3)
		changes.err = errors.New("busy")
		if err := guard.protect(7, []uint64{9}, nil, named); err == nil {
			t.Fatal("the guard's failure is lost")
		}
		changes.want(t, "the failed change", "open 3", "close 3", "install 7 [9] [] [0.0.0.0/1]", "open 3")
		changes.err = nil
		second := ask(t, guard, 3)
		done()
		second()
		changes.want(t, "the next question", "open 3", "close 3")
	})
	t.Run("the tunnel ends first", func(t *testing.T) {
		guard, changes := placed(t)
		done := ask(t, guard, 3)
		guard.end()
		changes.want(t, "the end", "open 3", "close 3")
		// The guard is released or another tunnel's now.
		done()
		if _, err := guard.ask(3, ""); err == nil {
			t.Error("a question was asked after the tunnel's end")
		}
		if err := guard.protect(7, nil, nil, nil); err == nil {
			t.Error("a guard was put in place after the tunnel's end")
		}
		changes.want(t, "after the end")
	})
}
