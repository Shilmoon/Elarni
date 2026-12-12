//go:build linux

package main

import (
	"net"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Each notification only records what it says: a default route or an address that went away is a
// loss, with its routing table or its link.
func TestLinuxNotificationsRecordLosses(t *testing.T) {
	prefix := func(text string) *net.IPNet {
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		return network
	}
	for _, test := range []struct {
		kind uint16
		dst  *net.IPNet
		loss bool
	}{
		{unix.RTM_DELROUTE, nil, true},
		{unix.RTM_DELROUTE, prefix("0.0.0.0/0"), true},
		{unix.RTM_DELROUTE, prefix("::/0"), true},
		{unix.RTM_DELROUTE, prefix("192.168.1.0/24"), false},
		{unix.RTM_DELROUTE, prefix("203.0.113.7/32"), false}, // a route to one server is not watched
		{unix.RTM_NEWROUTE, nil, false},
		{unix.RTM_NEWROUTE, prefix("0.0.0.0/0"), false},
	} {
		update := netlink.RouteUpdate{Type: test.kind, Route: netlink.Route{Dst: test.dst, Table: 1234, LinkIndex: 5}}
		want := pathChange{loss: test.loss}
		if test.loss {
			want.table, want.interfaces = 1234, []uint32{5}
		}
		if got := linuxRouteLoss(update); !reflect.DeepEqual(got, want) {
			t.Errorf("route %d %v: %+v, want %+v", test.kind, test.dst, got, want)
		}
	}
	// Review 3, finding 41: a multipath default names the link of each next hop; one without any
	// link counts on any path.
	multipath := netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: 254, MultiPath: []*netlink.NexthopInfo{{LinkIndex: 3}, {LinkIndex: 4}}}}
	if got, want := linuxRouteLoss(multipath), (pathChange{loss: true, table: 254, interfaces: []uint32{3, 4}}); !reflect.DeepEqual(got, want) {
		t.Errorf("a multipath default: %+v, want %+v", got, want)
	}
	unlinked := netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: 254}}
	if got, want := linuxRouteLoss(unlinked), (pathChange{loss: true, table: 254}); !reflect.DeepEqual(got, want) {
		t.Errorf("a default without a link: %+v, want %+v", got, want)
	}
	if got := linuxAddressLoss(netlink.AddrUpdate{LinkIndex: 7, NewAddr: false}); !reflect.DeepEqual(got, pathChange{loss: true, interfaces: []uint32{7}}) {
		t.Errorf("a deleted address: %+v, want a loss on link 7", got)
	}
	if got := linuxAddressLoss(netlink.AddrUpdate{LinkIndex: 7, NewAddr: true}); !reflect.DeepEqual(got, pathChange{}) {
		t.Errorf("an added address: %+v, want no loss", got)
	}
	if got := linuxAddressLoss(netlink.AddrUpdate{LinkIndex: 7, Flags: unix.IFA_F_SECONDARY, LinkAddress: net.IPNet{IP: net.ParseIP("192.0.2.20"), Mask: net.CIDRMask(24, 32)}}); !reflect.DeepEqual(got, pathChange{loss: true, interfaces: []uint32{7}}) {
		t.Errorf("secondary IPv4 removal: %+v, want loss on link 7", got)
	}
	// IPv6 temporary (privacy), deprecated, tentative, DAD-failed, and link-local address expirations do not count as path losses.
	for _, ignored := range []netlink.AddrUpdate{
		{LinkIndex: 7, Flags: unix.IFA_F_TEMPORARY, LinkAddress: net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)}},
		{LinkIndex: 7, Flags: unix.IFA_F_DEPRECATED},
		{LinkIndex: 7, Flags: unix.IFA_F_TENTATIVE},
		{LinkIndex: 7, Flags: unix.IFA_F_DADFAILED},
		{LinkIndex: 7, Scope: unix.RT_SCOPE_LINK},
		{LinkIndex: 7, LinkAddress: net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}},
		{LinkIndex: 7, LinkAddress: net.IPNet{IP: net.ParseIP("ff02::1"), Mask: net.CIDRMask(128, 128)}},
	} {
		if got := linuxAddressLoss(ignored); !reflect.DeepEqual(got, pathChange{}) {
			t.Errorf("ignored deleted address %+v: got %+v, want no loss", ignored, got)
		}
	}
}

func TestLinuxStablePathAddresses(t *testing.T) {
	addr := func(cidr string, flags, scope int) netlink.Addr {
		parsed, err := netlink.ParseAddr(cidr)
		if err != nil {
			t.Fatal(cidr, err)
		}
		parsed.Flags, parsed.Scope = flags, scope
		return *parsed
	}
	for _, excluded := range []netlink.Addr{
		{},
		addr("2001:db8::10/64", unix.IFA_F_TEMPORARY, unix.RT_SCOPE_UNIVERSE),
		addr("2001:db8::11/64", unix.IFA_F_DEPRECATED, unix.RT_SCOPE_UNIVERSE),
		addr("2001:db8::12/64", unix.IFA_F_TENTATIVE, unix.RT_SCOPE_UNIVERSE),
		addr("2001:db8::13/64", unix.IFA_F_DADFAILED, unix.RT_SCOPE_UNIVERSE),
		addr("2001:db8::14/64", 0, unix.RT_SCOPE_LINK),
		addr("fe80::1/64", 0, unix.RT_SCOPE_UNIVERSE),
		addr("ff02::1/128", 0, unix.RT_SCOPE_UNIVERSE),
		addr("169.254.1.1/16", 0, unix.RT_SCOPE_UNIVERSE),
	} {
		if ip, ok := linuxStablePathAddress(excluded); ok {
			t.Errorf("addr %+v accepted as %v, want excluded", excluded, ip)
		}
	}
	v4Addrs := []netlink.Addr{
		addr("192.0.2.20/24", unix.IFA_F_PERMANENT|unix.IFA_F_SECONDARY, unix.RT_SCOPE_UNIVERSE),
		addr("169.254.1.1/16", 0, unix.RT_SCOPE_LINK),
		addr("192.0.2.10/24", 0, unix.RT_SCOPE_UNIVERSE),
	}
	if v4A, v4B := linuxStableAddressesSignature(v4Addrs, net.ParseIP("192.0.2.10")), linuxStableAddressesSignature(v4Addrs, net.ParseIP("192.0.2.20")); v4A != "192.0.2.10|192.0.2.10,192.0.2.20" || v4B != "192.0.2.20|192.0.2.10,192.0.2.20" {
		t.Fatalf("IPv4 stable signatures with secondary + source: %q / %q", v4A, v4B)
	}
	stableA := addr("2001:db8::10/64", unix.IFA_F_PERMANENT, unix.RT_SCOPE_UNIVERSE)
	stableB := addr("2001:db8::2/64", 0, unix.RT_SCOPE_UNIVERSE)
	linkLocal := addr("fe80::1/64", 0, unix.RT_SCOPE_LINK)
	temp1 := addr("2001:db8:1::cafe/64", unix.IFA_F_TEMPORARY, unix.RT_SCOPE_UNIVERSE)
	temp2 := addr("2001:db8:1::beef/64", unix.IFA_F_TEMPORARY, unix.RT_SCOPE_UNIVERSE)
	tempOther := addr("2001:db8:2::beef/64", unix.IFA_F_TEMPORARY, unix.RT_SCOPE_UNIVERSE)
	before := linuxStableAddressesSignature([]netlink.Addr{stableA, temp1, linkLocal, stableB}, temp1.IP)
	after := linuxStableAddressesSignature([]netlink.Addr{stableB, linkLocal, temp2, stableA}, temp2.IP)
	if before != "2001:db8::2,2001:db8::10" || before != after {
		t.Fatalf("IPv6 temp rotation changed signature: before=%q after=%q", before, after)
	}
	t1, t2 := linuxStableAddressesSignature([]netlink.Addr{temp1, linkLocal}, temp1.IP), linuxStableAddressesSignature([]netlink.Addr{temp2, linkLocal}, temp2.IP)
	tOther := linuxStableAddressesSignature([]netlink.Addr{tempOther, linkLocal}, tempOther.IP)
	if t1 != "temp:2001:db8:1::/64" || t1 != t2 || t1 == tOther {
		t.Fatalf("temp-only prefix signatures: %q, %q, %q", t1, t2, tOther)
	}
}

// Review 2, finding 18: an address deleted on a link the path does not use, or a default route
// deleted in a table its lookup does not consult, is no loss of it; one of its link, or of the main
// table or the table its lookup answered from, is.
func TestLinuxLossesCountOnThePathOnly(t *testing.T) {
	scope := linuxPathScope([2]linuxRoute{{2, "192.0.2.1", "192.0.2.10", 100}, {}})
	deletedAddress := func(link int) pathChange { return linuxAddressLoss(netlink.AddrUpdate{LinkIndex: link}) }
	deletedDefault := func(table int) pathChange {
		return linuxRouteLoss(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: table}})
	}
	// One link is the route's own; more are a multipath route's next hops.
	deletedDefaultOn := func(table int, links ...int) pathChange {
		route := netlink.Route{Table: table}
		if len(links) == 1 {
			route.LinkIndex = links[0]
		} else {
			for _, link := range links {
				route.MultiPath = append(route.MultiPath, &netlink.NexthopInfo{LinkIndex: link})
			}
		}
		return linuxRouteLoss(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: route})
	}
	deletedDefaultVia := func(table, link int, gw string) pathChange {
		return linuxRouteLoss(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{
			Table: table, LinkIndex: link, Gw: net.ParseIP(gw),
		}})
	}
	for _, test := range []struct {
		name   string
		change pathChange
		lost   bool
	}{
		{"an address of the path's link", deletedAddress(2), true},
		{"an address of another link", deletedAddress(3), false},
		{"the main table's default route", deletedDefault(unix.RT_TABLE_MAIN), true},
		{"the default route of the table the lookup answered from", deletedDefault(100), true},
		{"another table's default route", deletedDefault(200), false},
		{"the main table's default on the path's link", deletedDefaultOn(unix.RT_TABLE_MAIN, 2), true},
		{"the main table's standby default on another link", deletedDefaultOn(unix.RT_TABLE_MAIN, 3), false},
		{"a standby default on the same link via another gateway", deletedDefaultVia(unix.RT_TABLE_MAIN, 2, "192.0.2.2"), false},
		{"the active default on the same link via the active gateway", deletedDefaultVia(unix.RT_TABLE_MAIN, 2, "192.0.2.1"), true},
		{"a multipath default with a next hop on the path's link", deletedDefaultOn(unix.RT_TABLE_MAIN, 3, 2), true},
		{"a multipath default on other links", deletedDefaultOn(unix.RT_TABLE_MAIN, 3, 4), false},
		{"another table's default on the path's link", deletedDefaultOn(200, 2), false},
	} {
		if got := scope.lost(test.change); got != test.lost {
			t.Errorf("%s: lost %t, want %t", test.name, got, test.lost)
		}
	}
}

// linuxPathNamespace moves the test's thread into a private network namespace, which needs root
// (without it the test skips), with a dummy link per name and address given. It returns the
// namespace and each link's index. The namespaced thread is never unlocked, so Go discards it
// with the test.
func linuxPathNamespace(t *testing.T, links map[string]string) (namespace int, index map[string]int) {
	t.Helper()
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	namespace, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(namespace) })
	index = map[string]int{}
	for name, address := range links {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(name, err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(name, err)
		}
		parsed, err := netlink.ParseAddr(address)
		if err != nil || netlink.AddrAdd(link, parsed) != nil || netlink.LinkSetUp(link) != nil {
			t.Fatal(name, address, err)
		}
		index[name] = link.Attrs().Index
	}
	return namespace, index
}

// observeLinuxPathIn runs the proxy core's path watcher in the namespace: its sample, scope and
// subscriptions as proxyPathWatch has them, on a thread that entered the namespace (another
// goroutine's thread is outside it). The settle is long enough that a route deleted and added
// back at once is read as the path it started with.
func observeLinuxPathIn(t *testing.T, namespace int, settle time.Duration) (moves chan struct{}, events *pathEvents) {
	t.Helper()
	moves, events = make(chan struct{}, 16), newPathEvents()
	done, ready, ended := make(chan struct{}), make(chan error, 1), make(chan struct{})
	go func() {
		defer close(ended)
		runtime.LockOSThread() // never unlocked: the thread ends with this goroutine
		if err := unix.Setns(namespace, unix.CLONE_NEWNET); err != nil {
			ready <- err
			return
		}
		read := func() [2]linuxRoute {
			path := linuxPhysicalPath(0)
			events.publish(linuxPathScope(path))
			return path
		}
		start := read()
		// Each netlink socket belongs to the namespace of the thread that opens it.
		for _, subscribe := range linuxPathSubscriptions(nil) {
			_, cancel, err := subscribe(events.record)
			if err != nil {
				ready <- err
				return
			}
			defer cancel()
		}
		ready <- nil
		watchPath(events, done, start, settle, time.Hour, read, func() { moves <- struct{}{} })
	}()
	if err := <-ready; err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(done)
		<-ended
	})
	return moves, events
}

// heard waits until the watcher has heard count notifications in all.
func heard(t *testing.T, events *pathEvents, count uint64) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); events.changes.Load() < count; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("heard %d notifications, want %d", events.changes.Load(), count)
		}
	}
}

func linuxDefaultVia(t *testing.T, link int, gateway string, metric int) *netlink.Route {
	t.Helper()
	_, all, _ := net.ParseCIDR("0.0.0.0/0")
	return &netlink.Route{LinkIndex: link, Dst: all, Gw: net.ParseIP(gateway), Priority: metric}
}

// Review 3, finding 41: withdrawing the standby default (metric 20 on another link, beside the
// active metric 10 in the same table) and its address leaves the path as it was; withdrawing the
// active default and restoring it before the watcher reads moves it.
func TestLinuxStandbyDefaultWithdrawalMovesNothingInANamespace(t *testing.T) {
	namespace, links := linuxPathNamespace(t, map[string]string{"eth8": "10.97.0.10/24", "eth9": "10.98.0.10/24"})
	active := linuxDefaultVia(t, links["eth8"], "10.97.0.1", 10)
	standby := linuxDefaultVia(t, links["eth9"], "10.98.0.1", 20)
	for _, route := range []*netlink.Route{active, standby} {
		if err := netlink.RouteAdd(route); err != nil {
			t.Fatal(route, err)
		}
	}
	const settle = 300 * time.Millisecond
	moves, events := observeLinuxPathIn(t, namespace, settle)
	if path := linuxPhysicalPath(0); path[0].link != links["eth8"] {
		t.Fatalf("the path %+v is not on the active link %d", path, links["eth8"])
	}
	seen := events.changes.Load()
	if err := netlink.RouteDel(standby); err != nil {
		t.Fatal(err)
	}
	eth9, _ := netlink.LinkByIndex(links["eth9"])
	address, _ := netlink.ParseAddr("10.98.0.10/24")
	if err := netlink.AddrDel(eth9, address); err != nil {
		t.Fatal(err)
	}
	heard(t, events, seen+2)
	select {
	case <-moves:
		t.Fatal("withdrawing the standby default and its address moved the path on the active link")
	case <-time.After(settle + 500*time.Millisecond):
	}
	if err := netlink.RouteDel(active); err != nil {
		t.Fatal(err)
	}
	if err := netlink.RouteAdd(active); err != nil {
		t.Fatal(err)
	}
	select {
	case <-moves:
	case <-time.After(5 * time.Second):
		t.Fatal("the active default withdrawn and restored did not move the path")
	}
	select {
	case <-moves:
		t.Fatal("one withdrawal moved the path twice")
	case <-time.After(settle + 500*time.Millisecond):
	}
}

// Review 3, finding 42: under a route that filters the documentation prefix the path is sampled
// toward (unreachable 192.0.2.0/24), a default gateway changed in place still moves the path;
// the filter changed under the same default does not.
func TestLinuxPathUnderAFilteredSampleAddressFollowsTheDefaultInANamespace(t *testing.T) {
	namespace, links := linuxPathNamespace(t, map[string]string{"eth8": "10.97.0.10/24"})
	if err := netlink.RouteAdd(linuxDefaultVia(t, links["eth8"], "10.97.0.1", 10)); err != nil {
		t.Fatal(err)
	}
	_, documentation, _ := net.ParseCIDR("192.0.2.0/24")
	filter := &netlink.Route{Dst: documentation, Type: unix.RTN_UNREACHABLE}
	if err := netlink.RouteAdd(filter); err != nil {
		t.Fatal(err)
	}
	const settle = 100 * time.Millisecond
	moves, events := observeLinuxPathIn(t, namespace, settle)
	if err := netlink.RouteReplace(linuxDefaultVia(t, links["eth8"], "10.97.0.2", 10)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-moves:
	case <-time.After(5 * time.Second):
		t.Fatal("a default gateway changed in place under the filter did not move the path")
	}
	select {
	case <-moves:
		t.Fatal("one gateway change moved the path twice")
	case <-time.After(settle + 500*time.Millisecond):
	}
	seen := events.changes.Load()
	filter.Type = unix.RTN_PROHIBIT
	if err := netlink.RouteReplace(filter); err != nil {
		t.Fatal(err)
	}
	heard(t, events, seen+1)
	select {
	case <-moves:
		t.Fatal("the filter changed under the same default moved the path")
	case <-time.After(settle + 500*time.Millisecond):
	}
}

func TestLinuxPreferredSourceReplaceMovesPathInANamespace(t *testing.T) {
	namespace, links := linuxPathNamespace(t, map[string]string{"eth9": "10.98.0.10/24"})
	second, _ := netlink.ParseAddr("10.98.0.20/24")
	if err := netlink.AddrAdd(&netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: links["eth9"]}}, second); err != nil {
		t.Fatal(err)
	}
	route := linuxDefaultVia(t, links["eth9"], "10.98.0.1", 10)
	route.Src = net.ParseIP("10.98.0.10")
	if err := netlink.RouteAdd(route); err != nil {
		t.Fatal(err)
	}
	moves, _ := observeLinuxPathIn(t, namespace, 100*time.Millisecond)
	route.Src = net.ParseIP("10.98.0.20")
	if err := netlink.RouteReplace(route); err != nil {
		t.Fatal(err)
	}
	select {
	case <-moves:
	case <-time.After(5 * time.Second):
		t.Fatal("replacing preferred source between stable addresses did not move path")
	}
}

// The proxy core runs as the user: its route and address subscriptions need no privilege, and end with it.
func TestLinuxPathSubscriptionsOpenAndEnd(t *testing.T) {
	for i, subscribe := range linuxPathSubscriptions(nil) {
		ended, cancel, err := subscribe(func(pathChange) {})
		if err != nil {
			t.Fatalf("subscription %d: %v", i, err)
		}
		cancel()
		<-ended
	}
	if path := linuxPhysicalPath(0); path[0].link == 0 && path[1].link == 0 {
		t.Log("this machine has no default route")
	}
}
