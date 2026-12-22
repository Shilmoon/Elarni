//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// No packets are sent: exercise the real Windows binding operation before bind.
func TestPhysicalBindingRefreshesRemovedInterface(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback uint32
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			loopback = uint32(iface.Index)
			break
		}
	}
	if loopback == 0 {
		t.Fatal("loopback interface missing")
	}
	luid, err := winipcfg.LUIDFromIndex(loopback)
	if err != nil {
		t.Fatal(err)
	}
	loads := 0
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		loads++
		return &physicalNetworkSnapshot{routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: loopback, luid: luid}}}, nil
	}}
	cache.snapshot.Store(&physicalNetworkSnapshot{captured: time.Now(), routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 0x7ffffffe}}})
	lc := net.ListenConfig{Control: func(network, _ string, raw syscall.RawConn) error {
		return cache.bind(network, "192.0.2.1:53", raw)
	}}
	conn, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal("stale interface did not recover:", err)
	}
	conn.Close()
	if loads != 1 {
		t.Fatalf("refresh count = %d, want one retry", loads)
	}
}

func TestPhysicalNetworkRefreshInvalidatesRoutesAndDNS(t *testing.T) {
	firstDNS, secondDNS := &net.Resolver{}, &net.Resolver{}
	current := &physicalNetworkSnapshot{dns: firstDNS, routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 1}}}
	var loadErr error
	loads := 0
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) { loads++; return current, loadErr }}
	// A stale good snapshot is served while one refresh runs beside the dial.
	refreshed := func(stale *physicalNetworkSnapshot) (*physicalNetworkSnapshot, error) {
		if got, err := cache.get(false); err != nil || got != stale {
			t.Fatal("a dial waited for the refresh", err)
		}
		for cache.refreshing.Load() {
			time.Sleep(time.Millisecond)
		}
		return cache.get(false)
	}
	first, err := cache.get(false)
	if err != nil || first.dns != firstDNS {
		t.Fatal("initial snapshot failed", err)
	}
	if _, err := cache.get(false); err != nil || loads != 1 {
		t.Fatal("unchanged snapshot was re-enumerated")
	}
	current = &physicalNetworkSnapshot{dns: secondDNS, routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 2}}}
	cache.dirty.Store(true)
	second, err := refreshed(first)
	if err != nil || second.routes[0].index != 2 || second.dns != secondDNS || first.routes[0].index != 1 {
		t.Fatal("network change did not atomically replace routes and DNS", err)
	}
	// DNS-only edits also expire without depending on an interface notification.
	expired := &physicalNetworkSnapshot{captured: time.Now().Add(-time.Minute), dns: firstDNS}
	cache.snapshot.Store(expired)
	if got, err := refreshed(expired); err != nil || got.dns != secondDNS {
		t.Fatal("expired DNS snapshot retained", err)
	}
	loadErr = errors.New("fixture enumeration failed")
	cache.dirty.Store(true)
	if _, err := refreshed(cache.snapshot.Load()); err == nil {
		t.Fatal("failed refresh reused stale routes")
	}
	before := loads
	if _, err := cache.get(false); err == nil || loads != before {
		t.Fatal("failed enumeration must be cached until invalidated or expired")
	}
}

// Regression: after every route or interface notification (the tunnel's own too),
// and every 5 s, the first dial enumerated the network while all others waited.
func TestPhysicalNetworkDialsDoNotWaitForARefresh(t *testing.T) {
	release := make(chan struct{})
	var loads atomic.Int32
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		loads.Add(1)
		<-release
		return &physicalNetworkSnapshot{routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 2}}}, nil
	}}
	stale := &physicalNetworkSnapshot{captured: time.Now(), routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 1}}}
	cache.snapshot.Store(stale)
	cache.dirty.Store(true)
	served := make(chan *physicalNetworkSnapshot, 8)
	for range 8 {
		go func() { s, _ := cache.get(false); served <- s }()
	}
	for range 8 {
		select {
		case s := <-served:
			if s != stale {
				t.Fatal("dial was not served the last snapshot")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a dial waited for the enumeration")
		}
	}
	close(release)
	for cache.refreshing.Load() {
		time.Sleep(time.Millisecond)
	}
	if s, err := cache.get(false); err != nil || s.routes[0].index != 2 || loads.Load() != 1 {
		t.Fatalf("refresh result %v, %d enumerations; want one", err, loads.Load())
	}
}

// After a sleep, sockets on the same interface may be dead too.
func TestResumeReopensSocketsOnUnchangedRoutes(t *testing.T) {
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		return &physicalNetworkSnapshot{routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7}}}, nil
	}}
	cache.wake = make(chan struct{}, 1)
	defer close(cache.wake)
	moved := make(chan struct{}, 4)
	go cache.watchDefaults(cache.defaultPath(), 0, func() { moved <- struct{}{} })
	cache.resume()
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("resume did not reopen sockets")
	}
}

func TestPhysicalRouteSelectionPreservesPrefixMetricAndZone(t *testing.T) {
	routes := []physicalRoute{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 1, metric: 1},
		{prefix: netip.MustParsePrefix("192.0.2.0/24"), index: 2, metric: 20},
		{prefix: netip.MustParsePrefix("192.0.2.0/24"), index: 3, metric: 10},
		{prefix: netip.MustParsePrefix("fe80::/64"), index: 4, metric: 1},
		{prefix: netip.MustParsePrefix("fe80::/64"), index: 5, metric: 10},
	}
	for address, want := range map[string]uint32{"192.0.2.7": 3, "198.51.100.7": 1, "fe80::7%5": 5, "2001:db8::7": 0} {
		got := selectPhysicalRoute(routes, netip.MustParseAddr(address))
		if want == 0 && got != nil || want != 0 && (got == nil || got.index != want) {
			t.Errorf("route for %s = %v, want interface %d", address, got, want)
		}
	}
}

// Block traffic without VPN keeps the tunnel's prefixes on the loopback interface too. They are
// more specific than the physical default route, and the core's own sockets bound there would
// reach nothing. The snapshot leaves the loopback interface out, so they keep the physical route,
// and the default route keeps its interface.
func TestPhysicalNetworkLeavesOutTheLoopbackInterface(t *testing.T) {
	// What the snapshot keeps of a table with fallback routes: the physical interface's routes, with
	// the choices the loopback rows were once skipped for.
	routes := []physicalRoute{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7, metric: 25},
		{prefix: netip.MustParsePrefix("::/0"), index: 7, metric: 25},
		{prefix: netip.MustParsePrefix("192.168.1.0/24"), index: 7, metric: 281},
	}
	for _, address := range []string{"9.9.9.9", "203.0.113.9", "192.168.1.20", "2001:db8::7", "fd00::7"} {
		if got := selectPhysicalRoute(routes, netip.MustParseAddr(address)); got == nil || got.index != 7 {
			t.Errorf("route for %s = %+v, want the physical interface", address, got)
		}
	}
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) { return &physicalNetworkSnapshot{routes: routes}, nil }}
	if got := cache.defaults(); got != [2]uint32{7, 7} {
		t.Fatalf("default routes on interfaces %v, want the physical one", got)
	}
	// The real table: no route of the loopback interface is kept, 127.0.0.0/8 and ::1/128 included,
	// so none is ever chosen.
	snapshot, err := readPhysicalNetwork(nil)
	if err != nil {
		t.Fatal(err)
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	loopback := map[uint32]bool{}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			loopback[uint32(iface.Index)] = true
		}
	}
	if len(loopback) == 0 {
		t.Fatal("loopback interface missing")
	}
	for _, route := range snapshot.routes {
		if loopback[route.index] {
			t.Errorf("the snapshot kept route %s of the loopback interface %d", route.prefix, route.index)
		}
	}
	for _, address := range []string{"127.0.0.1", "9.9.9.9", "224.0.0.251", "::1", "2001:db8::7", "ff02::fb"} {
		if route := selectPhysicalRoute(snapshot.routes, netip.MustParseAddr(address)); route != nil && loopback[route.index] {
			t.Errorf("route for %s is on the loopback interface", address)
		}
	}
	// Without a physical network the snapshot has no routes, which fails no connect: each dial
	// fails instead, until a network is up.
	offline := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) { return &physicalNetworkSnapshot{}, nil }}
	if _, err := offline.get(true); err != nil {
		t.Fatal("an empty snapshot failed:", err)
	}
	if got := offline.defaults(); got != [2]uint32{} {
		t.Fatalf("default routes on interfaces %v without a physical network", got)
	}
	if err := offline.bind("tcp4", "9.9.9.9:443", nil); err == nil || err.Error() != "route_unavailable" {
		t.Fatalf("a dial without a physical network: %v, want route_unavailable", err)
	}
}

// Regression: WireGuard kept its socket on the adapter that carried the default
// route when it started, so a move to another adapter left the tunnel dead.
func TestPhysicalDefaultRouteMoveReopensSockets(t *testing.T) {
	var mu sync.Mutex
	routes := []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7}}
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		mu.Lock()
		defer mu.Unlock()
		return &physicalNetworkSnapshot{routes: routes}, nil
	}}
	cache.wake = make(chan struct{}, 1)
	defer close(cache.wake)
	set := func(next ...physicalRoute) {
		mu.Lock()
		routes = next
		mu.Unlock()
		cache.invalidate()
	}
	start := cache.defaults()
	set(physicalRoute{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7}, physicalRoute{prefix: netip.MustParsePrefix("192.168.1.0/24"), index: 9})
	if cache.defaults() != start {
		t.Fatal("a LAN route moved the default route")
	}
	moved := make(chan struct{}, 4)
	go cache.watchDefaults(cache.defaultPath(), 0, func() { moved <- struct{}{} })
	set(physicalRoute{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 9})
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("moving the default route did not reopen sockets")
	}
}

// The tunnel's helper resets a connection that runs outside the tunnel only when Windows now
// routes its destination into the tunnel. Asked of the loopback interface here: no route is added.
func TestRoutedIntoFollowsTheSystemsBestRoute(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback winipcfg.LUID
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback != 0 {
			if loopback, err = winipcfg.LUIDFromIndex(uint32(iface.Index)); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if loopback == 0 {
		t.Fatal("loopback interface missing")
	}
	routed := routedInto(loopback)
	for address, want := range map[string]bool{
		"127.0.0.1":        true,
		"::1":              true,
		"::ffff:127.0.0.1": true,
		// Documentation addresses: the default route's interface, or none.
		"192.0.2.1":   false,
		"2001:db8::1": false,
	} {
		if got := routed(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: routed into the loopback interface %t, want %t", address, got, want)
		}
	}
	if routedInto(loopback + 1)(netip.MustParseAddr("127.0.0.1")) {
		t.Error("127.0.0.1 is routed into another interface")
	}
}

// windowsPathFixture is a physical network whose default route stays on interface 7 while the test moves
// its next hop and addresses, which the snapshot's routes do not show.
type windowsPathFixture struct {
	mu   sync.Mutex
	path windowsDefaultPath
}

func (f *windowsPathFixture) cache() *physicalNetworkCache {
	cache := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		return &physicalNetworkSnapshot{routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: 7}}}, nil
	}}
	cache.wake = make(chan struct{}, 1)
	cache.readPath = func(indexes *[2]uint32) (path windowsPath) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if indexes == nil || indexes[0] != 7 {
			panic("the helper's path was not read on its physical interface")
		}
		path[0] = f.path
		path[0].index = indexes[0]
		return path
	}
	return cache
}

func (f *windowsPathFixture) set(path windowsDefaultPath) {
	f.mu.Lock()
	f.path = path
	f.mu.Unlock()
}

func watchFixture(t *testing.T, cache *physicalNetworkCache) chan struct{} {
	t.Helper()
	moved := make(chan struct{}, 4)
	go cache.watchDefaults(cache.defaultPath(), 0, func() { moved <- struct{}{} })
	t.Cleanup(func() { close(cache.wake) })
	return moved
}

// R11: a new gateway on the same adapter, or a new address of it, moves the path the
// default route's interface alone did not.
func TestPhysicalDefaultGatewayOrAddressChangeReopensSockets(t *testing.T) {
	for name, next := range map[string]windowsDefaultPath{
		"gateway": {nextHop: netip.MustParseAddr("192.0.2.254"), addresses: "192.0.2.10"},
		"address": {nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.11"},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := &windowsPathFixture{path: windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.10"}}
			cache := fixture.cache()
			moved := watchFixture(t, cache)
			fixture.set(next)
			cache.invalidate()
			select {
			case <-moved:
			case <-time.After(5 * time.Second):
				t.Fatalf("a %s change did not reopen sockets", name)
			}
		})
	}
}

// R11: a default route deleted and added back before the watcher reads leaves the path it started with.
func TestPhysicalDefaultRouteLossInsideTheSettleReopensSockets(t *testing.T) {
	fixture := &windowsPathFixture{path: windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.10"}}
	cache := fixture.cache()
	moved := watchFixture(t, cache)
	cache.changed(pathChange{loss: true})
	cache.changed(pathChange{})
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("a lost and restored default route did not reopen sockets")
	}
	// Changes elsewhere, with no loss, leave sockets alone.
	cache.invalidate()
	select {
	case <-moved:
		t.Fatal("an unchanged path without a loss reopened sockets")
	case <-time.After(100 * time.Millisecond):
	}
}

// Each callback only records what its row says: a default route or an address that went away is a loss.
func TestWindowsNotificationsRecordLosses(t *testing.T) {
	route := func(prefix string) *winipcfg.MibIPforwardRow2 {
		row := winipcfg.MibIPforwardRow2{InterfaceIndex: 7}
		if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix(prefix)); err != nil {
			t.Fatal(err)
		}
		return &row
	}
	onSeven := pathChange{loss: true, interfaces: []uint32{7}}
	for _, test := range []struct {
		kind winipcfg.MibNotificationType
		row  *winipcfg.MibIPforwardRow2
		want pathChange
	}{
		{winipcfg.MibDeleteInstance, route("0.0.0.0/0"), onSeven},
		{winipcfg.MibDeleteInstance, route("::/0"), onSeven},
		{winipcfg.MibDeleteInstance, route("192.168.1.0/24"), pathChange{}},
		{winipcfg.MibDeleteInstance, route("203.0.113.7/32"), pathChange{}}, // a route to one server is not watched
		{winipcfg.MibAddInstance, route("0.0.0.0/0"), pathChange{}},
		{winipcfg.MibParameterNotification, route("0.0.0.0/0"), pathChange{}},
		// Review 3, finding 41: a deletion without its row is a loss whose place is not known.
		{winipcfg.MibDeleteInstance, nil, pathChange{loss: true}},
	} {
		if got := windowsRouteLoss(test.kind, test.row); !reflect.DeepEqual(got, test.want) {
			t.Errorf("route %v %v: %+v, want %+v", test.kind, test.row, got, test.want)
		}
	}
	for kind, loss := range map[winipcfg.MibNotificationType]bool{
		winipcfg.MibDeleteInstance: true, winipcfg.MibAddInstance: false, winipcfg.MibParameterNotification: false,
	} {
		want := pathChange{loss: loss}
		if loss {
			want.interfaces = []uint32{7}
		}
		if got := windowsAddressLoss(kind, &winipcfg.MibUnicastIPAddressRow{InterfaceIndex: 7}); !reflect.DeepEqual(got, want) {
			t.Errorf("address %v: %+v, want %+v", kind, got, want)
		}
	}
	if got := windowsAddressLoss(winipcfg.MibDeleteInstance, nil); !reflect.DeepEqual(got, pathChange{loss: true}) {
		t.Errorf("a deletion without its row: %+v, want a loss anywhere", got)
	}
	// Temporary (privacy), deprecated, and link-local addresses are excluded from both the signature and losses.
	rowWithAddr := func(addr string, suffix winipcfg.SuffixOrigin, dad winipcfg.DadState) *winipcfg.MibUnicastIPAddressRow {
		row := &winipcfg.MibUnicastIPAddressRow{InterfaceIndex: 7, SuffixOrigin: suffix, DadState: dad}
		if err := row.Address.SetAddr(netip.MustParseAddr(addr)); err != nil {
			t.Fatal(err)
		}
		return row
	}
	stable := rowWithAddr("2001:db8::10", winipcfg.SuffixOriginLinkLayerAddress, winipcfg.DadStatePreferred)
	if _, ok := windowsStablePathAddress(stable); !ok {
		t.Error("stable preferred global IPv6 address was excluded")
	}
	if got := windowsAddressLoss(winipcfg.MibDeleteInstance, stable); !reflect.DeepEqual(got, onSeven) {
		t.Errorf("stable deleted address: %+v, want %+v", got, onSeven)
	}
	for _, ignored := range []*winipcfg.MibUnicastIPAddressRow{
		rowWithAddr("2001:db8::99", winipcfg.SuffixOriginRandom, winipcfg.DadStatePreferred),
		rowWithAddr("2001:db8::98", winipcfg.SuffixOriginLinkLayerAddress, winipcfg.DadStateDeprecated),
		rowWithAddr("fe80::1", winipcfg.SuffixOriginLinkLayerAddress, winipcfg.DadStatePreferred),
	} {
		if _, ok := windowsStablePathAddress(ignored); ok {
			t.Errorf("temporary/deprecated/link-local address %+v included in signature", ignored)
		}
		if got := windowsAddressLoss(winipcfg.MibDeleteInstance, ignored); !reflect.DeepEqual(got, pathChange{}) {
			t.Errorf("temporary/deprecated/link-local address %+v counted as loss: %+v", ignored, got)
		}
	}
}

// Review 2, finding 18: an address that goes away on an interface the helper's path does not use
// moves nothing; one of the path's interface does, even when it is back before the watcher reads.
func TestPhysicalAddressLossCountsOnThePathsInterfaceOnly(t *testing.T) {
	fixture := &windowsPathFixture{path: windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.10"}}
	cache := fixture.cache()
	moved := watchFixture(t, cache)
	address := func(kind winipcfg.MibNotificationType, index uint32) pathChange {
		return windowsAddressLoss(kind, &winipcfg.MibUnicastIPAddressRow{InterfaceIndex: index})
	}
	cache.changed(address(winipcfg.MibDeleteInstance, 9))
	select {
	case <-moved:
		t.Fatal("an address deleted on interface 9, which the path does not use, reopened sockets")
	case <-time.After(100 * time.Millisecond):
	}
	cache.changed(address(winipcfg.MibDeleteInstance, 7))
	cache.changed(address(winipcfg.MibAddInstance, 7))
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("an address of the path's interface lost and restored did not reopen sockets")
	}
}

// Review 3, finding 41: withdrawing the standby default on interface 9 and its address moves
// nothing; the active default on the path's interface 7 withdrawn and restored before the watcher
// reads moves it.
func TestPhysicalStandbyDefaultWithdrawalMovesNothing(t *testing.T) {
	fixture := &windowsPathFixture{path: windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.10"}}
	cache := fixture.cache()
	moved := watchFixture(t, cache)
	route := func(kind winipcfg.MibNotificationType, index uint32, nextHop string) pathChange {
		row := winipcfg.MibIPforwardRow2{InterfaceIndex: index}
		if err := row.DestinationPrefix.SetPrefix(netip.MustParsePrefix("0.0.0.0/0")); err != nil {
			t.Fatal(err)
		}
		if nextHop != "" {
			if err := row.NextHop.SetAddr(netip.MustParseAddr(nextHop)); err != nil {
				t.Fatal(err)
			}
		}
		return windowsRouteLoss(kind, &row)
	}
	cache.changed(route(winipcfg.MibDeleteInstance, 9, "198.51.100.1"))
	cache.changed(route(winipcfg.MibDeleteInstance, 7, "192.0.2.2")) // standby default on same interface via another gateway
	cache.changed(windowsAddressLoss(winipcfg.MibDeleteInstance, &winipcfg.MibUnicastIPAddressRow{InterfaceIndex: 9}))
	select {
	case <-moved:
		t.Fatal("a standby default or another interface's address reopened sockets")
	case <-time.After(100 * time.Millisecond):
	}
	cache.changed(route(winipcfg.MibDeleteInstance, 7, "192.0.2.1"))
	cache.changed(route(winipcfg.MibAddInstance, 7, "192.0.2.1"))
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("the active default withdrawn and restored did not reopen sockets")
	}
}

func TestWindowsWatchRecorderEmitsOncePerStateTransition(t *testing.T) {
	var down atomic.Int32
	down.Store(3)
	var codes []string
	filter := newWatchStateFilter(&down, func(err error) {
		if err == nil {
			codes = append(codes, "ok")
		} else {
			codes = append(codes, err.Error())
		}
	})
	down.Add(-1)
	filter(nil) // 2 still down
	down.Add(-1)
	filter(nil) // 1 still down
	down.Add(-1)
	filter(nil) // all 3 up: records ok once
	filter(nil) // duplicate ok suppressed
	filter(errors.New("err1"))
	filter(errors.New("err2")) // repeated failure suppressed
	down.Store(0)
	filter(nil) // recovery recorded once
	want := []string{"ok", "err1", "ok"}
	if !reflect.DeepEqual(codes, want) {
		t.Fatalf("recorded watch events %v, want %v", codes, want)
	}
}

// Review 2, finding 22: the helper's registrations count as down before its watcher starts, so
// with every one failing the watcher polls and reads a move no notification announced.
func TestPhysicalNetworkWatchPollsWhileEveryRegistrationFails(t *testing.T) {
	fixture := &windowsPathFixture{path: windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.1"), addresses: "192.0.2.10"}}
	cache := fixture.cache()
	refused := func(func(pathChange)) (<-chan struct{}, func(), error) { return nil, nil, errors.New("refused") }
	var failures atomic.Int32
	moved := make(chan struct{}, 4)
	// Retried an hour later: the test reads only the polls in between.
	timing := pathTiming{settle: time.Millisecond, poll: 20 * time.Millisecond, backoff: func(int) time.Duration { return time.Hour }}
	stop := make(chan struct{})
	wait := cache.watch(stop, []pathSubscribe{refused, refused, refused}, timing, func() { moved <- struct{}{} }, func(err error) {
		if err != nil {
			failures.Add(1)
		}
	})
	// Review 3, finding 45: the watcher and each registration loop, waiting out its backoff, end with the test.
	t.Cleanup(func() {
		close(stop)
		ended := make(chan struct{})
		go func() { wait(); close(ended) }()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Error("the watch's loops still run after it stopped")
		}
	})
	for deadline := time.Now().Add(5 * time.Second); failures.Load() < 3; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the registrations were not tried")
		}
	}
	select {
	case <-moved:
		t.Fatal("polls of an unchanged path reopened sockets")
	case <-time.After(100 * time.Millisecond):
	}
	fixture.set(windowsDefaultPath{nextHop: netip.MustParseAddr("192.0.2.254"), addresses: "192.0.2.10"})
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("a poll did not read the new gateway while every registration failed")
	}
}

// Review 3, finding 42: when the best-route lookup fails, the proxy core's path is the family's
// default route with the lowest metric, the route's plus its interface's.
func TestWindowsProxyPathFallsBackToTheLowestMetricDefault(t *testing.T) {
	row := func(prefix, nextHop string, index, metric uint32) winipcfg.MibIPforwardRow2 {
		row := winipcfg.MibIPforwardRow2{InterfaceIndex: index, Metric: metric}
		if row.DestinationPrefix.SetPrefix(netip.MustParsePrefix(prefix)) != nil || row.NextHop.SetAddr(netip.MustParseAddr(nextHop)) != nil {
			t.Fatal(prefix, nextHop)
		}
		return row
	}
	routes := []winipcfg.MibIPforwardRow2{
		row("0.0.0.0/0", "192.0.2.1", 7, 25),   // 25 + 10
		row("0.0.0.0/0", "198.51.100.1", 9, 5), // 5 + 50: the route's own metric alone is lower
		row("0.0.0.0/0", "203.0.113.1", 4, 0),  // its interface's metric cannot be read
		row("192.168.0.0/16", "0.0.0.0", 3, 0), // not a default
		row("::/0", "fe80::1", 11, 1),          // the other family
	}
	interfaces := map[uint32]uint32{7: 10, 9: 50, 3: 0, 11: 0}
	metric := func(row *winipcfg.MibIPforwardRow2) (uint32, bool) {
		value, found := interfaces[row.InterfaceIndex]
		return value, found
	}
	if index, nextHop, ok := windowsLowestDefault(routes, true, metric); !ok || index != 7 || nextHop != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("IPv4: interface %d via %v (%t), want 7 via 192.0.2.1", index, nextHop, ok)
	}
	if index, nextHop, ok := windowsLowestDefault(routes, false, metric); !ok || index != 11 || nextHop != netip.MustParseAddr("fe80::1") {
		t.Errorf("IPv6: interface %d via %v (%t), want 11 via fe80::1", index, nextHop, ok)
	}
	if index, _, ok := windowsLowestDefault(routes[3:4], true, metric); ok {
		t.Errorf("without a default: interface %d", index)
	}
}

// The proxy core reads Windows' own best default route: on a machine with a network it names an
// interface with an address.
func TestWindowsSystemPathNamesTheDefaultRoute(t *testing.T) {
	path := readWindowsPath(nil)
	if path[0].index == 0 && path[1].index == 0 {
		t.Skip("this machine has no default route")
	}
	for family, half := range path {
		if half.index != 0 && (half.addresses == "" || !half.nextHop.IsValid()) {
			t.Errorf("family %d: default path %+v lacks its next hop or addresses", family, half)
		}
	}
	// The registrations a proxy core keeps all succeed without elevation.
	for i, subscribe := range windowsPathSubscriptions() {
		_, cancel, err := subscribe(func(pathChange) {})
		if err != nil {
			t.Fatalf("registration %d: %v", i, err)
		}
		cancel()
	}
}

// Regression (4.7): physical route and DNS filters exclude both the active TUN
// adapter by its InterfaceLUID (even if renamed) and any adapter with the "elarni-"
// prefix (such as a second Wintun or leftover capture adapter).
func TestIsTunnelInterfaceExcludesActiveLUIDAndElarniPrefix(t *testing.T) {
	t.Cleanup(func() { setActiveTunnelLUID(0) })

	setActiveTunnelLUID(0)
	if !isTunnelInterface(100, "elarni-tun-1") || !isTunnelInterface(100, "ELARNI-custom") {
		t.Fatal("without a registered LUID, elarni- prefix must exclude Elarni adapters")
	}
	if isTunnelInterface(100, "Ethernet") {
		t.Fatal("without a registered LUID, non-elarni adapter must not be excluded")
	}

	setActiveTunnelLUID(42)
	if !isTunnelInterface(42, "Renamed Adapter") {
		t.Fatal("registered tunnel LUID must be excluded even when renamed")
	}
	if !isTunnelInterface(99, "elarni-tun-2") {
		t.Fatal("with a registered LUID, another elarni-* adapter must still be excluded")
	}
	if isTunnelInterface(99, "Ethernet") {
		t.Fatal("with a registered LUID, an unrelated physical adapter must not be excluded")
	}
}

// xdnsBind is one call of the required socket controller during an XDNS dial: the address it was
// given, the interface the socket is bound to afterwards and the socket itself.
type xdnsBind struct {
	address string
	index   uint32
	err     error
	raw     syscall.RawConn
}

// recordXDNSBinds wraps the fixture's binder so that each socket's bind is recorded.
func recordXDNSBinds(f *moveFixture) func() []xdnsBind {
	var mu sync.Mutex
	var binds []xdnsBind
	internet.RequiredSocketController = func(network, address string, raw syscall.RawConn) error {
		err := f.cache.bind(network, address, raw)
		bind := xdnsBind{address: address, err: err, raw: raw}
		if err == nil {
			if target, parseErr := netip.ParseAddrPort(address); parseErr == nil {
				bind.index, _ = boundInterface(raw, target.Addr().Unmap().Is6())
			}
		}
		mu.Lock()
		binds = append(binds, bind)
		mu.Unlock()
		return err
	}
	return func() []xdnsBind {
		mu.Lock()
		defer mu.Unlock()
		return append([]xdnsBind(nil), binds...)
	}
}

// dialXDNS dials an XDNS carrier through its stream settings as Xray builds them for an mKCP
// outbound, which dials its server through the FinalMask the same way. The server's address is
// a name that does not resolve: XDNS opens sockets to its resolver only.
func dialXDNS(t *testing.T, resolver string) (net.Conn, error) {
	t.Helper()
	var stream conf.StreamConfig
	raw := `{"network":"kcp","finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],` +
		`"resolvers":[{"addrs":["udp://` + resolver + `"],"worker":1}]}}]}}`
	if err := json.Unmarshal([]byte(raw), &stream); err != nil {
		t.Fatal(err)
	}
	built, err := stream.Build()
	if err != nil {
		t.Fatal(err)
	}
	settings, err := internet.ToMemoryStreamConfig(built)
	if err != nil || settings.FinalMask == nil {
		t.Fatalf("stream settings without their FinalMask: %v", err)
	}
	return settings.FinalMask.DialUDP(context.Background(), xnet.UDPDestination(xnet.DomainAddress("vpn.invalid"), 53))
}

var xdnsFamilies = []struct {
	name, resolver, anywhere, other string
	ipv6                            bool
}{
	{"IPv4", "192.0.2.53:53", "0.0.0.0/0", "::/0", false},
	{"IPv6", "[2001:db8::53]:53", "::/0", "0.0.0.0/0", true},
}

// The helper binds every socket of its core to the physical route of its destination, which keeps
// them out of the tunnel. XDNS opens its sockets through a FinalMask dialer of its own: each one to a
// resolver gets that bind, in both families, and none is opened toward the server's address.
func TestXDNSResolverSocketsBindToThePhysicalRoute(t *testing.T) {
	for _, family := range xdnsFamilies {
		t.Run(family.name, func(t *testing.T) {
			_, other := testAdapters(t, family.ipv6)
			binds := recordXDNSBinds(newMoveFixture(t, other.route(family.anywhere, 10)))
			conn, err := dialXDNS(t, family.resolver)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			got := binds()
			if len(got) != 1 || got[0].address != family.resolver || got[0].err != nil || got[0].index != other.index {
				t.Fatalf("binds %+v, want one of %s to interface %d", got, family.resolver, other.index)
			}
		})
	}
}

// Without a route for a resolver's family the bind fails and the dial with it: no socket is
// opened unbound, where Windows would send it into the tunnel or wherever its routes lead.
func TestXDNSResolverWithoutARouteFailsClosed(t *testing.T) {
	for _, family := range xdnsFamilies {
		t.Run(family.name, func(t *testing.T) {
			_, other := testAdapters(t, false)
			binds := recordXDNSBinds(newMoveFixture(t, other.route(family.other, 10)))
			conn, err := dialXDNS(t, family.resolver)
			if err == nil {
				conn.Close()
				t.Fatal("an XDNS dial succeeded without a route to its resolver")
			}
			if !errors.Is(err, internet.ErrRouteUnavailable) {
				t.Errorf("dial error %v, want route_unavailable", err)
			}
			if got := binds(); len(got) != 1 || got[0].address != family.resolver || !errors.Is(got[0].err, internet.ErrRouteUnavailable) {
				t.Errorf("binds %+v, want one refused for %s", got, family.resolver)
			}
		})
	}
}

// After the adapter a resolver socket was bound to loses its routes, that socket is closed rather
// than left sending into the lost adapter (KCP asks for no movable socket), and the socket XDNS
// opens in its place for its next question is bound where the resolver is routed now. The new
// route is the loopback interface's, so the question sent on the new socket stays on this machine.
func TestXDNSResolverSocketIsReplacedOnTheAdapterThatRoutesNow(t *testing.T) {
	for _, family := range xdnsFamilies {
		t.Run(family.name, func(t *testing.T) {
			loopback, other := testAdapters(t, family.ipv6)
			f := newMoveFixture(t, other.route(family.anywhere, 10))
			binds := recordXDNSBinds(f)
			conn, err := dialXDNS(t, family.resolver)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			first := binds()
			if len(first) != 1 || first[0].index != other.index {
				t.Fatalf("binds %+v, want one to interface %d", first, other.index)
			}
			f.set(loopback.route(family.anywhere, 10)) // the first adapter lost its routes
			internet.SocketPathChanged()
			if first[0].raw.Control(func(uintptr) {}) == nil {
				t.Fatal("the resolver socket on the lost adapter was left open")
			}
			// The next question finds its socket closed once XDNS has seen it close; each write is one question.
			deadline := time.Now().Add(5 * time.Second)
			for len(binds()) < 2 && time.Now().Before(deadline) {
				if _, err := conn.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				time.Sleep(10 * time.Millisecond)
			}
			got := binds()
			if len(got) != 2 {
				t.Fatalf("binds %+v, want the replacement socket's", got)
			}
			if got[1].address != family.resolver || got[1].err != nil || got[1].index != loopback.index {
				t.Fatalf("replacement bind %+v, want %s on interface %d", got[1], family.resolver, loopback.index)
			}
		})
	}
}
