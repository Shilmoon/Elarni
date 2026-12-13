//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/xray-core/common/flightrecorder"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type physicalRoute struct {
	prefix netip.Prefix
	index  uint32
	metric uint64
	luid   winipcfg.LUID
}

type physicalNetworkSnapshot struct {
	routes   []physicalRoute
	dns      *net.Resolver
	captured time.Time
	err      error
}

type physicalNetworkCache struct {
	mu         sync.Mutex
	snapshot   atomic.Pointer[physicalNetworkSnapshot]
	dirty      atomic.Bool
	refreshing atomic.Bool
	pathEvents // route, adapter and address notifications
	load       func() (*physicalNetworkSnapshot, error)
	readPath   func(indexes *[2]uint32) windowsPath // readWindowsPath unless a test reads its own
}

var physicalNetwork physicalNetworkCache
var physicalBindingsOnce sync.Once

var getBestRoute2 = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestRoute2")

// routedInto tells whether Windows now sends a new connection to an address into the interface:
// its best route, which leaves out an excluded route, a local network and another VPN's own.
func routedInto(luid winipcfg.LUID) func(netip.Addr) bool {
	return func(address netip.Addr) bool {
		var destination, source winipcfg.RawSockaddrInet
		if destination.SetAddr(address.Unmap()) != nil {
			return false
		}
		var route winipcfg.MibIPforwardRow2
		failed, _, _ := getBestRoute2.Call(0, 0, 0, uintptr(unsafe.Pointer(&destination)), 0,
			uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&source)))
		return failed == 0 && route.InterfaceLUID == luid
	}
}

func (c *physicalNetworkCache) fresh(s *physicalNetworkSnapshot) bool {
	// DNS-only edits need not generate a route/interface notification.
	return s != nil && time.Since(s.captured) < 5*time.Second && !c.dirty.Load()
}

func (c *physicalNetworkCache) get(force bool) (*physicalNetworkSnapshot, error) {
	s := c.snapshot.Load()
	if !force && s != nil && s.err == nil {
		// Dials keep the last good snapshot while one refresh runs beside them, instead
		// of all waiting behind the enumeration. bind still checks the chosen interface
		// and refreshes in line when it is gone.
		if !c.fresh(s) && c.refreshing.CompareAndSwap(false, true) {
			go func() {
				defer c.refreshing.Store(false)
				_, _ = c.refresh(false)
			}()
		}
		return s, nil
	}
	return c.refresh(force)
}

func (c *physicalNetworkCache) refresh(force bool) (*physicalNetworkSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.snapshot.Load(); !force && c.fresh(s) {
		return s, s.err
	}
	// Preserve notifications that arrive during enumeration for the next lookup.
	c.dirty.Store(false)
	load := c.load
	if load == nil {
		load = func() (*physicalNetworkSnapshot, error) { return readPhysicalNetwork(c.bind) }
	}
	s, err := load()
	if err != nil || s == nil {
		s = &physicalNetworkSnapshot{}
	}
	updated := *s
	updated.captured, updated.err = time.Now(), err
	c.snapshot.Store(&updated)
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{Name: "windows_network_refresh", Code: probe.Code(err), Values: map[string]int64{"routes": int64(len(updated.routes))}})
	}
	return &updated, err
}

// Install stable process-lifetime hooks once. Reusable helper sessions refresh
// data without replacing functions that active dialers may still be calling.
func bindPhysicalRoutes() error {
	if _, err := physicalNetwork.get(true); err != nil {
		return err
	}
	physicalBindingsOnce.Do(func() {
		internet.RequiredSocketController = physicalNetwork.bind
		internet.MovePacketSocket = physicalNetwork.move
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			s, err := physicalNetwork.get(false)
			if err != nil {
				return nil, err
			}
			return s.dns.Dial(ctx, network, address)
		}}
		xnet.DefaultResolver = net.DefaultResolver
		// Elarni: System DNS asks the physical network's resolvers, as this resolver does.
		libdns.UseNetResolverForSystemDNS(net.DefaultResolver, false)
	})
	watchPhysicalRoutes()
	return nil
}

var physicalWatchOnce sync.Once

// watchPhysicalRoutes starts this process's one watch of the network its sockets leave by: a
// default route that moved to another interface, and a resume, reach the core's long-lived sockets
// through internet.SocketPathChanged. It binds no socket: bindPhysicalRoutes does, for a tunnel.
func watchPhysicalRoutes() {
	physicalWatchOnce.Do(func() {
		physicalNetwork.wake = make(chan struct{}, 1)
		physicalNetwork.watch(nil, windowsPathSubscriptions(), defaultPathTiming, internet.SocketPathChanged, newWindowsWatchRecorder(&physicalNetwork.down))
		physicalNetwork.dirty.Store(true)
	})
}

// newWindowsWatchRecorder records windows_network_watch once when all registrations first succeed
// and once per change of state between healthy and failing, instead of repeating on every backoff.
func newWindowsWatchRecorder(down *atomic.Int32) func(error) {
	return newWatchStateFilter(down, func(err error) {
		if flightrecorder.Enabled() {
			flightrecorder.Record(flightrecorder.Event{Name: "windows_network_watch", Code: probe.Code(err)})
		}
	})
}

func newWatchStateFilter(down *atomic.Int32, record func(error)) func(error) {
	var mu sync.Mutex
	var reported, failed bool
	return func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			if down.Load() != 0 || (reported && !failed) {
				return
			}
			reported, failed = true, false
		} else {
			if reported && failed {
				return
			}
			reported, failed = true, true
		}
		record(err)
	}
}

// watch starts the watcher of the helper's default paths and keeps its registrations up until stop
// closes (nil: for the life of the process); wait returns once each loop it started has ended.
// Notifications only invalidate and record; no enumeration, socket work or unregister inside
// callbacks. Each registration that fails is retried on its own while the watcher polls: they
// count as down before the watcher starts, so it polls from its first wait. The first sample is
// taken before subscribing; each registration reconciles it once it is up.
func (c *physicalNetworkCache) watch(stop <-chan struct{}, subscriptions []pathSubscribe, timing pathTiming, moved func(), status func(error)) (wait func()) {
	c.down.Add(int32(len(subscriptions)))
	var loops sync.WaitGroup
	start := c.defaultPath()
	loops.Go(func() { watchPath(&c.pathEvents, stop, start, timing.settle, timing.poll, c.defaultPath, moved) })
	for _, subscribe := range subscriptions {
		loops.Go(func() { keepSubscribed(&c.pathEvents, stop, subscribe, c.changed, timing.backoff, status) })
	}
	return loops.Wait
}

// changed records a notification: a loss when it took away a default route or an address.
func (c *physicalNetworkCache) changed(change pathChange) {
	c.dirty.Store(true)
	c.record(change)
}

func (c *physicalNetworkCache) invalidate() { c.changed(pathChange{}) }

// resume reopens long-lived sockets after a sleep even when the routes look the same.
func (c *physicalNetworkCache) resume() {
	c.dirty.Store(true)
	c.pathEvents.resume()
}

// The interfaces of the IPv4 and IPv6 default routes, read now.
func (c *physicalNetworkCache) defaults() (indexes [2]uint32) {
	s, _ := c.get(true)
	for i, address := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		if route := selectPhysicalRoute(s.routes, address); route != nil {
			indexes[i] = route.index
		}
	}
	return indexes
}

// The IPv4 and IPv6 default paths, read now: each one's physical interface, next hop and that
// interface's addresses. The snapshot is refreshed on the way, and the interfaces published for the
// notifications that follow.
func (c *physicalNetworkCache) defaultPath() windowsPath {
	indexes := c.defaults()
	read := c.readPath
	if read == nil {
		read = readWindowsPath
	}
	path := read(&indexes)
	c.publish(windowsPathScope(path))
	return path
}

// Sockets keep the interface they were bound to, so long-lived ones reopen or
// verify themselves through moved when a default path changes or was lost meanwhile.
func (c *physicalNetworkCache) watchDefaults(last windowsPath, settle time.Duration, moved func()) {
	watchPath(&c.pathEvents, nil, last, settle, defaultPathTiming.poll, c.defaultPath, moved)
}

var queryUnbiasedInterruptTime = windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryUnbiasedInterruptTime")

// windowsSuspended is the time this boot spent asleep or hibernated: the tick count
// includes it, the unbiased interrupt time does not.
func windowsSuspended() time.Duration {
	var unbiased uint64 // 100 ns units
	if ok, _, _ := queryUnbiasedInterruptTime.Call(uintptr(unsafe.Pointer(&unbiased))); ok == 0 {
		return 0
	}
	return windows.DurationSinceBoot() - time.Duration(unbiased)*100
}

func selectPhysicalRoute(routes []physicalRoute, address netip.Addr) *physicalRoute {
	zone := address.Zone()
	ip := address.Unmap().WithZone("")
	var best *physicalRoute
	for i := range routes {
		r := &routes[i]
		if zone != "" && zone != strconv.Itoa(int(r.index)) {
			continue
		}
		if r.prefix.Contains(ip) && (best == nil || r.prefix.Bits() > best.prefix.Bits() || r.prefix.Bits() == best.prefix.Bits() && r.metric < best.metric) {
			best = r
		}
	}
	return best
}

func bindSocketToSnapshot(s *physicalNetworkSnapshot, ip netip.Addr, conn syscall.RawConn) (selected uint32, retry bool, err error) {
	route := selectPhysicalRoute(s.routes, ip)
	if route == nil {
		return 0, false, internet.ErrRouteUnavailable
	}
	selected = route.index
	// Interface indices can be reused after another VPN removes its adapter.
	// Validate the stable LUID, not just the index accepted by setsockopt.
	iface, err := route.luid.Interface()
	if err != nil || iface.InterfaceIndex != selected || iface.OperStatus != winipcfg.IfOperStatusUp {
		return selected, true, internet.ErrRouteUnavailable
	}
	var socketError error
	err = conn.Control(func(fd uintptr) {
		if ip.Unmap().Is6() {
			socketError = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, int(selected))
		} else {
			var index [4]byte
			binary.BigEndian.PutUint32(index[:], selected)
			socketError = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(binary.NativeEndian.Uint32(index[:])))
		}
	})
	if err != nil {
		return selected, false, err
	}
	if errors.Is(socketError, windows.WSAEINVAL) || errors.Is(socketError, windows.WSAEADDRNOTAVAIL) {
		return selected, true, socketError
	}
	return selected, false, socketError
}

func (c *physicalNetworkCache) bind(network, address string, conn syscall.RawConn) (bindErr error) {
	var selected uint32
	var family int64
	if flightrecorder.Enabled() {
		defer func() {
			var native syscall.Errno
			errors.As(bindErr, &native)
			flightrecorder.Record(flightrecorder.Event{Name: "windows_socket_bind", Code: probe.Code(bindErr), Values: map[string]int64{"interface_index": int64(selected), "family": family, "native_error": int64(native)}})
		}()
	}
	target, err := netip.ParseAddrPort(address)
	if err != nil {
		return &net.AddrError{Err: err.Error(), Addr: address} // not a missing route
	}
	ip := target.Addr().Unmap()
	family = 4
	if ip.Is6() {
		family = 6
	}
	if ip.IsLoopback() {
		return nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		s, err := c.get(attempt != 0)
		if err != nil {
			return err
		}
		var retry bool
		selected, retry, err = bindSocketToSnapshot(s, ip, conn)
		if attempt == 0 && retry {
			continue
		}
		return err
	}
	return internet.ErrRouteUnavailable
}

// move is internet.MovePacketSocket (Elarni): after a network change, a UDP socket bind put on an adapter
// that no longer has any route to dest is bound anew where the snapshot the watcher just read sends dest,
// when movable, and reported lost when not. A socket whose adapter still has a route to dest stays, also
// when another adapter is preferred now: a move never abandons a path that may still work (the QUIC
// connection's own check tells). One bind left unbound (loopback) stays too. No enumeration runs here.
func (c *physicalNetworkCache) move(dest *net.UDPAddr, conn syscall.RawConn, movable bool) (moved, lost bool) {
	ip := dest.AddrPort().Addr()
	if !ip.IsValid() || ip.Unmap().IsLoopback() {
		return false, false
	}
	s := c.snapshot.Load()
	if s == nil || s.err != nil {
		return false, false // the routes are unknown: nothing tells the adapter is lost
	}
	bound, ok := boundInterface(conn, ip.Unmap().Is6())
	if !ok || bound == 0 {
		return false, false
	}
	if routesOn(s.routes, bound, ip) {
		return false, false
	}
	if !movable {
		return false, true
	}
	// Without a route anywhere the socket stays where it is: a QUIC connection waits out the gap.
	// Rebind directly from the already-loaded snapshot without enumerating routes inline.
	_, _, err := bindSocketToSnapshot(s, ip, conn)
	return err == nil, false
}

// getsockoptInt reads a socket option; a test replaces it to return an interface index its machine does not have.
var getsockoptInt = windows.GetsockoptInt

// boundInterface reads the interface bind set on a socket for a destination of the family; 0: none.
func boundInterface(conn syscall.RawConn, ipv6 bool) (index uint32, ok bool) {
	var value int
	var readErr error
	if err := conn.Control(func(fd uintptr) {
		if ipv6 {
			value, readErr = getsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31)
		} else {
			value, readErr = getsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31)
		}
	}); err != nil || readErr != nil {
		return 0, false
	}
	// Windows takes the IPv4 index in network byte order, as bind sets it, but returns it in host byte order
	// (the IPPROTO_IP option documentation; build 20348 does so).
	return uint32(value), true
}

// routesOn tells whether some route of the interface contains the address (the same zone rule as
// selectPhysicalRoute).
func routesOn(routes []physicalRoute, index uint32, address netip.Addr) bool {
	if zone := address.Zone(); zone != "" && zone != strconv.Itoa(int(index)) {
		return false
	}
	ip := address.Unmap().WithZone("")
	for _, r := range routes {
		if r.index == index && r.prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// activeTunnelLUID holds the running Elarni TUN adapter's InterfaceLUID so physical
// route and DNS enumeration exclude the tunnel by identity rather than its mutable alias.
var activeTunnelLUID atomic.Uint64

func setActiveTunnelLUID(luid winipcfg.LUID) {
	activeTunnelLUID.Store(uint64(luid))
}

// isTunnelInterface reports whether an interface is Elarni's active TUN adapter
// (matched by InterfaceLUID even if renamed) or any Elarni capture adapter
// (matched by the "elarni-" alias prefix, including leftover or name-clashed adapters).
func isTunnelInterface(luid winipcfg.LUID, alias string) bool {
	if active := activeTunnelLUID.Load(); active != 0 && uint64(luid) == active {
		return true
	}
	return strings.HasPrefix(strings.ToLower(alias), "elarni-")
}

// Exclude our capture adapters on every refresh, including after TUN startup.
// Retain longest-prefix routing for LAN/overlay destinations and normal metrics.
// The loopback interface is left out too: Block traffic without VPN keeps its fallback routes
// there, more specific than the physical default route, and a socket bound to it reaches nothing
// (bind leaves loopback destinations alone). Without a physical network the snapshot has no
// routes: the tunnel still starts, and each dial fails with route_unavailable until one is up.
func readPhysicalNetwork(control func(string, string, syscall.RawConn) error) (*physicalNetworkSnapshot, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, errors.New("route_unavailable")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, errors.New("route_unavailable")
	}
	available := make(map[uint32]bool, len(interfaces))
	names := make(map[uint32]string, len(interfaces))
	for _, iface := range interfaces {
		index := uint32(iface.Index)
		available[index] = iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0
		names[index] = iface.Name
	}
	routes := []physicalRoute{}
	metrics := map[[2]uint32]uint64{}
	for _, row := range rows {
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || !available[row.InterfaceIndex] || isTunnelInterface(row.InterfaceLUID, names[row.InterfaceIndex]) {
			continue
		}
		family := windows.AF_INET
		if prefix.Addr().Is6() {
			family = windows.AF_INET6
		}
		key := [2]uint32{row.InterfaceIndex, uint32(family)}
		metric, found := metrics[key]
		if !found {
			ipif, err := row.InterfaceLUID.IPInterface(winipcfg.AddressFamily(family))
			if err != nil {
				continue
			}
			metric = uint64(ipif.Metric)
			metrics[key] = metric
		}
		routes = append(routes, physicalRoute{prefix, row.InterfaceIndex, uint64(row.Metric) + metric, row.InterfaceLUID})
	}
	servers, err := readPhysicalDNSServers()
	if err != nil {
		return nil, err
	}
	if flightrecorder.Enabled() {
		values := map[string]int64{"routes": int64(len(routes)), "interfaces": int64(len(interfaces))}
		for _, route := range routes {
			if route.prefix.Bits() == 0 {
				if route.prefix.Addr().Is4() {
					values["ipv4_defaults"]++
				} else {
					values["ipv6_defaults"]++
				}
			}
		}
		flightrecorder.Record(flightrecorder.Event{Name: "windows_physical_routes", Values: values})
	}
	return &physicalNetworkSnapshot{routes: routes, dns: physicalResolver(servers, control)}, nil
}

// loopbackRoutes is the loopback interface's part of the route table, where Block traffic
// without VPN keeps its fallback routes. The interface is looked up on first use: its index
// is not fixed, and a release without fallback routes needs none.
type loopbackRoutes struct{ luid winipcfg.LUID }

// helperFallbackRoutes is the loopback interface's part of the route table as this process knows
// it (placedFallbackRoutes). vpnChild forgets it when it gives up the guard's claim.
var helperFallbackRoutes = &placedFallbackRoutes{table: &loopbackRoutes{}}

func (r *loopbackRoutes) loopback() (winipcfg.LUID, error) {
	if r.luid != 0 {
		return r.luid, nil
	}
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return 0, err
	}
	for _, adapter := range adapters {
		if adapter.IfType == winipcfg.IfTypeSoftwareLoopback {
			r.luid = adapter.LUID
			return r.luid, nil
		}
	}
	return 0, windows.ERROR_NOT_FOUND
}

// onLink is the unspecified next hop of a route to prefix, which stays on the interface.
func onLink(prefix netip.Prefix) netip.Addr {
	if prefix.Addr().Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func (r *loopbackRoutes) add(prefix netip.Prefix) error {
	luid, err := r.loopback()
	if err != nil {
		return err
	}
	// A route that is there already, this helper's from an earlier tunnel or Windows' own, leads nowhere too.
	if err := luid.AddRoute(prefix, onLink(prefix), fallbackRouteMetric); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	return nil
}

func (r *loopbackRoutes) remove(prefix netip.Prefix) error {
	luid, err := r.loopback()
	if err != nil {
		return err
	}
	row, err := luid.Route(prefix, onLink(prefix))
	if errors.Is(err, windows.ERROR_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	// Only the metric tells this helper's route from Windows' own one to the same prefix.
	if row.Metric != fallbackRouteMetric {
		return nil
	}
	if err := row.Delete(); err != nil && !errors.Is(err, windows.ERROR_NOT_FOUND) {
		return err
	}
	return nil
}
