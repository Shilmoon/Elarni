//go:build windows

package main

import (
	"math"
	"net/netip"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// windowsDefaultPath is one family's default path: its interface, next hop and that interface's
// addresses. A new gateway or address on the same adapter moves the path as a new adapter does.
type windowsDefaultPath struct {
	index     uint32
	nextHop   netip.Addr
	addresses string
}

// windowsPath is the IPv4 and IPv6 default paths. Only the default routes are watched: a route to
// one server (/32, /128) that comes or goes moves nothing here.
type windowsPath [2]windowsDefaultPath

// Documentation addresses follow the default route of each family.
var windowsPathDestinations = [2]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}

// readWindowsPath reads the default paths. indexes names each family's physical interface (0: none),
// as the tunnel's helper chose it; nil takes Windows' own best route, which the proxy core's sockets follow.
func readWindowsPath(indexes *[2]uint32) (path windowsPath) {
	var routes []winipcfg.MibIPforwardRow2
	if indexes != nil {
		routes, _ = winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	}
	addresses, _ := winipcfg.GetUnicastIPAddressTable(windows.AF_UNSPEC)
	for i, destination := range windowsPathDestinations {
		half := &path[i]
		if indexes == nil {
			if route, ok := windowsBestRoute(destination); ok {
				half.index, half.nextHop = route.InterfaceIndex, route.NextHop.Addr()
			} else {
				// Elarni: a route that filters the documentation prefix fails every lookup alike,
				// which would hide a change of the default route: read that route itself.
				if routes == nil {
					routes, _ = winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
				}
				if half.index, half.nextHop, ok = windowsLowestDefault(routes, i == 0, windowsInterfaceMetric); !ok {
					continue
				}
			}
		} else {
			if half.index = indexes[i]; half.index == 0 {
				continue
			}
			metric := uint32(math.MaxUint32)
			for _, row := range routes {
				prefix := row.DestinationPrefix.Prefix()
				if row.InterfaceIndex == half.index && prefix.IsValid() && prefix.Bits() == 0 && prefix.Addr().Is4() == (i == 0) && row.Metric <= metric {
					metric, half.nextHop = row.Metric, row.NextHop.Addr()
				}
			}
		}
		var own []string
		for iRow := range addresses {
			row := &addresses[iRow]
			if address, ok := windowsStablePathAddress(row); ok && row.InterfaceIndex == half.index && address.Is4() == (i == 0) {
				own = append(own, address.String())
			}
		}
		slices.Sort(own)
		half.addresses = strings.Join(own, " ")
	}
	return path
}

// windowsStablePathAddress reports whether a unicast address row belongs to the path signature:
// temporary (privacy), deprecated, tentative, duplicate, and link-local addresses are excluded so
// routine IPv6 privacy rotation does not look like a network move.
func windowsStablePathAddress(row *winipcfg.MibUnicastIPAddressRow) (netip.Addr, bool) {
	if row == nil || row.SuffixOrigin == winipcfg.SuffixOriginRandom || row.SkipAsSource {
		return netip.Addr{}, false
	}
	switch row.DadState {
	case winipcfg.DadStateDeprecated, winipcfg.DadStateTentative, winipcfg.DadStateDuplicate:
		return netip.Addr{}, false
	}
	address := row.Address.Addr()
	if !address.IsValid() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	return address, true
}

// windowsPathScope is where a default path lies: the interfaces and gateways of its two families.
func windowsPathScope(path windowsPath) (scope pathScope) {
	for _, half := range path {
		if half.index != 0 {
			scope.interfaces = append(scope.interfaces, half.index)
			if gw, ok := normalizeGatewayAddr(half.nextHop); ok {
				scope.gateways = append(scope.gateways, gw)
			}
		}
	}
	return scope
}

// windowsLowestDefault is the family's default route Windows ranks first: the lowest metric, the
// route's plus its interface's (interfaceMetric; a route whose interface it cannot read is left out).
func windowsLowestDefault(routes []winipcfg.MibIPforwardRow2, ipv4 bool, interfaceMetric func(*winipcfg.MibIPforwardRow2) (uint32, bool)) (index uint32, nextHop netip.Addr, ok bool) {
	lowest := uint64(math.MaxUint64)
	for i := range routes {
		row := &routes[i]
		prefix := row.DestinationPrefix.Prefix()
		if !prefix.IsValid() || prefix.Bits() != 0 || prefix.Addr().Is4() != ipv4 {
			continue
		}
		own, found := interfaceMetric(row)
		if metric := uint64(row.Metric) + uint64(own); found && metric < lowest {
			lowest, index, nextHop, ok = metric, row.InterfaceIndex, row.NextHop.Addr(), true
		}
	}
	return index, nextHop, ok
}

// windowsInterfaceMetric is the metric of a route's interface in the route's family.
func windowsInterfaceMetric(row *winipcfg.MibIPforwardRow2) (uint32, bool) {
	family := winipcfg.AddressFamily(windows.AF_INET6)
	if row.DestinationPrefix.Prefix().Addr().Is4() {
		family = windows.AF_INET
	}
	ipif, err := row.InterfaceLUID.IPInterface(family)
	if err != nil {
		return 0, false
	}
	return ipif.Metric, true
}

// windowsBestRoute is the route Windows picks now for a new connection to the destination.
func windowsBestRoute(destination netip.Addr) (route winipcfg.MibIPforwardRow2, ok bool) {
	var target, source winipcfg.RawSockaddrInet
	if target.SetAddr(destination) != nil {
		return route, false
	}
	failed, _, _ := getBestRoute2.Call(0, 0, 0, uintptr(unsafe.Pointer(&target)), 0,
		uintptr(unsafe.Pointer(&route)), uintptr(unsafe.Pointer(&source)))
	return route, failed == 0
}

// windowsRouteLoss tells a notification that took away a default route, its interface and its
// next hop: a path on another interface or via another gateway (a standby default beside the
// active one) lost nothing. A deletion without its row counts on any path.
func windowsRouteLoss(kind winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) pathChange {
	switch {
	case kind != winipcfg.MibDeleteInstance:
		return pathChange{}
	case row == nil:
		return pathChange{loss: true}
	case row.DestinationPrefix.PrefixLength != 0:
		return pathChange{}
	case row.InterfaceIndex == 0:
		return pathChange{loss: true}
	}
	change := pathChange{loss: true, interfaces: []uint32{row.InterfaceIndex}}
	if gw, ok := normalizeGatewayAddr(row.NextHop.Addr()); ok {
		change.gateways = []netip.Addr{gw}
	}
	return change
}

// windowsAddressLoss tells a notification that took away a stable unicast address, and its
// interface: temporary (privacy), deprecated and link-local addresses are ignored, and a path
// on another interface lost nothing.
func windowsAddressLoss(kind winipcfg.MibNotificationType, row *winipcfg.MibUnicastIPAddressRow) pathChange {
	if kind != winipcfg.MibDeleteInstance {
		return pathChange{}
	}
	if row != nil {
		if row.SuffixOrigin == winipcfg.SuffixOriginRandom || row.SkipAsSource {
			return pathChange{}
		}
		switch row.DadState {
		case winipcfg.DadStateDeprecated, winipcfg.DadStateTentative, winipcfg.DadStateDuplicate:
			return pathChange{}
		}
		if addr := row.Address.Addr(); addr.IsValid() && (addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast()) {
			return pathChange{}
		}
	}
	change := pathChange{loss: true}
	if row != nil && row.InterfaceIndex != 0 {
		change.interfaces = []uint32{row.InterfaceIndex}
	}
	return change
}

// windowsPathSubscriptions are the route, interface and unicast address registrations a path watcher
// keeps; none needs elevation. Each callback only records what its row says.
func windowsPathSubscriptions() []pathSubscribe {
	return []pathSubscribe{
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			callback, err := winipcfg.RegisterRouteChangeCallback(func(kind winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) {
				notify(windowsRouteLoss(kind, row))
			})
			if err != nil {
				return nil, nil, err
			}
			return nil, func() { _ = callback.Unregister() }, nil
		},
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			callback, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) {
				notify(pathChange{})
			})
			if err != nil {
				return nil, nil, err
			}
			return nil, func() { _ = callback.Unregister() }, nil
		},
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			callback, err := winipcfg.RegisterUnicastAddressChangeCallback(func(kind winipcfg.MibNotificationType, row *winipcfg.MibUnicastIPAddressRow) {
				notify(windowsAddressLoss(kind, row))
			})
			if err != nil {
				return nil, nil, err
			}
			return nil, func() { _ = callback.Unregister() }, nil
		},
	}
}

// proxyPathWatch watches the default paths for the live proxy core, which binds its sockets to no
// adapter: they follow Windows' best route.
var proxyPathWatch = func(moved func()) (stop func()) {
	return observePath(pathSource[windowsPath]{read: func() windowsPath { return readWindowsPath(nil) }, scope: windowsPathScope,
		subscriptions: windowsPathSubscriptions(), suspended: windowsSuspended}, defaultPathTiming, moved)
}
