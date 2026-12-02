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
			route, ok := windowsBestRoute(destination)
			if !ok {
				continue
			}
			half.index, half.nextHop = route.InterfaceIndex, route.NextHop.Addr()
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
		for _, row := range addresses {
			if address := row.Address.Addr(); row.InterfaceIndex == half.index && address.IsValid() && address.Is4() == (i == 0) {
				own = append(own, address.String())
			}
		}
		slices.Sort(own)
		half.addresses = strings.Join(own, " ")
	}
	return path
}

// windowsPathScope is where a default path lies: the interfaces of its two families.
func windowsPathScope(path windowsPath) (scope pathScope) {
	for _, half := range path {
		if half.index != 0 {
			scope.interfaces = append(scope.interfaces, half.index)
		}
	}
	return scope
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

// windowsRouteLoss tells a notification that took away a default route.
func windowsRouteLoss(kind winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) bool {
	return kind == winipcfg.MibDeleteInstance && row != nil && row.DestinationPrefix.PrefixLength == 0
}

// windowsAddressLoss tells a notification that took away an address, and its interface: a path
// on another interface lost nothing.
func windowsAddressLoss(kind winipcfg.MibNotificationType, row *winipcfg.MibUnicastIPAddressRow) pathChange {
	if kind != winipcfg.MibDeleteInstance {
		return pathChange{}
	}
	change := pathChange{loss: true}
	if row != nil {
		change.iface = row.InterfaceIndex
	}
	return change
}

// windowsPathSubscriptions are the route, interface and unicast address registrations a path watcher
// keeps; none needs elevation. Each callback only records what its row says.
func windowsPathSubscriptions() []pathSubscribe {
	return []pathSubscribe{
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			callback, err := winipcfg.RegisterRouteChangeCallback(func(kind winipcfg.MibNotificationType, row *winipcfg.MibIPforwardRow2) {
				notify(pathChange{loss: windowsRouteLoss(kind, row)})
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
