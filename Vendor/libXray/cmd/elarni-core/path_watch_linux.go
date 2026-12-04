//go:build linux

package main

import (
	"net/netip"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// linuxRouteLoss tells a notification that took away a default route, its routing table, the
// links of its next hops, and its gateway(s): a path read from other tables, on other links, or
// via another gateway (a standby default beside the active one) lost nothing. Only the default
// routes are watched: a route to one server (/32, /128) that comes or goes moves nothing here.
func linuxRouteLoss(update netlink.RouteUpdate) pathChange {
	if update.Type != unix.RTM_DELROUTE {
		return pathChange{}
	}
	if update.Dst != nil {
		if ones, _ := update.Dst.Mask.Size(); ones != 0 {
			return pathChange{}
		}
	}
	change := pathChange{loss: true, table: update.Table}
	if update.LinkIndex > 0 {
		change.interfaces = append(change.interfaces, uint32(update.LinkIndex))
	}
	if gw, ok := netip.AddrFromSlice(update.Gw); ok {
		if gw, ok := normalizeGatewayAddr(gw); ok {
			change.gateways = append(change.gateways, gw)
		}
	}
	for _, hop := range update.MultiPath {
		if hop == nil {
			continue
		}
		if hop.LinkIndex > 0 {
			change.interfaces = append(change.interfaces, uint32(hop.LinkIndex))
		}
		if gw, ok := netip.AddrFromSlice(hop.Gw); ok {
			if gw, ok := normalizeGatewayAddr(gw); ok {
				change.gateways = append(change.gateways, gw)
			}
		}
	}
	return change
}

// linuxAddressLoss tells a notification that took away a non-temporary, non-deprecated,
// non-link-local address, and its link: privacy address rotation and link-local churn move
// nothing, and a path on another link lost nothing.
func linuxAddressLoss(update netlink.AddrUpdate) pathChange {
	if update.NewAddr {
		return pathChange{}
	}
	if update.Flags&(unix.IFA_F_TEMPORARY|unix.IFA_F_DEPRECATED) != 0 {
		return pathChange{}
	}
	if update.Scope == unix.RT_SCOPE_LINK || (update.LinkAddress.IP != nil && update.LinkAddress.IP.IsLinkLocalUnicast()) {
		return pathChange{}
	}
	change := pathChange{loss: true}
	if update.LinkIndex > 0 {
		change.interfaces = []uint32{uint32(update.LinkIndex)}
	}
	return change
}

// linuxPathScope is where a path lies: the links and gateways of its two families, and the tables
// its lookup consulted, the main one always among them.
func linuxPathScope(path [2]linuxRoute) pathScope {
	scope := pathScope{tables: []int{unix.RT_TABLE_MAIN}}
	for _, route := range path {
		if route.link > 0 {
			scope.interfaces = append(scope.interfaces, uint32(route.link))
		}
		if route.table != 0 {
			scope.tables = append(scope.tables, route.table)
		}
		if gw, err := netip.ParseAddr(route.gateway); err == nil {
			if gw, ok := normalizeGatewayAddr(gw); ok {
				scope.gateways = append(scope.gateways, gw)
			}
		}
	}
	return scope
}

// linuxPathSubscriptions are the route and address subscriptions a path watcher keeps; neither needs
// a privilege. routeSeen, when set, hears each route notification too.
func linuxPathSubscriptions(routeSeen func()) []pathSubscribe {
	return []pathSubscribe{
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			updates, done := make(chan netlink.RouteUpdate, 64), make(chan struct{})
			if err := netlink.RouteSubscribe(updates, done); err != nil {
				close(done)
				return nil, nil, err
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				for update := range updates {
					if routeSeen != nil {
						routeSeen()
					}
					notify(linuxRouteLoss(update))
				}
			}()
			var once sync.Once
			return ended, func() { once.Do(func() { close(done) }) }, nil
		},
		func(notify func(pathChange)) (<-chan struct{}, func(), error) {
			updates, done := make(chan netlink.AddrUpdate, 64), make(chan struct{})
			if err := netlink.AddrSubscribe(updates, done); err != nil {
				close(done)
				return nil, nil, err
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				for update := range updates {
					notify(linuxAddressLoss(update))
				}
			}()
			var once sync.Once
			return ended, func() { once.Do(func() { close(done) }) }, nil
		},
	}
}

// proxyPathWatch watches the default paths for the live proxy core, whose sockets carry no mark:
// they follow the main routing.
var proxyPathWatch = func(moved func()) (stop func()) {
	return observePath(pathSource[[2]linuxRoute]{read: func() [2]linuxRoute { return linuxPhysicalPath(0) }, scope: linuxPathScope,
		subscriptions: linuxPathSubscriptions(nil), suspended: linuxSuspended}, defaultPathTiming, moved)
}
