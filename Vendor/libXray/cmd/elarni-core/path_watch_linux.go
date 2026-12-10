//go:build linux

package main

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const linuxUnstableAddrFlags = unix.IFA_F_TEMPORARY | unix.IFA_F_DEPRECATED | unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED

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

// linuxStablePathAddress reports whether an address belongs to the path signature:
// temporary (privacy), deprecated, tentative, DAD-failed, and link-local addresses are
// excluded so routine IPv6 privacy rotation does not look like a network move.
func linuxStablePathAddress(addr netlink.Addr) (netip.Addr, bool) {
	if addr.Flags&linuxUnstableAddrFlags != 0 || addr.Scope == unix.RT_SCOPE_LINK || addr.IPNet == nil {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return netip.Addr{}, false
	}
	return ip, true
}

// linuxStableAddressesSignature formats a link's stable addresses in canonical sorted order.
func linuxStableAddressesSignature(addrs []netlink.Addr) string {
	var stable []netip.Addr
	for _, addr := range addrs {
		if ip, ok := linuxStablePathAddress(addr); ok {
			stable = append(stable, ip)
		}
	}
	slices.SortFunc(stable, netip.Addr.Compare)
	stable = slices.Compact(stable)
	parts := make([]string, len(stable))
	for i, ip := range stable {
		parts[i] = ip.String()
	}
	return strings.Join(parts, ",")
}

// linuxStableLinkAddresses reads a link's stable addresses for family, returning "" when
// none exist so rotating temporary IPv6 addresses never perturb the path signature.
func linuxStableLinkAddresses(linkIndex, family int) string {
	if linkIndex <= 0 {
		return ""
	}
	link := &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Index: linkIndex}}
	addrs, err := netlink.AddrList(link, family)
	if errors.Is(err, netlink.ErrDumpInterrupted) {
		addrs, err = netlink.AddrList(link, family)
	}
	if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
		return ""
	}
	return linuxStableAddressesSignature(addrs)
}

// linuxAddressLoss tells a notification that took away a stable, non-link-local address,
// and its link: privacy, deprecated, tentative, DAD-failed, and link-local churn move
// nothing, and a path on another link lost nothing.
func linuxAddressLoss(update netlink.AddrUpdate) pathChange {
	if update.NewAddr {
		return pathChange{}
	}
	if update.Flags&linuxUnstableAddrFlags != 0 || update.Scope == unix.RT_SCOPE_LINK {
		return pathChange{}
	}
	if ip, ok := netip.AddrFromSlice(update.LinkAddress.IP); ok {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return pathChange{}
		}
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
