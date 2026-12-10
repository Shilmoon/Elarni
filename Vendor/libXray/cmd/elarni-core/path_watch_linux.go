//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const linuxCommonUnstableFlags = unix.IFA_F_DEPRECATED | unix.IFA_F_TENTATIVE | unix.IFA_F_DADFAILED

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

func linuxUnstableFlags(ip netip.Addr, hasIP bool, flags int) bool {
	if flags&linuxCommonUnstableFlags != 0 {
		return true
	}
	// Linux shares bit 0x1 between IPv4 IFA_F_SECONDARY and IPv6 IFA_F_TEMPORARY.
	return flags&unix.IFA_F_TEMPORARY != 0 && (!hasIP || ip.Is6())
}

// linuxStablePathAddress reports whether an address belongs to the path signature:
// IPv6 temporary (privacy), deprecated, tentative, DAD-failed, and link-local addresses are
// excluded; permanent secondary IPv4 addresses are preserved.
func linuxStablePathAddress(addr netlink.Addr) (netip.Addr, bool) {
	if addr.Scope == unix.RT_SCOPE_LINK || addr.IPNet == nil {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || linuxUnstableFlags(ip, true, addr.Flags) {
		return netip.Addr{}, false
	}
	return ip, true
}

// linuxStableAddressesSignature formats stable link addresses (preserving a stable route source
// separately) or, on a temporary-only IPv6 link, sorted masked /prefix networks.
func linuxStableAddressesSignature(addrs []netlink.Addr, selected net.IP) string {
	var stable []netip.Addr
	var tempPrefixes []string
	for _, addr := range addrs {
		if ip, ok := linuxStablePathAddress(addr); ok {
			stable = append(stable, ip)
			continue
		}
		if addr.Scope == unix.RT_SCOPE_LINK || addr.IPNet == nil || addr.Flags&linuxCommonUnstableFlags != 0 || addr.Flags&unix.IFA_F_TEMPORARY == 0 {
			continue
		}
		if ip, ok := netip.AddrFromSlice(addr.IP); ok {
			ip = ip.Unmap()
			if ones, bits := addr.Mask.Size(); ip.Is6() && bits == 128 && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() {
				tempPrefixes = append(tempPrefixes, netip.PrefixFrom(ip, ones).Masked().String())
			}
		}
	}
	slices.SortFunc(stable, netip.Addr.Compare)
	stable = slices.Compact(stable)
	if len(stable) == 0 {
		slices.Sort(tempPrefixes)
		tempPrefixes = slices.Compact(tempPrefixes)
		if len(tempPrefixes) == 0 {
			return ""
		}
		return "temp:" + strings.Join(tempPrefixes, ",")
	}
	parts := make([]string, len(stable))
	for i, ip := range stable {
		parts[i] = ip.String()
	}
	body := strings.Join(parts, ",")
	if sel, ok := netip.AddrFromSlice(selected); ok {
		if sel = sel.Unmap(); slices.Contains(stable, sel) {
			return sel.String() + "|" + body
		}
	}
	return body
}

// linuxStableLinkAddresses reads a link's stable addresses for family, preserving selected when stable.
func linuxStableLinkAddresses(linkIndex, family int, selected net.IP) string {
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
	return linuxStableAddressesSignature(addrs, selected)
}

// linuxAddressLoss tells a notification that took away a stable, non-link-local address,
// and its link: IPv6 privacy, deprecated, tentative, DAD-failed, and link-local churn move
// nothing, while permanent secondary IPv4 removals still count as losses.
func linuxAddressLoss(update netlink.AddrUpdate) pathChange {
	if update.NewAddr || update.Scope == unix.RT_SCOPE_LINK {
		return pathChange{}
	}
	ip, ok := netip.AddrFromSlice(update.LinkAddress.IP)
	if ok {
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return pathChange{}
		}
	}
	if linuxUnstableFlags(ip, ok, update.Flags) {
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
