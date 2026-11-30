//go:build linux

package main

import (
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// otherVPNs are the other VPNs that are up on this machine.
func otherVPNs() []otherVPN {
	links, read := readLinuxLinks()
	if !read {
		return []otherVPN{}
	}
	devices := linuxOtherVPNLinks(links, "")
	if len(devices) == 0 {
		return []otherVPN{}
	}
	names := map[int]string{}
	var addressed []string
	for _, device := range devices {
		link, err := netlink.LinkByName(device)
		if err != nil {
			continue
		}
		names[link.Attrs().Index] = device
		addresses, _ := netlink.AddrList(link, netlink.FAMILY_ALL)
		for _, address := range addresses {
			if address.IP.IsGlobalUnicast() {
				addressed = append(addressed, device)
				break
			}
		}
	}
	routes := map[string][]netip.Prefix{}
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		// Every table: the filter passes all of them for the unspecified one.
		list, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for _, route := range list {
			device, other := names[route.LinkIndex]
			if !other || route.Type != unix.RTN_UNICAST {
				continue
			}
			// The library names a default route by no destination at all.
			prefix := netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			if family == netlink.FAMILY_V6 {
				prefix = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			}
			if route.Dst != nil {
				address, valid := netip.AddrFromSlice(route.Dst.IP)
				bits, _ := route.Dst.Mask.Size()
				if !valid {
					continue
				}
				prefix = netip.PrefixFrom(address.Unmap(), bits)
			}
			routes[device] = append(routes[device], prefix)
		}
	}
	return linuxVPNs(devices, addressed, routes)
}
