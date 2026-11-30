//go:build linux

package main

import "time"

// otherVPNNames are the names of the networks of the other VPNs that are up on this machine, as
// systemd-resolved has them for those VPNs' devices. Without it there are none to read: a VPN
// that writes resolv.conf leaves no word on which names are its own.
func otherVPNNames() []string {
	links, read := readLinuxLinks()
	if !read {
		return []string{}
	}
	others := linuxOtherVPNLinks(links, "")
	if len(others) == 0 {
		return []string{}
	}
	domains, err := resolvectl(2*time.Second, "domain")
	if err != nil {
		return []string{}
	}
	return linkNetworkNames(domains, others)
}
