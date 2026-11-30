//go:build windows

package main

import (
	"slices"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Where Windows keeps its name rules: a program's own (Tailscale, a company client) and the
// ones a domain's policy sets.
var nameRuleKeys = []string{
	`SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
	`SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`,
}

// nameRuleNamespaces are the names that the rules under a key send to DNS servers of their own.
func nameRuleNamespaces(path string) []string {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer root.Close()
	rules, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	var names []string
	for _, rule := range rules {
		key, err := registry.OpenKey(root, rule, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		servers, _, serversErr := key.GetStringValue("GenericDNSServers")
		namespaces, _, namesErr := key.GetStringsValue("Name")
		key.Close()
		if serversErr == nil && namesErr == nil && strings.TrimSpace(servers) != "" {
			names = append(names, namespaces...)
		}
	}
	return names
}

// otherVPNNames are the names of the networks of the other VPNs that are up on this PC: what
// the name rules send to servers of their own, and the DNS suffix of another VPN's adapter.
func otherVPNNames() []string {
	var candidates []string
	for _, path := range nameRuleKeys {
		candidates = append(candidates, nameRuleNamespaces(path)...)
	}
	if adapters, err := readNetworkAdapters(); err == nil {
		if others := otherVPNAdapters(adapters, 0); len(others) > 0 {
			addresses, _ := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeAllInterfaces)
			for _, adapter := range addresses {
				if slices.Contains(others, uint64(adapter.LUID)) {
					candidates = append(candidates, adapter.DNSSuffix())
				}
			}
		}
	}
	return vpnNetworkNames(candidates)
}
