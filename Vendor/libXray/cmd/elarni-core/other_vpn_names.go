package main

import (
	"regexp"
	"slices"
	"strings"
)

// The system proxy's list of what stays direct holds them; a machine has one or two such networks.
const maxVPNNetworkNames = 16

var vpnNetworkName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// Names of one label that no public name ends with (RFC 6762, RFC 8375, the reserved "internal",
// and what company and home networks use).
var privateSuffixes = []string{"corp", "home", "internal", "intranet", "lan", "local", "localdomain", "private", "test"}

// vpnNetworkNames are the names of other VPNs' networks among the DNS names the OS has for them:
// the name rules of Windows, the search and routing domains of a link. A name under one of them
// is known only to that VPN's resolver, so in System proxy mode it must not go to Elarni's
// server. Left out: the rule for every name, reverse zones, and a single label that public
// names can end with.
func vpnNetworkNames(candidates []string) []string {
	names := []string{}
	for _, name := range candidates {
		name = strings.Trim(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "~"), ".")
		if len(name) > 253 || !vpnNetworkName.MatchString(name) || name == "arpa" || strings.HasSuffix(name, ".arpa") && name != "home.arpa" {
			continue
		}
		if !strings.Contains(name, ".") && !slices.Contains(privateSuffixes, name) || slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) > maxVPNNetworkNames {
		names = names[:maxVPNNetworkNames]
	}
	return names
}

// linkNetworkNames are the names of the networks behind these links, from the answer of
// "resolvectl domain".
func linkNetworkNames(domains string, links []string) []string {
	entries, _ := resolvedEntries(domains)
	var candidates []string
	for _, link := range links {
		candidates = append(candidates, entries[link]...)
	}
	return vpnNetworkNames(candidates)
}
