//go:build android

package dns

// SetDNS installs an Android VPN-aware resolver that asks the comma-separated servers in turn, or
// gives the installed one the new list (another network): lookups in flight move to it.
func SetDNS(server string, protect protectSocket) error {
	return setDNS(server, protect, defaultStagger)
}

// ResetDNS restores the resolver that was active before SetDNS, and leaves System DNS without one.
func ResetDNS() {
	resetDNS()
	resetSystemDNS()
}

// SetSystemDNS makes the physical network's comma-separated servers what System DNS asks (Elarni:
// system.go), over sockets protect keeps out of the tunnel; "" leaves it without a resolver, as
// with Private DNS on or without an identified network.
func SetSystemDNS(servers string, protect protectSocket) error {
	return setSystemDNS(servers, protect, defaultStagger)
}
