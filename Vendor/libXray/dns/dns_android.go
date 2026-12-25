//go:build android

package dns

// SetDNS installs an Android VPN-aware resolver that asks the comma-separated servers in turn, or
// gives the installed one the new list (another network): lookups in flight move to it.
func SetDNS(server string, protect protectSocket) error {
	return setDNS(server, protect, defaultStagger)
}

// ResetDNS restores the resolver that was active before SetDNS, and leaves System DNS without its
// network (network_system.go).
func ResetDNS() {
	resetDNS()
	SetSystemDNSNetwork(nil)
}
