//go:build darwin

package libXray

import "github.com/xtls/libxray/dns"

// Elarni: System DNS on Apple asks the physical network's own DNS servers through mDNSResponder,
// scoped to that network's interface, never the tunnel's DNS (dns/scoped_darwin.go). The compile
// leaves System DNS out where the kill switch holds every lookup in the tunnel (includeAllNetworks).
func init() {
	dns.UseScopedSystemDNS()
}
