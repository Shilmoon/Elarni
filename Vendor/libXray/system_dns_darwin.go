//go:build darwin

package libXray

import (
	"net"

	"github.com/xtls/libxray/dns"
)

// Elarni: System DNS on Apple asks the system's resolver as the packet tunnel provider gets it
// (getaddrinfo, through mDNSResponder), for A and AAAA only. The compile leaves System DNS out
// where the kill switch holds every lookup in the tunnel (includeAllNetworks).
func init() {
	dns.UseNetResolverForSystemDNS(&net.Resolver{PreferGo: false}, true)
}
