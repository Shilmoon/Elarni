//go:build android

package dns

import (
	"net"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

var (
	resolverMu       sync.Mutex
	previousResolver *net.Resolver
	previousXray     *net.Resolver
	activeConfig     *resolverConfig
)

// SetDNS installs an Android VPN-aware resolver. Updating the list while it
// is installed swaps its configuration without replacing the global pointers.
// The first installation and reset must be serialized with the Xray lifecycle.
func SetDNS(server string, protect protectSocket) error {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	if activeConfig != nil {
		return activeConfig.update(server)
	}
	resolver, config, err := newConfigurableResolver(server, protect, 1500*time.Millisecond)
	if err != nil {
		return err
	}

	activeConfig = config
	previousResolver, previousXray = net.DefaultResolver, xnet.DefaultResolver
	// Xray keeps its own copy, taken at init, for freedom's and the dialer's lookups.
	net.DefaultResolver, xnet.DefaultResolver = resolver, resolver
	return nil
}

// ResetDNS restores the resolver that was active before SetDNS.
func ResetDNS() {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	if previousResolver == nil {
		return
	}
	net.DefaultResolver, xnet.DefaultResolver = previousResolver, previousXray
	previousResolver, previousXray = nil, nil
	activeConfig = nil
}
