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

// setDNS installs the resolver for server, or gives the installed one that list. Updating the
// list swaps its configuration without replacing the global pointers. The first installation
// and the reset must be serialized with the Xray lifecycle.
func setDNS(server string, protect protectSocket, stagger time.Duration) error {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	if activeConfig != nil {
		return activeConfig.update(server)
	}
	resolver, config, err := newConfigurableResolver(server, protect, stagger)
	if err != nil {
		return err
	}

	activeConfig = config
	previousResolver, previousXray = net.DefaultResolver, xnet.DefaultResolver
	// Xray keeps its own copy, taken at init, for freedom's and the dialer's lookups.
	net.DefaultResolver, xnet.DefaultResolver = resolver, resolver
	return nil
}

// resetDNS restores the resolvers that were active before setDNS.
func resetDNS() {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	if previousResolver == nil {
		return
	}
	net.DefaultResolver, xnet.DefaultResolver = previousResolver, previousXray
	previousResolver, previousXray = nil, nil
	activeConfig = nil
}
