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

// setDNS installs the resolver for server, or gives the installed one that list (with a fresh
// net.Resolver so new lookups do not coalesce into ones started before the swap). The first
// installation and the reset must be serialized with the Xray lifecycle.
func setDNS(server string, protect protectSocket, stagger time.Duration) error {
	resolverMu.Lock()
	defer resolverMu.Unlock()
	if activeConfig != nil {
		if err := activeConfig.update(server); err != nil {
			return err
		}
		// Go coalesces lookups of one name per net.Resolver: one started now must not join one
		// started on the old list, whose A answer may have come from the old network. The core
		// runs meanwhile and reads these globals without a lock; they are single pointers, so a
		// lookup takes the old resolver, which asks the new list too, or the new one. A lookup
		// begun before may still combine both networks' answers.
		resolver := activeConfig.newResolver()
		net.DefaultResolver, xnet.DefaultResolver = resolver, resolver
		return nil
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
	// A lookup still holding the removed resolver (the core stopped) must not go on asking.
	activeConfig.close()
	activeConfig = nil
}
