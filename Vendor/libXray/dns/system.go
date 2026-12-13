package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	features_dns "github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS (Xray-core features/dns/system.go) asks the resolver of the network the
// device is on for the names a profile lists for it. What that resolver is differs by platform:
//
//   - Android: the physical network's own DNS servers, asked over protected sockets
//     (SetSystemDNS). Not the core's resolver, which also asks the bootstrap server: a name
//     only the network knows must not go to a public resolver in its place.
//   - Windows and Linux: the process's resolver, which the desktop core binds to the physical
//     network's resolvers (UseNetResolverForSystemDNS).
//   - Apple: the system's resolver as the packet tunnel provider gets it, A and AAAA only.

var errNotAnsweredBySystem = errors.New("System DNS does not answer this type here")

// netResolverExchange answers a whole query through the lookups of a *net.Resolver.
type netResolverExchange struct {
	resolver *net.Resolver
	// addressesOnly answers A and AAAA only; every other type goes on to the name servers.
	addressesOnly bool
}

func (e netResolverExchange) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	key, id, ok := parseQuery(query)
	if !ok {
		return nil, errUnparsedQuery
	}
	if key.class != dnsmessage.ClassINET || e.addressesOnly && key.qtype != dnsmessage.TypeA && key.qtype != dnsmessage.TypeAAAA {
		return nil, errNotAnsweredBySystem
	}
	return resolveViaFallback(ctx, e.resolver, query, key, id)
}

// UseNetResolverForSystemDNS makes r what System DNS asks, for every type of question or for A and
// AAAA only. The returned function takes it off again, unless another took its place.
func UseNetResolverForSystemDNS(r *net.Resolver, addressesOnly bool) (remove func()) {
	return features_dns.SetSystemResolver(netResolverExchange{resolver: r, addressesOnly: addressesOnly})
}

// configExchange asks a list of servers for System DNS: over UDP, and over TCP when the answer was
// cut short. A list a newer one replaced (another network) stops: the newer one is asked.
type configExchange struct {
	config *resolverConfig
}

// systemCacheAddress stands for every server of the list in the cache's note of timeouts.
const systemCacheAddress = "system"

func (e configExchange) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	key, id, ok := parseQuery(query)
	if !ok {
		return nil, errUnparsedQuery
	}
	reply, err := e.config.exchange(ctx, false, systemCacheAddress, query, key, id)
	if err == nil && truncatedReply(reply) {
		reply, err = e.config.exchange(ctx, true, "", query, key, id)
	}
	return reply, err
}

var systemDNS struct {
	sync.Mutex
	config *resolverConfig
	remove func()
}

// setSystemDNS makes the comma-separated servers what System DNS asks, or gives the list in use
// the new servers (another network); "" leaves System DNS without a resolver.
func setSystemDNS(servers string, protect protectSocket, stagger time.Duration) error {
	systemDNS.Lock()
	defer systemDNS.Unlock()
	if servers == "" {
		resetSystemDNSLocked()
		return nil
	}
	if systemDNS.config != nil {
		return systemDNS.config.update(servers)
	}
	_, config, err := newConfigurableResolver(servers, protect, stagger)
	if err != nil {
		return err
	}
	systemDNS.config = config
	systemDNS.remove = features_dns.SetSystemResolver(configExchange{config: config})
	return nil
}

func resetSystemDNS() {
	systemDNS.Lock()
	defer systemDNS.Unlock()
	resetSystemDNSLocked()
}

func resetSystemDNSLocked() {
	if systemDNS.remove != nil {
		systemDNS.remove()
		systemDNS.remove = nil
	}
	if systemDNS.config != nil {
		systemDNS.config.close()
		systemDNS.config = nil
	}
}
