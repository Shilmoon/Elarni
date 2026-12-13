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
//   - Android: the physical network's own resolver, DnsResolver.rawQuery on that Network, which
//     applies its Private DNS (SetSystemDNSNetwork, network_system.go). Not the core's resolver,
//     which also asks the bootstrap server: a name only the network knows must not go to a public
//     resolver in its place.
//   - Windows and Linux local proxy: the OS resolver. Linux VPN uses a separate marked
//     resolver. Never substitute the Windows tunnel bootstrap dialer for OS DNS policy.
//   - Apple: the physical network's servers through mDNSResponder, scoped to that network's
//     interface (UseScopedSystemDNS).

var errNotAnsweredBySystem = errors.New("System DNS does not answer this type here")

// netResolverExchange answers a whole query through the lookups of a *net.Resolver.
type netResolverExchange func(context.Context, question, uint16) ([]byte, error)

func (e netResolverExchange) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	key, id, ok := parseQuery(query)
	if !ok {
		return nil, errUnparsedQuery
	}
	if key.class != dnsmessage.ClassINET {
		return nil, errNotAnsweredBySystem
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Some OS lookups (including Windows DnsQuery) block past cancellation.
	// Let fallback proceed on time and discard the late answer.
	type result struct {
		reply []byte
		err   error
	}
	done := make(chan result, 1)
	go func() {
		reply, err := e(ctx, key, id)
		done <- result{reply, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case answer := <-done:
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return answer.reply, answer.err
	}
}

// UseNetResolverForSystemDNS makes r what System DNS asks. The returned function takes it off
// again, unless another took its place.
func UseNetResolverForSystemDNS(r *net.Resolver) (remove func()) {
	return features_dns.SetSystemResolver(netResolverExchange(func(ctx context.Context, key question, id uint16) ([]byte, error) {
		return resolveHost(ctx, r, key, id, key.name)
	}))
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
