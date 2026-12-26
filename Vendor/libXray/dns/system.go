package dns

import (
	"context"
	"errors"
	"net"
	"syscall"

	features_dns "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS (Xray-core app/dns/types/system.go) asks the resolver of the network the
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
	// A forwarded query's EDNS options and flags shape its reply: the cache keeps it for that query.
	key.wire = string(query[2:])
	reply, err := e.config.exchange(ctx, false, systemCacheAddress, query, key, id)
	if err == nil && truncatedReply(reply) {
		reply, err = e.config.exchange(ctx, true, "", query, key, id)
	}
	return reply, err
}

// NewServerSystemResolver gives a System DNS resolver that asks the comma-separated servers
// (host:port) over UDP, and over TCP when the answer was cut short. control prepares each socket
// as net.Dialer.Control does; a socket it fails is not used. closeResolver ends it: what it still
// asks stops and it answers nothing more. The Windows VPN worker uses it for a network whose DNS
// Windows itself sends in plaintext (cmd/elarni-core/windows_system_dns.go).
func NewServerSystemResolver(servers string, control func(network, address string, c syscall.RawConn) error) (resolver features_dns.SystemResolver, closeResolver func(), err error) {
	_, config, err := newConfigurableResolver(servers, nil, defaultStagger)
	if err != nil {
		return nil, nil, err
	}
	config.dialer.Control = control
	return configExchange{config: config}, config.close, nil
}
