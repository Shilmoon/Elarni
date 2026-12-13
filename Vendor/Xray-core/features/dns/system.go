package dns

import (
	"context"
	"sync"
)

// Elarni: System DNS. The names a profile lists for it are asked of the resolver of the network
// the device is on before any name server: a printer, a NAS or a router that only that network
// knows. The embedder sets the resolver; without one the step is skipped and the names go on to
// the name servers, as every other name does. Only the DNS request goes to the network this way:
// where a connection to the answer goes is up to the routing, as for any other answer.

// SystemResolver asks the resolver of the network the device is on.
type SystemResolver interface {
	// Exchange sends query, a whole DNS message with one question, and returns the network's
	// reply to it. It returns when ctx ends at the latest.
	Exchange(ctx context.Context, query []byte) ([]byte, error)
}

// SystemLookup is a Client that asks System DNS first for the names listed for it.
type SystemLookup interface {
	// UsesSystemDNS reports whether domain is listed for System DNS.
	UsesSystemDNS(domain string) bool
	// SystemExchange asks System DNS query, a whole DNS message for domain, and returns the
	// reply when domain is listed and the network gave a usable answer: one with records of the
	// type asked. ok is false otherwise, and the query goes on as if the step were absent.
	SystemExchange(ctx context.Context, domain string, query []byte) (reply []byte, ok bool)
}

var system struct {
	sync.Mutex
	resolver SystemResolver
	// generation counts the resolvers set, so an answer from one that was replaced while it was
	// asked, by the resolver of a network the device has left, is not taken.
	generation uint64
}

// SetSystemResolver makes r the resolver System DNS asks; nil leaves none. The returned function
// takes r off again, unless another resolver took its place.
func SetSystemResolver(r SystemResolver) (remove func()) {
	system.Lock()
	defer system.Unlock()
	system.resolver = r
	system.generation++
	generation := system.generation
	return func() {
		system.Lock()
		defer system.Unlock()
		if system.generation == generation {
			system.resolver = nil
			system.generation++
		}
	}
}

// CurrentSystemResolver returns the resolver System DNS asks, nil without one, and the
// generation it was set in.
func CurrentSystemResolver() (SystemResolver, uint64) {
	system.Lock()
	defer system.Unlock()
	return system.resolver, system.generation
}

// SystemResolverGeneration is the generation of the resolver System DNS asks now.
func SystemResolverGeneration() uint64 {
	system.Lock()
	defer system.Unlock()
	return system.generation
}
