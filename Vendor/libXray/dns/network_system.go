package dns

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"

	features_dns "github.com/xtls/xray-core/features/dns"
)

// Elarni: System DNS through a platform resolver that answers asynchronously, as Android's
// DnsResolver.rawQuery does on the physical Network. The platform's resolver applies that
// network's own DNS policy (Private DNS strict or opportunistic, its servers); this adapter only
// carries whole DNS messages and never sends one itself. It has no build tag, so its tests run on
// every platform.

// SystemDNSNetwork is the resolver of one network as the platform reaches it.
type SystemDNSNetwork interface {
	// Ask sends query, a whole DNS message, and returns at once: the reply comes through
	// SystemDNSAnswer, a failure through SystemDNSFailed, each with id.
	Ask(id int64, query []byte)
	// Cancel ends the question id: nothing need be answered for it.
	Cancel(id int64)
}

var errNetworkFailed = errors.New("the network's resolver gave no answer")

// networkIDs numbers the questions of every network, so an answer can only reach the one asked.
var networkIDs atomic.Int64

type networkResolver struct {
	network SystemDNSNetwork
	mu      sync.Mutex
	pending map[int64]chan []byte // nil reply: failed
	closed  bool
}

func (r *networkResolver) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	if _, _, ok := parseQuery(query); !ok {
		return nil, errUnparsedQuery
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	id := networkIDs.Add(1)
	answer := make(chan []byte, 1)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, errResolverClosed
	}
	r.pending[id] = answer
	r.mu.Unlock()
	// Registered first: a platform may answer inside Ask.
	r.network.Ask(id, slices.Clone(query))
	select {
	case reply := <-answer:
		if reply == nil {
			return nil, errNetworkFailed
		}
		return reply, nil
	case <-ctx.Done():
		if r.take(id) != nil {
			r.network.Cancel(id)
		}
		return nil, ctx.Err()
	}
}

// take removes the question id and returns its channel, nil when it ended already.
func (r *networkResolver) take(id int64) chan []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	answer := r.pending[id]
	delete(r.pending, id)
	return answer
}

// close ends every question of this network at once and cancels it there.
func (r *networkResolver) close() {
	r.mu.Lock()
	r.closed = true
	pending := r.pending
	r.pending = map[int64]chan []byte{}
	r.mu.Unlock()
	for id, answer := range pending {
		answer <- nil
		r.network.Cancel(id)
	}
}

var systemNetwork struct {
	sync.Mutex
	resolver *networkResolver
	remove   func()
}

// SetSystemDNSNetwork makes network what System DNS asks, nil none. Every call is a new resolver
// generation: the core takes no answer a replaced network gives, and that network's questions end
// at once. The returned function removes network, unless another took its place.
//
// The replaced network's questions are cancelled after the lock is let go: a platform may hold its
// own lock while it answers (Android's DnsResolver does), and its answer needs this one.
func SetSystemDNSNetwork(network SystemDNSNetwork) (remove func()) {
	systemNetwork.Lock()
	previous := systemNetwork.resolver
	systemNetwork.resolver = nil
	if network == nil {
		if systemNetwork.remove != nil {
			systemNetwork.remove()
		}
		systemNetwork.remove = nil
	} else {
		systemNetwork.resolver = &networkResolver{network: network, pending: map[int64]chan []byte{}}
		systemNetwork.remove = features_dns.SetSystemResolver(systemNetwork.resolver)
	}
	current := systemNetwork.resolver
	systemNetwork.Unlock()
	if previous != nil {
		previous.close()
	}
	return func() {
		systemNetwork.Lock()
		if current == nil || systemNetwork.resolver != current {
			systemNetwork.Unlock()
			return
		}
		systemNetwork.resolver = nil
		systemNetwork.remove()
		systemNetwork.remove = nil
		systemNetwork.Unlock()
		current.close()
	}
}

func resetSystemDNSNetwork() { SetSystemDNSNetwork(nil) }

func currentNetworkResolver() *networkResolver {
	systemNetwork.Lock()
	defer systemNetwork.Unlock()
	return systemNetwork.resolver
}

// SystemDNSAnswer gives the reply to the question id; one no network asks now is dropped.
func SystemDNSAnswer(id int64, reply []byte) {
	if reply == nil {
		reply = []byte{}
	}
	if r := currentNetworkResolver(); r != nil {
		if answer := r.take(id); answer != nil {
			answer <- slices.Clone(reply)
		}
	}
}

// SystemDNSFailed ends the question id without an answer.
func SystemDNSFailed(id int64) {
	if r := currentNetworkResolver(); r != nil {
		if answer := r.take(id); answer != nil {
			answer <- nil
		}
	}
}
