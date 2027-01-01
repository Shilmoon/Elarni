package routing

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/net"
)

// FlowRoute is where the dispatcher notes the routing of a connection whose inbound asked for it
// (Elarni): what the first decision read and the outbound the connection ended at. The TUN asks for
// it per UDP flow: an app socket that sends to several FakeDNS names keeps one flow, and so one
// public port, for the names the rules send the same way, and the dispatcher tells which those are.
// Whichever resolves the flow's first destination, the outbound handler or the outbound itself,
// notes its address here too: the TUN then gives each reply from that address the address the app
// sent to, by port, and the outbound leaves replies as they are.
type FlowRoute struct {
	mu        sync.Mutex
	settled   chan struct{}
	done      bool
	link      Context
	outbound  string
	ownership FlowOwnership
	hasOwner  bool
	resolved  atomic.Pointer[net.Address]
	peers     []FlowPeer
}

// FlowPeer is another peer than the first that may ride a connection, by what the rules were told of it: a change of
// the rules asks them the same again.
type FlowPeer struct {
	Original, Target, RouteTarget net.Destination
	Protocol                      string
	// Resolved are the addresses that the rules looked up for the target's name.
	Resolved []net.IP
	// Pinned is what the peer was routed by (Pinner).
	Pinned any
}

func NewFlowRoute() *FlowRoute {
	return &FlowRoute{settled: make(chan struct{})}
}

// Read keeps what the connection's first decision read: copy's result, which nothing changes.
// Later decisions of the same connection, which re-entered routing, are not kept.
func (f *FlowRoute) Read(copy func() Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link == nil && !f.done {
		f.link = copy()
	}
}

// SettleWithOwnership notes the terminal outbound and its pinned logical ownership. The
// connection's inbound calls End when the connection is over, which settles one that was never
// routed.
func (f *FlowRoute) SettleWithOwnership(outbound string, ownership FlowOwnership) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done {
		f.done, f.outbound, f.ownership, f.hasOwner = true, outbound, ownership, true
		close(f.settled)
	}
}

// End settles a connection that is over; without a route when none was noted.
func (f *FlowRoute) End() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done {
		f.done, f.link = true, nil
		close(f.settled)
	}
}

// WaitOwnership waits until the connection is routed and returns its first decision, terminal
// outbound tag, and pinned logical ownership; ok is false for a connection that ended before it was.
func (f *FlowRoute) WaitOwnership() (link Context, outbound string, ownership FlowOwnership, ok bool) {
	<-f.settled
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.link, f.outbound, f.ownership, f.link != nil
}

// Ownership returns the settled logical ownership if the flow settled with ownership metadata.
func (f *FlowRoute) Ownership() (FlowOwnership, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done || !f.hasOwner {
		return FlowOwnership{}, false
	}
	return f.ownership, true
}

// Resolve notes the IP address an outbound resolved the connection's first destination to. The
// first call keeps its address; it reports whether address is the one kept.
func (f *FlowRoute) Resolve(address net.Address) bool {
	if f.resolved.CompareAndSwap(nil, &address) {
		return true
	}
	return *f.resolved.Load() == address
}

// Resolved returns the address Resolve kept, nil when none.
func (f *FlowRoute) Resolved() net.Address {
	if address := f.resolved.Load(); address != nil {
		return *address
	}
	return nil
}

// Join notes that peer may ride the connection, by the same route.
func (f *FlowRoute) Join(peer FlowPeer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.peers = append(f.peers, peer)
}

// Leave takes back the last Join of the peer the app calls original, which does not ride the connection after all.
func (f *FlowRoute) Leave(original net.Destination) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.peers) - 1; i >= 0; i-- {
		if f.peers[i].Original == original {
			f.peers = slices.Delete(f.peers, i, i+1)
			return
		}
	}
}

// Peers returns the peers that joined.
func (f *FlowRoute) Peers() []FlowPeer {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.peers)
}

type flowRouteKey struct{}

func ContextWithFlowRoute(ctx context.Context, route *FlowRoute) context.Context {
	return context.WithValue(ctx, flowRouteKey{}, route)
}

func FlowRouteFromContext(ctx context.Context) *FlowRoute {
	route, _ := ctx.Value(flowRouteKey{}).(*FlowRoute)
	return route
}
