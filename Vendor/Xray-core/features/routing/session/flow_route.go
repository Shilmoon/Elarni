package session

import (
	"context"
	"sync"
)

// FlowRoute is where the dispatcher notes the routing of a connection whose inbound asked for it
// (Elarni): what the first decision read and the outbound the connection ended at. The TUN asks for
// it per UDP flow: an app socket that sends to several FakeDNS names keeps one flow, and so one
// public port, for the names the rules send the same way, and the dispatcher tells which those are.
type FlowRoute struct {
	mu       sync.Mutex
	settled  chan struct{}
	done     bool
	link     *Context
	outbound string
}

func NewFlowRoute() *FlowRoute {
	return &FlowRoute{settled: make(chan struct{})}
}

// Read keeps what the connection's first decision read: copy's result, which nothing changes.
// Later decisions of the same connection, which re-entered routing, are not kept.
func (f *FlowRoute) Read(copy func() *Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.link == nil && !f.done {
		f.link = copy()
	}
}

// Settle notes the outbound the connection ended at. The connection's inbound calls End when the
// connection is over, which settles one that was never routed.
func (f *FlowRoute) Settle(outbound string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done {
		f.done, f.outbound = true, outbound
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

// Wait returns the first decision and the outbound once the connection is routed; ok is false for
// a connection that ended before it was.
func (f *FlowRoute) Wait() (link *Context, outbound string, ok bool) {
	<-f.settled
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.link, f.outbound, f.link != nil
}

type flowRouteKey struct{}

func ContextWithFlowRoute(ctx context.Context, route *FlowRoute) context.Context {
	return context.WithValue(ctx, flowRouteKey{}, route)
}

func FlowRouteFromContext(ctx context.Context) *FlowRoute {
	route, _ := ctx.Value(flowRouteKey{}).(*FlowRoute)
	return route
}
