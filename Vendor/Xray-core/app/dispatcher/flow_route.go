package dispatcher

import (
	"context"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: an app's UDP socket in the TUN is one flow, routed once, by its first datagram. With
// FakeDNS the socket's other destinations are names too, and the rules may send one of them
// another way (a blocked name, a name for a server). The TUN keeps such a name out of the flow
// and gives it a flow of its own; the dispatcher tells it which names those are.

// reentering is an outbound whose traffic is routed again as that of another inbound: the
// outbound handler of a loopback proxy.
type reentering interface {
	NextInbound() (string, bool)
}

// noteFlowRoute keeps a routing decision for the inbound that asked for it: what the first
// decision read, and the outbound the connection ends at, which a decision for a loopback
// outbound is not.
func noteFlowRoute(flow *routing_session.FlowRoute, decision routing.Context, handler outbound.Handler) {
	if link, ok := decision.(*routing_session.Context); ok {
		flow.Read(func() *routing_session.Context { return firstDecision(link) })
	}
	if again, ok := handler.(reentering); ok {
		if _, routed := again.NextInbound(); routed {
			return
		}
	}
	flow.Settle(handler.Tag())
}

// Moves is the number of the tunnel's last move (routing.Pinner), 0 with a router that makes none.
func (d *DefaultDispatcher) Moves() uint64 {
	if pinner, ok := d.router.(routing.Pinner); ok {
		return pinner.Moves()
	}
	return 0
}

// InUse returns ctx with what a flow that entered now would be routed by, the server in use, its
// rules and its DNS, and the number of the move that made them so: for one decision about a flow
// that began before, as the one about a new peer of a UDP socket is.
func (d *DefaultDispatcher) InUse(ctx context.Context) (context.Context, uint64) {
	pinner, ok := d.router.(routing.Pinner)
	if !ok {
		return ctx, 0
	}
	ctx = pinner.Repin(ctx)
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil {
		return ctx, state.Move()
	}
	return ctx, 0
}

// SharesOutbound reports whether the rules send target, the name of the address original that
// the socket of the connection kept in flow also sends to (or that address itself), to the
// outbound that connection ended at. The rules are those ctx is pinned to (InUse), which need not
// be the ones the connection was routed by. It waits until that connection is routed, and is
// false when it ended before. Like a check after a change of the rules it routes nothing: no
// rule's webhook is told, and the process rules see the program the first decision looked up.
func (d *DefaultDispatcher) SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool {
	link, ended, ok := flow.Wait()
	if !ok {
		return false
	}
	inbound := session.Inbound{}
	if link.Inbound != nil {
		inbound = *link.Inbound
	}
	ob := &session.Outbound{OriginalTarget: original, Target: target}
	// a loopback that leads back to itself is dropped by no rule, so the hops are counted
	for range 8 {
		from := inbound
		hop := &routing_session.Context{Inbound: &from, Outbound: ob, Content: link.Content, Pinned: routing.PinnedFromContext(ctx)}
		if pid, name, path, err, looked := link.LookedUpProcess(); looked {
			hop.LookupProcess(func() (int, string, string, error) { return pid, name, path, err })
		}
		handler := d.handlerOf(hop)
		if handler == nil {
			return false
		}
		if again, ok := handler.(reentering); ok {
			if next, routed := again.NextInbound(); routed {
				inbound.Tag = next
				continue
			}
		}
		return handler.Tag() == ended
	}
	return false
}

// handlerOf is the outbound routedDispatch gives a decision: the default one when no rule takes
// it, none when the rule's outbound does not exist.
func (d *DefaultDispatcher) handlerOf(link *routing_session.Context) outbound.Handler {
	if d.router != nil {
		var route routing.Route
		var err error
		if matcher, can := d.router.(routeMatcher); can {
			route, err = matcher.MatchRoute(link)
		} else {
			route, err = d.router.PickRoute(link)
		}
		if err == nil {
			return d.ohm.GetHandler(route.GetOutboundTag())
		}
	}
	return d.ohm.GetDefaultHandler()
}
