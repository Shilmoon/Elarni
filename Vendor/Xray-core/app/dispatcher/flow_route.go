package dispatcher

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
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
// decision read, the outbound the connection ends at, and its pinned logical ownership, which a
// decision for a loopback outbound is not.
func noteFlowRoute(flow *routing_session.FlowRoute, decision routing.Context, handler outbound.Handler, ownership routing.FlowOwnership) {
	if link, ok := decision.(*routing_session.Context); ok {
		flow.Read(func() *routing_session.Context {
			kept := firstDecision(link)
			if link.Content != nil && kept.Content != nil {
				kept.Content.SniffingRequest = link.Content.SniffingRequest
				kept.Content.SniffingRequest.OverrideDestinationForProtocol = slices.Clone(link.Content.SniffingRequest.OverrideDestinationForProtocol)
			}
			return kept
		})
	}
	if again, ok := handler.(reentering); ok {
		if _, routed := again.NextInbound(); routed {
			return
		}
	}
	flow.SettleWithOwnership(handler.Tag(), ownership)
}

// Moves is the number of the tunnel's last move (routing.Pinner), 0 with a router that makes none.
func (d *DefaultDispatcher) Moves() uint64 {
	if pinner, ok := d.router.(routing.Pinner); ok {
		return pinner.Moves()
	}
	return 0
}

// RouteGeneration is the router's F5 routeGeneration (routing.PolicyPinner), falling back to Moves
// when the router does not expose policy snapshots.
func (d *DefaultDispatcher) RouteGeneration() uint64 {
	if pinner, ok := d.router.(routing.PolicyPinner); ok {
		return pinner.RouteGeneration()
	}
	return d.Moves()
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

// InUseRoute returns ctx repinned to the router's current snapshot along with its F5
// routeGeneration (falling back to Moves when policy snapshots are absent).
func (d *DefaultDispatcher) InUseRoute(ctx context.Context) (context.Context, uint64) {
	pinner, ok := d.router.(routing.Pinner)
	if !ok {
		return ctx, 0
	}
	var genBefore uint64
	if pp, ok := d.router.(routing.PolicyPinner); ok {
		genBefore = pp.RouteGeneration()
	}
	ctx = pinner.Repin(ctx)
	if state := routing.PolicyPinnedFromContext(ctx); state != nil {
		return ctx, state.RouteGeneration()
	}
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil {
		return ctx, state.Move()
	}
	return ctx, genBefore
}

func fakeDNSSniffingEnabled(content *session.Content) bool {
	if content == nil || !content.SniffingRequest.Enabled {
		return false
	}
	for _, p := range content.SniffingRequest.OverrideDestinationForProtocol {
		if p == "fakedns" || p == "fakedns+others" {
			return true
		}
	}
	return false
}

func (d *DefaultDispatcher) fakeDNSDomain(content *session.Content, address net.Address) string {
	if d.fdns == nil || address == nil || !address.Family().IsIP() || !fakeDNSSniffingEnabled(content) {
		return ""
	}
	if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(address) {
		return fkr0.GetDomainFromFakeDNS(address)
	}
	return ""
}

// FakeDNSDomain reports whether address belongs to the instance's FakeDNS pool when FakeDNS
// sniffing is enabled on ctx, returning its mapped domain name (empty if unmapped) and whether
// it is in the pool.
func (d *DefaultDispatcher) FakeDNSDomain(ctx context.Context, address net.Address) (string, bool) {
	if d.fdns == nil || address == nil || !address.Family().IsIP() || !fakeDNSSniffingEnabled(session.ContentFromContext(ctx)) {
		return "", false
	}
	if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(address) {
		return fkr0.GetDomainFromFakeDNS(address), true
	}
	return "", false
}

// EvaluateFlowDecision resolves the terminal outbound and logical ownership that the rules ctx is
// pinned to would give (original, target) for a flow whose first decision was link, following
// loopback re-entry without routing a new connection or firing rule webhooks.
func (d *DefaultDispatcher) EvaluateFlowDecision(ctx context.Context, link *routing_session.Context, original, target net.Destination) (routing.FlowOwnership, bool) {
	if link == nil {
		return routing.FlowOwnership{}, false
	}
	if original == target {
		if domain := d.fakeDNSDomain(link.Content, target.Address); domain != "" {
			target = net.UDPDestination(net.DomainAddress(domain), target.Port)
		}
	}
	inbound := session.Inbound{}
	if link.Inbound != nil {
		inbound = *link.Inbound
	}
	ob := &session.Outbound{OriginalTarget: original, Target: target}
	content := session.Content{}
	if link.Content != nil {
		content = *link.Content
	}
	if content.Protocol == "quic" && (link.Outbound == nil || original != link.Outbound.OriginalTarget) {
		content.Protocol = "" // the first peer's; what this one speaks is noted by its own address
	}
	// A QUIC connection of the socket whose first datagrams NoteQUICPeer has read, or whose flow has ended (an
	// outbound refused it, as Vision does, or it was idle), goes where a flow of its own would: by its name and
	// protocol, which its address does not tell.
	d.resumedQUIC(ctx, inbound.Source, ob, &content, target)
	// a loopback that leads back to itself is dropped by no rule, so the hops are counted
	for range 8 {
		from := inbound
		hop := &routing_session.Context{Inbound: &from, Outbound: ob, Content: &content, Pinned: routing.PinnedFromContext(ctx)}
		if pid, name, path, err, looked := link.LookedUpProcess(); looked {
			hop.LookupProcess(func() (int, string, string, error) { return pid, name, path, err })
		}
		route, handler := d.routeHandlerOf(hop)
		if handler == nil {
			return routing.FlowOwnership{}, false
		}
		if again, ok := handler.(reentering); ok {
			if next, routed := again.NextInbound(); routed {
				inbound.Tag = next
				continue
			}
		}
		ruleTag := ""
		isPickRoute := 0
		if route != nil {
			ruleTag = route.GetRuleTag()
			isPickRoute = 2
		}
		return buildFlowOwnership(ctx, route, ruleTag, handler, isPickRoute), true
	}
	return routing.FlowOwnership{}, false
}

// SharesOutbound reports whether the rules send target, the name of the address original that
// the socket of the connection kept in flow also sends to (or that address itself), to the
// outbound and logical owner that connection ended at. The rules are those ctx is pinned to
// (InUse/InUseRoute), which need not be the ones the connection was routed by. It waits until
// that connection is routed, and is false when it ended before. Like a check after a change of
// the rules it routes nothing: no rule's webhook is told, and the process rules see the program
// the first decision looked up.
func (d *DefaultDispatcher) SharesOutbound(ctx context.Context, flow *routing_session.FlowRoute, original, target net.Destination) bool {
	link, ended, settledOwner, hasOwner, ok := flow.WaitOwnership()
	if !ok {
		return false
	}
	// A caller that did not translate a FakeDNS IP (original == target) cannot safely share a
	// link for a different FakeDNS destination because secondary datagrams would reach the
	// outbound as raw fake IPs without translation. Translating callers (proxy/tun and
	// transport/internet/udp) pass target as the mapped FakeDNS domain (original != target).
	if original == target && d.fakeDNSDomain(link.Content, original.Address) != "" {
		if link.Outbound == nil || link.Outbound.OriginalTarget != original {
			return false
		}
	}
	candidate, ok := d.EvaluateFlowDecision(ctx, link, original, target)
	if !ok || candidate.SelectedTag != ended {
		return false
	}
	if hasOwner {
		return candidate.SameOwner(settledOwner)
	}
	return true
}

// pinnedRouteMatcher is a router that evaluates a flow's pinned snapshot coherently (both pinned
// rules and pinned selections from the same atomic snapshot) without firing rule webhooks.
type pinnedRouteMatcher interface {
	MatchPinnedRoute(routing.Context) (routing.Route, error)
}

// routeHandlerOf is the route and outbound routedDispatch gives a decision from link's pinned
// snapshot: the default one when no rule takes it, none when the rule's outbound does not exist.
func (d *DefaultDispatcher) routeHandlerOf(link *routing_session.Context) (routing.Route, outbound.Handler) {
	if d.router != nil {
		var route routing.Route
		var err error
		if matcher, can := d.router.(pinnedRouteMatcher); can {
			route, err = matcher.MatchPinnedRoute(link)
		} else if matcher, can := d.router.(routeMatcher); can {
			route, err = matcher.MatchRoute(link)
		} else {
			route, err = d.router.PickRoute(link)
		}
		if err == nil {
			return route, d.ohm.GetHandler(route.GetOutboundTag())
		}
	}
	return nil, d.ohm.GetDefaultHandler()
}
