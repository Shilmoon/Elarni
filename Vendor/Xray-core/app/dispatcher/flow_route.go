package dispatcher

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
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
func noteFlowRoute(flow *routing.FlowRoute, decision routing.Context, handler outbound.Handler, ownership routing.FlowOwnership) {
	if link, ok := decision.(*routing_session.Context); ok {
		flow.Read(func() routing.Context {
			kept := firstDecision(link)
			if link.Content != nil && kept.Content != nil {
				kept.Content.SniffingRequest = link.Content.SniffingRequest
				kept.Content.SniffingRequest.OverrideDestinationForProtocol = slices.Clone(link.Content.SniffingRequest.OverrideDestinationForProtocol)
			}
			return kept
		})
	}
	if isLoopbackHandler(handler) {
		return
	}
	flow.SettleWithOwnership(handler.Tag(), ownership)
}

// Moves is the number of the tunnel's last move (routing.Pinner), 0 in a core without routing.
func (d *DefaultDispatcher) Moves() uint64 {
	if d.router.Enabled() {
		return d.router.Moves()
	}
	return 0
}

// RouteGeneration is the router's F5 routeGeneration (routing.PolicyPinner), 0 in a core without routing.
func (d *DefaultDispatcher) RouteGeneration() uint64 {
	if d.router.Enabled() {
		return d.router.RouteGeneration()
	}
	return 0
}

// InUse returns ctx with what a flow that entered now would be routed by, the server in use, its
// rules and its DNS, and the number of the move that made them so: for one decision about a flow
// that began before, as the one about a new peer of a UDP socket is.
func (d *DefaultDispatcher) InUse(ctx context.Context) (context.Context, uint64) {
	if !d.router.Enabled() {
		return ctx, 0
	}
	ctx = d.router.Repin(ctx)
	if state, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && state != nil {
		return ctx, state.Move()
	}
	return ctx, 0
}

// InUseRoute returns ctx repinned to the router's current snapshot along with its F5
// routeGeneration (falling back to Moves when policy snapshots are absent).
func (d *DefaultDispatcher) InUseRoute(ctx context.Context) (context.Context, uint64) {
	if !d.router.Enabled() {
		return ctx, 0
	}
	genBefore := d.router.RouteGeneration()
	ctx = d.router.Repin(ctx)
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

func (d *DefaultDispatcher) fakeDNSDomain(content *session.Content, address net.Address) (string, bool) {
	if d.fdns == nil || address == nil || !address.Family().IsIP() || !fakeDNSSniffingEnabled(content) {
		return "", false
	}
	if fkr0, ok := d.fdns.(dns.FakeDNSEngineRev0); ok && fkr0.IsIPInIPPool(address) {
		return fkr0.GetDomainFromFakeDNS(address), true
	}
	return "", false
}

// FakeDNSDomain reports whether address belongs to the instance's FakeDNS pool when FakeDNS
// sniffing is enabled on ctx, returning its mapped domain name (empty if unmapped) and whether
// it is in the pool.
func (d *DefaultDispatcher) FakeDNSDomain(ctx context.Context, address net.Address) (string, bool) {
	return d.fakeDNSDomain(session.ContentFromContext(ctx), address)
}

// EvaluateFlowDecision resolves the terminal outbound and logical ownership that the rules ctx is
// pinned to would give (original, target) for a flow whose first decision was link, following
// loopback re-entry without routing a new connection or firing rule webhooks.
func (d *DefaultDispatcher) EvaluateFlowDecision(ctx context.Context, link *routing_session.Context, original, target net.Destination) (routing.FlowOwnership, bool) {
	_, ownership, ok := d.decidePeer(ctx, link, original, target)
	return ownership, ok
}

// decidePeer is EvaluateFlowDecision, with what the rules were told of the peer.
func (d *DefaultDispatcher) decidePeer(ctx context.Context, link *routing_session.Context, original, target net.Destination) (routing.FlowPeer, routing.FlowOwnership, bool) {
	if link == nil {
		return routing.FlowPeer{}, routing.FlowOwnership{}, false
	}
	if original == target {
		if domain, _ := d.fakeDNSDomain(link.Content, target.Address); domain != "" {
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
	peer := routing.FlowPeer{Original: original, Target: ob.Target, RouteTarget: ob.RouteTarget, Protocol: content.Protocol, Pinned: routing.PinnedFromContext(ctx)}
	// a loopback that leads back to itself is dropped by no rule, so the hops are counted
	for range maxReentries {
		from := inbound
		hop := &routing_session.Context{Inbound: &from, Outbound: ob, Content: &content, Pinned: routing.PinnedFromContext(ctx)}
		if pid, name, path, err, looked := link.LookedUpProcess(); looked {
			hop.LookupProcess(func() (int, string, string, error) { return pid, name, path, err })
		}
		route, handler := d.routeHandlerOf(hop)
		if handler == nil {
			return peer, routing.FlowOwnership{}, false
		}
		if resolved := hop.Resolved(); len(resolved) != 0 {
			peer.Resolved = resolved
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
		return peer, buildFlowOwnership(ctx, route, ruleTag, handler, isPickRoute), true
	}
	return peer, routing.FlowOwnership{}, false
}

// maxReentries bounds the hops of one decision through loopback outbounds.
const maxReentries = 8

// SharesOutbound reports whether the rules send target, the name of the address original that
// the socket of the connection kept in flow also sends to (or that address itself), to the
// outbound and logical owner that connection ended at. The rules are those ctx is pinned to
// (InUse/InUseRoute), which need not be the ones the connection was routed by. It waits until
// that connection is routed, and is false when it ended before. Like a check after a change of
// the rules it routes nothing: no rule's webhook is told, and the process rules see the program
// the first decision looked up. A target that they send there is noted in flow, for the next change of the rules: a
// caller that keeps it off the connection all the same calls flow.Leave.
func (d *DefaultDispatcher) SharesOutbound(ctx context.Context, flow *routing.FlowRoute, original, target net.Destination) bool {
	checks := d.generation.Load()
	first, ended, settledOwner, ok := flow.WaitOwnership()
	if !ok {
		return false
	}
	link, _ := first.(*routing_session.Context)
	if link == nil {
		return false
	}
	// A caller that did not translate a FakeDNS IP (original == target) cannot safely share a
	// link for a different FakeDNS destination because secondary datagrams would reach the
	// outbound as raw fake IPs without translation. Translating callers (proxy/tun and
	// routing.UDPDispatcher) pass target as the mapped FakeDNS domain (original != target).
	if original == target && (link.Outbound == nil || link.Outbound.OriginalTarget != original) {
		if domain, _ := d.fakeDNSDomain(link.Content, original.Address); domain != "" {
			return false
		}
	}
	peer, candidate, ok := d.decidePeer(ctx, link, original, target)
	if !ok || candidate.SelectedTag != ended || !candidate.SameOwner(settledOwner) {
		return false
	}
	flow.Join(peer)
	// A change of the rules may have checked the connection before the peer joined, and this answer is by the
	// rules before that change, read above or pinned to ctx: the peer then gets a flow of its own.
	pinned := routing.PolicyPinnedFromContext(ctx)
	if d.generation.Load() != checks || pinned != nil && pinned.RouteGeneration() < d.rulesRouteGeneration.Load() {
		flow.Leave(original)
		return false
	}
	return true
}

// routeHandlerOf is the route and outbound routedDispatch gives a decision from link's pinned
// snapshot: the default one when no rule takes it, none when the rule's outbound does not exist.
func (d *DefaultDispatcher) routeHandlerOf(link *routing_session.Context) (routing.Route, outbound.Handler) {
	if d.router.Enabled() {
		if route, err := d.router.MatchPinnedRoute(link); err == nil {
			return route, d.ohm.GetHandler(route.GetOutboundTag())
		}
	}
	return nil, d.ohm.GetDefaultHandler()
}
