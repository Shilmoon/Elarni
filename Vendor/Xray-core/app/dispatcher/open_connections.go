package dispatcher

import (
	"context"
	"maps"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: a change of per-app routing while connected replaces the router's rules in the running
// core (libXray's ReloadRouting). A connection is routed once, when it opens, so one already open
// kept the route of the old rules: an app set to Block went on, and an app moved from Direct to a
// server went on direct until it was restarted. The dispatcher keeps every open connection the
// router routed, and after such a change ends those whose route it changes where a per-app rule
// gave the old route or gives the new one; the app reconnects, and its new connection takes the
// new rule. A connection whose route no per-app rule gives, before or after, is not touched.

// perAppRulePrefix starts the tags of the per-app rules (PER_APP_RULE_PREFIX of the Rust compiler).
const perAppRulePrefix = "elarni-per-app-"

// openConnection is an open connection that the router routed.
type openConnection struct {
	// What its first decision saw, kept apart from the session, whose target the outbounds change.
	link *routing_session.Context
	// The outbound that the router gave it.
	outbound string
	// The outbound it went on to after it re-entered routing through a loopback outbound, or nil.
	final atomic.Pointer[string]
	// A per-app rule gave it that outbound.
	perApp bool
	// Immutable dispatch-time logical ownership of the first decision and, after loopback
	// re-entry, of the terminal decision (atomic pointer so readers see one coherent struct).
	owner            routing.FlowOwnership
	finalOwner       atomic.Pointer[routing.FlowOwnership]
	pinnedGeneration uint64
	pinnedReapSeq    uint64
	finishInFlight   func()
	end              func()
	ended            bool // under DefaultDispatcher.rerouting
}

// ownerRevocation records one owner-scoped, tag-scoped, or shutdown reaping barrier so dispatches
// that had already pinned/routed before the reap cannot slip past it during registration or
// loopback terminal-owner publication.
type ownerRevocation struct {
	seq    uint64
	filter routing.FlowOwnerFilter
	tag    string
	hasTag bool
	all    bool
}

// Elarni: test hooks fired right before open-connection registration and loopback terminal-owner
// publication to test concurrent reaping deterministically. Nil outside tests.
var (
	beforeTrackOpen       atomic.Pointer[func(routing.FlowOwnership)]
	beforePublishTerminal atomic.Pointer[func(routing.FlowOwnership)]
)

func (c *openConnection) effectiveOwnership() routing.FlowOwnership {
	if final := c.finalOwner.Load(); final != nil {
		return *final
	}
	return c.owner
}

// openConnections holds the open connections that the router routed. Dispatch takes its lock for
// an insert and a delete; nothing is called under it.
type openConnections struct {
	sync.Mutex
	entries map[*openConnection]struct{}
}

// openKey marks the context of a connection that is kept: one that re-enters routing through a
// loopback outbound is the same connection, kept by its first decision.
type openKey struct{}

// routeMatcher is a router that can give a route without the side effects of routing a new
// connection (router.Router.MatchRoute: no rule's webhook is told).
type routeMatcher interface {
	MatchRoute(routing.Context) (routing.Route, error)
}

func isLoopbackHandler(handler outbound.Handler) bool {
	if handler == nil {
		return false
	}
	if again, ok := handler.(reentering); ok {
		if _, routed := again.NextInbound(); routed {
			return true
		}
	}
	if settings := handler.ProxySettings(); settings != nil {
		return settings.Type == "xray.proxy.loopback.Config"
	}
	return false
}

// dispatchTracked hands a connection that the router routed to its outbound, and keeps it until
// its link ends. generation and reapSeq are captured before the router snapshot is pinned;
// finishInFlight releases this dispatch's active in-flight watermark once registration/terminal
// publication has completed; perApp says a per-app rule took the decision; ownership is the
// immutable dispatch-time logical owner.
func (d *DefaultDispatcher) dispatchTracked(ctx context.Context, decision *routing_session.Context, generation, reapSeq uint64, finishInFlight func(), perApp bool, ownership routing.FlowOwnership, handler outbound.Handler, link *transport.Link) {
	isLoopback := isLoopbackHandler(handler)
	if kept, _ := ctx.Value(openKey{}).(*openConnection); kept != nil {
		if hook := beforePublishTerminal.Load(); hook != nil {
			(*hook)(ownership)
		}
		tag := handler.Tag()
		kept.final.Store(&tag)
		finalOwner := ownership
		kept.finalOwner.Store(&finalOwner)
		if d.reapSeq.Load() != kept.pinnedReapSeq || d.generation.Load() != kept.pinnedGeneration {
			if d.revoked(kept, ownership, kept.pinnedReapSeq) {
				finishInFlight()
				if kept.finishInFlight != nil {
					kept.finishInFlight()
				}
				common.Interrupt(link.Reader)
				common.Interrupt(link.Writer)
				errors.LogInfo(ctx, "owner-scoped revocation ended a loopback connection before it opened")
				return
			}
		}
		finishInFlight()
		if !isLoopback && kept.finishInFlight != nil {
			kept.finishInFlight()
		}
		handler.Dispatch(ctx, link)
		return
	}
	if hook := beforeTrackOpen.Load(); hook != nil {
		(*hook)(ownership)
	}
	// The outbound returns once its context ends (task.Run), and cutting the link stops the
	// inbound's side of a pipe. The link's ends are taken now: the outbound wraps them as it goes.
	// The context ends with the entry, when the link ends, not when the dispatch returns: an
	// outbound may hand the connection on (Mux.Cool) and return at once. A context that is never
	// cancelled stays in its parent, with its values, until the parent ends; core.Dial's caller
	// may keep that parent far longer than the connection, and its values hold the core.
	ctx, cancel := context.WithCancel(ctx)
	reader, writer := link.Reader, link.Writer
	open := &openConnection{
		link:             firstDecision(decision),
		outbound:         handler.Tag(),
		perApp:           perApp,
		owner:            ownership,
		pinnedGeneration: generation,
		pinnedReapSeq:    reapSeq,
		finishInFlight:   finishInFlight,
		end: func() {
			cancel()
			common.Interrupt(reader)
			common.Interrupt(writer)
		},
	}
	ctx = context.WithValue(ctx, openKey{}, open)
	d.open.Lock()
	if d.open.entries == nil {
		d.open.entries = map[*openConnection]struct{}{}
	}
	d.open.entries[open] = struct{}{}
	d.open.Unlock()
	remove := func() {
		cancel()
		d.open.Lock()
		delete(d.open.entries, open)
		d.open.Unlock()
	}
	// An owner-scoped or shutdown reap that ran after pinning and before registration did not see
	// this connection in d.open; check its recorded revocation barrier atomically before dialing.
	if d.reapSeq.Load() != reapSeq && d.revoked(open, ownership, reapSeq) {
		finishInFlight()
		remove()
		common.Interrupt(reader)
		common.Interrupt(writer)
		errors.LogInfo(ctx, "owner-scoped revocation ended a connection before it opened")
		return
	}
	// A change of the rules that came in after the decision, and checked the list before this
	// connection was in it, did not see it: it is checked here as that change would have.
	if d.generation.Load() != generation && d.recheck(open) {
		finishInFlight()
		remove()
		common.Interrupt(reader)
		common.Interrupt(writer)
		errors.LogInfo(ctx, "the routing change ended a connection that per-app rules now route elsewhere before it opened")
		return
	}
	if !isLoopback {
		finishInFlight()
	}
	handler.Dispatch(ctx, link)
	// An outbound that handed the connection on returned before its end: it is kept until both
	// ends of its link are closed, or its inbound's context ends.
	uplink, downlink := linkEnd(reader), linkEnd(writer)
	if uplink == nil || downlink == nil || closed(uplink) && closed(downlink) {
		remove()
		return
	}
	go func() {
		defer remove()
		for _, end := range []<-chan struct{}{uplink, downlink} {
			select {
			case <-end:
			case <-ctx.Done():
				return
			}
		}
	}()
}

// linkEnd is the channel that closes when one end of a link that Dispatch made of pipes is closed
// or interrupted, or nil for an end that is not such a pipe: DispatchLink's caller holds its own
// link until the dispatch returns.
func linkEnd(end any) <-chan struct{} {
	switch end := end.(type) {
	case *pipe.Reader:
		return end.Done()
	case *pipe.Writer:
		return end.Done()
	case *cachedReader:
		return linkEnd(end.reader)
	case *SizeStatWriter:
		return linkEnd(end.Writer)
	}
	return nil
}

func closed(end <-chan struct{}) bool {
	select {
	case <-end:
		return true
	default:
		return false
	}
}

// firstDecision copies what routing reads of a decision, with the process its rules looked up,
// so that the router can be asked again without a lookup while the connection's outbounds
// change the session. Call it from the goroutine that routed.
//
// What the connection was routed by, its rule set and the server in use then
// (app/router/rule_sets.go), is kept with it: a connection stays as it was routed when the tunnel
// moves, so the router is asked again what that rule set does with it on that server, by the
// rules the set has now. Asked by the server and the rules in use, a connection that stayed
// through a move would be ended by the next per-app change, whatever it changed.
func firstDecision(link *routing_session.Context) *routing_session.Context {
	kept := &routing_session.Context{Pinned: link.Pinned}
	if inbound := link.Inbound; inbound != nil {
		kept.Inbound = &session.Inbound{Source: inbound.Source, Local: inbound.Local, Gateway: inbound.Gateway,
			Tag: inbound.Tag, Name: inbound.Name, User: inbound.User, VlessRoute: inbound.VlessRoute}
	}
	if ob := link.Outbound; ob != nil {
		kept.Outbound = &session.Outbound{OriginalTarget: ob.OriginalTarget, Target: ob.Target, RouteTarget: ob.RouteTarget}
	}
	if content := link.Content; content != nil {
		kept.Content = &session.Content{Protocol: content.Protocol, Attributes: maps.Clone(content.Attributes),
			SkipDNSResolve: content.SkipDNSResolve}
	}
	if pid, name, path, err, ok := link.LookedUpProcess(); ok {
		kept.LookupProcess(func() (int, string, string, error) { return pid, name, path, err })
	}
	return kept
}

// CloseMovedPerAppConnections ends each open connection that the router's rules now send to
// another outbound, to an outbound that is gone, or nowhere, where a per-app rule gave it its
// route or gives it the new one (Elarni: libXray calls it after a live change of the per-app
// rules). The app reconnects, and its new connection takes the new rule. Connections whose
// route is the same, and those that no per-app rule routes before or after, stay as they are.
// Each is asked by the rules its own rule set has now, on the server it was routed to
// (firstDecision). It returns how many it ended.
func (d *DefaultDispatcher) CloseMovedPerAppConnections() int {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	// Before the list is read: a connection routed by the old rules and put on the list after
	// this read sees the change and checks itself (dispatchTracked).
	d.generation.Add(1)
	ended := 0
	for _, connection := range d.open.list() {
		if d.moved(connection) {
			ended++
		}
	}
	if ended > 0 {
		errors.LogInfo(context.Background(), "the routing change ended ", ended, " open connections that per-app rules now route elsewhere")
	}
	return ended
}

// CloseConnectionsThrough ends each open connection that goes through the outbound, also when it
// reached it through a loopback outbound, and returns how many it ended.
func (d *DefaultDispatcher) CloseConnectionsThrough(tag string) int {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.recordRevocationLocked(ownerRevocation{tag: tag, hasTag: true})
	ended := 0
	for _, connection := range d.open.list() {
		through := connection.outbound
		if final := connection.final.Load(); final != nil {
			through = *final
		}
		if connection.ended || through != tag {
			continue
		}
		connection.ended = true
		connection.end()
		ended++
	}
	return ended
}

// CloseRecoveryConnections ends open connections owned strictly by global Recovery (never policy
// group, Per-App, Direct, or fixed-outbound flows) that went through memberTag (and balancer when
// non-empty), including after loopback re-entry (Elarni F1 owner isolation).
func (d *DefaultDispatcher) CloseRecoveryConnections(balancer, memberTag string) int {
	if memberTag == "" {
		return 0
	}
	return d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
		Role:        routing.FlowOwnerRecovery,
		Balancer:    balancer,
		SelectedTag: memberTag,
	})
}

// ClosePolicyGroupConnections ends open connections owned strictly by managed policy group
// balancer, optionally restricted to memberTag and groupGeneration <= maxGroupGen (0 = any
// generation). Flows owned by other policy groups, Direct, Fixed, Per-App, or global Recovery are
// never closed, even when two groups share the same physical outbound tag.
func (d *DefaultDispatcher) ClosePolicyGroupConnections(balancer, memberTag string, maxGroupGen uint64) int {
	if balancer == "" {
		return 0
	}
	return d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
		Role:               routing.FlowOwnerPolicyGroup,
		PolicyGroup:        balancer,
		SelectedTag:        memberTag,
		MaxGroupGeneration: maxGroupGen,
	})
}

// ClosePolicyOwnerConnections ends open connections whose immutable dispatch-time logical
// ownership matches filter. An empty filter closes nothing.
func (d *DefaultDispatcher) ClosePolicyOwnerConnections(filter routing.FlowOwnerFilter) int {
	if filter.IsZero() {
		return 0
	}
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.recordRevocationLocked(ownerRevocation{filter: filter})
	ended := 0
	for _, connection := range d.open.list() {
		if connection.ended || !filter.Matches(connection.effectiveOwnership()) {
			continue
		}
		connection.ended = true
		connection.end()
		ended++
	}
	return ended
}

// OpenConnectionsSnapshot returns a snapshot of the effective dispatch-time logical ownership of
// all currently tracked open connections.
func (d *DefaultDispatcher) OpenConnectionsSnapshot() []routing.FlowOwnership {
	connections := d.open.list()
	out := make([]routing.FlowOwnership, 0, len(connections))
	for _, connection := range connections {
		out = append(out, connection.effectiveOwnership())
	}
	return out
}

// endOpenConnections ends every connection that is kept, when the core stops (Close). Its
// outbounds stop with it, but an inbound may still hold its side of a link that an outbound
// handed on, as core.Dial's caller holds its connection, and the entry, its goroutine and its
// context would keep the stopped core until then.
func (d *DefaultDispatcher) endOpenConnections() {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.recordRevocationLocked(ownerRevocation{all: true})
	for _, connection := range d.open.list() {
		if !connection.ended {
			connection.ended = true
			connection.end()
		}
	}
}

func (d *DefaultDispatcher) resetRevocations() {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.revocations = nil
	d.hasRevocations.Store(false)
}

// beginInFlightDispatch registers an active pre-registration dispatch under inFlightMu so
// concurrent reaps retain barriers for its pinned reapSeq and prune them once it completes.
func (d *DefaultDispatcher) beginInFlightDispatch() (uint64, func()) {
	d.inFlightMu.Lock()
	seq := d.reapSeq.Load()
	if d.inFlight == nil {
		d.inFlight = map[uint64]int{}
	}
	d.inFlight[seq]++
	d.inFlightMu.Unlock()
	return seq, sync.OnceFunc(func() {
		d.endInFlightDispatch(seq)
	})
}

func (d *DefaultDispatcher) endInFlightDispatch(seq uint64) {
	d.inFlightMu.Lock()
	removedBucket := false
	if n := d.inFlight[seq]; n <= 1 {
		delete(d.inFlight, seq)
		removedBucket = true
	} else {
		d.inFlight[seq] = n - 1
	}
	d.inFlightMu.Unlock()
	if removedBucket && d.hasRevocations.Load() {
		d.rerouting.Lock()
		d.pruneRevocationsLocked()
		d.rerouting.Unlock()
	}
}

func (d *DefaultDispatcher) inFlightBounds() (oldest uint64, anyActive bool) {
	d.inFlightMu.Lock()
	defer d.inFlightMu.Unlock()
	for seq, count := range d.inFlight {
		if count <= 0 {
			continue
		}
		if !anyActive || seq < oldest {
			oldest = seq
			anyActive = true
		}
	}
	return oldest, anyActive
}

func (d *DefaultDispatcher) hasInFlightAtOrAfter(minSeq uint64) bool {
	d.inFlightMu.Lock()
	defer d.inFlightMu.Unlock()
	for seq, count := range d.inFlight {
		if count > 0 && seq >= minSeq {
			return true
		}
	}
	return false
}

// pruneRevocationsLocked drops revocations strictly no longer needed by any active in-flight
// dispatch (clearing all revocations when no dispatch is currently in-flight). Hold d.rerouting.
func (d *DefaultDispatcher) pruneRevocationsLocked() {
	if len(d.revocations) == 0 {
		d.hasRevocations.Store(false)
		return
	}
	oldest, anyActive := d.inFlightBounds()
	if !anyActive {
		d.revocations = nil
		d.hasRevocations.Store(false)
		return
	}
	kept := d.revocations[:0]
	for _, rev := range d.revocations {
		if rev.seq > oldest {
			kept = append(kept, rev)
		}
	}
	if len(kept) == 0 {
		d.revocations = nil
		d.hasRevocations.Store(false)
		return
	}
	d.revocations = kept
	d.hasRevocations.Store(true)
}

func sameRevocationScope(a, b routing.FlowOwnerFilter) bool {
	return a.Role == b.Role &&
		a.HasRuleSet == b.HasRuleSet &&
		a.RuleSet == b.RuleSet &&
		a.PolicyGroup == b.PolicyGroup &&
		a.Balancer == b.Balancer &&
		a.SelectedTag == b.SelectedTag &&
		a.RuleTag == b.RuleTag &&
		a.ManifestRevision == b.ManifestRevision
}

// dominatesGenerationCap reports whether capA matches every generation matched by capB
// (0 means unbounded and dominates any finite cap).
func dominatesGenerationCap(capA, capB uint64) bool {
	return capA == 0 || (capB != 0 && capA >= capB)
}

func combineGenerationCap(capA, capB uint64) uint64 {
	if capA == 0 || capB == 0 {
		return 0
	}
	if capA >= capB {
		return capA
	}
	return capB
}

// recordRevocationLocked records a reaping barrier and advances d.reapSeq BEFORE d.open.list() is
// scanned so any dispatch that pinned before this reap is guaranteed to see d.reapSeq != reapSeq.
// Revocations are pruned against active in-flight dispatches and coalesced by scope; unrelated
// owners are never collapsed into a global revocation.
func (d *DefaultDispatcher) recordRevocationLocked(rev ownerRevocation) {
	seq := d.reapSeq.Add(1)
	rev.seq = seq
	oldest, anyActive := d.inFlightBounds()
	if !anyActive {
		d.revocations = nil
		d.hasRevocations.Store(false)
		return
	}
	// Prune revocations already superseded by the oldest active in-flight dispatch.
	kept := d.revocations[:0]
	for _, existing := range d.revocations {
		if existing.seq > oldest {
			kept = append(kept, existing)
		}
	}
	d.revocations = kept

	if rev.all {
		d.revocations = []ownerRevocation{rev}
		d.hasRevocations.Store(true)
		return
	}
	for i := range d.revocations {
		existing := &d.revocations[i]
		if existing.all {
			existing.seq = rev.seq
			return
		}
		if rev.hasTag && existing.hasTag && existing.tag == rev.tag {
			existing.seq = rev.seq
			return
		}
		if !rev.filter.IsZero() && !existing.filter.IsZero() && sameRevocationScope(existing.filter, rev.filter) {
			if dominatesGenerationCap(rev.filter.MaxGroupGeneration, existing.filter.MaxGroupGeneration) &&
				dominatesGenerationCap(rev.filter.MaxRouteGeneration, existing.filter.MaxRouteGeneration) {
				existing.seq = rev.seq
				existing.filter.MaxGroupGeneration = rev.filter.MaxGroupGeneration
				existing.filter.MaxRouteGeneration = rev.filter.MaxRouteGeneration
				return
			}
			// If no active dispatch pinned at or after existing.seq, combining caps into a single
			// entry preserves exact per-dispatch matching semantics for every in-flight flow.
			if !d.hasInFlightAtOrAfter(existing.seq) {
				existing.seq = rev.seq
				existing.filter.MaxGroupGeneration = combineGenerationCap(existing.filter.MaxGroupGeneration, rev.filter.MaxGroupGeneration)
				existing.filter.MaxRouteGeneration = combineGenerationCap(existing.filter.MaxRouteGeneration, rev.filter.MaxRouteGeneration)
				return
			}
		}
	}
	d.revocations = append(d.revocations, rev)
	d.hasRevocations.Store(true)
}

func (d *DefaultDispatcher) matchesRevocationLocked(ownership routing.FlowOwnership, sinceSeq uint64) bool {
	for _, rev := range d.revocations {
		if rev.seq <= sinceSeq {
			continue
		}
		if rev.all {
			return true
		}
		if rev.hasTag && ownership.SelectedTag == rev.tag {
			return true
		}
		if !rev.filter.IsZero() && rev.filter.Matches(ownership) {
			return true
		}
	}
	return false
}

// revoked checks under d.rerouting whether connection was already ended or matches any owner/tag
// revocation recorded after sinceSeq.
func (d *DefaultDispatcher) revoked(connection *openConnection, ownership routing.FlowOwnership, sinceSeq uint64) bool {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	if connection.ended {
		return true
	}
	if d.matchesRevocationLocked(ownership, sinceSeq) {
		connection.ended = true
		connection.end()
		return true
	}
	return false
}

// list copies the open connections, so that they are checked without the lock.
func (o *openConnections) list() []*openConnection {
	o.Lock()
	defer o.Unlock()
	open := make([]*openConnection, 0, len(o.entries))
	for connection := range o.entries {
		open = append(open, connection)
	}
	return open
}

// recheck is moved for a connection that a change may have missed, under the lock of a change,
// and reports whether the connection is ended: the change may have seen it after all.
func (d *DefaultDispatcher) recheck(connection *openConnection) bool {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	return d.moved(connection) || connection.ended
}

// moved ends the connection when the current rules move it, and reports whether they did. Hold
// d.rerouting.
func (d *DefaultDispatcher) moved(connection *openConnection) bool {
	if connection.ended {
		return false
	}
	tag, perApp, ok := d.routeOf(connection.link)
	if !connection.perApp && !perApp || ok && tag == connection.outbound {
		return false
	}
	connection.ended = true
	connection.end()
	return true
}

// routeOf is the outbound the router's rules give a decision, as routedDispatch takes it: the
// default outbound when no rule takes it. perApp says a per-app rule took it; ok is false when
// the outbound does not exist. It routes no connection: no rule's webhook is told.
func (d *DefaultDispatcher) routeOf(link *routing_session.Context) (tag string, perApp, ok bool) {
	if d.router == nil {
		return "", false, false
	}
	var route routing.Route
	var err error
	if matcher, can := d.router.(routeMatcher); can {
		route, err = matcher.MatchRoute(link)
	} else {
		route, err = d.router.PickRoute(link)
	}
	if err != nil {
		if handler := d.ohm.GetDefaultHandler(); handler != nil {
			return handler.Tag(), false, true
		}
		return "", false, false
	}
	tag = route.GetOutboundTag()
	perApp = strings.HasPrefix(route.GetRuleTag(), perAppRulePrefix)
	return tag, perApp, d.ohm.GetHandler(tag) != nil
}
