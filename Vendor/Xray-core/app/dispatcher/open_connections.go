package dispatcher

import (
	"context"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/outbound"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
)

// Elarni: a change of per-app routing while connected replaces the router's rules in the running
// core (libXray's ReloadRouting). A connection is routed once, when it opens, so one already open
// kept the route of the old rules: an app set to Block went on, and an app moved from Direct to a
// server went on direct until it was restarted. The dispatcher keeps every open connection the
// router routed, and after such a change ends those whose route it changes where a per-app rule
// gave the old route or gives the new one; the app reconnects, and its new connection takes the
// new rule. A connection whose route no per-app rule gives, before or after, is not touched.
//
// A change of the ordinary rules while connected ends every open connection whose route it changes,
// whichever rule gives it (CloseMovedConnections): one that the user took off a route, or blocked, does
// not go on there. A connection whose new route cannot be told is ended too.

// perAppRulePrefix starts the tags of the per-app rules (PER_APP_RULE_PREFIX of the Rust compiler).
const perAppRulePrefix = "elarni-per-app-"

// openConnection is an open connection that the router routed.
type openConnection struct {
	// What its first decision saw, kept apart from the session, whose target the outbounds change.
	link *routing_session.Context
	// The outbound that the router gave it.
	outbound string
	// A per-app rule gave it that outbound.
	perApp bool
	// The decisions after the first one, of a connection that a loopback outbound sent back in, under
	// the lock of openConnections.
	again []routedAgain
	// What else may ride it, for a UDP flow of an inbound that notes that; nil for others.
	flow *routing.FlowRoute
	// When it last had traffic, for CloseIdlest; only known where OnOpen is set.
	activity signal.Activity
	// Closed once its outbound is done with it.
	gone chan struct{}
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

// routedAgain is a decision after the first, by what it saw and gave: the outbound, and the group whose server that is.
type routedAgain struct {
	link            *routing_session.Context
	outbound, group string
}

// ownerRevocation records one owner-scoped, tag-scoped, or shutdown reaping barrier so dispatches
// that had already pinned/routed before the reap cannot slip past it during registration or
// loopback terminal-owner publication.
type ownerRevocation struct {
	seq    uint64
	filter routing.FlowOwnerFilter
	all    bool
}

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

func isLoopbackHandler(handler outbound.Handler) bool {
	again, ok := handler.(reentering)
	if !ok {
		return false
	}
	_, routed := again.NextInbound()
	return routed
}

// dispatchTracked hands a connection that the router routed to its outbound, and keeps it until
// its link ends. generation and reapSeq are captured before the router snapshot is pinned;
// finishInFlight releases this dispatch's active in-flight watermark once registration/terminal
// publication has completed; perApp says a per-app rule took the decision; ownership is the
// immutable dispatch-time logical owner.
func (d *DefaultDispatcher) dispatchTracked(ctx context.Context, decision *routing_session.Context, generation, reapSeq uint64, finishInFlight func(), perApp bool, ownership routing.FlowOwnership, handler outbound.Handler, link *buf.Link) {
	isLoopback := isLoopbackHandler(handler)
	if kept, _ := ctx.Value(openKey{}).(*openConnection); kept != nil {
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
		d.open.Lock()
		kept.again = append(kept.again, routedAgain{firstDecision(decision), handler.Tag(), ownership.PolicyGroup})
		d.open.Unlock()
		// As below: this decision is by the rules of the first one, and a change since then did not see it.
		if d.generation.Load() != kept.pinnedGeneration && d.recheck(kept) {
			finishInFlight()
			if kept.finishInFlight != nil {
				kept.finishInFlight()
			}
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
			errors.LogInfo(ctx, "the routing change ended a connection that the rules now route elsewhere before it opened")
			return
		}
		finishInFlight()
		if !isLoopback && kept.finishInFlight != nil {
			kept.finishInFlight()
		}
		handler.Dispatch(ctx, link)
		return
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
		flow:             routing.FlowRouteFromContext(ctx),
		gone:             make(chan struct{}),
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
	opened := OnOpen.Load()
	if opened != nil {
		ctx = signal.ContextWithActivity(ctx, &open.activity)
	}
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
		close(open.gone)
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
		errors.LogInfo(ctx, "the routing change ended a connection that the rules now route elsewhere before it opened")
		return
	}
	if !isLoopback {
		finishInFlight()
	}
	if opened != nil {
		(*opened)(ctx)
	}
	handler.Dispatch(ctx, link)
	// A slow app may still be reading the end of a reply that the outbound is done with (proxy/tun's TCPWriter).
	if w, ok := writer.(interface{ Drained(context.Context) }); ok {
		w.Drained(ctx)
	}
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
	case *buf.SizeStatWriter:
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
	kept.NoteResolved(link.Resolved())
	if inbound := link.Inbound; inbound != nil {
		kept.Inbound = &session.Inbound{Source: inbound.Source, Local: inbound.Local, Gateway: inbound.Gateway,
			Tag: inbound.Tag, Owner: inbound.Owner, Name: inbound.Name, User: inbound.User, VlessRoute: inbound.VlessRoute}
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
func (d *DefaultDispatcher) CloseMovedPerAppConnections() int { return len(d.closeMoved(false)) }

// CloseMovedConnections ends each open connection that the router's rules now send elsewhere at any of its
// decisions, or whose route they do not tell, whichever rule gives it (Elarni: libXray calls it after a live
// change of the ordinary rules). Those whose route is the same stay open. It returns how many it ended, and
// wait, which returns when their outbounds are done with them: until then one may still send what it had read
// from the app before. Call wait without the locks that an outbound may take as it ends.
func (d *DefaultDispatcher) CloseMovedConnections() (ended int, wait func()) {
	moved := d.closeMoved(true)
	return len(moved), func() { waitGone(moved, movedOutboundWait) }
}

// waitGone returns when the outbounds of ended connections are done with them. They are cut on the app's side
// already, so an outbound that takes longer has nothing new to send.
func waitGone(ended []*openConnection, atMost time.Duration) {
	timeout := time.NewTimer(atMost)
	defer timeout.Stop()
	for _, connection := range ended {
		select {
		case <-connection.gone:
		case <-timeout.C:
			return
		}
	}
}

// movedOutboundWait bounds how long a change of the rules waits for the outbounds it ended; a test shortens it.
var movedOutboundWait = time.Second

// closeMoved ends the connections that the rules in use move: all of them, or those of per-app rules.
func (d *DefaultDispatcher) closeMoved(all bool) (moved []*openConnection) {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	if all {
		d.rulesRouteGeneration.Store(d.RouteGeneration())
	}
	// Before the list is read: a connection routed by the old rules and put on the list after
	// this read sees the change and checks itself (dispatchTracked).
	generation := d.generation.Add(1)
	if all {
		d.rulesGeneration = generation
	}
	for _, connection := range d.open.list() {
		if d.moved(connection, all) {
			moved = append(moved, connection)
		}
	}
	if len(moved) > 0 {
		errors.LogInfo(context.Background(), "the routing change ended ", len(moved), " open connections that the rules now route elsewhere")
	}
	return moved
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
	d.recordRevocationLocked(ownerRevocation{all: true})
	var ending []*openConnection
	for _, connection := range d.open.list() {
		if !connection.ended {
			connection.ended = true
			ending = append(ending, connection)
		}
	}
	d.rerouting.Unlock()
	endInParts(ending) // without the lock: it may take long
}

func (d *DefaultDispatcher) resetRevocations() {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.revocations = nil
	d.inFlightMu.Lock()
	d.hasRevocations = false
	d.inFlightMu.Unlock()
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
	// Reading hasRevocations under the same inFlightMu critical section as the bucket removal
	// serializes against recordRevocationLocked/pruneRevocationsLocked so a concurrent reap
	// cannot leave a stale revocation behind after the last active dispatch finishes.
	needPrune := removedBucket && d.hasRevocations
	d.inFlightMu.Unlock()
	if needPrune {
		d.rerouting.Lock()
		d.pruneRevocationsLocked()
		d.rerouting.Unlock()
	}
}

func (d *DefaultDispatcher) inFlightBoundsLocked() (oldest uint64, anyActive bool) {
	for seq := range d.inFlight {
		if !anyActive || seq < oldest {
			oldest = seq
			anyActive = true
		}
	}
	return oldest, anyActive
}

// pruneRevocationsLocked drops revocations strictly no longer needed by any active in-flight
// dispatch (clearing all revocations when no dispatch is currently in-flight). Hold d.rerouting.
func (d *DefaultDispatcher) pruneRevocationsLocked() {
	d.inFlightMu.Lock()
	defer d.inFlightMu.Unlock()
	oldest, anyActive := d.inFlightBoundsLocked()
	d.revocations = slices.DeleteFunc(d.revocations, func(rev ownerRevocation) bool {
		return !anyActive || rev.seq <= oldest
	})
	d.hasRevocations = len(d.revocations) > 0
}

func sameRevocationScope(a, b routing.FlowOwnerFilter) bool {
	return a.Role == b.Role &&
		a.PolicyGroup == b.PolicyGroup &&
		a.Balancer == b.Balancer &&
		a.SelectedTag == b.SelectedTag
}

// dominatesGenerationCap reports whether capA matches every generation matched by capB
// (0 means unbounded and dominates any finite cap).
func dominatesGenerationCap(capA, capB uint64) bool {
	return capA == 0 || (capB != 0 && capA >= capB)
}

// recordRevocationLocked records a reaping barrier and advances d.reapSeq BEFORE d.open.list() is
// scanned so any dispatch that pinned before this reap is guaranteed to see d.reapSeq != reapSeq.
// Older revocations are dropped only when strictly subsumed by the newer barrier (identical scope
// and a dominating cap) or pruned against active in-flight dispatches; incomparable
// filters and unrelated owners are never merged.
func (d *DefaultDispatcher) recordRevocationLocked(rev ownerRevocation) {
	seq := d.reapSeq.Add(1)
	rev.seq = seq

	if rev.all {
		d.revocations = []ownerRevocation{rev}
	} else {
		kept := d.revocations[:0]
		for _, existing := range d.revocations {
			if !rev.filter.IsZero() && !existing.filter.IsZero() &&
				sameRevocationScope(existing.filter, rev.filter) &&
				dominatesGenerationCap(rev.filter.MaxGroupGeneration, existing.filter.MaxGroupGeneration) {
				continue
			}
			kept = append(kept, existing)
		}
		d.revocations = append(kept, rev)
	}
	d.pruneRevocationsLocked()
}

func (d *DefaultDispatcher) matchesRevocationLocked(ownership routing.FlowOwnership, sinceSeq uint64) bool {
	for _, rev := range d.revocations {
		if rev.seq <= sinceSeq {
			continue
		}
		if rev.all {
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

// recheck is moved for a connection that a change may have missed, under the lock of a change, as
// the changes since its first decision ask it, and reports whether the connection is ended: the change may have seen it after all.
func (d *DefaultDispatcher) recheck(connection *openConnection) bool {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	return d.moved(connection, connection.pinnedGeneration < d.rulesGeneration) || connection.ended
}

// moved ends the connection when the current rules move it, with all by any rule and else by a
// per-app one, and reports whether they did. Hold d.rerouting.
func (d *DefaultDispatcher) moved(connection *openConnection, all bool) bool {
	if connection.ended {
		return false
	}
	if all {
		if d.keepsRoute(connection) {
			return false
		}
	} else {
		// These rules may look the name up again: the connection still goes to the address it was routed with.
		opened := connection.link.Resolved()
		tag, _, perApp, ok := d.routeOf(connection.link)
		connection.link.NoteResolved(opened)
		if !connection.perApp && !perApp || ok && tag == connection.outbound {
			return false
		}
	}
	connection.ended = true
	d.keepQUICNames(connection)
	connection.end()
	return true
}

// keepQUICNames remembers the names that the QUIC connections of a flow were routed by for their two sockets again,
// before a change of the rules ends the flow: it may have been open for longer than a name is kept, and their next
// packets do not tell it.
func (d *DefaultDispatcher) keepQUICNames(connection *openConnection) {
	link := connection.link
	if link.Inbound == nil {
		return
	}
	keep := func(protocol string, original, target, routeTarget net.Destination) {
		if protocol != "quic" || d.quic.recall(link.Inbound.Source, original) != "" {
			return
		}
		if routeTarget.IsValid() {
			target = routeTarget
		}
		d.quic.remember(link.Inbound.Source, original, target.Address.String())
	}
	if link.Outbound != nil && link.Content != nil {
		keep(link.Content.Protocol, link.Outbound.OriginalTarget, link.Outbound.Target, link.Outbound.RouteTarget)
	}
	if connection.flow != nil {
		for _, peer := range connection.flow.Peers() {
			keep(peer.Protocol, peer.Original, peer.Target, peer.RouteTarget)
		}
	}
}

// keepsRoute reports whether the rules in use certainly send all that the connection carries where it goes: at its
// first decision, at each one after a loopback outbound, and for each other peer of an app socket's flow. A connection
// of a group keeps the server it was given while the rules leave it to that group; another group that uses the same
// server is another route, as its choices and failovers would not reach the connection. Hold d.rerouting.
func (d *DefaultDispatcher) keepsRoute(connection *openConnection) bool {
	d.open.Lock()
	decisions := append([]routedAgain{{connection.link, connection.outbound, connection.owner.PolicyGroup}}, connection.again...)
	d.open.Unlock()
	for _, decision := range decisions {
		if tag, group, told := d.routeAsOpened(decision.link); !told || tag != decision.outbound || group != decision.group {
			return false
		}
	}
	if connection.flow == nil {
		return true
	}
	for _, peer := range connection.flow.Peers() {
		if !d.peerKeepsRoute(connection, peer) {
			return false
		}
	}
	return true
}

// peerKeepsRoute is keepsRoute for a peer that joined the connection's flow: the rules sent it where the flow ended.
func (d *DefaultDispatcher) peerKeepsRoute(connection *openConnection, peer routing.FlowPeer) bool {
	settled, ok := connection.flow.Ownership()
	first := connection.link
	if !ok || first.Inbound == nil {
		return false
	}
	inbound, content := *first.Inbound, session.Content{}
	if first.Content != nil {
		content = *first.Content
	}
	content.Protocol = peer.Protocol
	for range maxReentries {
		from := inbound
		hop := &routing_session.Context{Inbound: &from, Content: &content, Pinned: peer.Pinned,
			Outbound: &session.Outbound{OriginalTarget: peer.Original, Target: peer.Target, RouteTarget: peer.RouteTarget}}
		hop.NoteResolved(peer.Resolved)
		takeProcess(hop, first)
		tag, group, told := d.routeAsOpened(hop)
		// The socket's program is the same for all its peers, and looked up once.
		takeProcess(first, hop)
		if !told {
			return false
		}
		if again, ok := d.ohm.GetHandler(tag).(reentering); ok {
			if next, routed := again.NextInbound(); routed {
				inbound.Tag = next
				continue
			}
		}
		return tag == settled.SelectedTag && group == settled.PolicyGroup
	}
	return false
}

// takeProcess gives to the program that was looked up for from, if one was.
func takeProcess(to, from *routing_session.Context) {
	if pid, name, path, err, ok := from.LookedUpProcess(); ok {
		to.LookupProcess(func() (int, string, string, error) { return pid, name, path, err })
	}
}

// routeAsOpened is routeOf for a decision about a connection that is open; told is false when nothing tells it for
// certain, or the outbound does not exist.
func (d *DefaultDispatcher) routeAsOpened(link *routing_session.Context) (tag, group string, told bool) {
	_, _, _, _, looked := link.LookedUpProcess()
	link.AskAsOpened(true)
	tag, group, _, ok := d.routeOf(link)
	untold := link.Untold()
	link.AskAsOpened(false)
	if !looked {
		// The rules ask for the program only now, and it cannot be found any more.
		_, _, _, err, asked := link.LookedUpProcess()
		untold = untold || asked && err != nil && err != net.ErrNotLocal
	}
	return tag, group, ok && !untold
}

// routeOf is the outbound the router's rules give a decision, as routedDispatch takes it: the
// default outbound when no rule takes it. group is the group whose server that is, if any, and perApp says a per-app
// rule took it; ok is false when the outbound does not exist. It routes no connection: no rule's webhook is told.
func (d *DefaultDispatcher) routeOf(link *routing_session.Context) (tag, group string, perApp, ok bool) {
	if d.router == nil {
		return "", "", false, false
	}
	route, err := d.router.MatchRoute(link)
	if err != nil {
		if handler := d.ohm.GetDefaultHandler(); handler != nil {
			return handler.Tag(), "", false, true
		}
		return "", "", false, false
	}
	tag = route.GetOutboundTag()
	perApp = strings.HasPrefix(route.GetRuleTag(), perAppRulePrefix)
	if of, ok := route.(routing.PolicyRoute); ok {
		group = of.PolicyGroup()
	}
	return tag, group, perApp, d.ohm.GetHandler(tag) != nil
}
