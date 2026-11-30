package dispatcher

import (
	"context"
	"maps"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
)

// Elarni: a change of per-app routing while connected replaces the router's rules in the running
// core (libXray's ReloadRouting). A connection is routed once, when it opens, so one already open
// kept the route of the old rules: an app set to Block went on, and an app moved from Direct to a
// server went on direct until it was restarted. The dispatcher keeps the open connections that a
// per-app rule routed, and after such a change ends those whose per-app decision it changes; the
// app reconnects, and its new connection takes the new rule. Other connections are not touched.

// perAppRulePrefix starts the tags of the per-app rules (PER_APP_RULE_PREFIX of the Rust compiler).
const perAppRulePrefix = "elarni-per-app-"

// openConnection is an open connection that a per-app rule routed.
type openConnection struct {
	// What its first decision saw, kept apart from the session, whose target the outbounds change.
	link *routing_session.Context
	// The outbound that the per-app rule gave it.
	outbound string
	end      func()
	ended    bool // under DefaultDispatcher.rerouting
}

// openConnections holds the open connections that per-app rules routed. Dispatch takes its lock
// for an insert and a delete; nothing is called under it.
type openConnections struct {
	sync.Mutex
	entries map[*openConnection]struct{}
}

// openKey marks the context of a connection that is kept: one that re-enters routing through a
// loopback outbound is the same connection, kept by its first decision.
type openKey struct{}

// dispatchPerApp hands a connection that a per-app rule routed to its outbound, and keeps it
// while the outbound holds it.
func (d *DefaultDispatcher) dispatchPerApp(ctx context.Context, decision *routing_session.Context, handler outbound.Handler, link *transport.Link) {
	if ctx.Value(openKey{}) != nil {
		handler.Dispatch(ctx, link)
		return
	}
	// The outbound returns once its context ends (task.Run), and cutting the link stops the
	// inbound's side of a pipe. The link's ends are taken now: the outbound wraps them as it goes.
	// The context is left to its parent when the dispatch returns: an outbound may hand the
	// connection on (Mux.Cool) and return at once.
	ctx, cancel := context.WithCancel(ctx)
	ctx = context.WithValue(ctx, openKey{}, true)
	reader, writer := link.Reader, link.Writer
	open := &openConnection{link: firstDecision(decision), outbound: handler.Tag(), end: func() {
		cancel()
		common.Interrupt(reader)
		common.Interrupt(writer)
	}}
	d.open.Lock()
	if d.open.entries == nil {
		d.open.entries = map[*openConnection]struct{}{}
	}
	d.open.entries[open] = struct{}{}
	d.open.Unlock()
	defer func() {
		d.open.Lock()
		delete(d.open.entries, open)
		d.open.Unlock()
	}()
	handler.Dispatch(ctx, link)
}

// firstDecision copies what routing reads of a decision, with the process its rules looked up,
// so that the router can be asked again without a lookup while the connection's outbounds
// change the session. Call it from the goroutine that routed.
func firstDecision(link *routing_session.Context) *routing_session.Context {
	kept := &routing_session.Context{}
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

// CloseMovedPerAppConnections ends each open connection that a per-app rule routed and that the
// router's rules now send to another outbound, to an outbound that is gone, or nowhere (Elarni:
// libXray calls it after a live change of the routing rules). The app reconnects, and its new
// connection takes the new rule. Connections that no per-app rule routed, and those whose
// per-app decision is the same, stay as they are. It returns how many it ended.
func (d *DefaultDispatcher) CloseMovedPerAppConnections() int {
	d.rerouting.Lock()
	defer d.rerouting.Unlock()
	d.open.Lock()
	open := make([]*openConnection, 0, len(d.open.entries))
	for connection := range d.open.entries {
		open = append(open, connection)
	}
	d.open.Unlock()
	ended := 0
	for _, connection := range open {
		if connection.ended {
			continue
		}
		if tag, ok := d.routeOf(connection.link); ok && tag == connection.outbound {
			continue
		}
		connection.ended = true
		connection.end()
		ended++
	}
	if ended > 0 {
		errors.LogInfo(context.Background(), "the routing change ended ", ended, " open connections that per-app rules now route elsewhere")
	}
	return ended
}

// routeOf is the outbound the router's rules give a decision, as routedDispatch takes it; ok is
// false when no rule takes it or its outbound does not exist.
func (d *DefaultDispatcher) routeOf(link *routing_session.Context) (string, bool) {
	if d.router == nil {
		return "", false
	}
	route, err := d.router.PickRoute(link)
	if err != nil {
		return "", false
	}
	tag := route.GetOutboundTag()
	if d.ohm.GetHandler(tag) == nil {
		return "", false
	}
	return tag, true
}
