package dns

import (
	"context"
	"crypto/tls"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/transport/internet"
)

// Elarni: a server with no IPv6 still gets the IPv6 traffic of every app that was handed an AAAA
// answer. TCP to it is reset a round trip later, UDP is dropped without a word, and a client with
// no IPv4 fallback waits out its own timeout. With checkIPv6 the outbound finds out whether the
// route of the inbound that asks reaches public IPv6, and while it does not, its AAAA answers
// hold no public address that would leave by that route, so apps use the A answer. A program that
// a per-app rule sends by a route of its own, and that asks itself, keeps them when that route is
// known to carry IPv6: it connects directly, or it is one the check found reaching IPv6.

type ipv6State int

const (
	// not checked yet, or neither family answered: answers stay as they are
	ipv6Unknown ipv6State = iota
	ipv6Alive
	ipv6Dead
)

func (s ipv6State) String() string {
	return [...]string{"not known", "reachable", "not reachable"}[s]
}

// ipv6Service is one public service, at its IPv6 address and at its IPv4 one
type ipv6Service struct{ v6, v4 net.Destination }

// publicIPv6Services are two operators, so that one of them being down or filtered does not decide
// alone. Port 443 and not 53: DNS from an inbound is routed back to this outbound.
func publicIPv6Services() []ipv6Service {
	return []ipv6Service{
		{tcp443("2606:4700:4700::1111"), tcp443("1.1.1.1")},
		{tcp443("2001:4860:4860::8888"), tcp443("8.8.8.8")},
	}
}

func tcp443(ip string) net.Destination {
	return net.TCPDestination(net.ParseAddress(ip), 443)
}

type ipv6Check struct {
	// dial connects to dest along the route of the traffic of the inbound with this tag
	dial func(ctx context.Context, tag string, dest net.Destination) (net.Conn, error)
	// route names the outbound that the traffic of the inbound with this tag to dest, with name as
	// the domain sniffed from it ("" for none), leaves by in the end; "" when routing drops it
	route func(tag string, dest net.Destination, name string) string
	// routePinned optionally routes under ctx's pinned snapshot instead of current mutable state.
	routePinned func(ctx context.Context, tag string, dest net.Destination, name string) string
	// ownRoute is, for the asker of one query, what routing does with the asker's own traffic to
	// dest, with name sniffed from it. nil when routing cannot tell one program from another.
	ownRoute func(from dnsAsker) func(dest net.Destination, name string) askerRoute
	// the services' addresses of each family, which are tried together
	v6, v4 []net.Destination
	// timeout is how long the services of one family have to answer
	timeout time.Duration
	// how long a result stands; the first AAAA answer after that has it checked again
	unknownFor, deadFor, aliveFor time.Duration
	now                           func() time.Time

	// ctx ends with the handler: no check dials through a core that was closed
	ctx     context.Context
	cancel  context.CancelFunc
	unwatch func()
	// probes counts the dials of answers that are still running: it returns at the first answer,
	// so the others end on their own
	probes sync.WaitGroup

	mu sync.Mutex
	// by inbound tag: routing rules tell inbounds apart (default / Recovery / legacy path)
	routes map[string]*ipv6Route
	// Elarni F5: isolated per-context IPv6 check state (e.g. policy groups / fixed exits),
	// scoped by compact routing.DNSContextKey so switching G1 never resets G2 or default.
	contextRoutes    map[ipv6ContextKey]*ipv6Route
	contextBySlot    map[ipv6SlotKey]ipv6ContextKey
	maxContextRoutes int
}

const defaultMaxIPv6ContextRoutes = 16

type ipv6SlotKey struct {
	inbound string
	slot    routing.DNSOwnerSlot
}

type ipv6ContextKey struct {
	inbound string
	ctx     routing.DNSContextKey
}

type ipv6Route struct {
	state ipv6State
	// outbound is the one every service's address was routed to when the result was found, the
	// only one the result speaks for; "" when they were not routed to one
	outbound string
	checked  time.Time
	running  bool
	cancel   context.CancelFunc
}

// dnsAsker is who sent a DNS query, as the DNS outbound sees it. Per-app rules match the program
// that owns a connection's socket, so the asker's own traffic may leave by another route than
// the ordinary one of the inbound the query came in by. The zero value is an asker not known.
type dnsAsker struct {
	// tag is the inbound the query first came in by: the one before a loopback outbound re-entered
	// routing (session.Inbound.OriginTag), or the query's own inbound when none did, as when
	// Windows and Linux send the TUN's queries here by a rule of their own
	tag string
	// source is the address of the query's socket, network the query's network, and server the
	// address the query was sent to: together they find the program that owns that socket
	source, server net.Destination
	network        net.Network
	// owner is that program, where the TUN asked for it as the query arrived; nil elsewhere
	owner *net.SocketOwner
}

// known reports whether routing can be asked for the asker's own route
func (a dnsAsker) known() bool {
	return a.tag != "" && a.source.IsValid() && a.source.Address.Family().IsIP()
}

// askerRoute is what routing does with an asker's own traffic to one address
type askerRoute struct {
	// outbound is the one it leaves by in the end, "" when routing drops it
	outbound string
	// direct tells that outbound connects from this device itself (freedom), not through a server
	// or a proxy
	direct bool
	// byProcess tells that a rule that matches the program that owns the asker's socket took the
	// first decision
	byProcess bool
}

func noOwnRoute(net.Destination, string) askerRoute { return askerRoute{} }

func newIPv6Check(dial func(context.Context, string, net.Destination) (net.Conn, error), route func(string, net.Destination, string) string, ownRoute func(dnsAsker) func(net.Destination, string) askerRoute, services []ipv6Service) *ipv6Check {
	c := &ipv6Check{
		dial:             dial,
		route:            route,
		ownRoute:         ownRoute,
		timeout:          5 * time.Second,
		unknownFor:       30 * time.Second,
		deadFor:          10 * time.Minute,
		aliveFor:         30 * time.Minute,
		now:              time.Now,
		routes:           make(map[string]*ipv6Route),
		contextRoutes:    make(map[ipv6ContextKey]*ipv6Route),
		contextBySlot:    make(map[ipv6SlotKey]ipv6ContextKey),
		maxContextRoutes: defaultMaxIPv6ContextRoutes,
	}
	for _, s := range services {
		c.v6, c.v4 = append(c.v6, s.v6), append(c.v4, s.v4)
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	// Another network or interface may reach IPv6 where the last one did not, or the other way round.
	c.unwatch = internet.OnSocketPathChange(c.forget)
	return c
}

// dialThrough dials as the traffic of an inbound of instance
func dialThrough(instance *core.Instance) func(context.Context, string, net.Destination) (net.Conn, error) {
	return func(ctx context.Context, tag string, dest net.Destination) (net.Conn, error) {
		return core.Dial(session.ContextWithInbound(ctx, &session.Inbound{Tag: tag}), instance, dest)
	}
}

// routeThrough asks router as the dispatcher does: with the dialed address, and with the name a
// TLS client's hello carries as the route target, the way sniffing for routing only sets it. A
// route that ends at a loopback outbound goes on with the routing of its inbound.
func routeThrough(router routing.Router, handlers outbound.Manager) func(string, net.Destination, string) string {
	return func(tag string, dest net.Destination, name string) string {
		if handler, _ := followRoute(router, handlers, tag, net.Destination{}, nil, dest, name); handler != nil {
			return handler.Tag()
		}
		return ""
	}
}

// routePinnedThrough asks router under ctx's pinned snapshot (without firing webhooks) so F5
// IPv6 checks evaluate domain routes coherently with the query's snapshot.
func routePinnedThrough(router routing.Router, handlers outbound.Manager) func(context.Context, string, net.Destination, string) string {
	return func(ctx context.Context, tag string, dest net.Destination, name string) string {
		if handler, _ := followRoutePinned(ctx, router, handlers, tag, net.Destination{}, nil, dest, name); handler != nil {
			return handler.Tag()
		}
		return ""
	}
}

// followRoute is routeThrough's route from the inbound with tag, with source as the connection's
// source: the outbound it ends at, nil when routing drops it. owner, when not nil, is the program
// that owns the connection's socket: the process rules of every hop see it, and look up nothing.
// It also returns whether a rule with a process condition took the first decision.
func followRoute(router routing.Router, handlers outbound.Manager, tag string, source net.Destination, owner func() (int, string, string, error), dest net.Destination, name string) (outbound.Handler, bool) {
	return followRoutePinned(nil, router, handlers, tag, source, owner, dest, name)
}

func followRoutePinned(pinnedCtx context.Context, router routing.Router, handlers outbound.Manager, tag string, source net.Destination, owner func() (int, string, string, error), dest net.Destination, name string) (outbound.Handler, bool) {
	ob := &session.Outbound{Target: dest}
	content := &session.Content{}
	if name != "" {
		ob.RouteTarget = net.Destination{Network: dest.Network, Address: net.DomainAddress(name), Port: dest.Port}
		content.Protocol = "tls"
	}
	var pinned any
	if pinnedCtx != nil {
		pinned = routing.PinnedFromContext(pinnedCtx)
	}
	byProcess := false
	// a loopback that leads back to itself is dropped by no rule, so the hops are counted
	for hop := range 8 {
		ctx := &routing_session.Context{Inbound: &session.Inbound{Tag: tag, Source: source}, Outbound: ob, Content: content, Pinned: pinned}
		if owner != nil {
			ctx.LookupProcess(owner)
		}
		var route routing.Route
		var err error
		if pinned != nil {
			if matcher, ok := router.(interface {
				MatchPinnedRoute(routing.Context) (routing.Route, error)
			}); ok {
				route, err = matcher.MatchPinnedRoute(ctx)
			} else {
				route, err = router.PickRoute(ctx)
			}
		} else if matcher, ok := router.(interface {
			MatchRoute(routing.Context) (routing.Route, error)
		}); ok {
			route, err = matcher.MatchRoute(ctx)
		} else {
			route, err = router.PickRoute(ctx)
		}
		var handler outbound.Handler
		if err == nil {
			if hop == 0 {
				matched, ok := route.(interface{ MatchedProcess() bool }) // app/router
				byProcess = ok && matched.MatchedProcess()
			}
			// the dispatcher drops traffic to an outbound that does not exist
			if handler = handlers.GetHandler(route.GetOutboundTag()); handler == nil {
				return nil, byProcess
			}
		} else if handler = handlers.GetDefaultHandler(); handler == nil {
			return nil, byProcess
		}
		holder, ok := handler.(interface{ GetOutbound() proxy.Outbound })
		if !ok {
			return handler, byProcess
		}
		next, ok := holder.GetOutbound().(interface{ InboundTag() string }) // proxy/loopback
		if !ok {
			return handler, byProcess
		}
		tag = next.InboundTag()
	}
	return nil, byProcess
}

// directOutbound reports whether handler connects from this device itself, as a freedom outbound
// does, rather than through a server or a proxy
func directOutbound(handler outbound.Handler) bool {
	holder, ok := handler.(interface{ GetOutbound() proxy.Outbound })
	if !ok {
		return false
	}
	_, direct := holder.GetOutbound().(*freedom.Handler)
	return direct
}

// ownRouteThrough asks router for the route of an asker's own traffic as the dispatcher routes
// it: from the inbound the query first came in by, with the query socket's source, and with the
// program that owns that socket for the process rules. find (net.FindProcess) looks the program
// up by the query's own socket, once per answer, and only while router has process rules. nil
// when router cannot tell whether it has them.
func ownRouteThrough(router routing.Router, handlers outbound.Manager, find func(network, srcIP string, srcPort uint16, dstIP string, dstPort uint16) (int, string, string, error)) func(dnsAsker) func(net.Destination, string) askerRoute {
	rules, ok := router.(interface{ HasProcessRules() bool }) // app/router
	if !ok {
		return nil
	}
	return func(from dnsAsker) func(net.Destination, string) askerRoute {
		var network string
		switch from.network {
		case net.Network_TCP:
			network = "tcp"
		case net.Network_UDP:
			network = "udp"
		default:
			return noOwnRoute
		}
		if !rules.HasProcessRules() {
			return noOwnRoute
		}
		var serverIP string
		var serverPort uint16
		if from.server.IsValid() && from.server.Address.Family().IsIP() {
			serverIP, serverPort = from.server.Address.IP().String(), uint16(from.server.Port)
		}
		lookUp := func() (int, string, string, error) {
			return find(network, from.source.Address.IP().String(), uint16(from.source.Port), serverIP, serverPort)
		}
		if from.owner != nil {
			lookUp = from.owner.Find
		}
		pid, name, path, err := lookUp()
		// an asker whose program is not found is answered as one that is not known
		if err != nil {
			return noOwnRoute
		}
		owner := func() (int, string, string, error) { return pid, name, path, nil }
		return func(dest net.Destination, domain string) askerRoute {
			handler, byProcess := followRoute(router, handlers, from.tag, from.source, owner, dest, domain)
			if handler == nil {
				return askerRoute{byProcess: byProcess}
			}
			return askerRoute{outbound: handler.Tag(), direct: directOutbound(handler), byProcess: byProcess}
		}
	}
}

// close ends the checks: a running one stops dialing, and no other starts
func (c *ipv6Check) close() {
	c.cancel()
	c.unwatch()
	c.mu.Lock()
	var cancels []context.CancelFunc
	for _, r := range c.contextRoutes {
		if r.cancel != nil {
			cancels = append(cancels, r.cancel)
		}
	}
	c.contextRoutes = nil
	c.contextBySlot = nil
	c.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// forget drops every result (physical network path changed for all exits). A check that is running
// finds its route gone when it ends, so its result, from the path before, is dropped too.
func (c *ipv6Check) forget() {
	c.mu.Lock()
	var cancels []context.CancelFunc
	if len(c.routes) != 0 {
		c.routes = make(map[string]*ipv6Route)
	}
	for _, r := range c.contextRoutes {
		if r.cancel != nil {
			cancels = append(cancels, r.cancel)
		}
	}
	if len(c.contextRoutes) != 0 {
		c.contextRoutes = make(map[ipv6ContextKey]*ipv6Route)
	}
	if len(c.contextBySlot) != 0 {
		c.contextBySlot = make(map[ipv6SlotKey]ipv6ContextKey)
	}
	c.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
}

// forgetDefault drops only default/Recovery route results (c.routes), preserving isolated
// policy-group IPv6 states in c.contextRoutes (Elarni F5).
func (c *ipv6Check) forgetDefault() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.routes) != 0 {
		c.routes = make(map[string]*ipv6Route)
	}
}

// reachable is ips without the public IPv6 addresses that the traffic of the inbound with tag
// would carry to the outbound the check found without public IPv6. An address that routing sends
// elsewhere, by the name or by the address, stays, and so does one that from, the asker, reaches
// by a route of its own that carries IPv6 (see carries).
func (c *ipv6Check) reachable(tag, domain string, ips []net.IP, from dnsAsker) []net.IP {
	return c.reachableContext(nil, tag, domain, ips, from, routing.DNSContextKey{})
}

func (c *ipv6Check) reachableContext(now context.Context, tag, domain string, ips []net.IP, from dnsAsker, key routing.DNSContextKey) []net.IP {
	// a lookup with no public IPv6 in it, every one under an IPv4 preference, starts no check
	if !slices.ContainsFunc(ips, publicIPv6) {
		return ips
	}
	var dead string
	if useIsolatedIPv6Context(now, key) {
		dead = c.deadOutboundContext(tag, key)
	} else {
		dead = c.deadOutbound(tag)
	}
	if dead == "" {
		return ips
	}
	name := strings.ToLower(strings.TrimSuffix(domain, "."))
	// the asker's own route, asked for when the first address is about to be dropped
	var own func(net.Destination, string) askerRoute
	// a new slice: ips may belong to the resolver's cache
	kept := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if publicIPv6(ip) {
			dest := net.TCPDestination(net.IPAddress(ip), 443)
			var picked string
			if c.routePinned != nil && now != nil {
				picked = c.routePinned(now, tag, dest, name)
			} else {
				picked = c.route(tag, dest, name)
			}
			if picked == dead {
				if own == nil {
					own = c.ownRouteOf(from)
				}
				if !c.carries(own(dest, name), dead) {
					continue
				}
			}
		}
		kept = append(kept, ip)
	}
	return kept
}

func useIsolatedIPv6Context(now context.Context, key routing.DNSContextKey) bool {
	if key.IsZero() {
		return false
	}
	return key.PinEgress() || (key.Member != "" && routing.DNSEgressPinnedFromContext(now))
}

func isStaleDNSContextKey(incoming, existing routing.DNSContextKey) bool {
	if incoming.NetworkGeneration < existing.NetworkGeneration {
		return true
	}
	if incoming.NetworkGeneration > existing.NetworkGeneration {
		return false
	}
	return incoming.OwnerGeneration < existing.OwnerGeneration
}

// carries reports whether an asker's own route is known to carry public IPv6: a rule that matches
// the asker's program picked it, and it ends at an outbound that connects directly or one the
// check found reaching public IPv6, and not at one the check found without it (dead among them).
// The check knows nothing of any other outbound, another server or a local proxy, so the asker is
// answered as the route without IPv6 is.
func (c *ipv6Check) carries(own askerRoute, dead string) bool {
	if !own.byProcess || own.outbound == "" || own.outbound == dead {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	alive := false
	checkRoute := func(r *ipv6Route) (deadFound bool) {
		if r.outbound != own.outbound {
			return false
		}
		switch r.state {
		case ipv6Dead:
			return true
		case ipv6Alive:
			alive = true
		}
		return false
	}
	for _, r := range c.routes {
		if checkRoute(r) {
			return false
		}
	}
	for _, r := range c.contextRoutes {
		if checkRoute(r) {
			return false
		}
	}
	return own.direct || alive
}

// ownRouteOf is the asker's own route, noOwnRoute when routing cannot be asked for it
func (c *ipv6Check) ownRouteOf(from dnsAsker) func(net.Destination, string) askerRoute {
	if c.ownRoute == nil || !from.known() {
		return noOwnRoute
	}
	return c.ownRoute(from)
}

// publicIPv6 tells an address of the IPv6 Internet, which the check speaks for, from every other:
// of the LAN, of this device, of FakeDNS, of a NAT64 prefix. 2000::/3 is all the global unicast
// space in use. 2001:db8::/32 and 3fff::/20 in it are for documentation, and are what a test
// network without the Internet uses.
func publicIPv6(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0]&0xe0 == 0x20 &&
		!(ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8) &&
		!(ip[0] == 0x3f && ip[1] == 0xff && ip[2]&0xf0 == 0)
}

// deadOutbound is the outbound through which the traffic of the inbound with tag does not reach
// public IPv6, as far as is known now, or "". It starts a check when nothing is known or the
// result is old, and never waits: until the first check ends, answers are what they were without
// it.
func (c *ipv6Check) deadOutbound(tag string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.routes[tag]
	if r == nil {
		r = new(ipv6Route)
		c.routes[tag] = r
	}
	if !r.running && c.ctx.Err() == nil && (r.checked.IsZero() || c.now().Sub(r.checked) >= c.standsFor(r.state)) {
		r.running = true
		go c.run(tag, r)
	}
	if r.state != ipv6Dead {
		return ""
	}
	return r.outbound
}

func (c *ipv6Check) standsFor(state ipv6State) time.Duration {
	switch state {
	case ipv6Alive:
		return c.aliveFor
	case ipv6Dead:
		return c.deadFor
	}
	return c.unknownFor
}

func (c *ipv6Check) effectiveMaxContextRoutesLocked() int {
	if c.maxContextRoutes <= 0 {
		return defaultMaxIPv6ContextRoutes
	}
	return c.maxContextRoutes
}

// deadOutboundContext returns the confirmed IPv6-dead outbound for (tag, key), starting a
// context-scoped probe when unknown or stale. Switching one owner supersedes only that owner's
// slot, whichever rule set it was in; other owners and default routes are never reset.
func (c *ipv6Check) deadOutboundContext(tag string, key routing.DNSContextKey) string {
	ck := ipv6ContextKey{inbound: tag, ctx: key}
	sk := ipv6SlotKey{inbound: tag, slot: upstreamSlotOf(key)}

	c.mu.Lock()
	if c.ctx.Err() != nil {
		c.mu.Unlock()
		return ""
	}
	if c.contextRoutes == nil {
		c.contextRoutes = make(map[ipv6ContextKey]*ipv6Route)
	}
	if c.contextBySlot == nil {
		c.contextBySlot = make(map[ipv6SlotKey]ipv6ContextKey)
	}

	var cancels []context.CancelFunc
	if prevKey, hasPrev := c.contextBySlot[sk]; hasPrev && prevKey != ck {
		if isStaleDNSContextKey(key, prevKey.ctx) {
			c.mu.Unlock()
			return ""
		}
		if prev := c.contextRoutes[prevKey]; prev != nil && prev.cancel != nil {
			cancels = append(cancels, prev.cancel)
		}
		delete(c.contextRoutes, prevKey)
		delete(c.contextBySlot, sk)
	}
	for existingKey, existingRoute := range c.contextRoutes {
		if existingKey.ctx.NetworkGeneration < key.NetworkGeneration {
			if existingRoute != nil && existingRoute.cancel != nil {
				cancels = append(cancels, existingRoute.cancel)
			}
			delete(c.contextRoutes, existingKey)
			existingSlot := ipv6SlotKey{inbound: existingKey.inbound, slot: upstreamSlotOf(existingKey.ctx)}
			if c.contextBySlot[existingSlot] == existingKey {
				delete(c.contextBySlot, existingSlot)
			}
		}
	}

	r := c.contextRoutes[ck]
	if r == nil {
		if len(c.contextRoutes) >= c.effectiveMaxContextRoutesLocked() {
			c.mu.Unlock()
			for _, cancel := range cancels {
				cancel()
			}
			return ""
		}
		r = new(ipv6Route)
		c.contextRoutes[ck] = r
		c.contextBySlot[sk] = ck
	}
	if !r.running && (r.checked.IsZero() || c.now().Sub(r.checked) >= c.standsFor(r.state)) {
		probeCtx, probeCancel := context.WithCancel(c.ctx)
		r.running = true
		r.cancel = probeCancel
		go c.runContext(probeCtx, probeCancel, tag, key, r)
	}
	dead := ""
	if r.state == ipv6Dead {
		dead = r.outbound
	}
	c.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return dead
}

func (c *ipv6Check) runContext(probeCtx context.Context, probeCancel context.CancelFunc, tag string, key routing.DNSContextKey, r *ipv6Route) {
	defer probeCancel()
	via := key.Member
	if via == "" {
		via = c.probeRoute(tag)
	}
	state := ipv6Unknown
	if via != "" {
		dialBase := routing.ContextWithDNSContext(probeCtx, key)
		if !key.Owner.IsZero() {
			dialBase = routing.ContextWithFlowOwner(dialBase, key.Owner)
		}
		if key.PinEgress() || key.Member != "" {
			dialBase = session.SetForcedOutboundTagToContext(dialBase, key.Member)
		}
		state = c.checkWith(dialBase, tag)
	}
	c.mu.Lock()
	was := r.state
	r.state, r.outbound, r.checked, r.running, r.cancel = state, via, c.now(), false, nil
	c.mu.Unlock()
	if was != state {
		errors.LogInfo(context.Background(), "public IPv6 for traffic of inbound ", tag, " through ", via, " is ", state)
	}
}

func (c *ipv6Check) run(tag string, r *ipv6Route) {
	via := c.probeRoute(tag)
	state := ipv6Unknown
	if via != "" {
		state = c.check(tag)
	}
	c.mu.Lock()
	was := r.state
	r.state, r.outbound, r.checked, r.running = state, via, c.now(), false
	c.mu.Unlock()
	if was != state {
		errors.LogInfo(context.Background(), "public IPv6 for traffic of inbound ", tag, " through ", via, " is ", state)
	}
}

// probeRoute is the outbound that every service's address is routed to from tag, or "". Only
// answers that come through one outbound speak for it: IPv4 that works elsewhere does not tell a
// server without IPv6 from a tunnel that is down.
func (c *ipv6Check) probeRoute(tag string) string {
	via := ""
	for _, dest := range slices.Concat(c.v6, c.v4) {
		switch picked := c.route(tag, dest, ""); {
		case picked == "", via != "" && picked != via:
			errors.LogInfo(context.Background(), "public IPv6 for traffic of inbound ", tag, " is not checked: the services are not routed to one outbound")
			return ""
		default:
			via = picked
		}
	}
	return via
}

func (c *ipv6Check) check(tag string) ipv6State {
	return c.checkWith(c.ctx, tag)
}

func (c *ipv6Check) checkWith(baseCtx context.Context, tag string) ipv6State {
	// IPv6 first: with a server that has it, the check ends here
	if c.answersWith(baseCtx, tag, c.v6) {
		return ipv6Alive
	}
	// only IPv4 to the same services tells a server without IPv6 from a tunnel that is down
	if !c.answersWith(baseCtx, tag, c.v4) {
		return ipv6Unknown
	}
	// The route works now. IPv6 gets its second try, in case it failed above because the proxy was
	// still connecting.
	if c.answersWith(baseCtx, tag, c.v6) {
		return ipv6Alive
	}
	return ipv6Dead
}

// answers reports whether one of dests began a TLS handshake in time
func (c *ipv6Check) answers(tag string, dests []net.Destination) bool {
	return c.answersWith(c.ctx, tag, dests)
}

func (c *ipv6Check) answersWith(baseCtx context.Context, tag string, dests []net.Destination) bool {
	if baseCtx.Err() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(baseCtx, c.timeout)
	defer cancel()
	results := make(chan bool, len(dests))
	for _, dest := range dests {
		c.probes.Add(1)
		go func() {
			defer c.probes.Done()
			results <- c.answered(ctx, tag, dest)
		}()
	}
	for range dests {
		if <-results {
			return true
		}
	}
	return false
}

func (c *ipv6Check) answered(ctx context.Context, tag string, dest net.Destination) bool {
	if orig := session.ContentFromContext(ctx); orig != nil {
		copied := *orig
		copied.Attributes = maps.Clone(orig.Attributes)
		ctx = session.ContextWithContent(ctx, &copied)
	}
	conn, err := c.dial(ctx, tag, dest)
	if err != nil {
		return false
	}
	defer conn.Close()
	// A proxy tells of a connect that failed at its far end only by closing, so the service has to
	// speak: a TLS hello gets its answer. The handshake ends at the first bytes of it, and nothing
	// is trusted or sent after them. An IP address as the name is not sent either. HandshakeContext
	// closes conn when ctx ends.
	peer := &firstAnswer{Conn: conn}
	_ = tls.Client(peer, &tls.Config{ServerName: dest.Address.IP().String()}).HandshakeContext(ctx)
	return peer.handshake
}

// firstAnswer ends the connection for its reader after the first bytes, and tells whether they
// begin a TLS handshake record. Anything else is not the service: a blackhole's HTTP 403, or a
// captive portal, written by a proxy or a router on the way.
type firstAnswer struct {
	net.Conn
	// came and handshake are only read after the handshake, in the goroutine that ran it
	came, handshake bool
}

func (c *firstAnswer) Read(b []byte) (int, error) {
	if c.came {
		return 0, io.EOF
	}
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.came = true
		c.handshake = b[0] == 0x16 // the content type of a TLS handshake record
	}
	return n, err
}
