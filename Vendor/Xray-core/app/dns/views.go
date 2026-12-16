package dns

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
)

var (
	_ dns.ContextClient        = (*DNS)(nil)
	_ dns.ContextClient        = standby{}
	_ dns.PolicyContextRetirer = (*DNS)(nil)
	_ dns.PathMover            = (*DNS)(nil)
)

const (
	// DefaultMaxDNSContexts bounds active F5 DNS contexts across a core's DNS views.
	DefaultMaxDNSContexts = 16
	// DefaultMaxRetiringDNSContexts bounds concurrently draining retired F5 DNS contexts.
	DefaultMaxRetiringDNSContexts = 16
)

// Elarni: a core that holds the rules of several tunnels (app/router/rule_sets.go) holds a DNS
// for each, as each tunnel would have started with its own: its name servers, their caches and
// connections, its static hosts and its strategy. Nothing is shared between two of them, not
// the cache of a name server both name either: by another rule set the same name server is
// reached by another path, and may answer otherwise. What one of them sends, the queries to its
// name servers, is routed by its own rule set (routing.ContextWithRuleSet), in use or not.
//
// Under F5 (PER_RULE_ROUTING_PLAN §2.3 & §2.5), each view further isolates runtime DNS state
// (answer/negative/CNAME caches, singleflight coalescing, and DoH/UDP/TCP/QUIC transports) by
// compact comparable routing.DNSContextKey while sharing immutable hosts, domain matchers,
// expected/unexpected IP matchers, and the single FakeDNS mapping pool.
//
// The core's DNS feature is the one of the tunnel's own rules. It holds the others, starts and
// closes them, and answers for all where the core asks about its DNS as a whole.

// NewView makes the DNS of the rule set named name, from the DNS section its tunnel would have
// started with. It starts and ends with s.
func (s *DNS) NewView(name string, config *Config) (*DNS, error) {
	if s.parent != nil {
		return nil, errors.New("the DNS of a rule set has none of its own")
	}
	if name == "" {
		return nil, errors.New("the DNS of a rule set is named as the set")
	}
	if config.Script != "" {
		return nil, errors.New("a DNS script answers by itself: it has no rule sets")
	}
	s.Lock()
	defer s.Unlock()
	if s.closed {
		return nil, errors.New("the DNS is closed")
	}
	if s.views[name] != nil {
		return nil, errors.New("the rule set ", name, " has its DNS")
	}
	view, err := New(routing.ContextWithRuleSet(s.ctx, name), config)
	if err != nil {
		return nil, err
	}
	view.parent = s
	if s.pool == nil {
		s.pool = newContextPool()
	}
	view.pool = s.pool
	for _, client := range view.clients {
		// The fake addresses are the tunnel's (one pool for all its rule sets): a tunnel without
		// them has left such a name server with nothing to answer with.
		if fake, ok := client.server.(*FakeDNSServer); ok && fake.fakeDNSEngine == nil {
			view.Close()
			return nil, errors.New("the DNS of the rule set ", name, " gives fake addresses, and the tunnel has no FakeDNS")
		}
	}
	if s.started {
		if err := view.Start(); err != nil {
			view.Close()
			return nil, err
		}
	}
	if s.views == nil {
		s.views = make(map[string]*DNS)
	}
	s.views[name] = view
	return view, nil
}

// every is s with the DNS of every rule set it holds.
func (s *DNS) every() []*DNS {
	s.Lock()
	defer s.Unlock()
	all := make([]*DNS, 0, 1+len(s.views))
	all = append(all, s)
	for _, view := range s.views {
		all = append(all, view)
	}
	return all
}

// standby is a DNS for the lookups a server that stands by is checked with.
type standby struct{ *DNS }

// LookupIP implements dns.Client. The answer is given to no app: it is not recorded as one.
func (s standby) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookupIP(domain, option, false)
}

// LookupIPContext implements dns.ContextClient for standby lookups (not recorded as app answers).
func (s standby) LookupIPContext(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookupIPContext(ctx, domain, option, false)
}

// Standby returns s for the lookups made to check a server that stands by while another is in
// use: they ask what s asks and answer as it does, and their answers are not recorded as given
// to an app (answers.go), which got none of them.
func (s *DNS) Standby() dns.Client { return standby{s} }

// unbound tells that ctx carries no rule set: a DNS made without one is the tunnel's own.
func unbound(ctx context.Context) bool {
	_, bound := routing.RuleSetFromContext(ctx)
	return !bound
}

// PathMoved implements dns.PathMover: the queries of this DNS, the tunnel's own or one rule set's, go by
// another server from now. Its connections to its name servers were made through the server before:
// they are retired as after a change of the network (nameserver.go), so new queries go by the server
// the traffic goes by, and the queries on their way are still answered.
// Policy-group isolated contexts pinned to their own independent exits are left untouched.
func (s *DNS) PathMoved() {
	for _, client := range s.clients {
		if server, ok := client.server.(interface{ retire(time.Duration) }); ok {
			server.retire(pathChangeGrace)
		}
	}
	if pool := s.contextPoolIfPresent(); pool != nil {
		pool.retireRecoveryForView(s)
	}
}

// DropView closes and forgets the DNS of the rule set named name: of one that could not be
// installed, and routes nothing.
func (s *DNS) DropView(name string) {
	s.Lock()
	view := s.views[name]
	delete(s.views, name)
	s.Unlock()
	if view != nil {
		view.Close()
	}
}

// SetMaxContexts sets the active F5 DNS context admission cap on the root DNS pool.
// A non-positive value restores DefaultMaxDNSContexts.
func (s *DNS) SetMaxContexts(limit int) {
	pool := s.contextPool()
	pool.mu.Lock()
	if limit <= 0 {
		pool.maxContexts = DefaultMaxDNSContexts
	} else {
		pool.maxContexts = limit
	}
	pool.mu.Unlock()
}

// SetContextDrainGrace overrides how long retired F5 DNS contexts with in-flight lookups drain
// before being forcibly closed. A non-positive value follows pathChangeGrace.
func (s *DNS) SetContextDrainGrace(grace time.Duration) {
	pool := s.contextPool()
	pool.mu.Lock()
	pool.drainGrace = grace
	pool.mu.Unlock()
}

// ActiveContextCount reports how many isolated F5 DNS contexts are currently active.
func (s *DNS) ActiveContextCount() int {
	pool := s.contextPoolIfPresent()
	if pool == nil {
		return 0
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return len(pool.active)
}

// RetiringContextCount reports how many superseded F5 DNS contexts are currently draining.
func (s *DNS) RetiringContextCount() int {
	pool := s.contextPoolIfPresent()
	if pool == nil {
		return 0
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	return len(pool.retiring)
}

// RetirePolicyGroup implements dns.PolicyContextRetirer: retires isolated F5 contexts belonging
// to policyGroup with OwnerGeneration < beforeGeneration (or all generations when beforeGeneration == 0).
func (s *DNS) RetirePolicyGroup(policyGroup string, beforeGeneration uint64) {
	if policyGroup == "" {
		return
	}
	if pool := s.contextPoolIfPresent(); pool != nil {
		pool.retirePolicyGroup(policyGroup, beforeGeneration)
	}
}

// RetireRuleSet implements dns.PolicyContextRetirer: retires isolated F5 contexts belonging to
// ruleSet after a global Recovery move switches away from that rule set.
func (s *DNS) RetireRuleSet(ruleSet string) {
	if pool := s.contextPoolIfPresent(); pool != nil {
		pool.retireRuleSet(ruleSet)
	}
}

// LookupIPContext implements dns.ContextClient: resolves domain inside the isolated F5 DNS
// context carried on ctx (or falls back to the base view when ctx carries no F5 context).
func (s *DNS) LookupIPContext(ctx context.Context, domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.lookupIPContext(ctx, domain, option, true)
}

func (s *DNS) lookupIPContext(ctx context.Context, domain string, option dns.IPOption, record bool) ([]net.IP, uint32, error) {
	if s.script != nil {
		return s.lookupIP(domain, option, record)
	}
	// Break recursive bootstrap lookups triggered from inside an isolated resolver dial.
	if ctx != nil && ctx.Value(ownLinkKey{}) != nil {
		return s.lookupIP(domain, option, record)
	}
	key, ok := s.dnsContextKeyFromLookup(ctx)
	if !ok {
		return s.lookupIP(domain, option, record)
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, 0, ctx.Err()
	}
	dc, clients, err := s.contextPool().acquire(s, ctx, key)
	if err != nil {
		return nil, 0, err
	}
	defer dc.release()

	lookupCtx, cancel := mergeLookupContext(dc.ctx, ctx)
	defer cancel()
	return s.lookupIPWith(lookupCtx, clients, domain, option, record)
}

func (s *DNS) handlerIncarnation(tag string) uint64 {
	if tag == "" {
		return 0
	}
	root := s
	if root.parent != nil {
		root = root.parent
	}
	root.Lock()
	ohm := root.ohm
	root.Unlock()
	if ohm == nil {
		return 0
	}
	if provider, ok := ohm.(interface{ TagIncarnation(string) (uint64, bool) }); ok {
		if inc, present := provider.TagIncarnation(tag); present {
			return inc
		}
	}
	return 0
}

func (s *DNS) dnsContextKeyFromLookup(ctx context.Context) (routing.DNSContextKey, bool) {
	if key, ok := routing.DNSContextFromContext(ctx); ok {
		return key, true
	}
	if ctx == nil {
		return routing.DNSContextKey{}, false
	}
	owner, hasOwner := routing.FlowOwnerFromContext(ctx)
	pp := routing.PolicyPinnedFromContext(ctx)
	var p routing.Pinned
	if pp != nil {
		p = pp
	} else if pinned, ok := routing.PinnedFromContext(ctx).(routing.Pinned); ok && pinned != nil {
		p = pinned
	}

	if hasOwner {
		switch owner.Role {
		case routing.FlowOwnerPolicyGroup:
			if pp != nil {
				if sel, found := pp.PolicySelection(owner.PolicyGroup); found {
					return routing.DNSContextKey{
						View:              pp.RuleSet(),
						RuleSet:           pp.RuleSet(),
						Owner:             owner,
						Member:            sel.EffectiveTag,
						OwnerGeneration:   sel.Generation,
						NetworkGeneration: internet.PathGeneration(),
					}, true
				}
			}
			return routing.DNSContextKey{}, false
		case routing.FlowOwnerFixed:
			selectedTag := ""
			if outbounds := session.OutboundsFromContext(ctx); len(outbounds) > 0 {
				for i := len(outbounds) - 1; i >= 0; i-- {
					if outbounds[i] != nil && outbounds[i].Tag != "" {
						selectedTag = outbounds[i].Tag
						break
					}
				}
			}
			if selectedTag == "" {
				return routing.DNSContextKey{}, false
			}
			var ruleSet string
			if pp != nil {
				ruleSet = pp.RuleSet()
			} else if p != nil {
				ruleSet = p.RuleSet()
			}
			return routing.DNSContextKey{
				View:              ruleSet,
				RuleSet:           ruleSet,
				Owner:             owner,
				Member:            selectedTag,
				OwnerGeneration:   s.handlerIncarnation(selectedTag),
				NetworkGeneration: internet.PathGeneration(),
			}, true
		case routing.FlowOwnerDirect:
			if p == nil {
				return routing.DNSContextKey{}, false
			}
			return routing.DNSContextKey{
				View:              p.RuleSet(),
				RuleSet:           p.RuleSet(),
				Owner:             owner,
				NetworkGeneration: internet.PathGeneration(),
			}, true
		case routing.FlowOwnerRecovery:
			if pp != nil {
				bal := owner.Balancer
				if bal == "" {
					bal = pp.RecoveryBalancer()
				}
				return routing.DNSContextKey{
					View:              pp.RuleSet(),
					RuleSet:           pp.RuleSet(),
					Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: bal},
					Member:            pp.RecoveryMember(),
					OwnerGeneration:   pp.RecoverySequence(),
					NetworkGeneration: internet.PathGeneration(),
				}, true
			}
			if p != nil {
				return routing.DNSContextKey{
					View:              p.RuleSet(),
					RuleSet:           p.RuleSet(),
					Owner:             owner,
					OwnerGeneration:   p.Move(),
					NetworkGeneration: internet.PathGeneration(),
				}, true
			}
			return routing.DNSContextKey{}, false
		}
	}

	if pp != nil {
		return routing.DNSContextKey{
			View:              pp.RuleSet(),
			RuleSet:           pp.RuleSet(),
			Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery, Balancer: pp.RecoveryBalancer()},
			Member:            pp.RecoveryMember(),
			OwnerGeneration:   pp.RecoverySequence(),
			NetworkGeneration: internet.PathGeneration(),
		}, true
	}
	if p != nil {
		return routing.DNSContextKey{
			View:              p.RuleSet(),
			RuleSet:           p.RuleSet(),
			Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerRecovery},
			OwnerGeneration:   p.Move(),
			NetworkGeneration: internet.PathGeneration(),
		}, true
	}
	return routing.DNSContextKey{}, false
}

func mergeLookupContext(base, caller context.Context) (context.Context, context.CancelFunc) {
	if caller == nil {
		return base, func() {}
	}
	ctx := probe.DNSContext(base, caller)
	if routing.SkipSystemDNSFromContext(caller) {
		ctx = routing.ContextWithSkipSystemDNS(ctx, true)
	}
	var cancel context.CancelFunc
	if deadline, ok := caller.Deadline(); ok {
		ctx, cancel = context.WithDeadline(ctx, deadline)
	} else {
		ctx, cancel = context.WithCancel(ctx)
	}
	if caller.Done() != nil {
		stop := context.AfterFunc(caller, cancel)
		return ctx, func() {
			stop()
			cancel()
		}
	}
	return ctx, cancel
}

func (s *DNS) contextPool() *contextPool {
	root := s
	if root.parent != nil {
		root = root.parent
	}
	root.Lock()
	if root.pool == nil {
		root.pool = newContextPool()
	}
	pool := root.pool
	root.Unlock()
	return pool
}

func (s *DNS) contextPoolIfPresent() *contextPool {
	root := s
	if root.parent != nil {
		root = root.parent
	}
	root.Lock()
	pool := root.pool
	root.Unlock()
	return pool
}

func (s *DNS) retireOnPathChange(grace time.Duration) {
	if pool := s.contextPoolIfPresent(); pool != nil {
		pool.retireOnPathChange(grace)
	}
}

// contextPool owns the bounded active and draining F5 DNS contexts for a root DNS and all its
// rule-set views. Lock ordering: pool.mu -> dnsContext.mu only, never reverse.
type contextPool struct {
	mu            sync.Mutex
	active        map[routing.DNSContextKey]*dnsContext
	bySlot        map[routing.DNSOwnerSlot]*dnsContext
	retiring      map[*dnsContext]struct{}
	retiringOrder []*dnsContext
	maxContexts   int
	maxRetiring   int
	drainGrace    time.Duration
	closed        bool
}

func newContextPool() *contextPool {
	return &contextPool{
		active:      make(map[routing.DNSContextKey]*dnsContext),
		bySlot:      make(map[routing.DNSOwnerSlot]*dnsContext),
		retiring:    make(map[*dnsContext]struct{}),
		maxContexts: DefaultMaxDNSContexts,
		maxRetiring: DefaultMaxRetiringDNSContexts,
	}
}

func (p *contextPool) effectiveMaxContextsLocked() int {
	if p.maxContexts <= 0 {
		return DefaultMaxDNSContexts
	}
	return p.maxContexts
}

func (p *contextPool) effectiveMaxRetiringLocked() int {
	if p.maxRetiring <= 0 {
		return DefaultMaxRetiringDNSContexts
	}
	return p.maxRetiring
}

func (p *contextPool) effectiveDrainGraceLocked() time.Duration {
	if p.drainGrace > 0 {
		return p.drainGrace
	}
	return pathChangeGrace
}

// isStaleContextKey reports whether incoming is strictly older than existing within the same slot.
func isStaleContextKey(incoming, existing routing.DNSContextKey) bool {
	if incoming.NetworkGeneration < existing.NetworkGeneration {
		return true
	}
	if incoming.NetworkGeneration > existing.NetworkGeneration {
		return false
	}
	return incoming.OwnerGeneration < existing.OwnerGeneration
}

func (p *contextPool) moveActiveToRetiringLocked(dc *dnsContext, list *[]*dnsContext) {
	if dc == nil {
		return
	}
	if p.active[dc.key] == dc {
		delete(p.active, dc.key)
	}
	slot := dc.key.OwnerSlot()
	if p.bySlot[slot] == dc {
		delete(p.bySlot, slot)
	}
	if _, already := p.retiring[dc]; !already {
		p.retiring[dc] = struct{}{}
		p.retiringOrder = append(p.retiringOrder, dc)
	}
	*list = append(*list, dc)
}

func (p *contextPool) trimRetiringLocked(preferredSlot routing.DNSOwnerSlot) []*dnsContext {
	limit := p.effectiveMaxRetiringLocked()
	var forceClose []*dnsContext
	for len(p.retiringOrder) > limit {
		victimIdx := -1
		for i, c := range p.retiringOrder {
			if c.key.OwnerSlot() == preferredSlot {
				victimIdx = i
				break
			}
		}
		if victimIdx < 0 {
			victimIdx = 0
		}
		victim := p.retiringOrder[victimIdx]
		p.retiringOrder = append(p.retiringOrder[:victimIdx], p.retiringOrder[victimIdx+1:]...)
		delete(p.retiring, victim)
		forceClose = append(forceClose, victim)
	}
	return forceClose
}

func (p *contextPool) forgetRetiring(dc *dnsContext) {
	p.mu.Lock()
	delete(p.retiring, dc)
	p.retiringOrder = slices.DeleteFunc(p.retiringOrder, func(c *dnsContext) bool { return c == dc })
	p.mu.Unlock()
}

func (p *contextPool) acquire(view *DNS, callerCtx context.Context, key routing.DNSContextKey) (*dnsContext, []*Client, error) {
	if key.RuleSet == "" {
		if set, bound := routing.RuleSetFromContext(view.ctx); bound {
			key.RuleSet = set
		}
	}
	if key.View == "" {
		key.View = key.RuleSet
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, errors.New("the DNS is closed")
	}
	if existing := p.active[key]; existing != nil && existing.owner == view {
		if clients, ok := existing.tryAcquire(); ok {
			p.mu.Unlock()
			return existing, clients, nil
		}
	}

	slot := key.OwnerSlot()
	prev := p.bySlot[slot]
	if prev != nil && isStaleContextKey(key, prev.key) {
		p.mu.Unlock()
		return nil, nil, dns.ErrStaleContext
	}

	var toRetire []*dnsContext
	for k, c := range p.active {
		if k.NetworkGeneration < key.NetworkGeneration {
			p.moveActiveToRetiringLocked(c, &toRetire)
		}
	}
	if prev != nil && p.bySlot[slot] == prev {
		p.moveActiveToRetiringLocked(prev, &toRetire)
	}

	if len(p.active) >= p.effectiveMaxContextsLocked() {
		forceClose := p.trimRetiringLocked(slot)
		grace := p.effectiveDrainGraceLocked()
		p.mu.Unlock()
		for _, c := range forceClose {
			c.closeNow()
		}
		for _, c := range toRetire {
			c.retire(grace)
		}
		return nil, nil, dns.ErrContextLimitExceeded
	}

	pinEgress := key.PinEgress() || routing.DNSEgressPinnedFromContext(callerCtx)
	dc, err := newDNSContext(view, key, pinEgress, p.forgetRetiring)
	if err != nil {
		forceClose := p.trimRetiringLocked(slot)
		grace := p.effectiveDrainGraceLocked()
		p.mu.Unlock()
		for _, c := range forceClose {
			c.closeNow()
		}
		for _, c := range toRetire {
			c.retire(grace)
		}
		return nil, nil, err
	}

	clients := dc.clients
	p.active[key] = dc
	p.bySlot[slot] = dc
	forceClose := p.trimRetiringLocked(slot)
	grace := p.effectiveDrainGraceLocked()
	p.mu.Unlock()

	for _, c := range forceClose {
		c.closeNow()
	}
	for _, c := range toRetire {
		c.retire(grace)
	}
	return dc, clients, nil
}

func (p *contextPool) retireMatching(graceOverride time.Duration, match func(routing.DNSContextKey, *dnsContext) bool) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	var toRetire []*dnsContext
	for k, c := range p.active {
		if match(k, c) {
			p.moveActiveToRetiringLocked(c, &toRetire)
		}
	}
	forceClose := p.trimRetiringLocked(routing.DNSOwnerSlot{})
	grace := graceOverride
	if grace <= 0 {
		grace = p.effectiveDrainGraceLocked()
	}
	p.mu.Unlock()
	for _, c := range forceClose {
		c.closeNow()
	}
	for _, c := range toRetire {
		c.retire(grace)
	}
}

func (p *contextPool) retirePolicyGroup(policyGroup string, beforeGeneration uint64) {
	p.retireMatching(0, func(k routing.DNSContextKey, _ *dnsContext) bool {
		return k.Owner.Role == routing.FlowOwnerPolicyGroup &&
			k.Owner.PolicyGroup == policyGroup &&
			(beforeGeneration == 0 || k.OwnerGeneration < beforeGeneration)
	})
}

func (p *contextPool) retireRuleSet(ruleSet string) {
	p.retireMatching(0, func(k routing.DNSContextKey, _ *dnsContext) bool {
		return k.RuleSet == ruleSet
	})
}

func (p *contextPool) retireRecoveryForView(view *DNS) {
	p.retireMatching(0, func(k routing.DNSContextKey, c *dnsContext) bool {
		return c.owner == view && (k.Owner.Role == routing.FlowOwnerRecovery || k.Owner.Role == routing.FlowOwnerUnknown)
	})
}

func (p *contextPool) retireOnPathChange(grace time.Duration) {
	netGen := internet.PathGeneration()
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	var toRetire []*dnsContext
	var refresh []*dnsContext
	for k, c := range p.active {
		if k.NetworkGeneration < netGen {
			p.moveActiveToRetiringLocked(c, &toRetire)
		} else {
			refresh = append(refresh, c)
		}
	}
	forceClose := p.trimRetiringLocked(routing.DNSOwnerSlot{})
	p.mu.Unlock()
	for _, c := range forceClose {
		c.closeNow()
	}
	for _, c := range toRetire {
		c.retire(grace)
	}
	for _, c := range refresh {
		c.retireTransports(grace)
	}
}

func (p *contextPool) closeView(view *DNS) {
	p.mu.Lock()
	var toClose []*dnsContext
	for k, c := range p.active {
		if c.owner == view {
			delete(p.active, k)
			slot := k.OwnerSlot()
			if p.bySlot[slot] == c {
				delete(p.bySlot, slot)
			}
			toClose = append(toClose, c)
		}
	}
	for c := range p.retiring {
		if c.owner == view {
			delete(p.retiring, c)
			toClose = append(toClose, c)
		}
	}
	p.retiringOrder = slices.DeleteFunc(p.retiringOrder, func(c *dnsContext) bool { return c.owner == view })
	p.mu.Unlock()
	for _, c := range toClose {
		c.closeNow()
	}
}

func (p *contextPool) closeAll() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	toClose := make([]*dnsContext, 0, len(p.active)+len(p.retiring))
	for _, c := range p.active {
		toClose = append(toClose, c)
	}
	for c := range p.retiring {
		toClose = append(toClose, c)
	}
	p.active = nil
	p.bySlot = nil
	p.retiring = nil
	p.retiringOrder = nil
	p.mu.Unlock()
	for _, c := range toClose {
		c.closeNow()
	}
}

type dnsContext struct {
	key     routing.DNSContextKey
	owner   *DNS
	ctx     context.Context
	cancel  context.CancelFunc
	clients []*Client

	mu          sync.Mutex
	inFlight    int
	retired     bool
	closed      bool
	retireEntry *retiring
	onClose     func(*dnsContext)
}

func newDNSContext(view *DNS, key routing.DNSContextKey, pinEgress bool, onClose func(*dnsContext)) (*dnsContext, error) {
	baseCtx := view.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	if baseCtx.Value(ownLinkKey{}) == nil {
		baseCtx = context.WithValue(baseCtx, ownLinkKey{}, view)
	}
	baseCtx = routing.ContextWithRuleSet(baseCtx, key.RuleSet)
	baseCtx = routing.ContextWithDNSContext(baseCtx, key)
	if !key.Owner.IsZero() {
		baseCtx = routing.ContextWithFlowOwner(baseCtx, key.Owner)
	}
	if pinEgress && key.Member != "" {
		baseCtx = contextWithForcedDNSOutbound(baseCtx, key.Member)
	}
	ctx, cancel := context.WithCancel(baseCtx)

	clients := make([]*Client, 0, len(view.clients))
	for _, tmpl := range view.clients {
		cloned, err := tmpl.cloneForContext(ctx)
		if err != nil {
			cancel()
			for _, made := range clients {
				if made.ownsServer {
					common.Close(made.server)
				}
			}
			return nil, err
		}
		clients = append(clients, cloned)
	}
	return &dnsContext{
		key:      key,
		owner:    view,
		ctx:      ctx,
		cancel:   cancel,
		clients:  clients,
		inFlight: 1,
		onClose:  onClose,
	}, nil
}

func (c *dnsContext) tryAcquire() ([]*Client, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.retired || c.closed {
		return nil, false
	}
	c.inFlight++
	return c.clients, true
}

func (c *dnsContext) release() {
	c.mu.Lock()
	c.inFlight--
	shouldClose := c.retired && !c.closed && c.inFlight == 0
	c.mu.Unlock()
	if shouldClose {
		c.closeNow()
	}
}

func (c *dnsContext) retire(grace time.Duration) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.retired = true
	if c.inFlight == 0 || grace <= 0 {
		c.mu.Unlock()
		c.closeNow()
		return
	}
	if c.retireEntry == nil {
		entry := &retiring{close: c.closeNow}
		entry.Lock()
		entry.timer = time.AfterFunc(grace, entry.run)
		entry.Unlock()
		c.retireEntry = entry
	}
	c.mu.Unlock()
}

func (c *dnsContext) retireTransports(grace time.Duration) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	clients := c.clients
	c.mu.Unlock()
	for _, client := range clients {
		if server, ok := client.server.(interface{ retire(time.Duration) }); ok {
			server.retire(grace)
		}
	}
}

func (c *dnsContext) closeNow() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.retired = true
	retireEntry := c.retireEntry
	c.retireEntry = nil
	onClose := c.onClose
	c.onClose = nil
	clients := c.clients
	c.clients = nil
	c.mu.Unlock()

	retireEntry.cancel()
	c.cancel()
	for _, client := range clients {
		if client.ownsServer {
			common.Close(client.server)
		}
	}
	if onClose != nil {
		onClose(c)
	}
}
