package router

import (
	"context"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_dns "github.com/xtls/xray-core/features/routing/dns"
)

// Router is an implementation of routing.Router.
type Router struct {
	domainStrategy Config_DomainStrategy
	rules          atomic.Pointer[[]*Rule]
	script         *scriptEngine
	balancers      atomic.Pointer[map[string]*Balancer]
	dns            dns.Client

	ctx         context.Context
	ohm         outbound.Manager
	dispatcher  routing.Dispatcher
	mu          sync.Mutex
	publication atomic.Uint64 // Odd while handlers and rules are being published together.
	// Elarni: whether this router holds the TUN's socket-owner prefetch (net.HoldSocketOwnerPrefetch).
	ownerPrefetch bool
	// Elarni: the programs that serve the loopback proxies process rules send programs to.
	ownProxies *proxyGuard
	// Elarni: the rules of other tunnels, by name, under mu.
	sets map[string]*ruleSet
	// Elarni: single atomic publication of current snapshot, routeGeneration, immutable rule
	// slices, and per-rule-set latest/pinned snapshots (rule_sets.go).
	state atomic.Pointer[routerState]
	// Elarni: highest F5 groupGeneration ever assigned per policy balancer tag, under mu, so
	// re-installing a previously removed group never reuses an earlier generation.
	lastGroupGen map[string]uint64
	// Elarni: true once Init finishes its initial ReloadRules, under mu.
	initialized bool
	// Elarni: unregisters the outbound handler change listener installed in Init, under mu.
	unregisterHandlerListener func()
	// Elarni: a rule of some set matches processes.
	processRules atomic.Bool
}

type handlerChangeNotifier interface {
	AddHandlerChangeListener(fn func()) func()
}

// holdOwnerPrefetch keeps the socket-owner prefetch on while rules match processes. Holds r.mu.
func (r *Router) holdOwnerPrefetch(rules []*Rule) {
	want := slices.ContainsFunc(rules, func(rule *Rule) bool { return rule.matchesProcess })
	r.processRules.Store(want)
	if want != r.ownerPrefetch {
		r.ownerPrefetch = want
		if want {
			net.HoldSocketOwnerPrefetch(1)
		} else {
			net.HoldSocketOwnerPrefetch(-1)
		}
	}
}

// Route is an implementation of routing.Route and routing.PolicyRoute.
type Route struct {
	routing.Context
	outboundGroupTags []string
	outboundTag       string
	ruleTag           string
	// Elarni: the rule that took this decision has a process or domain condition.
	matchedProcess bool
	matchedDomain  bool
	// Elarni: the balancer tag of the matched rule ("" for static tag rules), the managed policy
	// group and pinned generation when resolved through a policy balancer, and the snapshot's
	// F5 routeGeneration.
	balancerTag     string
	policyGroup     string
	groupGeneration uint64
	routeGeneration uint64
}

var _ routing.PolicyRoute = (*Route)(nil)

// HasProcessRules reports whether a rule matches the process that owns a connection's socket
// (Elarni: the DNS outbound's IPv6 check looks up the owner of a query's socket only then).
func (r *Router) HasProcessRules() bool {
	return r.processRules.Load()
}

// Init initializes the Router.
func (r *Router) Init(ctx context.Context, config *Config, d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
	r.domainStrategy = config.DomainStrategy
	r.dns = d
	r.ctx = ctx
	r.ohm = ohm
	r.dispatcher = dispatcher
	if ohm != nil {
		r.ownProxies = newProxyGuard(ohm)
	}

	if config.Script != "" {
		script, err := newScriptEngine(config.Script)
		if err != nil {
			return errors.New("failed to prepare routing script").Base(err)
		}
		r.script = script
	}

	emptyRules := []*Rule{}
	r.rules.Store(&emptyRules)
	r.balancers.Store(&map[string]*Balancer{})
	r.state.Store(&routerState{ownRules: emptyRules})
	if err := r.ReloadRules(config, false); err != nil {
		return err
	}
	var unregister func()
	if notifier, ok := ohm.(handlerChangeNotifier); ok {
		unregister = notifier.AddHandlerChangeListener(func() {
			_, _ = r.ReconcilePolicyAvailability()
		})
	}
	r.mu.Lock()
	oldUnregister := r.unregisterHandlerListener
	r.unregisterHandlerListener = unregister
	r.initialized = true
	r.mu.Unlock()
	if oldUnregister != nil {
		oldUnregister()
	}
	return nil
}

type matchMode uint8

const (
	// matchPinned evaluates ctx's pinned snapshot (rules + selections together).
	matchPinned matchMode = iota
	// matchCurrentRules evaluates st.rulesOf(chosen.set) while keeping ctx's pinned server and
	// policy selections (MatchRoute, for already-open connections).
	matchCurrentRules
	// matchFreshSnapshot is used when PickRouteHandler retries after r.publication changed:
	// flows not explicitly pinned via PinTo evaluate the fresh post-reload snapshot coherently.
	matchFreshSnapshot
)

// PickRoute implements routing.Router.
func (r *Router) PickRoute(ctx routing.Context) (routing.Route, error) {
	route, rule, err := r.matchRoute(ctx, matchPinned)
	if err != nil {
		return nil, err
	}
	if rule != nil && rule.Webhook != nil {
		rule.Webhook.Fire(ctx, route.GetOutboundTag())
	}
	return route, nil
}

// PickRouteHandler resolves a new flow against one configuration. A match can
// perform DNS through the dispatcher itself, so never hold the writer lock
// across it. Retry only when a joint rule and handler update overlapped it.
func (r *Router) PickRouteHandler(ctx routing.Context) (routing.Route, outbound.Handler, error) {
	mode := matchPinned
	for {
		version := r.publication.Load()
		if version&1 != 0 {
			r.mu.Lock()
			r.mu.Unlock()
			mode = matchFreshSnapshot
			continue
		}
		route, rule, err := r.matchRoute(ctx, mode)
		var handler outbound.Handler
		if err == nil {
			handler = r.ohm.GetHandler(route.GetOutboundTag())
		} else {
			handler = r.ohm.GetDefaultHandler()
		}
		if r.publication.Load() != version {
			mode = matchFreshSnapshot
			continue
		}
		if err == nil && rule != nil && rule.Webhook != nil {
			rule.Webhook.Fire(ctx, route.GetOutboundTag())
		}
		return route, handler, err
	}
}

// MatchRoute is the route PickRoute gives ctx, without telling the rule's webhook (Elarni): the
// dispatcher asks it again for a connection that is already open, after a change of the rules,
// and that is no new connection. It evaluates the rule set's current rules while keeping the
// flow's pinned server and policy selections (app/dispatcher/open_connections.go).
func (r *Router) MatchRoute(ctx routing.Context) (routing.Route, error) {
	route, _, err := r.matchRoute(ctx, matchCurrentRules)
	return route, err
}

// MatchPinnedRoute is the route PickRoute gives ctx from ctx's pinned snapshot (evaluating both
// pinned rules and pinned selections coherently from the same atomic snapshot), without telling
// the rule's webhook (Elarni: app/dispatcher/flow_route.go).
func (r *Router) MatchPinnedRoute(ctx routing.Context) (routing.Route, error) {
	route, _, err := r.matchRoute(ctx, matchPinned)
	return route, err
}

// matchRoute picks the rule and the outbound of ctx; the rule is nil for a routing script's
// decision. Under matchPinned (PickRoute/MatchPinnedRoute), pinned snapshots evaluate their own
// immutable rules slice so concurrent reloads cannot combine new rules with old selections. Under
// matchFreshSnapshot (PickRouteHandler retry after r.publication changed), flows not explicitly
// pinned via PinTo match against the fresh post-reload snapshot (st.current / st.latestOf(set)).
func (r *Router) matchRoute(ctx routing.Context, mode matchMode) (routing.Route, *Rule, error) {
	if r.script != nil {
		route, err := r.script.pickRoute(ctx)
		return route, nil, err
	}

	// Elarni: the published state and the flow's pinned snapshot (if any) are read once, here.
	st := r.loadState()
	chosen := r.pinnedOf(ctx, st)
	currentRules := mode == matchCurrentRules
	if mode == matchFreshSnapshot {
		if chosen == nil {
			chosen = st.current
		} else if chosen.explicitPin {
			currentRules = true
		} else if chosen.set != nil {
			chosen = st.latestOf(chosen.set.name)
		} else if st.current == nil || st.current.set == nil {
			chosen = st.current
		} else {
			chosen = st.latestOf("")
		}
	}
	if decisionPinned != nil {
		decisionPinned()
	}
	rule, ctx, err := r.pickRouteInternal(ctx, st, chosen, currentRules)
	if err != nil {
		return nil, nil, err
	}
	tag, policyGroup, groupGen, err := r.resolveTag(chosen, rule)
	if err != nil {
		return nil, nil, err
	}
	routeGen := st.routeGen
	if !currentRules && chosen != nil {
		routeGen = chosen.routeGen
	}
	return &Route{
		Context:         ctx,
		outboundTag:     tag,
		ruleTag:         rule.RuleTag,
		matchedProcess:  rule.matchesProcess,
		matchedDomain:   rule.matchesDomain,
		balancerTag:     rule.BalancingTag(),
		policyGroup:     policyGroup,
		groupGeneration: groupGen,
		routeGeneration: routeGen,
	}, rule, nil
}

// AddRule implements routing.Router.
func (r *Router) AddRule(config *serial.TypedMessage, shouldAppend bool) error {
	inst, err := config.GetInstance()
	if err != nil {
		return err
	}
	if c, ok := inst.(*Config); ok {
		return r.ReloadRules(c, shouldAppend)
	}
	return errors.New("AddRule: config type error")
}

// Elarni: a test waits here, inside a reload that has copied the overrides and not yet put the
// new balancers in place (override_reload_test.go). Nil outside that test.
var reloadRulesCopied func()

func (r *Router) ReloadRules(config *Config, shouldAppend bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadRules(config, shouldAppend, nil)
}

// ReloadPublishing gives the router the rules of base, as ReloadRules does, or with sets those of
// every rule set too, as ReloadRuleSets does, and runs publish once all of them are built and none
// is in use yet (Elarni): publish puts in place the outbounds the new rules name. The new process
// rules are then guarded against the outbounds publish left (own_proxy.go). A reload that fails
// runs nothing.
func (r *Router) ReloadPublishing(base *Config, sets map[string]*Config, publish func()) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if publish != nil {
		apply := publish
		publish = func() {
			r.publication.Add(1)
			apply()
		}
		defer func() {
			if r.publication.Load()&1 != 0 {
				r.publication.Add(1)
			}
		}()
	}
	if sets != nil {
		_, _, err := r.reloadRuleSets(base, sets, nil, publish)
		return err
	}
	return r.reloadRules(base, false, publish)
}

// published runs publish, when set, and guards the process rules of the rule lists, which are
// in use by none, against the outbounds it left. Holds r.mu.
func (r *Router) published(publish func(), lists ...[]*Rule) {
	if publish == nil {
		return
	}
	publish()
	if r.ownProxies == nil {
		return
	}
	for _, rules := range lists {
		for _, rule := range rules {
			r.ownProxies.guard(rule)
		}
	}
}

// reloadRules is ReloadRules, with publish (ReloadPublishing). Holds r.mu.
func (r *Router) reloadRules(config *Config, shouldAppend bool, publish func()) error {
	// Elarni: a rule added to one of several rule sets would be missing from the others.
	if shouldAppend && len(r.sets) != 0 {
		return errors.New("rules are not added to one of several rule sets")
	}

	st := r.loadState()
	oldRules := st.ownRules
	newRules, newBalancers, err := r.build(config, oldRules, *r.balancers.Load(), shouldAppend)
	if err != nil {
		return err
	}
	if !shouldAppend {
		if chosen := st.current; chosen != nil {
			if chosen.balancer != "" && chosen.set == nil {
				if _, kept := newBalancers[chosen.balancer]; !kept {
					closeWebhooks(newRules)
					return errors.New("the rules lose the balancer of the server in use")
				}
			}
			if chosen.hasPolicies {
				allBalancers := make([]map[string]*Balancer, 0, 1+len(r.sets))
				allBalancers = append(allBalancers, newBalancers)
				for _, set := range r.sets {
					allBalancers = append(allBalancers, *set.balancers.Load())
				}
				for btag := range chosen.policies {
					if !balancerExistsIn(allBalancers, btag) {
						closeWebhooks(newRules)
						return errors.New("the rules lose the policy balancer ", btag)
					}
				}
			}
		}
	}
	r.published(publish, newRules[len(newRules)-len(config.Rule):])

	r.balancers.Store(&newBalancers)
	r.rules.Store(&newRules)
	r.commitRulesReloadLocked(st, newRules, nil, r.initialized)
	r.holdOwnerPrefetch(r.everyRule())
	if !shouldAppend {
		closeWebhooks(oldRules)
	}
	return nil
}

// build makes the rules and the balancers of config (Elarni: for the router's own rules and for
// each rule set). A balancer that takes the place of one of oldBalancers keeps its override; with
// shouldAppend the new rules follow oldRules, beside oldBalancers. Holds r.mu.
func (r *Router) build(config *Config, oldRules []*Rule, oldBalancers map[string]*Balancer, shouldAppend bool) ([]*Rule, map[string]*Balancer, error) {
	capHint := len(config.Rule)
	if shouldAppend {
		capHint += len(oldRules)
	}
	newRules := make([]*Rule, 0, capHint)
	newBalancers := make(map[string]*Balancer)
	existTags := make(map[string]bool, len(oldRules)+len(config.Rule))
	if shouldAppend {
		newRules = append(newRules, oldRules...)
		maps.Copy(newBalancers, oldBalancers)
		for _, rule := range oldRules {
			existTags[rule.RuleTag] = true
		}
	}
	// Elarni: what a build that fails has made is closed, not left to run.
	made := len(newRules)
	failed := func(err error) ([]*Rule, map[string]*Balancer, error) {
		closeWebhooks(newRules[made:])
		return nil, nil, err
	}

	for _, rule := range config.BalancingRule {
		if _, found := newBalancers[rule.Tag]; found {
			return failed(errors.New("duplicate balancer tag"))
		}
		balancer, err := rule.Build(r.ohm, r.dispatcher)
		if err != nil {
			return failed(err)
		}
		balancer.tag = rule.Tag
		balancer.InjectContext(r.ctx)
		// Elarni: a balancer that stays keeps the outbound it was told to use. Failover in the core
		// selects its server that way, and a change of the per-app rules replaces every balancer.
		if old, kept := oldBalancers[rule.Tag]; kept {
			balancer.override.Put(old.override.Get())
		}
		newBalancers[rule.Tag] = balancer
	}
	if reloadRulesCopied != nil {
		reloadRulesCopied()
	}

	for _, rule := range config.Rule {
		cond, err := rule.BuildCondition()
		if err != nil {
			return failed(err)
		}
		rr := &Rule{
			Condition:      cond,
			Tag:            rule.GetTag(),
			RuleTag:        rule.GetRuleTag(),
			matchesProcess: len(rule.Process) > 0,
			matchesDomain:  len(rule.Domain) > 0,
			fallback:       rule.GetFallback(),
		}
		if rr.RuleTag != "" && existTags[rr.RuleTag] {
			return failed(errors.New("duplicate ruleTag ", rr.RuleTag))
		}
		existTags[rr.RuleTag] = true
		if wh := rule.GetWebhook(); wh != nil {
			notifier, err := NewWebhookNotifier(wh)
			if err != nil {
				return failed(err)
			}
			rr.Webhook = notifier
		}
		// Appended before the checks below, so that a failure closes its webhook too.
		newRules = append(newRules, rr)
		if btag := rule.GetBalancingTag(); len(btag) > 0 {
			brule, found := newBalancers[btag]
			if !found {
				return failed(errors.New("balancer ", btag, " not found"))
			}
			rr.Balancer = brule
		}
		// Elarni: a proxy listed with its own port as its target is not sent back to itself.
		if r.ownProxies != nil {
			r.ownProxies.guard(rr)
		}
	}
	return newRules, newBalancers, nil
}

// RemoveRule implements routing.Router.
func (r *Router) RemoveRule(tag string) error {
	if tag == "" {
		return errors.New("empty tag name!")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	// Elarni: a rule taken from one of several rule sets would stay in the others.
	if len(r.sets) != 0 {
		return errors.New("rules are not taken from one of several rule sets")
	}

	st := r.loadState()
	oldRules := st.ownRules
	newRules := make([]*Rule, 0, len(oldRules))
	var removed []*Rule
	for _, rule := range oldRules {
		if rule.RuleTag != tag {
			newRules = append(newRules, rule)
		} else {
			removed = append(removed, rule)
		}
	}
	r.rules.Store(&newRules)
	r.commitRulesReloadLocked(st, newRules, nil, len(removed) > 0 && r.initialized)
	r.holdOwnerPrefetch(newRules)
	closeWebhooks(removed)
	return nil
}

// ListRule implements routing.Router
func (r *Router) ListRule() []routing.Route {
	rules := *r.rules.Load()
	ruleList := make([]routing.Route, 0, len(rules))
	for _, rule := range rules {
		ruleList = append(ruleList, &Route{
			outboundTag: rule.Tag,
			ruleTag:     rule.RuleTag,
		})
	}
	return ruleList
}

func (r *Router) pickRouteInternal(ctx routing.Context, st *routerState, chosen *selection, currentRules bool) (*Rule, routing.Context, error) {
	// Elarni: the rules, the way names are resolved and the DNS of the server this decision began
	// under (rule_sets.go).
	rules, domainStrategy, client := r.content(st, chosen, currentRules)

	// SkipDNSResolve is set from DNS module.
	// the DOH remote server maybe a domain name,
	// this prevents cycle resolving dead loop
	skipDNSResolve := ctx.GetSkipDNSResolve()

	// Elarni: a connection that already has its real IP (TUN) is routed by it without a lookup. The
	// dispatcher replaces a FakeDNS target with its domain, so such a target still resolves here.
	// Under policy routing (F6), necessary preliminary lookups (IPOnDemand / IPIfNonMatch) run
	// through the pinned protected primary remote resolver without local system DNS fallback.
	withDNS := func(base routing.Context) routing.Context {
		if chosen != nil && chosen.hasPolicies {
			lookupCtx := routing.ContextWithSkipSystemDNS(routing.ContextWithPinned(context.Background(), chosen), true)
			return routing_dns.ContextWithDNSClientAndContext(base, client, lookupCtx)
		}
		return routing_dns.ContextWithDNSClient(base, client)
	}
	if domainStrategy == Config_IpOnDemand && !skipDNSResolve && len(ctx.GetTargetIPs()) == 0 {
		ctx = withDNS(ctx)
	}

	secondPass := domainStrategy == Config_IpIfNonMatch && len(ctx.GetTargetDomain()) != 0 && !skipDNSResolve
	first := ctx
	second := func() routing.Context { return withDNS(ctx) }

	// Elarni: a connection from the TUN has the address the app dialed and, after sniffing, a name
	// that is used for routing only. IPIfNonMatch means "by name first, by address if no name
	// matched", so the first pass reads the name alone and the second the dialed address. The name
	// is not looked up: its addresses are not where this connection goes, and a decoy name's
	// addresses would pick the route. A private address keeps one pass in the written order: no
	// name makes it reachable through another outbound.
	// In that first pass only a rule that reads the name wins over the IP rules ahead of it. A rule
	// that reads neither (a network, port or process rule, a rule set's own catch-all) matched in
	// the written order before, when the dialed address was in sight, so the IP rules ahead of it
	// are asked first, as for a fallback rule.
	nameFirst := false
	if dialed := ctx.GetTargetIPs(); len(dialed) != 0 {
		secondPass = false
		if domainStrategy == Config_IpIfNonMatch && len(ctx.GetTargetDomain()) != 0 && routedByNameFirst(dialed) {
			secondPass = true
			nameFirst = true
			first = nameOnlyContext{ctx}
			second = func() routing.Context { return ctx }
		}
	}

	for index, rule := range rules {
		if rule.Apply(first) {
			if !secondPass || !rule.fallback && (!nameFirst || rule.matchesDomain) {
				return rule, ctx, nil
			}
			// Elarni: a generated catch-all would end the first pass for every connection, so IP rules
			// would never see a name's addresses. The rules ahead of it take their second pass first.
			resolved := second()
			for _, earlier := range rules[:index] {
				if earlier.Apply(resolved) {
					return earlier, resolved, nil
				}
			}
			return rule, resolved, nil
		}
	}

	if !secondPass {
		return nil, ctx, common.ErrNoClue
	}

	ctx = second()

	// Try applying rules again if we have IPs.
	for _, rule := range rules {
		if rule.Apply(ctx) {
			return rule, ctx, nil
		}
	}

	return nil, ctx, common.ErrNoClue
}

// nameOnlyContext hides the dialed address from the rules of the first pass.
type nameOnlyContext struct{ routing.Context }

func (nameOnlyContext) GetTargetIPs() []net.IP { return nil }

// routedByNameFirst reports whether every dialed address is a public one.
func routedByNameFirst(ips []net.IP) bool {
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			return false
		}
		// Shared address space, "this network", the protocol assignments and the benchmarking range
		// other fake-address resolvers hand out, and the reserved top.
		if v4 := ip.To4(); v4 != nil && (v4[0] == 100 && v4[1]&0xc0 == 64 || v4[0] == 0 || v4[0] >= 240 ||
			v4[0] == 192 && v4[1] == 0 && v4[2] == 0 || v4[0] == 198 && v4[1]&0xfe == 18) {
			return false
		}
	}
	return true
}

// guardOwnProxies settles the own-proxy guard of the process rules again. The rules in use are not
// changed: copies of them replace them.
func (r *Router) guardOwnProxies() {
	if r.ownProxies == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	guarded := func(old []*Rule) ([]*Rule, bool) {
		if !slices.ContainsFunc(old, func(rule *Rule) bool { return rule.matchesProcess }) {
			return nil, false
		}
		rules := make([]*Rule, len(old))
		for i, rule := range old {
			if rule.matchesProcess {
				guarded := *rule
				r.ownProxies.guard(&guarded)
				rule = &guarded
			}
			rules[i] = rule
		}
		return rules, true
	}
	st := r.loadState()
	ownRules := st.ownRules
	anyChanged := false
	if rules, changed := guarded(ownRules); changed {
		ownRules = rules
		r.rules.Store(&rules)
		anyChanged = true
	}
	// Elarni: and of every rule set, in use or not.
	var updatedSets map[string][]*Rule
	for name, entry := range st.sets {
		if rules, changed := guarded(entry.rules); changed {
			if updatedSets == nil {
				updatedSets = make(map[string][]*Rule)
			}
			updatedSets[name] = rules
			anyChanged = true
		}
	}
	if anyChanged {
		r.commitRulesReloadLocked(st, ownRules, updatedSets, false)
	}
}

// Start implements common.Runnable.
func (r *Router) Start() error {
	// Elarni: the core adds its outbounds after the router loaded its rules, so which targets are
	// loopback proxies is known only now.
	r.guardOwnProxies()
	if r.script != nil {
		if err := r.script.start(r); err != nil {
			return errors.New("failed to initialize routing script").Base(err)
		}
	}
	return nil
}

// closeWebhooks closes all webhook notifiers in the given rule set.
func closeWebhooks(rules []*Rule) {
	for _, rule := range rules {
		if rule.Webhook != nil {
			rule.Webhook.Close()
		}
	}
}

// Close implements common.Closable.
func (r *Router) Close() error {
	if r.script != nil {
		r.script.close()
	}
	r.mu.Lock()
	unregister := r.unregisterHandlerListener
	r.unregisterHandlerListener = nil
	closeWebhooks(r.everyRule())
	r.holdOwnerPrefetch(nil)
	r.mu.Unlock()
	if unregister != nil {
		unregister()
	}
	return nil
}

// Type implements common.HasType.
func (*Router) Type() interface{} {
	return routing.RouterType()
}

// GetOutboundGroupTags implements routing.Route.
func (r *Route) GetOutboundGroupTags() []string {
	return r.outboundGroupTags
}

// GetOutboundTag implements routing.Route.
func (r *Route) GetOutboundTag() string {
	return r.outboundTag
}

func (r *Route) GetRuleTag() string {
	return r.ruleTag
}

// MatchedProcess reports whether the rule that took this decision has a process condition
// (Elarni): only such a rule tells the route of one program from that of every other.
func (r *Route) MatchedProcess() bool {
	return r.matchedProcess
}

// MatchedDomain reports whether the rule that took this decision matched a domain condition
// (Elarni): distinguishes domain-pinned fixed exits from generic catch-all rules without synthetic
// baseline probes.
func (r *Route) MatchedDomain() bool {
	return r.matchedDomain
}

// BalancerTag implements routing.PolicyRoute.
func (r *Route) BalancerTag() string {
	return r.balancerTag
}

// PolicyGroup implements routing.PolicyRoute.
func (r *Route) PolicyGroup() string {
	return r.policyGroup
}

// GroupGeneration implements routing.PolicyRoute.
func (r *Route) GroupGeneration() uint64 {
	return r.groupGeneration
}

// RouteGeneration implements routing.PolicyRoute.
func (r *Route) RouteGeneration() uint64 {
	return r.routeGeneration
}

func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		r := new(Router)
		if err := core.RequireFeatures(ctx, func(d dns.Client, ohm outbound.Manager, dispatcher routing.Dispatcher) error {
			return r.Init(ctx, config.(*Config), d, ohm, dispatcher)
		}); err != nil {
			return nil, err
		}
		return r, nil
	}))
}
