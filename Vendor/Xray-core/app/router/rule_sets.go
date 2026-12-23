package router

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: failover in the core moves to a server whose tunnel would run under other rules, with
// another DNS. The router then holds, beside the tunnel's own rules, a rule set for each such
// tunnel, and a move names the server, its rule set and with it its DNS in one step. Managed
// policy groups select their own members independently inside the same immutable router snapshot,
// with separate F5 sequence/generation counters so policy switches never advance global Recovery
// or flush unrelated DNS. All published routing state (current snapshot, routeGeneration,
// immutable rule slices, non-policy overrides, and per-rule-set snapshots) is published in one
// atomic routerState store so every reader observes a single coherent point-in-time view.

var (
	_ routing.Pinner       = (*Router)(nil)
	_ routing.PolicyPinner = (*Router)(nil)
	_ routing.Pinned       = (*selection)(nil)
	_ routing.PolicyPinned = (*selection)(nil)
)

// PolicyGroupConfig describes one managed policy balancer in an installed manifest revision.
type PolicyGroupConfig struct {
	Balancer string   // managed balancer tag (non-empty, unique)
	Member   string   // initial selected outbound tag, or "" when blocked/unselected
	BlockTag string   // reserved blackhole outbound tag; defaults to PolicyConfig.BlockTag
	Members  []string // declared selectable outbound tags; empty/nil means zero allowed members
}

// PolicyConfig describes the installed policy manifest revision and managed policy balancers.
type PolicyConfig struct {
	Revision uint64
	BlockTag string
	Groups   []PolicyGroupConfig
}

// PolicySelectionUpdate describes a desired selection change for one managed policy balancer.
type PolicySelectionUpdate struct {
	Balancer           string
	Member             string // "" clears the selection and fails closed to BlockTag
	ExpectedGeneration uint64 // when non-zero, requires the group's current generation to match
}

// ruleSet is the rules of one tunnel beside the router's own. What a reload does not change,
// the way names are resolved and the DNS that resolves them, is fixed when the set is installed.
type ruleSet struct {
	name      string
	strategy  Config_DomainStrategy
	dns       dns.Client
	balancers atomic.Pointer[map[string]*Balancer]
}

// ruleSetState is the immutable per-rule-set state inside a published routerState.
type ruleSetState struct {
	set    *ruleSet
	rules  []*Rule
	latest *selection // last global move on this set (with current rules, overrides & policy state)
	pinned *selection // cached snapshot for this set before any global move
}

// routerState is the router's entire published snapshot, swapped atomically in one store under
// r.mu so RouteGeneration, Pin, Repin (ordinary and rule-set-bound), Snapshot, PickRoute, and
// MatchRoute always observe one coherent point-in-time state.
type routerState struct {
	routeGen  uint64
	current   *selection
	ownRules  []*Rule
	ownLatest *selection
	ownPinned *selection
	sets      map[string]*ruleSetState
}

// policyChoice is one managed policy balancer's immutable selection inside a snapshot.
type policyChoice struct {
	balancer    string
	member      string
	blockTag    string
	generation  uint64
	available   bool
	incarnation uint64
	members     []string
}

func (p policyChoice) effectiveTag() string {
	if p.member != "" && p.available {
		return p.member
	}
	return p.blockTag
}

func (p policyChoice) allows(member string) bool {
	return member == "" || slices.Contains(p.members, member)
}

func (p policyChoice) snapshot() routing.PolicyGroupSnapshot {
	return routing.PolicyGroupSnapshot{
		Balancer: p.balancer, Member: p.member, EffectiveTag: p.effectiveTag(),
		BlockTag: p.blockTag, Generation: p.generation,
	}
}

// selection is an immutable router snapshot holding the global Recovery server/rule set, the
// immutable rule slice and non-policy balancer overrides captured at publication, copy-on-write
// policy group selections, manifest revision, and independent F5 counters.
type selection struct {
	recoverySeq uint64
	set         *ruleSet
	balancer    string
	member      string
	// Of a check alone (PinTo): the DNS of its rule set as it answers for a server that stands by.
	standby     dns.Client
	explicitPin bool

	// Immutable rule slice and non-policy balancer overrides captured when this snapshot was built.
	// hasRules distinguishes an explicitly captured empty rule set from an unset slice.
	rules     []*Rule
	hasRules  bool
	overrides map[string]string

	hasPolicies      bool
	manifestRevision uint64
	blockTag         string
	policySeq        uint64
	routeGen         uint64
	policies         map[string]policyChoice
	// Managed policy balancers omitted by a newer manifest while still present in balancers,
	// retained fail-closed to their reserved blockTag.
	invalidated map[string]string
}

// A test waits here, in a decision that has read the snapshot in use and nothing else yet.
var decisionPinned func()

// A test observes snapshots committed by ReconcilePolicyAvailability here. Nil outside tests.
var policyReconciled func(routing.PolicyPinned)

type handlerIncarnationProvider interface {
	TagIncarnation(tag string) (uint64, bool)
}

func (r *Router) loadState() *routerState {
	if st := r.state.Load(); st != nil {
		return st
	}
	return &routerState{}
}

func (st *routerState) rulesOf(set *ruleSet) []*Rule {
	if set == nil {
		return st.ownRules
	}
	if entry := st.sets[set.name]; entry != nil {
		return entry.rules
	}
	return nil
}

func (st *routerState) latestOf(name string) *selection {
	if name == "" {
		if st.ownLatest != nil {
			return st.ownLatest
		}
		if st.current == nil || st.current.set == nil {
			return st.current
		}
		if st.ownPinned != nil {
			return st.ownPinned
		}
		return &selection{rules: st.ownRules, hasRules: true, routeGen: st.routeGen}
	}
	entry := st.sets[name]
	if entry == nil {
		return st.current
	}
	if entry.latest != nil {
		return entry.latest
	}
	if entry.pinned != nil {
		return entry.pinned
	}
	return &selection{set: entry.set, rules: entry.rules, hasRules: true, routeGen: st.routeGen}
}

func (s *selection) copyPolicyFrom(src *selection) {
	if src == nil || !src.hasPolicies {
		return
	}
	s.hasPolicies = true
	s.manifestRevision = src.manifestRevision
	s.blockTag = src.blockTag
	s.policySeq = src.policySeq
	s.policies = src.policies
	s.invalidated = src.invalidated
}

func (s *selection) isManagedPolicy(balancer string) bool {
	if s == nil || !s.hasPolicies {
		return false
	}
	if _, ok := s.policies[balancer]; ok {
		return true
	}
	_, ok := s.invalidated[balancer]
	return ok
}

func snapshotOverrides(balancers map[string]*Balancer, policies map[string]policyChoice, invalidated map[string]string) map[string]string {
	var overrides map[string]string
	for tag, b := range balancers {
		if _, managed := policies[tag]; managed {
			continue
		}
		if _, inv := invalidated[tag]; inv {
			continue
		}
		if target := b.override.Get(); target != "" {
			if overrides == nil {
				overrides = make(map[string]string)
			}
			overrides[tag] = target
		}
	}
	return overrides
}

func makeSelection(set *ruleSet, rules []*Rule, balancers map[string]*Balancer, global, pol *selection, routeGen uint64) *selection {
	s := &selection{set: set, rules: rules, hasRules: true, routeGen: routeGen}
	if global != nil {
		s.recoverySeq = global.recoverySeq
		s.balancer = global.balancer
		s.member = global.member
	}
	s.copyPolicyFrom(pol)
	s.overrides = snapshotOverrides(balancers, s.policies, s.invalidated)
	return s
}

// content is what a decision that began under chosen routes by. When currentRules is false
// (PickRoute), a pinned snapshot uses its own immutable rules slice so concurrent reloads cannot
// combine new rules with old selections; when currentRules is true (MatchRoute), the rule set's
// current rules in st are evaluated instead (app/dispatcher/open_connections.go).
func (r *Router) content(st *routerState, chosen *selection, currentRules bool) ([]*Rule, Config_DomainStrategy, dns.Client) {
	var rules []*Rule
	if !currentRules && chosen != nil && chosen.hasRules {
		rules = chosen.rules
	} else {
		var set *ruleSet
		if chosen != nil {
			set = chosen.set
		}
		rules = st.rulesOf(set)
	}
	if chosen == nil || chosen.set == nil {
		if chosen != nil && chosen.standby != nil {
			return rules, r.domainStrategy, chosen.standby
		}
		return rules, r.domainStrategy, r.dns
	}
	if chosen.standby != nil {
		return rules, chosen.set.strategy, chosen.standby
	}
	return rules, chosen.set.strategy, chosen.set.dns
}

// policyMemberState reports whether member is currently registered in r.ohm (when r.ohm is
// present) along with its monotonic handler incarnation when r.ohm exposes TagIncarnation.
// Missing handlers always fail closed.
func (r *Router) policyMemberState(member string) (available bool, incarnation uint64) {
	if member == "" {
		return false, 0
	}
	if r.ohm == nil {
		return true, 0
	}
	if provider, ok := r.ohm.(handlerIncarnationProvider); ok {
		inc, present := provider.TagIncarnation(member)
		return present, inc
	}
	return r.ohm.GetHandler(member) != nil, 0
}

// policyChoiceLive reports whether choice's selected member is marked available in the snapshot
// and still refers to the same live handler incarnation in r.ohm.
func (r *Router) policyChoiceLive(choice policyChoice) bool {
	if choice.member == "" || !choice.available {
		return false
	}
	avail, inc := r.policyMemberState(choice.member)
	if !avail {
		return false
	}
	if choice.incarnation != 0 && inc != choice.incarnation {
		return false
	}
	return true
}

// resolveTag resolves rule's outbound under chosen. Managed policy balancers always resolve from
// the pinned immutable snapshot and fail closed (successfully) to their reserved blockTag when
// empty, unavailable, missing, or invalidated. Non-policy balancers under a pinned snapshot use
// the snapshot's captured override rather than mutable Balancer.override.
func (r *Router) resolveTag(chosen *selection, rule *Rule) (tag, policyGroup string, groupGen uint64, err error) {
	if rule.Balancer == nil {
		return rule.Tag, "", 0, nil
	}
	btag := rule.Balancer.tag
	if chosen != nil {
		if chosen.member != "" && btag == chosen.balancer {
			return chosen.member, "", 0, nil
		}
		if choice, managed := chosen.policies[btag]; managed {
			if r.policyChoiceLive(choice) {
				return choice.member, btag, choice.generation, nil
			}
			return choice.blockTag, btag, choice.generation, nil
		}
		if blockTag, invalidated := chosen.invalidated[btag]; invalidated {
			return blockTag, btag, 0, nil
		}
		tag, err = rule.Balancer.pickWithOverride(chosen.overrides[btag])
		return tag, "", 0, err
	}
	tag, err = rule.GetTag()
	return tag, "", 0, err
}

// balancersOf is the balancers of the rule set, the router's own for nil.
func (r *Router) balancersOf(set *ruleSet) map[string]*Balancer {
	if set == nil {
		return *r.balancers.Load()
	}
	return *set.balancers.Load()
}

// inUse is the rule set in use, nil for the router's own.
func (r *Router) inUse() *ruleSet {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.set
	}
	return nil
}

// buildNextStateLocked constructs one complete immutable routerState so current, routeGen,
// immutable rule slices, overrides, and per-rule-set latest/pinned snapshots publish atomically.
// Holds r.mu.
func (r *Router) buildNextStateLocked(prev *routerState, ownRules []*Rule, setRules map[string][]*Rule, currentGlobal, pol *selection, routeGen uint64, hasCurrent bool) *routerState {
	ownBalancers := *r.balancers.Load()
	rulesFor := func(name string, fallback []*Rule) []*Rule {
		if updated, ok := setRules[name]; ok {
			return updated
		}
		return fallback
	}
	if !hasCurrent {
		var nextSets map[string]*ruleSetState
		if len(prev.sets) > 0 {
			nextSets = make(map[string]*ruleSetState, len(prev.sets))
			for name, oldEntry := range prev.sets {
				rules := rulesFor(name, oldEntry.rules)
				bal := *oldEntry.set.balancers.Load()
				nextSets[name] = &ruleSetState{
					set:    oldEntry.set,
					rules:  rules,
					pinned: makeSelection(oldEntry.set, rules, bal, nil, nil, routeGen),
				}
			}
		}
		return &routerState{routeGen: routeGen, ownRules: ownRules, sets: nextSets}
	}

	var activeSet *ruleSet
	if currentGlobal != nil {
		activeSet = currentGlobal.set
	}
	activeRules := ownRules
	if activeSet != nil {
		activeRules = rulesFor(activeSet.name, prev.sets[activeSet.name].rules)
	}
	current := makeSelection(activeSet, activeRules, r.balancersOf(activeSet), currentGlobal, pol, routeGen)

	var ownLatest *selection
	if activeSet == nil && current.balancer != "" {
		ownLatest = current
	} else if prev.ownLatest != nil {
		ownLatest = makeSelection(nil, ownRules, ownBalancers, prev.ownLatest, pol, routeGen)
	}
	ownPinned := makeSelection(nil, ownRules, ownBalancers, nil, pol, routeGen)

	var nextSets map[string]*ruleSetState
	if len(prev.sets) > 0 {
		nextSets = make(map[string]*ruleSetState, len(prev.sets))
		for name, oldEntry := range prev.sets {
			rules := rulesFor(name, oldEntry.rules)
			bal := *oldEntry.set.balancers.Load()
			var latest *selection
			if activeSet == oldEntry.set && current.balancer != "" {
				latest = current
			} else if oldEntry.latest != nil {
				latest = makeSelection(oldEntry.set, rules, bal, oldEntry.latest, pol, routeGen)
			}
			nextSets[name] = &ruleSetState{
				set:    oldEntry.set,
				rules:  rules,
				latest: latest,
				pinned: makeSelection(oldEntry.set, rules, bal, nil, pol, routeGen),
			}
		}
	}
	return &routerState{
		routeGen:  routeGen,
		current:   current,
		ownRules:  ownRules,
		ownLatest: ownLatest,
		ownPinned: ownPinned,
		sets:      nextSets,
	}
}

func (r *Router) commitRulesReloadLocked(prev *routerState, ownRules []*Rule, setRules map[string][]*Rule, bumpGen bool) {
	routeGen := prev.routeGen
	if bumpGen {
		routeGen++
	}
	next := r.buildNextStateLocked(prev, ownRules, setRules, prev.current, prev.current, routeGen, prev.current != nil)
	r.state.Store(next)
}

func (r *Router) refreshOverridesLocked() {
	prev := r.loadState()
	if prev.current == nil {
		return
	}
	next := r.buildNextStateLocked(prev, prev.ownRules, nil, prev.current, prev.current, prev.routeGen+1, true)
	r.state.Store(next)
}

type publishEffect struct {
	seq         uint64
	pathMover   dns.PathMover
	leftRuleSet string
	leftSet     bool
}

// publish makes member, reached by balancer under set, the global Recovery server in use while
// preserving any installed policy group selections. Holds r.mu; returns deferred DNS notifications
// (PathMoved and RetireRuleSet) so callers run them strictly outside r.mu.
func (r *Router) publish(set *ruleSet, balancer, member string) publishEffect {
	prev := r.loadState()
	seq := uint64(1)
	if prev.current != nil {
		seq = prev.current.recoverySeq + 1
	}
	var before *selection
	client := r.dns
	if set == nil {
		before = prev.ownLatest
	} else {
		before, client = prev.sets[set.name].latest, set.dns
	}
	var leftRuleSet string
	var leftSet bool
	if prev.current != nil && prev.current.set != set {
		leftRuleSet = prev.current.RuleSet()
		leftSet = true
	}
	global := &selection{recoverySeq: seq, set: set, balancer: balancer, member: member}
	next := r.buildNextStateLocked(prev, prev.ownRules, nil, global, prev.current, prev.routeGen+1, true)
	r.state.Store(next)
	// What that set's DNS sends its name servers goes by this server from now: its connections to
	// them made through the server before take no new query. Returned for invocation outside r.mu.
	var mover dns.PathMover
	if before == nil || before.balancer != balancer || before.member != member {
		mover, _ = client.(dns.PathMover)
	}
	return publishEffect{
		seq:         seq,
		pathMover:   mover,
		leftRuleSet: leftRuleSet,
		leftSet:     leftSet,
	}
}

type policyDNSNotice struct {
	group     string
	beforeGen uint64
}

func (r *Router) policyDNSRetirersLocked() []dns.PolicyContextRetirer {
	var out []dns.PolicyContextRetirer
	if ret, ok := r.dns.(dns.PolicyContextRetirer); ok && ret != nil {
		out = append(out, ret)
	}
	for _, set := range r.sets {
		if ret, ok := set.dns.(dns.PolicyContextRetirer); ok && ret != nil {
			if !slices.Contains(out, ret) {
				out = append(out, ret)
			}
		}
	}
	return out
}

func notifyPolicyDNSRetire(retirers []dns.PolicyContextRetirer, notices []policyDNSNotice) {
	for _, ret := range retirers {
		for _, n := range notices {
			ret.RetirePolicyGroup(n.group, n.beforeGen)
		}
	}
}

func diffPolicyDNSNotices(prev *selection, next map[string]policyChoice) []policyDNSNotice {
	if prev == nil || !prev.hasPolicies {
		return nil
	}
	var notices []policyDNSNotice
	for tag, oldChoice := range prev.policies {
		if newChoice, kept := next[tag]; !kept {
			notices = append(notices, policyDNSNotice{group: tag, beforeGen: 0})
		} else if newChoice.generation != oldChoice.generation {
			notices = append(notices, policyDNSNotice{group: tag, beforeGen: newChoice.generation})
		}
	}
	return notices
}

// pinnedOf is what the decision for ctx is made by: what the flow was pinned to where it entered
// (Pin), or what is in use in st.
func (r *Router) pinnedOf(ctx routing.Context, st *routerState) *selection {
	if flow, ok := ctx.(interface{ GetPinned() any }); ok {
		if chosen, ok := flow.GetPinned().(*selection); ok && chosen != nil {
			return chosen
		}
	}
	return st.current
}

// routing.Pinned and routing.PolicyPinned implementations on *selection.
func (s *selection) RuleSet() string {
	if s.set == nil {
		return ""
	}
	return s.set.name
}
func (s *selection) Move() uint64             { return s.recoverySeq }
func (s *selection) RecoverySequence() uint64 { return s.recoverySeq }
func (s *selection) PolicySequence() uint64   { return s.policySeq }
func (s *selection) RouteGeneration() uint64  { return s.routeGen }
func (s *selection) ManifestRevision() uint64 { return s.manifestRevision }
func (s *selection) BlockTag() string         { return s.blockTag }
func (s *selection) RecoveryBalancer() string { return s.balancer }
func (s *selection) RecoveryMember() string   { return s.member }
func (s *selection) HasPolicies() bool        { return s.hasPolicies }

func (s *selection) GroupGeneration(balancer string) (uint64, bool) {
	if choice, ok := s.policies[balancer]; ok {
		return choice.generation, true
	}
	return 0, false
}

func (s *selection) PolicySelection(balancer string) (routing.PolicyGroupSnapshot, bool) {
	if choice, ok := s.policies[balancer]; ok {
		return choice.snapshot(), true
	}
	return routing.PolicyGroupSnapshot{}, false
}

func (s *selection) PolicySelections() []routing.PolicyGroupSnapshot {
	if len(s.policies) == 0 {
		return nil
	}
	out := make([]routing.PolicyGroupSnapshot, 0, len(s.policies))
	for _, choice := range s.policies {
		out = append(out, choice.snapshot())
	}
	slices.SortFunc(out, func(a, b routing.PolicyGroupSnapshot) int { return cmp.Compare(a.Balancer, b.Balancer) })
	return out
}

// Pin implements routing.Pinner: the flow of ctx is routed by the server, policy selections, rules
// and DNS as they are now, whatever the tunnel moves or switches to before the flow is routed or
// while it runs. What a rule set sends itself (routing.ContextWithRuleSet) is pinned to that set
// and the server it was last used with, carrying the current policy selections.
func (r *Router) Pin(ctx context.Context) context.Context {
	if chosen, ok := routing.PinnedFromContext(ctx).(*selection); ok && chosen != nil {
		return ctx
	}
	return r.Repin(ctx)
}

// Repin implements routing.Pinner.
func (r *Router) Repin(ctx context.Context) context.Context {
	for r.publication.Load()&1 != 0 {
		r.mu.Lock()
		r.mu.Unlock()
	}
	st := r.loadState()
	chosen := st.current
	if name, bound := routing.RuleSetFromContext(ctx); bound {
		chosen = st.latestOf(name)
	}
	if chosen == nil {
		// A router with its own rules alone, before any move or policy install: as it ever was.
		return ctx
	}
	_, _, client := r.content(st, chosen, false)
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client)
}

// routing.Pinner and routing.PolicyPinner sequence/snapshot accessors on *Router.
func (r *Router) Moves() uint64 {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.recoverySeq
	}
	return 0
}
func (r *Router) RecoverySequence() uint64 { return r.Moves() }
func (r *Router) PolicySequence() uint64 {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.policySeq
	}
	return 0
}
func (r *Router) RouteGeneration() uint64 { return r.loadState().routeGen }
func (r *Router) ManifestRevision() uint64 {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.manifestRevision
	}
	return 0
}
func (r *Router) GroupGeneration(balancer string) (uint64, bool) {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.GroupGeneration(balancer)
	}
	return 0, false
}
func (r *Router) PolicySelection(balancer string) (routing.PolicyGroupSnapshot, bool) {
	if chosen := r.loadState().current; chosen != nil {
		return chosen.PolicySelection(balancer)
	}
	return routing.PolicyGroupSnapshot{}, false
}
func (r *Router) Snapshot() routing.PolicyPinned {
	if chosen := r.loadState().current; chosen != nil {
		return chosen
	}
	return nil
}

// everyRule is the rules of every set the router holds. Holds r.mu.
func (r *Router) everyRule() []*Rule {
	st := r.loadState()
	rules := st.ownRules
	for _, entry := range st.sets {
		rules = append(rules[:len(rules):len(rules)], entry.rules...)
	}
	return rules
}

func (r *Router) allBalancersLocked() []map[string]*Balancer {
	all := make([]map[string]*Balancer, 0, 1+len(r.sets))
	all = append(all, *r.balancers.Load())
	for _, set := range r.sets {
		all = append(all, *set.balancers.Load())
	}
	return all
}

func balancerExistsIn(mapsList []map[string]*Balancer, tag string) bool {
	for _, m := range mapsList {
		if _, found := m[tag]; found {
			return true
		}
	}
	return false
}

func (r *Router) isGlobalRecoveryBalancerLocked(st *routerState, tag string) bool {
	if st.current != nil && st.current.balancer == tag {
		return true
	}
	if st.ownLatest != nil && st.ownLatest.balancer == tag {
		return true
	}
	for _, entry := range st.sets {
		if entry.latest != nil && entry.latest.balancer == tag {
			return true
		}
	}
	return false
}

func (r *Router) recordGroupGenerationsLocked(policies map[string]policyChoice) {
	if len(policies) == 0 {
		return
	}
	if r.lastGroupGen == nil {
		r.lastGroupGen = make(map[string]uint64, len(policies))
	}
	for tag, choice := range policies {
		if choice.generation > r.lastGroupGen[tag] {
			r.lastGroupGen[tag] = choice.generation
		}
	}
}

func (r *Router) resolvePolicyMemberStateLocked(prev *selection, btag, member, blockTag string) (avail bool, inc, gen uint64) {
	avail, inc = r.policyMemberState(member)
	gen = r.lastGroupGen[btag] + 1
	if prev != nil {
		if old, existed := prev.policies[btag]; existed {
			if old.member == member && old.available == avail && old.incarnation == inc && old.blockTag == blockTag {
				gen = old.generation
			} else {
				gen = max(old.generation, r.lastGroupGen[btag]) + 1
			}
		}
	}
	return avail, inc, gen
}

func (r *Router) buildPolicyStateLocked(st *routerState, config PolicyConfig, balancers []map[string]*Balancer) (map[string]policyChoice, map[string]string, error) {
	if r.script != nil {
		return nil, nil, errors.New("a routing script routes by itself: it has no policy groups")
	}
	if len(config.Groups) == 0 && config.BlockTag == "" {
		return nil, nil, errors.New("a policy configuration requires a reserved block tag")
	}
	prev := st.current
	policies := make(map[string]policyChoice, len(config.Groups))
	for _, group := range config.Groups {
		if group.Balancer == "" {
			return nil, nil, errors.New("a policy group requires a balancer tag")
		}
		if _, dup := policies[group.Balancer]; dup {
			return nil, nil, errors.New("duplicate policy group balancer ", group.Balancer)
		}
		blockTag := group.BlockTag
		if blockTag == "" {
			blockTag = config.BlockTag
		}
		if blockTag == "" {
			return nil, nil, errors.New("policy group ", group.Balancer, " requires a reserved block tag")
		}
		if r.isGlobalRecoveryBalancerLocked(st, group.Balancer) {
			return nil, nil, errors.New("policy group balancer ", group.Balancer, " collides with global recovery balancer")
		}
		if !balancerExistsIn(balancers, group.Balancer) {
			return nil, nil, errors.New("cannot find policy balancer ", group.Balancer)
		}
		var members []string
		seen := make(map[string]struct{}, len(group.Members))
		if len(group.Members) > 0 {
			members = make([]string, 0, len(group.Members))
			for _, m := range group.Members {
				if m == "" {
					return nil, nil, errors.New("policy group ", group.Balancer, " contains an empty member tag")
				}
				if _, dup := seen[m]; dup {
					return nil, nil, errors.New("policy group ", group.Balancer, " contains duplicate member ", m)
				}
				seen[m] = struct{}{}
				members = append(members, m)
			}
		}
		// Empty/nil Members means zero allowed members: only "" (blocked) is permitted.
		if group.Member != "" {
			if _, ok := seen[group.Member]; !ok {
				return nil, nil, errors.New("initial member ", group.Member, " is not declared in policy group ", group.Balancer)
			}
		}
		avail, inc, gen := r.resolvePolicyMemberStateLocked(prev, group.Balancer, group.Member, blockTag)
		policies[group.Balancer] = policyChoice{
			balancer: group.Balancer, member: group.Member, blockTag: blockTag,
			generation: gen, available: avail, incarnation: inc, members: members,
		}
	}
	var invalidated map[string]string
	keepInvalidated := func(tag, blockTag string) {
		if _, kept := policies[tag]; !kept && balancerExistsIn(balancers, tag) {
			if invalidated == nil {
				invalidated = make(map[string]string)
			}
			invalidated[tag] = blockTag
		}
	}
	if prev != nil && prev.hasPolicies {
		for oldTag, oldChoice := range prev.policies {
			keepInvalidated(oldTag, oldChoice.blockTag)
		}
		for oldTag, oldBlock := range prev.invalidated {
			keepInvalidated(oldTag, oldBlock)
		}
	}
	return policies, invalidated, nil
}

func (r *Router) commitPolicyStateLocked(prev *routerState, ownRules []*Rule, setRules map[string][]*Rule, revision uint64, blockTag string, policies map[string]policyChoice, invalidated map[string]string) *selection {
	policySeq := uint64(1)
	if prev.current != nil {
		policySeq = prev.current.policySeq + 1
	}
	pol := &selection{
		hasPolicies: true, manifestRevision: revision, blockTag: blockTag,
		policySeq: policySeq, policies: policies, invalidated: invalidated,
	}
	next := r.buildNextStateLocked(prev, ownRules, setRules, prev.current, pol, prev.routeGen+1, true)
	r.recordGroupGenerationsLocked(policies)
	r.state.Store(next)
	return next.current
}

// InstallPolicyGroups atomically installs or updates the router's managed policy groups and
// publishes an immutable snapshot (giving policy-only sessions a non-nil pin). It never advances
// recoverySequence or calls DNS PathMoved. On error, nothing is changed.
func (r *Router) InstallPolicyGroups(config PolicyConfig) (routing.PolicyPinned, error) {
	r.mu.Lock()
	prev := r.loadState()
	policies, invalidated, err := r.buildPolicyStateLocked(prev, config, r.allBalancersLocked())
	if err != nil {
		r.mu.Unlock()
		return nil, err
	}
	notices := diffPolicyDNSNotices(prev.current, policies)
	retirers := r.policyDNSRetirersLocked()
	snap := r.commitPolicyStateLocked(prev, prev.ownRules, nil, config.Revision, config.BlockTag, policies, invalidated)
	r.mu.Unlock()
	notifyPolicyDNSRetire(retirers, notices)
	return snap, nil
}

// SelectPolicyGroup atomically updates one managed policy group's selected member ("" fails closed
// to its reserved blockTag). Changing it advances only that group's groupGeneration, policySequence,
// and routeGeneration; recoverySequence, other groups, and DNS PathMoved stay untouched.
func (r *Router) SelectPolicyGroup(balancer, member string) (routing.PolicyPinned, error) {
	return r.UpdatePolicySelections([]PolicySelectionUpdate{{Balancer: balancer, Member: member}})
}

// UpdatePolicySelections atomically validates and applies a batch of policy group updates in one
// immutable snapshot publication. No-op batches return the current snapshot without advancing any
// counter. Global recoverySequence and DNS PathMoved are never touched.
func (r *Router) UpdatePolicySelections(updates []PolicySelectionUpdate) (routing.PolicyPinned, error) {
	r.mu.Lock()
	prev := r.loadState()
	cur := prev.current
	if cur == nil || !cur.hasPolicies {
		r.mu.Unlock()
		return nil, errors.New("no policy groups installed")
	}
	if len(updates) == 0 {
		r.mu.Unlock()
		return cur, nil
	}
	type memberState struct {
		avail bool
		inc   uint64
	}
	seen := make(map[string]struct{}, len(updates))
	states := make([]memberState, len(updates))
	changed := false
	for i, upd := range updates {
		if _, dup := seen[upd.Balancer]; dup {
			r.mu.Unlock()
			return nil, errors.New("duplicate update for policy group ", upd.Balancer)
		}
		seen[upd.Balancer] = struct{}{}
		old, ok := cur.policies[upd.Balancer]
		if !ok {
			r.mu.Unlock()
			return nil, errors.New("cannot find policy group ", upd.Balancer)
		}
		if upd.ExpectedGeneration != 0 && old.generation != upd.ExpectedGeneration {
			r.mu.Unlock()
			return nil, errors.New("stale generation for policy group ", upd.Balancer)
		}
		if !old.allows(upd.Member) {
			r.mu.Unlock()
			return nil, errors.New("member ", upd.Member, " is not allowed in policy group ", upd.Balancer)
		}
		avail, inc := r.policyMemberState(upd.Member)
		states[i] = memberState{avail: avail, inc: inc}
		if old.member != upd.Member || old.available != avail || old.incarnation != inc {
			changed = true
		}
	}
	if !changed {
		r.mu.Unlock()
		return cur, nil
	}
	nextPolicies := maps.Clone(cur.policies)
	var notices []policyDNSNotice
	for i, upd := range updates {
		choice := nextPolicies[upd.Balancer]
		if choice.member != upd.Member || choice.available != states[i].avail || choice.incarnation != states[i].inc {
			choice.member = upd.Member
			choice.available = states[i].avail
			choice.incarnation = states[i].inc
			choice.generation++
			nextPolicies[upd.Balancer] = choice
			notices = append(notices, policyDNSNotice{group: upd.Balancer, beforeGen: choice.generation})
		}
	}
	retirers := r.policyDNSRetirersLocked()
	snap := r.commitPolicyStateLocked(prev, prev.ownRules, nil, cur.manifestRevision, cur.blockTag, nextPolicies, cur.invalidated)
	r.mu.Unlock()
	notifyPolicyDNSRetire(retirers, notices)
	return snap, nil
}

// ReconcilePolicyAvailability atomically reconciles every managed policy group's effective
// availability against r.ohm (for example after adding or removing an outbound handler). Groups
// whose availability or handler incarnation changed advance their groupGeneration along with
// policySequence and routeGeneration; unaffected groups, recoverySequence, and DNS PathMoved stay
// untouched. When no group changed, the current snapshot is returned with no counter advanced.
func (r *Router) ReconcilePolicyAvailability() (routing.PolicyPinned, error) {
	r.mu.Lock()
	prev := r.loadState()
	cur := prev.current
	if cur == nil || !cur.hasPolicies {
		r.mu.Unlock()
		return nil, nil
	}
	var nextPolicies map[string]policyChoice
	var notices []policyDNSNotice
	for tag, choice := range cur.policies {
		avail, inc := r.policyMemberState(choice.member)
		if avail == choice.available && inc == choice.incarnation {
			continue
		}
		if nextPolicies == nil {
			nextPolicies = maps.Clone(cur.policies)
		}
		choice.available = avail
		choice.incarnation = inc
		choice.generation++
		nextPolicies[tag] = choice
		notices = append(notices, policyDNSNotice{group: tag, beforeGen: choice.generation})
	}
	if nextPolicies == nil {
		r.mu.Unlock()
		return cur, nil
	}
	retirers := r.policyDNSRetirersLocked()
	snap := r.commitPolicyStateLocked(prev, prev.ownRules, nil, cur.manifestRevision, cur.blockTag, nextPolicies, cur.invalidated)
	r.mu.Unlock()
	notifyPolicyDNSRetire(retirers, notices)
	if hook := policyReconciled; hook != nil {
		hook(snap)
	}
	return snap, nil
}

// AdvancePolicySequence advances only F5 policySequence for non-routing group status events,
// leaving recoverySequence, routeGeneration, and every groupGeneration unchanged.
func (r *Router) AdvancePolicySequence() (routing.PolicyPinned, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.loadState()
	cur := prev.current
	if cur == nil || !cur.hasPolicies {
		return nil, errors.New("no policy groups installed")
	}
	pol := *cur
	pol.policySeq = cur.policySeq + 1
	next := r.buildNextStateLocked(prev, prev.ownRules, nil, cur, &pol, prev.routeGen, true)
	r.state.Store(next)
	return next.current, nil
}

// InstallRuleSet gives the router the rules of another tunnel, to route by when a move names
// them (Select); client is the DNS such a decision resolves names with. Until then they route
// nothing.
func (r *Router) InstallRuleSet(name string, config *Config, client dns.Client) error {
	if name == "" || client == nil {
		return errors.New("a rule set has a name and a DNS")
	}
	if r.script != nil || config.Script != "" {
		return errors.New("a routing script routes by itself: it has no rule sets")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sets[name] != nil {
		return errors.New("the rule set ", name, " is installed")
	}
	rules, balancers, err := r.build(config, nil, nil, false)
	if err != nil {
		return err
	}
	set := &ruleSet{name: name, strategy: config.DomainStrategy, dns: client}
	set.balancers.Store(&balancers)
	if r.sets == nil {
		r.sets = make(map[string]*ruleSet)
	}
	r.sets[name] = set
	prev := r.loadState()
	nextSets := make(map[string]*ruleSetState, len(prev.sets)+1)
	maps.Copy(nextSets, prev.sets)
	nextSets[name] = &ruleSetState{
		set:    set,
		rules:  rules,
		pinned: makeSelection(set, rules, balancers, nil, prev.current, prev.routeGen),
	}
	next := *prev
	next.sets = nextSets
	r.state.Store(&next)
	r.holdOwnerPrefetch(r.everyRule())
	return nil
}

// Select moves to member: the rules that lead to balancer lead to it, and the tunnel routes by
// the rule set named set, with that set's DNS; "" is the router's own. It returns the number of
// the move (F5 recoverySequence), which grows with each. Installed policy selections stay intact.
func (r *Router) Select(balancer, member, set string) (uint64, error) {
	if member == "" {
		return 0, errors.New("a move names a server")
	}
	r.mu.Lock()
	if cur := r.loadState().current; cur != nil && cur.isManagedPolicy(balancer) {
		r.mu.Unlock()
		return 0, errors.New("balancer ", balancer, " is managed by policy selection")
	}
	var target *ruleSet
	if set != "" {
		if target = r.sets[set]; target == nil {
			r.mu.Unlock()
			return 0, errors.New("cannot find the rule set ", set)
		}
	}
	chosen, found := r.balancersOf(target)[balancer]
	if !found {
		r.mu.Unlock()
		return 0, errors.New("cannot find tag")
	}
	// The balancer is told too: it is what a reload copies and what the override is read from.
	chosen.override.Put(member)
	retirers := r.policyDNSRetirersLocked()
	eff := r.publish(target, balancer, member)
	r.mu.Unlock()
	if eff.pathMover != nil {
		eff.pathMover.PathMoved()
	}
	if eff.leftSet {
		for _, ret := range retirers {
			ret.RetireRuleSet(eff.leftRuleSet)
		}
	}
	return eff.seq, nil
}

// Selected is the last global Recovery move: its number, the rule set in use ("" for the router's
// own), and the balancer and the server it named. The number is 0 before the first global move.
func (r *Router) Selected() (seq uint64, set, balancer, member string) {
	chosen := r.loadState().current
	if chosen == nil {
		return 0, "", "", ""
	}
	if chosen.set != nil {
		set = chosen.set.name
	}
	return chosen.recoverySeq, set, chosen.balancer, chosen.member
}

// ReloadRuleSets gives the router's own rules and every rule set their new rules in one step,
// as a change of the per-app rules does: base for the router's own, sets by name for each set it
// holds. The server in use and installed policy selections stay in use, under their rule sets.
func (r *Router) ReloadRuleSets(base *Config, sets map[string]*Config) error {
	return r.ReloadRuleSetsWithPolicy(base, sets, nil)
}

// ReloadRuleSetsWithPolicy atomically reloads base, every installed rule set in sets, and
// (when policy is non-nil) the installed policy configuration. On any error, nothing is changed.
func (r *Router) ReloadRuleSetsWithPolicy(base *Config, sets map[string]*Config, policy *PolicyConfig) error {
	return r.ReloadPublishingWithPolicy(base, sets, policy, nil)
}

// ReloadPublishingWithPolicy atomically reloads base, every installed rule set in sets, and
// (when policy is non-nil) the installed policy configuration, running publish once all rules
// and policy invariants are validated and none is in use yet. It toggles r.publication around
// publish and state commit and re-guards ownProxies against the post-publish outbounds, matching
// ReloadPublishing. On any error, publish does not run and nothing is changed.
func (r *Router) ReloadPublishingWithPolicy(base *Config, sets map[string]*Config, policy *PolicyConfig, publish func()) error {
	if base == nil {
		return errors.New("reload requires a base router configuration")
	}
	var notices []policyDNSNotice
	var retirers []dns.PolicyContextRetirer
	defer func() {
		notifyPolicyDNSRetire(retirers, notices)
	}()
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
	var err error
	notices, retirers, err = r.reloadRuleSets(base, sets, policy, publish)
	return err
}

// reloadRuleSets is ReloadRuleSetsWithPolicy, with publish (ReloadPublishing). Holds r.mu.
func (r *Router) reloadRuleSets(base *Config, sets map[string]*Config, policy *PolicyConfig, publish func()) ([]policyDNSNotice, []dns.PolicyContextRetirer, error) {
	if r.script != nil || base.Script != "" {
		return nil, nil, errors.New("a routing script routes by itself: it has no rule sets")
	}
	if len(sets) != len(r.sets) {
		return nil, nil, errors.New("a reload names every rule set")
	}
	if base.DomainStrategy != r.domainStrategy {
		return nil, nil, errors.New("a reload does not change how names are resolved")
	}
	prev := r.loadState()
	type staged struct {
		set        *ruleSet
		old, rules []*Rule
		balancers  map[string]*Balancer
	}
	var all []staged
	discard := func(err error) ([]policyDNSNotice, []dns.PolicyContextRetirer, error) {
		for _, built := range all {
			closeWebhooks(built.rules)
		}
		return nil, nil, err
	}
	stage := func(set *ruleSet, config *Config, old []*Rule) error {
		rules, balancers, err := r.build(config, nil, r.balancersOf(set), false)
		if err != nil {
			return err
		}
		all = append(all, staged{set: set, old: old, rules: rules, balancers: balancers})
		return nil
	}
	if err := stage(nil, base, prev.ownRules); err != nil {
		return discard(err)
	}
	for name, config := range sets {
		if config == nil {
			return discard(errors.New("rule set ", name, " requires a router configuration"))
		}
		set := r.sets[name]
		if set == nil {
			return discard(errors.New("cannot find the rule set ", name))
		}
		if config.DomainStrategy != set.strategy || config.Script != "" {
			return discard(errors.New("a reload does not change how names are resolved"))
		}
		if err := stage(set, config, prev.sets[name].rules); err != nil {
			return discard(err)
		}
	}
	stagedBalancers := make([]map[string]*Balancer, 0, len(all))
	for _, built := range all {
		stagedBalancers = append(stagedBalancers, built.balancers)
	}
	cur := prev.current
	// The server in use is reached by a balancer: its rule set keeps that one.
	if cur != nil && cur.balancer != "" {
		for _, built := range all {
			if _, kept := built.balancers[cur.balancer]; built.set == cur.set && !kept {
				return discard(errors.New("the rules lose the balancer of the server in use"))
			}
		}
	}
	var (
		newPolicies    map[string]policyChoice
		newInvalidated map[string]string
	)
	if policy != nil {
		var err error
		if newPolicies, newInvalidated, err = r.buildPolicyStateLocked(prev, *policy, stagedBalancers); err != nil {
			return discard(err)
		}
	} else if cur != nil && cur.hasPolicies {
		for btag := range cur.policies {
			if !balancerExistsIn(stagedBalancers, btag) {
				return discard(errors.New("the rules lose the policy balancer ", btag))
			}
		}
	}
	lists := make([][]*Rule, 0, len(all))
	for _, built := range all {
		lists = append(lists, built.rules)
	}
	r.published(publish, lists...)
	if policy != nil && publish != nil {
		for btag, choice := range newPolicies {
			choice.available, choice.incarnation, choice.generation = r.resolvePolicyMemberStateLocked(prev.current, btag, choice.member, choice.blockTag)
			newPolicies[btag] = choice
		}
	}
	var newOwnRules []*Rule
	var newSetRules map[string][]*Rule
	if len(r.sets) > 0 {
		newSetRules = make(map[string][]*Rule, len(r.sets))
	}
	for _, built := range all {
		if built.set == nil {
			r.balancers.Store(&built.balancers)
			r.rules.Store(&built.rules)
			newOwnRules = built.rules
		} else {
			built.set.balancers.Store(&built.balancers)
			newSetRules[built.set.name] = built.rules
		}
	}
	var notices []policyDNSNotice
	var retirers []dns.PolicyContextRetirer
	if policy != nil {
		notices = diffPolicyDNSNotices(prev.current, newPolicies)
		retirers = r.policyDNSRetirersLocked()
		r.commitPolicyStateLocked(prev, newOwnRules, newSetRules, policy.Revision, policy.BlockTag, newPolicies, newInvalidated)
	} else {
		r.commitRulesReloadLocked(prev, newOwnRules, newSetRules, true)
	}
	r.holdOwnerPrefetch(r.everyRule())
	for _, built := range all {
		closeWebhooks(built.old)
	}
	return notices, retirers, nil
}

// PinTo returns ctx for a check of member, a server reached by balancer under the rule set named
// set ("" for the router's own), made while that server or another is in use. What enters with it
// is routed by that server's rules, to that server, carries the current immutable policy selections,
// and resolves by that rule set's DNS as it answers for a server that stands by (dns.StandbyClient).
// It is no move, and nothing else is routed by it.
func (r *Router) PinTo(ctx context.Context, balancer, member, set string) (context.Context, error) {
	if member == "" {
		return ctx, errors.New("a check names a server")
	}
	r.mu.Lock()
	st := r.loadState()
	if st.current != nil && st.current.isManagedPolicy(balancer) {
		r.mu.Unlock()
		return ctx, errors.New("balancer ", balancer, " is managed by policy selection")
	}
	var target *ruleSet
	if set != "" {
		if target = r.sets[set]; target == nil {
			r.mu.Unlock()
			return ctx, errors.New("cannot find the rule set ", set)
		}
	}
	balancers := r.balancersOf(target)
	_, found := balancers[balancer]
	if !found {
		r.mu.Unlock()
		return ctx, errors.New("cannot find tag")
	}
	global := &selection{set: target, balancer: balancer, member: member}
	chosen := makeSelection(target, st.rulesOf(target), balancers, global, st.current, st.routeGen)
	chosen.explicitPin = true
	r.mu.Unlock()
	_, _, client := r.content(st, chosen, false)
	if standby, ok := client.(dns.StandbyClient); ok {
		client = standby.Standby()
		chosen.standby = client
	}
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client), nil
}
