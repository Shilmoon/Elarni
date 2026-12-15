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
// or flush unrelated DNS. A routing decision reads the snapshot once where it begins and keeps it
// to its end.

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
	Members  []string // optional allowlist of selectable outbound tags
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
	rules     atomic.Pointer[[]*Rule]
	balancers atomic.Pointer[map[string]*Balancer]
	// The last global move that named this set, and a cached snapshot before any global move.
	latest atomic.Pointer[selection]
	pinned atomic.Pointer[selection]
}

// policyChoice is one managed policy balancer's immutable selection inside a snapshot.
type policyChoice struct {
	balancer   string
	member     string
	blockTag   string
	generation uint64
	members    []string
}

func (p policyChoice) effectiveTag() string {
	if p.member != "" {
		return p.member
	}
	return p.blockTag
}

func (p policyChoice) allows(member string) bool {
	return member == "" || len(p.members) == 0 || slices.Contains(p.members, member)
}

func (p policyChoice) snapshot() routing.PolicyGroupSnapshot {
	return routing.PolicyGroupSnapshot{
		Balancer: p.balancer, Member: p.member, EffectiveTag: p.effectiveTag(),
		BlockTag: p.blockTag, Generation: p.generation,
	}
}

// selection is an immutable router snapshot holding the global Recovery server/rule set,
// copy-on-write policy group selections, manifest revision, and independent F5 counters.
// Once published, a selection and its maps are never mutated.
type selection struct {
	recoverySeq uint64
	set         *ruleSet
	balancer    string
	member      string
	// Of a check alone (PinTo): the DNS of its rule set as it answers for a server that stands by.
	standby dns.Client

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

// content is what a decision that began under chosen routes by.
func (r *Router) content(chosen *selection) ([]*Rule, Config_DomainStrategy, dns.Client) {
	if chosen == nil || chosen.set == nil {
		if chosen != nil && chosen.standby != nil {
			return *r.rules.Load(), r.domainStrategy, chosen.standby
		}
		return *r.rules.Load(), r.domainStrategy, r.dns
	}
	if chosen.standby != nil {
		return *chosen.set.rules.Load(), chosen.set.strategy, chosen.standby
	}
	return *chosen.set.rules.Load(), chosen.set.strategy, chosen.set.dns
}

// policyMemberAvailable reports whether member is registered when r.ohm is populated; a missing
// outbound causes managed policy resolution to fail closed to blockTag instead of returning an
// unknown tag or falling back to the default handler.
func (r *Router) policyMemberAvailable(member, blockTag string) bool {
	if r.ohm == nil || r.ohm.GetHandler(member) != nil {
		return true
	}
	return r.ohm.GetDefaultHandler() == nil && r.ohm.GetHandler(blockTag) == nil
}

// resolveTag resolves rule's outbound under chosen. Managed policy balancers always resolve from
// the pinned immutable snapshot and fail closed (successfully) to their reserved blockTag when
// empty, blocked, missing, or invalidated.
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
			if choice.member != "" && r.policyMemberAvailable(choice.member, choice.blockTag) {
				return choice.member, btag, choice.generation, nil
			}
			return choice.blockTag, btag, choice.generation, nil
		}
		if blockTag, invalidated := chosen.invalidated[btag]; invalidated {
			return blockTag, btag, 0, nil
		}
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
	if chosen := r.current.Load(); chosen != nil {
		return chosen.set
	}
	return nil
}

func snapshotForRuleSetLocked(set *ruleSet, prevLatest, cur *selection) *selection {
	s := &selection{set: set}
	if prevLatest != nil {
		s.recoverySeq, s.balancer, s.member, s.routeGen = prevLatest.recoverySeq, prevLatest.balancer, prevLatest.member, prevLatest.routeGen
	}
	if cur != nil {
		s.routeGen = cur.routeGen
		s.copyPolicyFrom(cur)
	}
	return s
}

func refreshLatest(slot *atomic.Pointer[selection], set *ruleSet, cur *selection) {
	latest := slot.Load()
	if latest == nil {
		return
	}
	if cur.set == set && cur.recoverySeq == latest.recoverySeq && cur.balancer == latest.balancer && cur.member == latest.member {
		slot.Store(cur)
	} else {
		slot.Store(snapshotForRuleSetLocked(set, latest, cur))
	}
}

func (r *Router) refreshRuleSetSnapshotsLocked(cur *selection) {
	if cur == nil {
		return
	}
	refreshLatest(&r.ownLatest, nil, cur)
	r.ownPinned.Store(snapshotForRuleSetLocked(nil, nil, cur))
	for _, set := range r.sets {
		refreshLatest(&set.latest, set, cur)
		set.pinned.Store(snapshotForRuleSetLocked(set, nil, cur))
	}
}

func (r *Router) bumpRouteGenOnReloadLocked() {
	routeGen := r.routeGen.Add(1)
	prev := r.current.Load()
	if prev == nil {
		return
	}
	next := *prev
	next.standby, next.routeGen = nil, routeGen
	r.current.Store(&next)
	r.refreshRuleSetSnapshotsLocked(&next)
}

// publish makes member, reached by balancer under set, the global Recovery server in use while
// preserving any installed policy group selections. Holds r.mu.
func (r *Router) publish(set *ruleSet, balancer, member string) uint64 {
	prev := r.current.Load()
	seq := uint64(1)
	if prev != nil {
		seq = prev.recoverySeq + 1
	}
	chosen := &selection{
		recoverySeq: seq, set: set, balancer: balancer, member: member,
		routeGen: r.routeGen.Add(1),
	}
	chosen.copyPolicyFrom(prev)
	var before *selection
	client := r.dns
	if set == nil {
		before = r.ownLatest.Swap(chosen)
	} else {
		before, client = set.latest.Swap(chosen), set.dns
		if r.ownLatest.Load() == nil && chosen.hasPolicies {
			r.ownPinned.Store(snapshotForRuleSetLocked(nil, nil, chosen))
		}
	}
	r.current.Store(chosen)
	// What that set's DNS sends its name servers goes by this server from now: its connections to
	// them made through the server before take no new query.
	if before == nil || before.balancer != balancer || before.member != member {
		if told, ok := client.(dns.PathMover); ok {
			told.PathMoved()
		}
	}
	return seq
}

// pinnedOf is what the decision for ctx is made by: what the flow was pinned to where it entered
// (Pin), or what is in use now.
func (r *Router) pinnedOf(ctx routing.Context) *selection {
	if flow, ok := ctx.(interface{ GetPinned() any }); ok {
		if chosen, ok := flow.GetPinned().(*selection); ok && chosen != nil {
			return chosen
		}
	}
	return r.current.Load()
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
	chosen := r.current.Load()
	if name, bound := routing.RuleSetFromContext(ctx); bound {
		chosen = r.latestOf(name, chosen)
	}
	if chosen == nil {
		// A router with its own rules alone, before any move or policy install: as it ever was.
		return ctx
	}
	_, _, client := r.content(chosen)
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client)
}

// routing.Pinner and routing.PolicyPinner sequence/snapshot accessors on *Router.
func (r *Router) Moves() uint64 {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.recoverySeq
	}
	return 0
}
func (r *Router) RecoverySequence() uint64 { return r.Moves() }
func (r *Router) PolicySequence() uint64 {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.policySeq
	}
	return 0
}
func (r *Router) RouteGeneration() uint64 { return r.routeGen.Load() }
func (r *Router) ManifestRevision() uint64 {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.manifestRevision
	}
	return 0
}
func (r *Router) GroupGeneration(balancer string) (uint64, bool) {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.GroupGeneration(balancer)
	}
	return 0, false
}
func (r *Router) PolicySelection(balancer string) (routing.PolicyGroupSnapshot, bool) {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.PolicySelection(balancer)
	}
	return routing.PolicyGroupSnapshot{}, false
}
func (r *Router) Snapshot() routing.PolicyPinned {
	if chosen := r.current.Load(); chosen != nil {
		return chosen
	}
	return nil
}

// latestOf is what the rule set named name sends itself by; inUse where the router does not
// hold that set.
func (r *Router) latestOf(name string, inUse *selection) *selection {
	if name == "" {
		if latest := r.ownLatest.Load(); latest != nil {
			return latest
		}
		if inUse == nil || inUse.set == nil {
			return inUse
		}
		if pinned := r.ownPinned.Load(); pinned != nil {
			return pinned
		}
		// Its own rules have not been in use yet: their balancers choose for themselves.
		return &selection{}
	}
	var set *ruleSet
	if sets := r.setsByName.Load(); sets != nil {
		set = (*sets)[name]
	}
	if set == nil {
		return inUse
	}
	if latest := set.latest.Load(); latest != nil {
		return latest
	}
	if pinned := set.pinned.Load(); pinned != nil {
		return pinned
	}
	return &selection{set: set}
}

// everyRule is the rules of every set the router holds. Holds r.mu.
func (r *Router) everyRule() []*Rule {
	rules := *r.rules.Load()
	for _, set := range r.sets {
		rules = append(rules[:len(rules):len(rules)], *set.rules.Load()...)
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

func (r *Router) isGlobalRecoveryBalancerLocked(tag string) bool {
	if cur := r.current.Load(); cur != nil && cur.balancer == tag {
		return true
	}
	if own := r.ownLatest.Load(); own != nil && own.balancer == tag {
		return true
	}
	for _, set := range r.sets {
		if latest := set.latest.Load(); latest != nil && latest.balancer == tag {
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

func (r *Router) buildPolicyStateLocked(prev *selection, config PolicyConfig, balancers []map[string]*Balancer) (map[string]policyChoice, map[string]string, error) {
	if r.script != nil {
		return nil, nil, errors.New("a routing script routes by itself: it has no policy groups")
	}
	if len(config.Groups) == 0 && config.BlockTag == "" {
		return nil, nil, errors.New("a policy configuration requires a reserved block tag")
	}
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
		if r.isGlobalRecoveryBalancerLocked(group.Balancer) {
			return nil, nil, errors.New("policy group balancer ", group.Balancer, " collides with global recovery balancer")
		}
		if !balancerExistsIn(balancers, group.Balancer) {
			return nil, nil, errors.New("cannot find policy balancer ", group.Balancer)
		}
		var members []string
		if len(group.Members) > 0 {
			seen := make(map[string]struct{}, len(group.Members))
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
			if group.Member != "" {
				if _, ok := seen[group.Member]; !ok {
					return nil, nil, errors.New("initial member ", group.Member, " is not declared in policy group ", group.Balancer)
				}
			}
		}
		gen := r.lastGroupGen[group.Balancer] + 1
		if prev != nil {
			if old, existed := prev.policies[group.Balancer]; existed {
				if old.member == group.Member && old.blockTag == blockTag {
					gen = old.generation
				} else {
					gen = max(old.generation, r.lastGroupGen[group.Balancer]) + 1
				}
			}
		}
		policies[group.Balancer] = policyChoice{
			balancer: group.Balancer, member: group.Member, blockTag: blockTag,
			generation: gen, members: members,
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

func (r *Router) publishPolicySnapshotLocked(prev *selection, revision uint64, blockTag string, policies map[string]policyChoice, invalidated map[string]string) *selection {
	chosen := &selection{
		hasPolicies: true, manifestRevision: revision, blockTag: blockTag,
		policySeq: 1, routeGen: r.routeGen.Add(1), policies: policies, invalidated: invalidated,
	}
	if prev != nil {
		chosen.recoverySeq, chosen.set, chosen.balancer, chosen.member = prev.recoverySeq, prev.set, prev.balancer, prev.member
		chosen.policySeq = prev.policySeq + 1
	}
	r.recordGroupGenerationsLocked(policies)
	r.current.Store(chosen)
	r.refreshRuleSetSnapshotsLocked(chosen)
	return chosen
}

// InstallPolicyGroups atomically installs or updates the router's managed policy groups and
// publishes an immutable snapshot (giving policy-only sessions a non-nil pin). It never advances
// recoverySequence or calls DNS PathMoved. On error, nothing is changed.
func (r *Router) InstallPolicyGroups(config PolicyConfig) (routing.PolicyPinned, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.current.Load()
	policies, invalidated, err := r.buildPolicyStateLocked(prev, config, r.allBalancersLocked())
	if err != nil {
		return nil, err
	}
	return r.publishPolicySnapshotLocked(prev, config.Revision, config.BlockTag, policies, invalidated), nil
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
	defer r.mu.Unlock()
	prev := r.current.Load()
	if prev == nil || !prev.hasPolicies {
		return nil, errors.New("no policy groups installed")
	}
	if len(updates) == 0 {
		return prev, nil
	}
	seen := make(map[string]struct{}, len(updates))
	changed := false
	for _, upd := range updates {
		if _, dup := seen[upd.Balancer]; dup {
			return nil, errors.New("duplicate update for policy group ", upd.Balancer)
		}
		seen[upd.Balancer] = struct{}{}
		old, ok := prev.policies[upd.Balancer]
		if !ok {
			return nil, errors.New("cannot find policy group ", upd.Balancer)
		}
		if upd.ExpectedGeneration != 0 && old.generation != upd.ExpectedGeneration {
			return nil, errors.New("stale generation for policy group ", upd.Balancer)
		}
		if !old.allows(upd.Member) {
			return nil, errors.New("member ", upd.Member, " is not allowed in policy group ", upd.Balancer)
		}
		if old.member != upd.Member {
			changed = true
		}
	}
	if !changed {
		return prev, nil
	}
	nextPolicies := maps.Clone(prev.policies)
	for _, upd := range updates {
		if choice := nextPolicies[upd.Balancer]; choice.member != upd.Member {
			choice.member = upd.Member
			choice.generation++
			nextPolicies[upd.Balancer] = choice
		}
	}
	return r.publishPolicySnapshotLocked(prev, prev.manifestRevision, prev.blockTag, nextPolicies, prev.invalidated), nil
}

// AdvancePolicySequence advances only F5 policySequence for non-routing group status events,
// leaving recoverySequence, routeGeneration, and every groupGeneration unchanged.
func (r *Router) AdvancePolicySequence() (routing.PolicyPinned, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev := r.current.Load()
	if prev == nil || !prev.hasPolicies {
		return nil, errors.New("no policy groups installed")
	}
	next := *prev
	next.standby, next.policySeq = nil, prev.policySeq+1
	r.current.Store(&next)
	r.refreshRuleSetSnapshotsLocked(&next)
	return &next, nil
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
	set.rules.Store(&rules)
	set.pinned.Store(snapshotForRuleSetLocked(set, nil, r.current.Load()))
	if r.sets == nil {
		r.sets = make(map[string]*ruleSet)
	}
	r.sets[name] = set
	cloned := maps.Clone(r.sets)
	r.setsByName.Store(&cloned)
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
	defer r.mu.Unlock()
	if cur := r.current.Load(); cur != nil && cur.isManagedPolicy(balancer) {
		return 0, errors.New("balancer ", balancer, " is managed by policy selection")
	}
	var target *ruleSet
	if set != "" {
		if target = r.sets[set]; target == nil {
			return 0, errors.New("cannot find the rule set ", set)
		}
	}
	chosen, found := r.balancersOf(target)[balancer]
	if !found {
		return 0, errors.New("cannot find tag")
	}
	// The balancer is told too: it is what a reload copies and what the override is read from.
	chosen.override.Put(member)
	return r.publish(target, balancer, member), nil
}

// Selected is the last global Recovery move: its number, the rule set in use ("" for the router's
// own), and the balancer and the server it named. The number is 0 before the first global move.
func (r *Router) Selected() (seq uint64, set, balancer, member string) {
	chosen := r.current.Load()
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
	if base == nil {
		return errors.New("reload requires a base router configuration")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.script != nil || base.Script != "" {
		return errors.New("a routing script routes by itself: it has no rule sets")
	}
	if len(sets) != len(r.sets) {
		return errors.New("a reload names every rule set")
	}
	if base.DomainStrategy != r.domainStrategy {
		return errors.New("a reload does not change how names are resolved")
	}
	type staged struct {
		set        *ruleSet
		old, rules []*Rule
		balancers  map[string]*Balancer
	}
	var all []staged
	discard := func(err error) error {
		for _, built := range all {
			closeWebhooks(built.rules)
		}
		return err
	}
	stage := func(set *ruleSet, config *Config, old []*Rule) error {
		rules, balancers, err := r.build(config, nil, r.balancersOf(set), false)
		if err != nil {
			return err
		}
		all = append(all, staged{set: set, old: old, rules: rules, balancers: balancers})
		return nil
	}
	if err := stage(nil, base, *r.rules.Load()); err != nil {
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
		if err := stage(set, config, *set.rules.Load()); err != nil {
			return discard(err)
		}
	}
	stagedBalancers := make([]map[string]*Balancer, 0, len(all))
	for _, built := range all {
		stagedBalancers = append(stagedBalancers, built.balancers)
	}
	prev := r.current.Load()
	// The server in use is reached by a balancer: its rule set keeps that one.
	if prev != nil && prev.balancer != "" {
		for _, built := range all {
			if _, kept := built.balancers[prev.balancer]; built.set == prev.set && !kept {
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
	} else if prev != nil && prev.hasPolicies {
		for btag := range prev.policies {
			if !balancerExistsIn(stagedBalancers, btag) {
				return discard(errors.New("the rules lose the policy balancer ", btag))
			}
		}
	}
	for _, built := range all {
		if built.set == nil {
			r.balancers.Store(&built.balancers)
			r.rules.Store(&built.rules)
		} else {
			built.set.balancers.Store(&built.balancers)
			built.set.rules.Store(&built.rules)
		}
	}
	r.holdOwnerPrefetch(r.everyRule())
	if policy != nil {
		r.publishPolicySnapshotLocked(prev, policy.Revision, policy.BlockTag, newPolicies, newInvalidated)
	} else {
		r.bumpRouteGenOnReloadLocked()
	}
	for _, built := range all {
		closeWebhooks(built.old)
	}
	return nil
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
	inUse := r.current.Load()
	if inUse != nil && inUse.isManagedPolicy(balancer) {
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
	_, found := r.balancersOf(target)[balancer]
	r.mu.Unlock()
	if !found {
		return ctx, errors.New("cannot find tag")
	}
	chosen := &selection{set: target, balancer: balancer, member: member}
	if inUse != nil {
		chosen.routeGen = inUse.routeGen
		chosen.copyPolicyFrom(inUse)
	}
	_, _, client := r.content(chosen)
	if standby, ok := client.(dns.StandbyClient); ok {
		client = standby.Standby()
		chosen.standby = client
	}
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client), nil
}
