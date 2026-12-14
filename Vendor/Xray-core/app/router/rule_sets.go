package router

import (
	"context"
	"sync/atomic"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: failover in the core moves to a server whose tunnel would run under other rules, with
// another DNS. The router then holds, beside the tunnel's own rules, a rule set for each such
// tunnel, and a move names the server, its rule set and with it its DNS in one step. A routing
// decision reads all three where it begins and keeps them to its end: one that took the rules
// of one server and the DNS or the outbound of another would send a connection where neither
// server's rules send it.

// ruleSet is the rules of one tunnel beside the router's own. What a reload does not change,
// the way names are resolved and the DNS that resolves them, is fixed when the set is installed.
type ruleSet struct {
	name      string
	strategy  Config_DomainStrategy
	dns       dns.Client
	rules     atomic.Pointer[[]*Rule]
	balancers atomic.Pointer[map[string]*Balancer]
	// The last move that named this set: what the set sends itself is routed by it also while
	// another set is in use.
	latest atomic.Pointer[selection]
}

// selection is the server in use: the outbound the balancer's rules lead to, and the rule set
// the tunnel routes by, nil for the router's own. It is never changed; each move publishes
// another, with the next number.
type selection struct {
	seq      uint64
	set      *ruleSet
	balancer string
	member   string
	// Of a check alone (PinTo): the DNS of its rule set as it answers for a server that stands by.
	standby dns.Client
}

// A test waits here, in a decision that has read the server in use and nothing else yet
// (rule_sets_test.go). Nil outside that test.
var decisionPinned func()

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

// tag is the outbound of rule for a decision that began under s: the server of that moment
// where the rule leads to the servers, whatever the balancer has been told since.
func (s *selection) tag(rule *Rule) (string, error) {
	if s != nil && s.member != "" && rule.Balancer != nil && rule.Balancer.tag == s.balancer {
		return s.member, nil
	}
	return rule.GetTag()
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

// publish makes member, reached by balancer under set, the server in use. Holds r.mu.
func (r *Router) publish(set *ruleSet, balancer, member string) uint64 {
	seq := uint64(1)
	if chosen := r.current.Load(); chosen != nil {
		seq = chosen.seq + 1
	}
	chosen := &selection{seq: seq, set: set, balancer: balancer, member: member}
	var before *selection
	client := r.dns
	if set == nil {
		before = r.ownLatest.Swap(chosen)
	} else {
		before, client = set.latest.Swap(chosen), set.dns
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

// RuleSet implements routing.Pinned.
func (s *selection) RuleSet() string {
	if s.set == nil {
		return ""
	}
	return s.set.name
}

// Move implements routing.Pinned.
func (s *selection) Move() uint64 { return s.seq }

// Pin implements routing.Pinner: the flow of ctx is routed by the server in use, its rules and
// its DNS as they are now, whatever the tunnel moves to before the flow is routed or while it
// runs. What a rule set sends itself (routing.ContextWithRuleSet) is pinned to that set and the
// server it was last used with.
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
		// A router with its own rules alone, before any move: as it ever was.
		return ctx
	}
	_, _, client := r.content(chosen)
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client)
}

// Moves implements routing.Pinner.
func (r *Router) Moves() uint64 {
	if chosen := r.current.Load(); chosen != nil {
		return chosen.seq
	}
	return 0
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
		// Its own rules have not been in use yet: their balancers choose for themselves.
		return &selection{}
	}
	r.mu.Lock()
	set := r.sets[name]
	r.mu.Unlock()
	if set == nil {
		return inUse
	}
	if latest := set.latest.Load(); latest != nil {
		return latest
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
	if r.sets == nil {
		r.sets = make(map[string]*ruleSet)
	}
	r.sets[name] = set
	r.holdOwnerPrefetch(r.everyRule())
	return nil
}

// Select moves to member: the rules that lead to balancer lead to it, and the tunnel routes by
// the rule set named set, with that set's DNS; "" is the router's own. It returns the number of
// the move, which grows with each. A move that cannot be made changes nothing.
func (r *Router) Select(balancer, member, set string) (uint64, error) {
	if member == "" {
		return 0, errors.New("a move names a server")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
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

// Selected is the last move: its number, the rule set in use ("" for the router's own), and the
// balancer and the server it named. The number is 0 before the first move.
func (r *Router) Selected() (seq uint64, set, balancer, member string) {
	chosen := r.current.Load()
	if chosen == nil {
		return 0, "", "", ""
	}
	if chosen.set != nil {
		set = chosen.set.name
	}
	return chosen.seq, set, chosen.balancer, chosen.member
}

// ReloadRuleSets gives the router's own rules and every rule set their new rules in one step,
// as a change of the per-app rules does: base for the router's own, sets by name for each set it
// holds. The server in use stays in use, under its rule set. When one of them cannot be built,
// or sets names other rule sets than the router holds, nothing is changed.
func (r *Router) ReloadRuleSets(base *Config, sets map[string]*Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadRuleSets(base, sets, nil)
}

// reloadRuleSets is ReloadRuleSets, with publish (ReloadPublishing). Holds r.mu.
func (r *Router) reloadRuleSets(base *Config, sets map[string]*Config, publish func()) error {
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
	// The server in use is reached by a balancer: its rule set keeps that one.
	if chosen := r.current.Load(); chosen != nil {
		for _, built := range all {
			if _, kept := built.balancers[chosen.balancer]; built.set == chosen.set && !kept {
				return discard(errors.New("the rules lose the balancer of the server in use"))
			}
		}
	}
	lists := make([][]*Rule, 0, len(all))
	for _, built := range all {
		lists = append(lists, built.rules)
	}
	r.published(publish, lists...)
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
	for _, built := range all {
		closeWebhooks(built.old)
	}
	return nil
}

// PinTo returns ctx for a check of member, a server reached by balancer under the rule set named
// set ("" for the router's own), made while that server or another is in use. What enters with it
// is routed by that server's rules, to that server, and resolves by that rule set's DNS as it
// answers for a server that stands by (dns.StandbyClient): as the server's traffic will after a
// move to it. It is no move, and nothing else is routed by it.
func (r *Router) PinTo(ctx context.Context, balancer, member, set string) (context.Context, error) {
	if member == "" {
		return ctx, errors.New("a check names a server")
	}
	r.mu.Lock()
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
	_, _, client := r.content(chosen)
	if standby, ok := client.(dns.StandbyClient); ok {
		client = standby.Standby()
		chosen.standby = client
	}
	return dns.ContextWithFlowClient(routing.ContextWithPinned(ctx, chosen), client), nil
}
