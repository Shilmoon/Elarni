package routing

import "context"

// Elarni: a router that holds the rules of several tunnels routes a flow by the server, the
// rules and the DNS it began under (app/router/rule_sets.go). The dispatcher asks for them where
// a flow enters, and they stay in its context from there: for a decision made after the flow's
// first bytes were read, for one made when an outbound sends it back in, and for the lookups of
// the outbound that carries it.

// Pinner is a router that fixes what a flow is routed by.
type Pinner interface {
	// Pin returns ctx with what flows are routed by now, or ctx as it is when it has that already.
	Pin(ctx context.Context) context.Context
	// Repin returns ctx with what flows are routed by now, whatever it had: for a new piece of
	// work on a flow that outlives moves, as each query on a DNS connection kept open is. What a
	// rule set sends itself stays with that set.
	Repin(ctx context.Context) context.Context
	// Moves is the number of the last move, 0 before the first: what Pinned.Move of a context
	// pinned now would be.
	Moves() uint64
}

// Pinned is what a flow is routed by, as PinnedFromContext returns it from a Pinner's context.
type Pinned interface {
	// RuleSet is the name of the rule set, "" for the router's own.
	RuleSet() string
	// Move is the number of the move that made it the one in use; it grows with each move.
	Move() uint64
}

// PolicyGroupSnapshot describes one managed policy balancer's state inside an immutable snapshot.
type PolicyGroupSnapshot struct {
	Balancer     string // managed policy balancer tag
	Member       string // selected outbound tag, or "" when blocked/unselected
	EffectiveTag string // resolved outbound tag (Member when selected, otherwise BlockTag)
	BlockTag     string // reserved fail-closed blackhole outbound tag
	Generation   uint64 // per-group F5 generation
}

// PolicyPinned extends Pinned with immutable policy selections and independent F5 counters.
type PolicyPinned interface {
	Pinned
	RecoverySequence() uint64 // same as Move(); global set/member changes only
	PolicySequence() uint64   // advances on any policy group install, switch, or status event
	RouteGeneration() uint64  // advances on any effective route change (global, policy, reload)
	ManifestRevision() uint64
	BlockTag() string
	RecoveryBalancer() string
	RecoveryMember() string
	GroupGeneration(balancer string) (uint64, bool)
	PolicySelection(balancer string) (PolicyGroupSnapshot, bool)
	PolicySelections() []PolicyGroupSnapshot
	HasPolicies() bool
}

// PolicyPinner extends Pinner with current F5 sequence/generation and snapshot accessors.
type PolicyPinner interface {
	Pinner
	RecoverySequence() uint64
	PolicySequence() uint64
	RouteGeneration() uint64
	ManifestRevision() uint64
	GroupGeneration(balancer string) (uint64, bool)
	PolicySelection(balancer string) (PolicyGroupSnapshot, bool)
	Snapshot() PolicyPinned
}

// PolicyRoute extends Route with balancer/policy ownership and F5 generation metadata.
type PolicyRoute interface {
	Route
	BalancerTag() string
	PolicyGroup() string
	GroupGeneration() uint64
	RouteGeneration() uint64
}

type (
	pinnedKey  struct{}
	ruleSetKey struct{}
)

// ContextWithPinned returns ctx for a flow routed by state, a value of the router's own.
func ContextWithPinned(ctx context.Context, state any) context.Context {
	return context.WithValue(ctx, pinnedKey{}, state)
}

// PinnedFromContext returns what the flow of ctx is routed by, or nil.
func PinnedFromContext(ctx context.Context) any {
	if ctx == nil {
		return nil
	}
	return ctx.Value(pinnedKey{})
}

// PolicyPinnedFromContext returns the PolicyPinned snapshot stored on ctx, or nil.
func PolicyPinnedFromContext(ctx context.Context) PolicyPinned {
	if pinned, ok := PinnedFromContext(ctx).(PolicyPinned); ok && pinned != nil {
		return pinned
	}
	return nil
}

// ContextWithRuleSet returns ctx for what a rule set sends itself, as its DNS sends queries to its
// name servers: it is routed by the rule set named set, "" for the router's own, in use or not,
// to the server that set was last used with.
func ContextWithRuleSet(ctx context.Context, set string) context.Context {
	return context.WithValue(ctx, ruleSetKey{}, set)
}

// RuleSetFromContext returns the rule set ctx was bound to with ContextWithRuleSet.
func RuleSetFromContext(ctx context.Context) (set string, bound bool) {
	if ctx == nil {
		return "", false
	}
	set, bound = ctx.Value(ruleSetKey{}).(string)
	return set, bound
}
