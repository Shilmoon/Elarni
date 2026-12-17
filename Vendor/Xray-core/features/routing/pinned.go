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

// FlowOwnerRole identifies the logical owner category of a routed flow's decision.
type FlowOwnerRole uint8

const (
	FlowOwnerUnknown FlowOwnerRole = iota
	FlowOwnerRecovery
	FlowOwnerPolicyGroup
	FlowOwnerPerApp
	FlowOwnerDirect
	FlowOwnerFixed
)

// String returns a static, tag-free role label for diagnostics and tests.
func (r FlowOwnerRole) String() string {
	switch r {
	case FlowOwnerRecovery:
		return "recovery"
	case FlowOwnerPolicyGroup:
		return "policy_group"
	case FlowOwnerPerApp:
		return "per_app"
	case FlowOwnerDirect:
		return "direct"
	case FlowOwnerFixed:
		return "fixed"
	default:
		return "unknown"
	}
}

// FlowOwnerKey is the compact comparable logical owner identity propagated on flow contexts for
// owner-scoped health accounting and connection reaping.
type FlowOwnerKey struct {
	Role        FlowOwnerRole
	PolicyGroup string
	Balancer    string
}

// IsZero reports whether the key carries no logical ownership constraints.
func (k FlowOwnerKey) IsZero() bool {
	return k.Role == FlowOwnerUnknown && k.PolicyGroup == "" && k.Balancer == ""
}

// Matches reports whether actual belongs to the logical owner described by k. An empty k matches
// any owner. A non-empty role filter strictly requires actual.Role == k.Role so unknown/unowned
// flows are never misclassified as Recovery or any other owner.
func (k FlowOwnerKey) Matches(actual FlowOwnerKey) bool {
	if k.IsZero() {
		return true
	}
	if k.Role != FlowOwnerUnknown && actual.Role != k.Role {
		return false
	}
	if k.PolicyGroup != "" && actual.PolicyGroup != k.PolicyGroup {
		return false
	}
	if k.Balancer != "" && actual.Balancer != k.Balancer {
		return false
	}
	return true
}

// FlowOwnership captures the immutable pinned logical ownership of a flow decision at dispatch time.
type FlowOwnership struct {
	Role             FlowOwnerRole
	RuleSet          string
	PolicyGroup      string
	Balancer         string
	SelectedTag      string
	RuleTag          string
	GroupGeneration  uint64
	RouteGeneration  uint64
	ManifestRevision uint64
	RecoverySequence uint64
	HasPolicies      bool
}

// OwnerKey returns the compact owner key for health and reaping attribution.
func (o FlowOwnership) OwnerKey() FlowOwnerKey {
	switch o.Role {
	case FlowOwnerPolicyGroup:
		return FlowOwnerKey{Role: FlowOwnerPolicyGroup, PolicyGroup: o.PolicyGroup}
	case FlowOwnerRecovery:
		return FlowOwnerKey{Role: FlowOwnerRecovery, Balancer: o.Balancer}
	case FlowOwnerPerApp:
		return FlowOwnerKey{Role: FlowOwnerPerApp}
	case FlowOwnerDirect:
		return FlowOwnerKey{Role: FlowOwnerDirect}
	case FlowOwnerFixed:
		return FlowOwnerKey{Role: FlowOwnerFixed}
	default:
		return FlowOwnerKey{}
	}
}

// SameOwner reports whether two decisions belong to the same logical owner (role, managed policy
// group, and balancer). Two flows that land on the same direct/default outbound across a rule-set
// move still share the same logical owner, while two distinct policy groups or roles never do.
func (o FlowOwnership) SameOwner(other FlowOwnership) bool {
	return o.Role == other.Role &&
		o.PolicyGroup == other.PolicyGroup &&
		o.Balancer == other.Balancer
}

// FlowOwnerFilter selects open connections by their immutable dispatch-time logical ownership.
// An empty filter matches nothing to prevent accidental global reaping.
type FlowOwnerFilter struct {
	Role               FlowOwnerRole
	RuleSet            string
	HasRuleSet         bool // when true, requires exact match on RuleSet (including "")
	PolicyGroup        string
	Balancer           string
	SelectedTag        string
	RuleTag            string
	ManifestRevision   uint64
	MaxGroupGeneration uint64
	MaxRouteGeneration uint64
}

// IsZero reports whether no filter constraint was specified.
func (f FlowOwnerFilter) IsZero() bool {
	return f.Role == FlowOwnerUnknown &&
		!f.HasRuleSet &&
		f.RuleSet == "" &&
		f.PolicyGroup == "" &&
		f.Balancer == "" &&
		f.SelectedTag == "" &&
		f.RuleTag == "" &&
		f.ManifestRevision == 0 &&
		f.MaxGroupGeneration == 0 &&
		f.MaxRouteGeneration == 0
}

// Matches reports whether owner satisfies all non-zero constraints of f.
func (f FlowOwnerFilter) Matches(owner FlowOwnership) bool {
	if f.IsZero() {
		return false
	}
	if f.Role != FlowOwnerUnknown && owner.Role != f.Role {
		return false
	}
	if f.HasRuleSet {
		if owner.RuleSet != f.RuleSet {
			return false
		}
	} else if f.RuleSet != "" && owner.RuleSet != f.RuleSet {
		return false
	}
	if f.PolicyGroup != "" && owner.PolicyGroup != f.PolicyGroup {
		return false
	}
	if f.Balancer != "" && owner.Balancer != f.Balancer {
		return false
	}
	if f.SelectedTag != "" && owner.SelectedTag != f.SelectedTag {
		return false
	}
	if f.RuleTag != "" && owner.RuleTag != f.RuleTag {
		return false
	}
	if f.ManifestRevision != 0 && owner.ManifestRevision != f.ManifestRevision {
		return false
	}
	if f.MaxGroupGeneration != 0 && (owner.GroupGeneration == 0 || owner.GroupGeneration > f.MaxGroupGeneration) {
		return false
	}
	if f.MaxRouteGeneration != 0 && (owner.RouteGeneration == 0 || owner.RouteGeneration > f.MaxRouteGeneration) {
		return false
	}
	return true
}

// DNSOwnerSlot identifies the logical owner slot within an effective DNS view and rule set
// (Elarni F5). Superseding keys sharing a slot retire only that slot's prior DNS context,
// leaving unrelated owners intact. Fixed-server rules include their outbound tag so two
// distinct fixed servers never supersede each other.
type DNSOwnerSlot struct {
	View        string
	RuleSet     string
	Owner       FlowOwnerKey
	FixedMember string
}

// DNSContextKey is the compact comparable F5 isolation key for DNS caches, resolver transports,
// forwarded DNS upstreams, and IPv6 checks. Never key DNS state by a full Pinned snapshot pointer.
type DNSContextKey struct {
	View              string
	RuleSet           string
	Owner             FlowOwnerKey
	Member            string
	OwnerGeneration   uint64
	NetworkGeneration uint64
}

// IsZero reports whether k carries no F5 DNS context identity.
func (k DNSContextKey) IsZero() bool {
	return k.View == "" &&
		k.RuleSet == "" &&
		k.Owner.IsZero() &&
		k.Member == "" &&
		k.OwnerGeneration == 0 &&
		k.NetworkGeneration == 0
}

// OwnerSlot returns the logical owner slot k belongs to.
func (k DNSContextKey) OwnerSlot() DNSOwnerSlot {
	fixedMember := ""
	if k.Owner.Role == FlowOwnerFixed {
		fixedMember = k.Member
	}
	return DNSOwnerSlot{
		View:        k.View,
		RuleSet:     k.RuleSet,
		Owner:       k.Owner,
		FixedMember: fixedMember,
	}
}

// PinEgress reports whether resolver connections for k must pin egress to k.Member.
func (k DNSContextKey) PinEgress() bool {
	return k.Member != "" && (k.Owner.Role == FlowOwnerPolicyGroup || k.Owner.Role == FlowOwnerFixed)
}

type (
	pinnedKey          struct{}
	ruleSetKey         struct{}
	flowOwnerKey       struct{}
	dnsContextKey      struct{}
	dnsEgressPinnedKey struct{}
	skipSystemDNSKey   struct{}
)

// ContextWithDNSContext attaches the compact F5 DNS context key to ctx.
func ContextWithDNSContext(ctx context.Context, key DNSContextKey) context.Context {
	return context.WithValue(ctx, dnsContextKey{}, key)
}

// DNSContextFromContext returns the compact F5 DNS context key stored on ctx, if any.
func DNSContextFromContext(ctx context.Context) (DNSContextKey, bool) {
	if ctx == nil {
		return DNSContextKey{}, false
	}
	key, ok := ctx.Value(dnsContextKey{}).(DNSContextKey)
	return key, ok && !key.IsZero()
}

// ContextWithDNSEgressPinned explicitly enables or disables egress pinning to DNSContextKey.Member
// for non-policy-group DNS lookups (such as fixed server rules).
func ContextWithDNSEgressPinned(ctx context.Context, pinned bool) context.Context {
	return context.WithValue(ctx, dnsEgressPinnedKey{}, pinned)
}

// DNSEgressPinnedFromContext reports whether ctx explicitly requests DNS egress pinning.
func DNSEgressPinnedFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	pinned, _ := ctx.Value(dnsEgressPinnedKey{}).(bool)
	return pinned
}

// ContextWithSkipSystemDNS marks ctx so local system DNS (dns.systemLookup) is never consulted
// for protected lookups or policy preliminary lookups (Elarni F6).
func ContextWithSkipSystemDNS(ctx context.Context, skip bool) context.Context {
	return context.WithValue(ctx, skipSystemDNSKey{}, skip)
}

// SkipSystemDNSFromContext reports whether ctx forbids local system DNS fallback.
func SkipSystemDNSFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	skip, _ := ctx.Value(skipSystemDNSKey{}).(bool)
	return skip
}

// ContextWithFlowOwner attaches the logical flow owner key to ctx for outbound health tracking.
func ContextWithFlowOwner(ctx context.Context, owner FlowOwnerKey) context.Context {
	return context.WithValue(ctx, flowOwnerKey{}, owner)
}

// FlowOwnerFromContext returns the logical flow owner key stored on ctx, if any.
func FlowOwnerFromContext(ctx context.Context) (FlowOwnerKey, bool) {
	if ctx == nil {
		return FlowOwnerKey{}, false
	}
	owner, ok := ctx.Value(flowOwnerKey{}).(FlowOwnerKey)
	return owner, ok && !owner.IsZero()
}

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
