package xray

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/xtls/libxray/share"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/blackhole"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/loopback"
)

const (
	// PolicyManifestVersion is the supported PolicyManifest contract version.
	PolicyManifestVersion = 1
	// MaxPolicyManifestBytes bounds the raw PolicyManifest JSON size before decoding.
	MaxPolicyManifestBytes = 1024 * 1024

	policyMarkerKey         = "elarniPolicy"
	policyManagedPrefix     = "elarni-policy-"
	exactSelectorPrefix     = "elarni-exact:"
	primaryFailoverBalancer = "elarni-failover"

	maxPolicyGroups           = 128
	maxPolicyMembersPerGroup  = 64
	maxPolicyRules            = 4096
	maxPolicyOwners           = 4096
	maxPolicyRequiredRuleSets = 64
)

var (
	// ErrPolicyInvalid indicates a malformed, inconsistent, or disallowed PolicyManifest or pairing.
	ErrPolicyInvalid = errors.New("policy_invalid")
	// ErrPolicyManifestRequired indicates a compiled config with policy markers started without a manifest.
	ErrPolicyManifestRequired = errors.New("policy_manifest_required")
	// ErrPolicyManifestOversized indicates a PolicyManifest exceeding MaxPolicyManifestBytes.
	ErrPolicyManifestOversized = errors.New("policy_manifest_oversized")
	// ErrPolicyManifestVersion indicates an unsupported PolicyManifest schema version.
	ErrPolicyManifestVersion = errors.New("policy_manifest_unsupported_version")
	// ErrPolicyInstallFailed indicates installing validated policy groups into the core failed.
	ErrPolicyInstallFailed = errors.New("policy_install_failed")
)

// PolicyStrategy is a managed policy group's selection strategy.
type PolicyStrategy string

const (
	PolicyStrategySelect   PolicyStrategy = "select"
	PolicyStrategyFallback PolicyStrategy = "fallback"
	PolicyStrategyURLTest  PolicyStrategy = "url-test"
)

// PolicyManifest is the closed v1 manifest pairing a compiled Xray configuration with
// its managed policy groups, rules, and logical owners.
type PolicyManifest struct {
	Version              int           `json:"version"`
	Revision             uint64        `json:"revision"`
	ConfigDigest         string        `json:"configDigest,omitempty"`
	BlockTag             string        `json:"blockTag"`
	RequiresDefaultProxy bool          `json:"requiresDefaultProxy"`
	RequiredRuleSets     []string      `json:"requiredRuleSets,omitempty"`
	Groups               []PolicyGroup `json:"groups"`
	Rules                []PolicyRule  `json:"rules"`
	Owners               []PolicyOwner `json:"owners"`
}

// PolicyGroup declares one managed policy balancer and its ordered member slots.
type PolicyGroup struct {
	Slot     int            `json:"slot"`
	Balancer string         `json:"balancer"`
	Strategy PolicyStrategy `json:"strategy"`
	Members  []PolicyMember `json:"members"`
	Selected *int           `json:"selected,omitempty"`
}

// PolicyMember declares one ordered member slot inside a PolicyGroup.
type PolicyMember struct {
	Slot     int    `json:"slot"`
	Tag      string `json:"tag"`
	Prepared bool   `json:"prepared"`
}

// PolicyRule maps one logical rule slot and its compiled Xray rule tags to a PolicyGroup slot.
type PolicyRule struct {
	Slot  int      `json:"slot"`
	Tags  []string `json:"tags"`
	Group int      `json:"group"`
}

// PolicyOwner maps a compiled policy outbound tag back to its owning (group, member) slot pair.
type PolicyOwner struct {
	Tag    string `json:"tag"`
	Group  int    `json:"group"`
	Member int    `json:"member"`
}

// PolicySession holds the immutable installed policy manifest state for one running core session.
type PolicySession struct {
	sessionID        string
	manifest         PolicyManifest
	groupsByBalancer map[string]int
	memberTags       map[string]struct{}
	ruleSlotByTag    map[string]int
	ownersByTag      map[string][]PolicyOwner
}

// corePolicy holds the running core's installed PolicySession under coreServerMu.
var corePolicy *PolicySession

// ActivePolicySession returns the running core's immutable PolicySession, or nil when stopped
// or running a legacy session without policies.
func ActivePolicySession() *PolicySession {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil {
		return nil
	}
	return corePolicy
}

func (s *PolicySession) SessionID() string {
	if s == nil {
		return ""
	}
	return s.sessionID
}

func (s *PolicySession) Revision() uint64 {
	if s == nil {
		return 0
	}
	return s.manifest.Revision
}

func (s *PolicySession) BlockTag() string {
	if s == nil {
		return ""
	}
	return s.manifest.BlockTag
}

func (s *PolicySession) RequiresDefaultProxy() bool {
	if s == nil {
		return false
	}
	return s.manifest.RequiresDefaultProxy
}

func (s *PolicySession) Manifest() PolicyManifest {
	if s == nil {
		return PolicyManifest{}
	}
	return s.manifest.clone()
}

func (s *PolicySession) GroupBySlot(slot int) (PolicyGroup, bool) {
	if s == nil || slot < 0 || slot >= len(s.manifest.Groups) {
		return PolicyGroup{}, false
	}
	return s.manifest.Groups[slot].clone(), true
}

func (s *PolicySession) GroupByBalancer(balancer string) (PolicyGroup, bool) {
	if s == nil {
		return PolicyGroup{}, false
	}
	slot, ok := s.groupsByBalancer[balancer]
	if !ok {
		return PolicyGroup{}, false
	}
	return s.manifest.Groups[slot].clone(), true
}

func (s *PolicySession) RuleSlotByTag(ruleTag string) (int, bool) {
	if s == nil {
		return 0, false
	}
	slot, ok := s.ruleSlotByTag[ruleTag]
	return slot, ok
}

func (s *PolicySession) OwnersByTag(tag string) []PolicyOwner {
	if s == nil {
		return nil
	}
	return slices.Clone(s.ownersByTag[tag])
}

// OwnsBalancer reports whether balancer is a managed policy balancer in this session.
func (s *PolicySession) OwnsBalancer(balancer string) bool {
	if s == nil {
		return false
	}
	_, ok := s.groupsByBalancer[balancer]
	return ok
}

// OwnsOutbound reports whether tag is reserved by this policy session (blockTag or any
// declared policy group member tag).
func (s *PolicySession) OwnsOutbound(tag string) bool {
	if s == nil || tag == "" {
		return false
	}
	if tag == s.manifest.BlockTag {
		return true
	}
	_, ok := s.memberTags[tag]
	return ok
}

func (g PolicyGroup) clone() PolicyGroup {
	out := g
	out.Members = slices.Clone(g.Members)
	if g.Selected != nil {
		v := *g.Selected
		out.Selected = &v
	}
	return out
}

func (m PolicyManifest) clone() PolicyManifest {
	out := m
	out.RequiredRuleSets = slices.Clone(m.RequiredRuleSets)
	if m.Groups != nil {
		out.Groups = make([]PolicyGroup, len(m.Groups))
		for i, g := range m.Groups {
			out.Groups[i] = g.clone()
		}
	}
	if m.Rules != nil {
		out.Rules = make([]PolicyRule, len(m.Rules))
		for i, r := range m.Rules {
			out.Rules[i] = PolicyRule{Slot: r.Slot, Tags: slices.Clone(r.Tags), Group: r.Group}
		}
	}
	out.Owners = slices.Clone(m.Owners)
	return out
}

func newPolicySession(manifest *PolicyManifest) *PolicySession {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	cloned := manifest.clone()
	groupsByBalancer := make(map[string]int, len(cloned.Groups))
	memberTags := make(map[string]struct{})
	for _, g := range cloned.Groups {
		groupsByBalancer[g.Balancer] = g.Slot
		for _, m := range g.Members {
			memberTags[m.Tag] = struct{}{}
		}
	}
	ruleSlotByTag := make(map[string]int, len(cloned.Rules))
	for _, r := range cloned.Rules {
		for _, tag := range r.Tags {
			ruleSlotByTag[tag] = r.Slot
		}
	}
	ownersByTag := make(map[string][]PolicyOwner, len(cloned.Owners))
	for _, o := range cloned.Owners {
		ownersByTag[o.Tag] = append(ownersByTag[o.Tag], o)
	}
	return &PolicySession{
		sessionID: hex.EncodeToString(id), manifest: cloned,
		groupsByBalancer: groupsByBalancer, memberTags: memberTags,
		ruleSlotByTag: ruleSlotByTag, ownersByTag: ownersByTag,
	}
}

// DecodePolicyManifest strictly decodes and structurally validates a closed PolicyManifest v1.
func DecodePolicyManifest(raw json.RawMessage) (*PolicyManifest, error) {
	if len(raw) > MaxPolicyManifestBytes {
		return nil, fmt.Errorf("%w: %w: manifest exceeds %d bytes", ErrPolicyInvalid, ErrPolicyManifestOversized, MaxPolicyManifestBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%w: policyManifest must be a JSON object", ErrPolicyInvalid)
	}
	rootVal, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: policyManifest must be a JSON object", ErrPolicyInvalid)
	}
	verRaw, hasVersion := root["version"]
	if !hasVersion {
		return nil, fmt.Errorf("%w: missing required field version", ErrPolicyInvalid)
	}
	ver, err := strictNonNegInt(verRaw, "version")
	if err != nil {
		return nil, err
	}
	if ver != PolicyManifestVersion {
		return nil, fmt.Errorf("%w: %w: unsupported version %d", ErrPolicyInvalid, ErrPolicyManifestVersion, ver)
	}
	if err := checkClosedKeys(root,
		[]string{"version", "revision", "configDigest", "blockTag", "requiresDefaultProxy", "groups", "rules", "owners"},
		[]string{"requiredRuleSets"}, "policyManifest"); err != nil {
		return nil, err
	}
	manifest := PolicyManifest{Version: ver}
	if manifest.Revision, err = strictUint64(root["revision"], "revision"); err != nil {
		return nil, err
	}
	digest, err := strictNonEmptyString(root["configDigest"], "configDigest")
	if err != nil {
		return nil, err
	}
	if !isLowerHexSHA256(digest) {
		return nil, fmt.Errorf("%w: configDigest must be 64 lowercase hex characters", ErrPolicyInvalid)
	}
	manifest.ConfigDigest = digest
	if manifest.BlockTag, err = strictValidTag(root["blockTag"], "blockTag"); err != nil {
		return nil, err
	}
	if reqProxy, ok := root["requiresDefaultProxy"].(bool); ok {
		manifest.RequiresDefaultProxy = reqProxy
	} else {
		return nil, fmt.Errorf("%w: requiresDefaultProxy must be a boolean", ErrPolicyInvalid)
	}
	if rawSets, ok := root["requiredRuleSets"]; ok {
		sets, err := strictStringSlice(rawSets, "requiredRuleSets", maxPolicyRequiredRuleSets)
		if err != nil {
			return nil, err
		}
		seen := make(map[string]struct{}, len(sets))
		for _, name := range sets {
			if _, dup := seen[name]; dup {
				return nil, fmt.Errorf("%w: duplicate requiredRuleSets entry %q", ErrPolicyInvalid, name)
			}
			seen[name] = struct{}{}
		}
		manifest.RequiredRuleSets = sets
	}
	if manifest.Groups, err = decodePolicyGroups(root["groups"]); err != nil {
		return nil, err
	}
	if manifest.Rules, err = decodePolicyRules(root["rules"]); err != nil {
		return nil, err
	}
	if manifest.Owners, err = decodePolicyOwners(root["owners"]); err != nil {
		return nil, err
	}
	if err := validatePolicyManifestStructure(&manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func decodePolicyGroups(val any) ([]PolicyGroup, error) {
	items, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: groups must be an array", ErrPolicyInvalid)
	}
	if len(items) > maxPolicyGroups {
		return nil, fmt.Errorf("%w: groups count %d exceeds limit %d", ErrPolicyInvalid, len(items), maxPolicyGroups)
	}
	groups := make([]PolicyGroup, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: groups[%d] must be an object", ErrPolicyInvalid, i)
		}
		if err := checkClosedKeys(obj, []string{"slot", "balancer", "strategy", "members"}, []string{"selected"}, "policy group"); err != nil {
			return nil, err
		}
		var (
			g   PolicyGroup
			err error
		)
		if g.Slot, err = strictNonNegInt(obj["slot"], "groups.slot"); err != nil {
			return nil, err
		}
		if g.Balancer, err = strictValidTag(obj["balancer"], "groups.balancer"); err != nil {
			return nil, err
		}
		strat, err := strictNonEmptyString(obj["strategy"], "groups.strategy")
		if err != nil {
			return nil, err
		}
		switch PolicyStrategy(strat) {
		case PolicyStrategySelect, PolicyStrategyFallback, PolicyStrategyURLTest:
			g.Strategy = PolicyStrategy(strat)
		default:
			return nil, fmt.Errorf("%w: unsupported group strategy %q", ErrPolicyInvalid, strat)
		}
		if g.Members, err = decodePolicyMembers(obj["members"]); err != nil {
			return nil, err
		}
		if selRaw, ok := obj["selected"]; ok {
			if selRaw == nil {
				return nil, fmt.Errorf("%w: groups.selected must be omitted when unset, not null", ErrPolicyInvalid)
			}
			n, err := strictNonNegInt(selRaw, "groups.selected")
			if err != nil {
				return nil, err
			}
			g.Selected = &n
		}
		groups[i] = g
	}
	return groups, nil
}

func decodePolicyMembers(val any) ([]PolicyMember, error) {
	items, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: members must be an array", ErrPolicyInvalid)
	}
	if len(items) > maxPolicyMembersPerGroup {
		return nil, fmt.Errorf("%w: members count %d exceeds limit %d", ErrPolicyInvalid, len(items), maxPolicyMembersPerGroup)
	}
	members := make([]PolicyMember, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: members[%d] must be an object", ErrPolicyInvalid, i)
		}
		if err := checkClosedKeys(obj, []string{"slot", "tag", "prepared"}, nil, "policy member"); err != nil {
			return nil, err
		}
		slot, err := strictNonNegInt(obj["slot"], "members.slot")
		if err != nil {
			return nil, err
		}
		tag, err := strictValidTag(obj["tag"], "members.tag")
		if err != nil {
			return nil, err
		}
		prepared, ok := obj["prepared"].(bool)
		if !ok {
			return nil, fmt.Errorf("%w: members.prepared must be a boolean", ErrPolicyInvalid)
		}
		members[i] = PolicyMember{Slot: slot, Tag: tag, Prepared: prepared}
	}
	return members, nil
}

func decodePolicyRules(val any) ([]PolicyRule, error) {
	items, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: rules must be an array", ErrPolicyInvalid)
	}
	if len(items) > maxPolicyRules {
		return nil, fmt.Errorf("%w: rules count %d exceeds limit %d", ErrPolicyInvalid, len(items), maxPolicyRules)
	}
	rules := make([]PolicyRule, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: rules[%d] must be an object", ErrPolicyInvalid, i)
		}
		if err := checkClosedKeys(obj, []string{"slot", "tags", "group"}, nil, "policy rule"); err != nil {
			return nil, err
		}
		slot, err := strictNonNegInt(obj["slot"], "rules.slot")
		if err != nil {
			return nil, err
		}
		tags, err := strictStringSlice(obj["tags"], "rules.tags", maxPolicyRules)
		if err != nil {
			return nil, err
		}
		if len(tags) == 0 {
			return nil, fmt.Errorf("%w: rules[%d].tags must not be empty", ErrPolicyInvalid, i)
		}
		group, err := strictNonNegInt(obj["group"], "rules.group")
		if err != nil {
			return nil, err
		}
		rules[i] = PolicyRule{Slot: slot, Tags: tags, Group: group}
	}
	return rules, nil
}

func decodePolicyOwners(val any) ([]PolicyOwner, error) {
	items, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: owners must be an array", ErrPolicyInvalid)
	}
	if len(items) > maxPolicyOwners {
		return nil, fmt.Errorf("%w: owners count %d exceeds limit %d", ErrPolicyInvalid, len(items), maxPolicyOwners)
	}
	owners := make([]PolicyOwner, len(items))
	for i, item := range items {
		obj, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: owners[%d] must be an object", ErrPolicyInvalid, i)
		}
		if err := checkClosedKeys(obj, []string{"tag", "group", "member"}, nil, "policy owner"); err != nil {
			return nil, err
		}
		tag, err := strictValidTag(obj["tag"], "owners.tag")
		if err != nil {
			return nil, err
		}
		group, err := strictNonNegInt(obj["group"], "owners.group")
		if err != nil {
			return nil, err
		}
		member, err := strictNonNegInt(obj["member"], "owners.member")
		if err != nil {
			return nil, err
		}
		owners[i] = PolicyOwner{Tag: tag, Group: group, Member: member}
	}
	return owners, nil
}

func validatePolicyManifestStructure(m *PolicyManifest) error {
	if !isLowerHexSHA256(m.ConfigDigest) {
		return fmt.Errorf("%w: configDigest must be a 64-character lowercase hex SHA-256", ErrPolicyInvalid)
	}
	if !isValidPolicyOwnedTag(m.BlockTag) {
		return fmt.Errorf("%w: blockTag %q must use the reserved %q namespace", ErrPolicyInvalid, m.BlockTag, policyManagedPrefix)
	}
	balancers := make(map[string]struct{}, len(m.Groups))
	for i, g := range m.Groups {
		if g.Slot != i {
			return fmt.Errorf("%w: group slot %d must be contiguous at index %d", ErrPolicyInvalid, g.Slot, i)
		}
		if !isValidPolicyOwnedTag(g.Balancer) {
			return fmt.Errorf("%w: group balancer %q must use the reserved %q namespace", ErrPolicyInvalid, g.Balancer, policyManagedPrefix)
		}
		if _, dup := balancers[g.Balancer]; dup {
			return fmt.Errorf("%w: duplicate group balancer %q", ErrPolicyInvalid, g.Balancer)
		}
		balancers[g.Balancer] = struct{}{}
		seenMembers := make(map[string]struct{}, len(g.Members))
		for j, mem := range g.Members {
			if mem.Slot != j {
				return fmt.Errorf("%w: group %d member slot %d must be contiguous at index %d", ErrPolicyInvalid, g.Slot, mem.Slot, j)
			}
			if !isValidPolicyOwnedTag(mem.Tag) {
				return fmt.Errorf("%w: policy member %q must use the reserved %q namespace", ErrPolicyInvalid, mem.Tag, policyManagedPrefix)
			}
			if _, dup := seenMembers[mem.Tag]; dup {
				return fmt.Errorf("%w: group %d contains duplicate member tag %q", ErrPolicyInvalid, g.Slot, mem.Tag)
			}
			seenMembers[mem.Tag] = struct{}{}
			if mem.Tag == m.BlockTag {
				return fmt.Errorf("%w: policy member %q collides with blockTag", ErrPolicyInvalid, mem.Tag)
			}
		}
		if g.Strategy != PolicyStrategySelect && g.Selected != nil {
			return fmt.Errorf("%w: automatic group %d (%s) must not carry an initial selection", ErrPolicyInvalid, g.Slot, g.Strategy)
		}
		if g.Strategy == PolicyStrategySelect && g.Selected != nil {
			idx := *g.Selected
			if idx < 0 || idx >= len(g.Members) {
				return fmt.Errorf("%w: group %d selected slot %d out of bounds", ErrPolicyInvalid, g.Slot, idx)
			}
			if !g.Members[idx].Prepared {
				return fmt.Errorf("%w: group %d selected member %d (%q) is not prepared", ErrPolicyInvalid, g.Slot, idx, g.Members[idx].Tag)
			}
		}
	}
	seenRuleTags := make(map[string]struct{}, len(m.Rules))
	for i, r := range m.Rules {
		if r.Slot != i {
			return fmt.Errorf("%w: rule slot %d must be contiguous at index %d", ErrPolicyInvalid, r.Slot, i)
		}
		if r.Group < 0 || r.Group >= len(m.Groups) {
			return fmt.Errorf("%w: rule %d references out-of-bounds group %d", ErrPolicyInvalid, r.Slot, r.Group)
		}
		for _, tag := range r.Tags {
			if _, dup := seenRuleTags[tag]; dup {
				return fmt.Errorf("%w: duplicate rule tag %q", ErrPolicyInvalid, tag)
			}
			seenRuleTags[tag] = struct{}{}
		}
	}
	type ownerKey struct{ group, member int }
	seenOwners := make(map[ownerKey]struct{}, len(m.Owners))
	for _, o := range m.Owners {
		if o.Group < 0 || o.Group >= len(m.Groups) {
			return fmt.Errorf("%w: owner %q references out-of-bounds group %d", ErrPolicyInvalid, o.Tag, o.Group)
		}
		members := m.Groups[o.Group].Members
		if o.Member < 0 || o.Member >= len(members) {
			return fmt.Errorf("%w: owner %q references out-of-bounds member %d in group %d", ErrPolicyInvalid, o.Tag, o.Member, o.Group)
		}
		if members[o.Member].Tag != o.Tag {
			return fmt.Errorf("%w: owner tag %q does not match group %d member %d (%q)", ErrPolicyInvalid, o.Tag, o.Group, o.Member, members[o.Member].Tag)
		}
		key := ownerKey{o.Group, o.Member}
		if _, dup := seenOwners[key]; dup {
			return fmt.Errorf("%w: duplicate owner entry for group %d member %d", ErrPolicyInvalid, o.Group, o.Member)
		}
		seenOwners[key] = struct{}{}
	}
	for _, g := range m.Groups {
		for _, mem := range g.Members {
			if mem.Prepared {
				if _, ok := seenOwners[ownerKey{g.Slot, mem.Slot}]; !ok {
					return fmt.Errorf("%w: prepared member %q (group %d, member %d) missing from owners", ErrPolicyInvalid, mem.Tag, g.Slot, mem.Slot)
				}
			}
		}
	}
	return nil
}

type compiledBalancer struct {
	tag                 string
	selectors           []string
	selectorIsArray     bool
	selectorInvalid     bool
	fallbackTag         string
	hasExplicitStrategy bool
}

type compiledRule struct {
	ruleTag     string
	balancerTag string
	outboundTag string
}

type compiledRouting struct {
	hasSection  bool
	dupBalancer string
	balancers   map[string]compiledBalancer
	rules       []compiledRule
}

type compiledRuleSet struct {
	name    string
	members []string
	routing compiledRouting
}

type compiledPolicyGraph struct {
	hasMarker        bool
	markerValue      any
	hasPolicyTag     bool
	firstOutboundTag string
	outboundCount    int
	outbounds        map[string]string
	baseRouting      compiledRouting
	ruleSets         []compiledRuleSet
	startBalancer    string
	startMember      string
	startSet         string
}

func parseCompiledPolicyGraph(configJSON string) (*compiledPolicyGraph, error) {
	rootVal, err := share.DecodeStrictJSONNumbers([]byte(configJSON))
	if err != nil {
		return nil, err
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return nil, errors.New("configuration must be a JSON object")
	}
	graph := &compiledPolicyGraph{outbounds: map[string]string{}}
	if val, present := foldedEntry(root, "elarnipolicy"); present {
		graph.hasMarker, graph.markerValue = true, val
	}
	if rawOutbounds, ok := foldedValue(root, "outbounds").([]any); ok {
		graph.outboundCount = len(rawOutbounds)
		for i, item := range rawOutbounds {
			ob, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := foldedString(ob, "tag")
			proto, _ := foldedString(ob, "protocol")
			if i == 0 {
				graph.firstOutboundTag = tag
			}
			if tag != "" {
				if _, dup := graph.outbounds[tag]; dup {
					return nil, fmt.Errorf("duplicate outbound tag %q", tag)
				}
				graph.outbounds[tag] = strings.ToLower(proto)
				if hasPolicyPrefixFold(tag) {
					graph.hasPolicyTag = true
				}
			}
		}
	}
	if rawRouting, present := foldedEntry(root, "routing"); present && rawRouting != nil {
		if routingObj, ok := rawRouting.(map[string]any); ok {
			var marked bool
			graph.baseRouting, marked = parseCompiledRouting(routingObj)
			graph.hasPolicyTag = graph.hasPolicyTag || marked
		}
	}
	if rawSection, ok := foldedValue(root, "elarnirulesets").(map[string]any); ok {
		if rawSets, ok := foldedValue(rawSection, "sets").([]any); ok {
			graph.ruleSets = make([]compiledRuleSet, len(rawSets))
			for i, item := range rawSets {
				setObj, ok := item.(map[string]any)
				if !ok {
					continue
				}
				var rs compiledRuleSet
				rs.name, _ = foldedString(setObj, "name")
				if rawMembers, ok := foldedValue(setObj, "members").([]any); ok {
					for _, rawMem := range rawMembers {
						if tag, ok := rawMem.(string); ok && tag != "" {
							rs.members = append(rs.members, tag)
						}
					}
				}
				if routingObj, ok := foldedValue(setObj, "routing").(map[string]any); ok {
					var marked bool
					rs.routing, marked = parseCompiledRouting(routingObj)
					graph.hasPolicyTag = graph.hasPolicyTag || marked
				}
				graph.ruleSets[i] = rs
			}
		}
		if rawStart, ok := foldedValue(rawSection, "start").(map[string]any); ok {
			graph.startBalancer, _ = foldedString(rawStart, "balancer")
			graph.startMember, _ = foldedString(rawStart, "member")
			graph.startSet, _ = foldedString(rawStart, "set")
		}
	}
	return graph, nil
}

func parseCompiledRouting(obj map[string]any) (compiledRouting, bool) {
	cr := compiledRouting{hasSection: true, balancers: map[string]compiledBalancer{}}
	hasPolicyTag := false
	if rawBalancers, ok := foldedValue(obj, "balancers").([]any); ok {
		for _, item := range rawBalancers {
			bObj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			tag, _ := foldedString(bObj, "tag")
			if tag == "" {
				continue
			}
			if _, dup := cr.balancers[tag]; dup && cr.dupBalancer == "" {
				cr.dupBalancer = tag
			}
			if hasPolicyPrefixFold(tag) {
				hasPolicyTag = true
			}
			cb := compiledBalancer{tag: tag}
			cb.fallbackTag, _ = foldedString(bObj, "fallbacktag")
			if hasPolicyPrefixFold(cb.fallbackTag) {
				hasPolicyTag = true
			}
			if rawSel, present := foldedEntry(bObj, "selector"); present {
				switch sel := rawSel.(type) {
				case []any:
					cb.selectorIsArray = true
					cb.selectors = make([]string, 0, len(sel))
					for _, el := range sel {
						s, ok := el.(string)
						if !ok {
							cb.selectorInvalid = true
							break
						}
						if hasPolicySelectorFold(s) {
							hasPolicyTag = true
						}
						cb.selectors = append(cb.selectors, s)
					}
				case string:
					// Xray's conf.StringList splits bare strings on commas.
					cb.selectors = strings.Split(sel, ",")
					for _, s := range cb.selectors {
						if hasPolicySelectorFold(s) {
							hasPolicyTag = true
						}
					}
				default:
					cb.selectorInvalid = true
				}
			} else {
				cb.selectorInvalid = true
			}
			if rawStrategy, present := foldedEntry(bObj, "strategy"); present && rawStrategy != nil {
				if stratObj, ok := rawStrategy.(map[string]any); ok {
					stratType, _ := foldedString(stratObj, "type")
					stratSettings, hasSettings := foldedEntry(stratObj, "settings")
					if stratType != "" || (hasSettings && stratSettings != nil) {
						cb.hasExplicitStrategy = true
					}
				} else {
					cb.hasExplicitStrategy = true
				}
			}
			cr.balancers[tag] = cb
		}
	}
	if rawRules, ok := foldedValue(obj, "rules").([]any); ok {
		cr.rules = make([]compiledRule, 0, len(rawRules))
		for _, item := range rawRules {
			rObj, ok := item.(map[string]any)
			if !ok {
				continue
			}
			ruleTag, _ := foldedString(rObj, "ruletag")
			balancerTag, _ := foldedString(rObj, "balancertag")
			outboundTag, _ := foldedString(rObj, "outboundtag")
			if hasPolicyPrefixFold(ruleTag) || hasPolicyPrefixFold(balancerTag) || hasPolicyPrefixFold(outboundTag) {
				hasPolicyTag = true
			}
			cr.rules = append(cr.rules, compiledRule{ruleTag: ruleTag, balancerTag: balancerTag, outboundTag: outboundTag})
		}
	}
	return cr, hasPolicyTag
}

// HasPolicyMarker reports whether configJSON carries an internal policy marker or
// policy-managed tags/balancers requiring a paired PolicyManifest.
func HasPolicyMarker(configJSON string) (bool, error) {
	graph, err := parseCompiledPolicyGraph(configJSON)
	if err != nil {
		return false, err
	}
	return graph.hasMarker || graph.hasPolicyTag, nil
}

// ValidatePolicyManifestConfig independently validates manifest against configJSON before core
// initialization.
func ValidatePolicyManifestConfig(configJSON string, manifest *PolicyManifest) error {
	if manifest == nil {
		return fmt.Errorf("%w: manifest is nil", ErrPolicyInvalid)
	}
	if err := validatePolicyManifestStructure(manifest); err != nil {
		return err
	}
	graph, err := parseCompiledPolicyGraph(configJSON)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	return validatePolicyGraph(configJSON, graph, manifest)
}

func validatePolicyGraph(configJSON string, graph *compiledPolicyGraph, manifest *PolicyManifest) error {
	sum := sha256.Sum256([]byte(configJSON))
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(manifest.ConfigDigest), []byte(actual)) != 1 {
		return fmt.Errorf("%w: configDigest does not match configJSON", ErrPolicyInvalid)
	}
	if !graph.hasMarker {
		return fmt.Errorf("%w: compiled config missing required %s marker", ErrPolicyInvalid, policyMarkerKey)
	}
	if err := validatePolicyMarker(graph.markerValue, manifest); err != nil {
		return err
	}
	if manifest.RequiresDefaultProxy && graph.outboundCount == 0 {
		return fmt.Errorf("%w: requiresDefaultProxy requires at least one outbound", ErrPolicyInvalid)
	}
	blockProto, hasBlock := graph.outbounds[manifest.BlockTag]
	if !hasBlock {
		return fmt.Errorf("%w: blockTag %q not found in outbounds", ErrPolicyInvalid, manifest.BlockTag)
	}
	if blockProto != "blackhole" {
		return fmt.Errorf("%w: blockTag %q must use blackhole protocol, got %q", ErrPolicyInvalid, manifest.BlockTag, blockProto)
	}

	reservedTags, reservedBalancers := collectReservedPolicyTags(graph, manifest.BlockTag)
	if manifest.RequiresDefaultProxy && graph.firstOutboundTag != "" && manifest.BlockTag == graph.firstOutboundTag {
		return fmt.Errorf("%w: blockTag %q must not reuse the primary outbound tag", ErrPolicyInvalid, manifest.BlockTag)
	}
	if graph.startMember == manifest.BlockTag {
		return fmt.Errorf("%w: blockTag %q collides with recovery start member", ErrPolicyInvalid, manifest.BlockTag)
	}
	for _, rs := range graph.ruleSets {
		if slices.Contains(rs.members, manifest.BlockTag) {
			return fmt.Errorf("%w: blockTag %q collides with recovery rule set member", ErrPolicyInvalid, manifest.BlockTag)
		}
	}

	declaredBalancers := make(map[string]int, len(manifest.Groups))
	policyOwnedTags := map[string]bool{manifest.BlockTag: true}
	for _, g := range manifest.Groups {
		if reservedBalancers[g.Balancer] {
			return fmt.Errorf("%w: policy balancer %q collides with reserved recovery balancer", ErrPolicyInvalid, g.Balancer)
		}
		declaredBalancers[g.Balancer] = g.Slot
		for _, mem := range g.Members {
			policyOwnedTags[mem.Tag] = true
			if reservedTags[mem.Tag] {
				return fmt.Errorf("%w: policy member %q collides with reserved tag", ErrPolicyInvalid, mem.Tag)
			}
			proto, exists := graph.outbounds[mem.Tag]
			if mem.Prepared {
				if !exists {
					return fmt.Errorf("%w: prepared policy member %q not found in outbounds", ErrPolicyInvalid, mem.Tag)
				}
				if !share.IsClientProxyProtocol(proto) {
					return fmt.Errorf("%w: prepared policy member %q uses disallowed protocol %q", ErrPolicyInvalid, mem.Tag, proto)
				}
			} else if exists && proto != "blackhole" {
				return fmt.Errorf("%w: unprepared policy member %q must be absent or blackhole, got %q", ErrPolicyInvalid, mem.Tag, proto)
			}
		}
	}

	// Enforce non-policy balancer isolation across primary routing and every declared rule set
	// using Xray's exact selector decoding and matching semantics (including "" matching all tags).
	if err := validateNonPolicyBalancerIsolation("primary", graph.baseRouting, declaredBalancers, policyOwnedTags); err != nil {
		return err
	}
	for _, rs := range graph.ruleSets {
		if rs.routing.hasSection {
			if err := validateNonPolicyBalancerIsolation("rule set "+rs.name, rs.routing, declaredBalancers, policyOwnedTags); err != nil {
				return err
			}
		}
	}

	// Independently validate primary routing and every required rule set scope so no required
	// scope may omit a mandatory policy balancer or protected rule.
	if err := validateScopeRouting("primary", graph.baseRouting, manifest, declaredBalancers); err != nil {
		return err
	}
	if len(manifest.RequiredRuleSets) > 0 {
		byName := make(map[string][]compiledRuleSet, len(graph.ruleSets))
		for _, rs := range graph.ruleSets {
			if rs.name != "" {
				byName[rs.name] = append(byName[rs.name], rs)
			}
		}
		for _, req := range manifest.RequiredRuleSets {
			entries := byName[req]
			if len(entries) == 0 {
				return fmt.Errorf("%w: required rule set %q is missing from elarniRuleSets", ErrPolicyInvalid, req)
			}
			if len(entries) > 1 {
				return fmt.Errorf("%w: duplicate required rule set %q in elarniRuleSets", ErrPolicyInvalid, req)
			}
			if err := validateScopeRouting("rule set "+req, entries[0].routing, manifest, declaredBalancers); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateScopeRouting(scope string, rt compiledRouting, manifest *PolicyManifest, declaredBalancers map[string]int) error {
	if !rt.hasSection {
		return fmt.Errorf("%w: %s requires a routing section", ErrPolicyInvalid, scope)
	}
	if rt.dupBalancer != "" {
		return fmt.Errorf("%w: duplicate balancer tag %q in %s routing.balancers", ErrPolicyInvalid, rt.dupBalancer, scope)
	}
	for _, g := range manifest.Groups {
		bal, found := rt.balancers[g.Balancer]
		if !found {
			return fmt.Errorf("%w: declared policy balancer %q not found in %s routing.balancers", ErrPolicyInvalid, g.Balancer, scope)
		}
		if err := validateManagedBalancer(bal, manifest.BlockTag); err != nil {
			return fmt.Errorf("%s: %w", scope, err)
		}
	}
	for btag := range rt.balancers {
		if hasPolicyPrefixFold(btag) {
			if _, declared := declaredBalancers[btag]; !declared {
				return fmt.Errorf("%w: undeclared policy balancer %q in %s routing.balancers", ErrPolicyInvalid, btag, scope)
			}
		}
	}
	return validateManifestRulesForScope(scope, rt, manifest)
}

func validateManifestRulesForScope(scope string, rt compiledRouting, manifest *PolicyManifest) error {
	ruleTargets := make(map[string][]compiledRule, len(rt.rules))
	for _, rule := range rt.rules {
		if rule.ruleTag != "" {
			ruleTargets[rule.ruleTag] = append(ruleTargets[rule.ruleTag], rule)
		}
	}
	for _, pr := range manifest.Rules {
		wantBalancer := manifest.Groups[pr.Group].Balancer
		for _, tag := range pr.Tags {
			matched := ruleTargets[tag]
			if len(matched) == 0 {
				return fmt.Errorf("%w: declared rule tag %q not found in %s routing rules", ErrPolicyInvalid, tag, scope)
			}
			for _, cr := range matched {
				if cr.outboundTag != "" || cr.balancerTag != wantBalancer {
					return fmt.Errorf("%w: %s rule tag %q targets balancer=%q outbound=%q, want balancer %q",
						ErrPolicyInvalid, scope, tag, cr.balancerTag, cr.outboundTag, wantBalancer)
				}
			}
		}
	}
	return nil
}

func validateNonPolicyBalancerIsolation(scope string, rt compiledRouting, declaredBalancers map[string]int, policyOwnedTags map[string]bool) error {
	if rt.dupBalancer != "" {
		return fmt.Errorf("%w: duplicate balancer tag %q in %s routing.balancers", ErrPolicyInvalid, rt.dupBalancer, scope)
	}
	for btag, bal := range rt.balancers {
		if _, managed := declaredBalancers[btag]; managed {
			continue
		}
		if bal.selectorInvalid {
			return fmt.Errorf("%w: non-policy balancer %q in %s has invalid selector", ErrPolicyInvalid, btag, scope)
		}
		for _, sel := range bal.selectors {
			for policyTag := range policyOwnedTags {
				if xraySelectorMatches(policyTag, sel) {
					return fmt.Errorf("%w: non-policy balancer %q in %s selector %q matches policy-owned tag %q",
						ErrPolicyInvalid, btag, scope, sel, policyTag)
				}
			}
		}
		if bal.fallbackTag != "" && policyOwnedTags[bal.fallbackTag] {
			return fmt.Errorf("%w: non-policy balancer %q in %s fallbackTag %q targets policy-owned tag",
				ErrPolicyInvalid, btag, scope, bal.fallbackTag)
		}
	}
	return nil
}

func xraySelectorMatches(tag, selector string) bool {
	if exact, isExact := strings.CutPrefix(selector, exactSelectorPrefix); isExact {
		return tag == exact
	}
	return strings.HasPrefix(tag, selector)
}

func validatePolicyMarker(val any, manifest *PolicyManifest) error {
	if b, ok := val.(bool); ok {
		if !b {
			return fmt.Errorf("%w: %s marker must be true", ErrPolicyInvalid, policyMarkerKey)
		}
		return nil
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: %s marker must be true or an object", ErrPolicyInvalid, policyMarkerKey)
	}
	if err := checkClosedKeys(obj, []string{"version"}, []string{"revision", "blockTag"}, policyMarkerKey+" marker"); err != nil {
		return err
	}
	n, err := strictNonNegInt(obj["version"], policyMarkerKey+".version")
	if err != nil {
		return err
	}
	if n != manifest.Version {
		return fmt.Errorf("%w: %s version %d does not match manifest version %d", ErrPolicyInvalid, policyMarkerKey, n, manifest.Version)
	}
	if v, ok := obj["revision"]; ok {
		n, err := strictUint64(v, policyMarkerKey+".revision")
		if err != nil {
			return err
		}
		if n != manifest.Revision {
			return fmt.Errorf("%w: %s revision %d does not match manifest revision %d", ErrPolicyInvalid, policyMarkerKey, n, manifest.Revision)
		}
	}
	if v, ok := obj["blockTag"]; ok {
		s, err := strictValidTag(v, policyMarkerKey+".blockTag")
		if err != nil {
			return err
		}
		if s != manifest.BlockTag {
			return fmt.Errorf("%w: %s blockTag %q does not match manifest blockTag %q", ErrPolicyInvalid, policyMarkerKey, s, manifest.BlockTag)
		}
	}
	return nil
}

func collectReservedPolicyTags(graph *compiledPolicyGraph, blockTag string) (tags map[string]bool, balancers map[string]bool) {
	tags = map[string]bool{blockTag: true}
	balancers = map[string]bool{primaryFailoverBalancer: true}
	if graph.firstOutboundTag != "" {
		tags[graph.firstOutboundTag] = true
	}
	if graph.startMember != "" {
		tags[graph.startMember] = true
	}
	if graph.startBalancer != "" {
		balancers[graph.startBalancer] = true
	}
	for _, rs := range graph.ruleSets {
		for _, mem := range rs.members {
			tags[mem] = true
		}
	}
	return tags, balancers
}

func validateManagedBalancer(bal compiledBalancer, blockTag string) error {
	wantSelector := exactSelectorPrefix + blockTag
	if bal.selectorInvalid || !bal.selectorIsArray || len(bal.selectors) != 1 || bal.selectors[0] != wantSelector {
		return fmt.Errorf("%w: policy balancer %q must have exact initial selector [%q]", ErrPolicyInvalid, bal.tag, wantSelector)
	}
	if bal.fallbackTag != "" {
		return fmt.Errorf("%w: policy balancer %q must not specify fallbackTag", ErrPolicyInvalid, bal.tag)
	}
	if bal.hasExplicitStrategy {
		return fmt.Errorf("%w: policy balancer %q must not specify a custom balancing strategy", ErrPolicyInvalid, bal.tag)
	}
	return nil
}

// installPolicyManifest validates manifest against the constructed core instance and installed
// rule sets, then installs managed policy groups into the router strictly before server.Start().
func installPolicyManifest(server *core.Instance, sets *ruleSets, graph *compiledPolicyGraph, manifest *PolicyManifest) (*PolicySession, error) {
	declaredBalancers := make(map[string]int, len(manifest.Groups))
	for _, g := range manifest.Groups {
		declaredBalancers[g.Balancer] = g.Slot
	}
	if err := validateScopeRouting("primary", graph.baseRouting, manifest, declaredBalancers); err != nil {
		return nil, err
	}
	requiredPlaces := make(map[int]struct{}, len(manifest.RequiredRuleSets))
	for _, req := range manifest.RequiredRuleSets {
		place, ok := sets.placeOf(req)
		if !ok {
			if reason := sets.omittedReason(req); reason != "" {
				return nil, fmt.Errorf("%w: %w: required rule set %q failed to install: %s", ErrPolicyInvalid, ErrPolicyInstallFailed, req, reason)
			}
			return nil, fmt.Errorf("%w: %w: required rule set %q was not installed", ErrPolicyInvalid, ErrPolicyInstallFailed, req)
		}
		if place < 0 || place >= len(graph.ruleSets) {
			return nil, fmt.Errorf("%w: %w: required rule set %q resolved to invalid index", ErrPolicyInvalid, ErrPolicyInstallFailed, req)
		}
		if err := validateScopeRouting("rule set "+req, graph.ruleSets[place].routing, manifest, declaredBalancers); err != nil {
			return nil, err
		}
		requiredPlaces[place] = struct{}{}
	}
	for _, place := range sets.places {
		if _, isReq := requiredPlaces[place]; isReq || place < 0 || place >= len(graph.ruleSets) {
			continue
		}
		rs := graph.ruleSets[place]
		if err := validateScopeRouting("rule set "+rs.name, rs.routing, manifest, declaredBalancers); err != nil {
			return nil, err
		}
	}

	routes, ok := server.GetFeature(routing.RouterType()).(*router.Router)
	if !ok || routes == nil {
		return nil, fmt.Errorf("%w: core has no router feature", ErrPolicyInstallFailed)
	}
	manager, ok := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return nil, fmt.Errorf("%w: core has no outbound manager feature", ErrPolicyInstallFailed)
	}
	if !isBlackholeHandler(manager.GetHandler(manifest.BlockTag)) {
		return nil, fmt.Errorf("%w: blockTag %q is not a blackhole outbound handler", ErrPolicyInvalid, manifest.BlockTag)
	}

	routerCfg := router.PolicyConfig{
		Revision: manifest.Revision, BlockTag: manifest.BlockTag,
		Groups: make([]router.PolicyGroupConfig, 0, len(manifest.Groups)),
	}
	for _, g := range manifest.Groups {
		preparedTags := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			handler := manager.GetHandler(m.Tag)
			if m.Prepared {
				if handler == nil {
					return nil, fmt.Errorf("%w: prepared member %q handler missing from outbound manager", ErrPolicyInvalid, m.Tag)
				}
				if isForbiddenPolicyMemberHandler(handler) {
					return nil, fmt.Errorf("%w: prepared member %q resolved to non-proxy outbound handler", ErrPolicyInvalid, m.Tag)
				}
				preparedTags = append(preparedTags, m.Tag)
			} else if handler != nil && !isBlackholeHandler(handler) {
				return nil, fmt.Errorf("%w: unprepared member %q handler must be absent or blackhole", ErrPolicyInvalid, m.Tag)
			}
		}
		initialMember := ""
		if g.Strategy == PolicyStrategySelect && g.Selected != nil {
			initialMember = g.Members[*g.Selected].Tag
		}
		routerCfg.Groups = append(routerCfg.Groups, router.PolicyGroupConfig{
			Balancer: g.Balancer, Member: initialMember, BlockTag: manifest.BlockTag, Members: preparedTags,
		})
	}
	if _, err := routes.InstallPolicyGroups(routerCfg); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicyInstallFailed, err)
	}
	return newPolicySession(manifest), nil
}

func isBlackholeHandler(h outbound.Handler) bool {
	pm, ok := h.(*proxyman.Handler)
	if !ok || pm == nil {
		return false
	}
	_, isBH := pm.GetOutbound().(*blackhole.Handler)
	return isBH
}

func isForbiddenPolicyMemberHandler(h outbound.Handler) bool {
	pm, ok := h.(*proxyman.Handler)
	if !ok || pm == nil {
		return true
	}
	switch pm.GetOutbound().(type) {
	case *blackhole.Handler, *freedom.Handler, *proxydns.Handler, *loopback.Loopback:
		return true
	default:
		return false
	}
}

func checkClosedKeys(obj map[string]any, required, optional []string, label string) error {
	for key := range obj {
		if !slices.Contains(required, key) && !slices.Contains(optional, key) {
			return fmt.Errorf("%w: unknown %s field %q", ErrPolicyInvalid, label, key)
		}
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("%w: %s missing required field %q", ErrPolicyInvalid, label, key)
		}
	}
	return nil
}

func foldedEntry(obj map[string]any, want string) (any, bool) {
	for key, val := range obj {
		if folded, _ := share.FoldJSONKey(key); folded == want {
			return val, true
		}
	}
	return nil, false
}

func foldedValue(obj map[string]any, want string) any {
	val, _ := foldedEntry(obj, want)
	return val
}

func foldedString(obj map[string]any, want string) (string, bool) {
	val, ok := foldedEntry(obj, want)
	if !ok || val == nil {
		return "", false
	}
	text, ok := val.(string)
	return text, ok
}

func strictUint64(val any, field string) (uint64, error) {
	num, ok := val.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%w: %s must be an unsigned integer", ErrPolicyInvalid, field)
	}
	s := num.String()
	if s == "" || !allASCIIDigits(s) {
		return 0, fmt.Errorf("%w: %s must be an unsigned integer", ErrPolicyInvalid, field)
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: %s out of uint64 range", ErrPolicyInvalid, field)
	}
	return n, nil
}

func strictNonNegInt(val any, field string) (int, error) {
	n, err := strictUint64(val, field)
	if err != nil {
		return 0, err
	}
	if n > math.MaxInt32 {
		return 0, fmt.Errorf("%w: %s out of range", ErrPolicyInvalid, field)
	}
	return int(n), nil
}

func allASCIIDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func strictNonEmptyString(val any, field string) (string, error) {
	s, ok := val.(string)
	if !ok || s == "" {
		return "", fmt.Errorf("%w: %s must be a non-empty string", ErrPolicyInvalid, field)
	}
	return s, nil
}

func strictValidTag(val any, field string) (string, error) {
	s, err := strictNonEmptyString(val, field)
	if err != nil {
		return "", err
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: %s contains control characters", ErrPolicyInvalid, field)
	}
	return s, nil
}

func strictStringSlice(val any, field string, limit int) ([]string, error) {
	items, ok := val.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s must be an array", ErrPolicyInvalid, field)
	}
	if len(items) > limit {
		return nil, fmt.Errorf("%w: %s count %d exceeds limit %d", ErrPolicyInvalid, field, len(items), limit)
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, err := strictValidTag(item, field)
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidPolicyOwnedTag(tag string) bool {
	return strings.HasPrefix(tag, policyManagedPrefix) && len(tag) > len(policyManagedPrefix)
}

func hasPolicyPrefixFold(tag string) bool {
	return len(tag) >= len(policyManagedPrefix) && strings.EqualFold(tag[:len(policyManagedPrefix)], policyManagedPrefix)
}

func hasPolicySelectorFold(selector string) bool {
	if len(selector) >= len(exactSelectorPrefix) && strings.EqualFold(selector[:len(exactSelectorPrefix)], exactSelectorPrefix) {
		selector = selector[len(exactSelectorPrefix):]
	}
	return hasPolicyPrefixFold(selector)
}
