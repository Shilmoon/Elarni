package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/dispatcher"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/flightrecorder"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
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

	maxPolicyGroups               = 128
	maxPolicyMembersPerGroup      = 64
	maxPolicyRules                = 4096
	maxPolicyOwners               = 4096
	maxPolicyRequiredRuleSets     = 64
	minPolicyGroupIntervalSeconds = 60
	maxPolicyGroupIntervalSeconds = 3600
	maxPolicyGroupToleranceMs     = 60000

	// MaxPolicyRequestIDBytes bounds requestId length for idempotent policy commands.
	MaxPolicyRequestIDBytes     = 128
	maxPolicySessionIDBytes     = 128
	maxPolicySelectPayloadBytes = 16 * 1024
	maxPolicyReplayEntries      = 256
	maxPolicyRevisionHistory    = 64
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
	// ErrPolicySessionChanged indicates no active policy session is running or the session ID differs.
	ErrPolicySessionChanged = errors.New("policy_session_changed")
	// ErrPolicyRevisionConflict indicates the installed revision or group generation does not match.
	ErrPolicyRevisionConflict = errors.New("policy_revision_conflict")
	// ErrPolicyStrategyUnsupported indicates manual selection was attempted on a non-select group.
	ErrPolicyStrategyUnsupported = errors.New("policy_strategy_unsupported")
	// ErrPolicyMemberUnavailable indicates the requested policy member is unprepared or has no live handler.
	ErrPolicyMemberUnavailable = errors.New("policy_member_unavailable")
	// ErrPolicyRuntimeUnsupported indicates the build-time release stage closes the requested policy capability.
	ErrPolicyRuntimeUnsupported = errors.New("policy_runtime_unsupported")
)

var (
	policyReleaseStageMu       sync.RWMutex
	policyReleaseStageProvider func() string
)

// SetPolicyReleaseStageProvider binds the build-time release stage reader owned by package libXray.
func SetPolicyReleaseStageProvider(provider func() string) {
	policyReleaseStageMu.Lock()
	policyReleaseStageProvider = provider
	policyReleaseStageMu.Unlock()
}

// IntersectPolicyReleaseCapabilities intersects a base capability vector with a build-time
// release stage ("legacy", "fixed", "groups"). Empty/unset, "legacy", and any unrecognized
// stage fail closed to PolicyCapabilities{} (all zeros).
func IntersectPolicyReleaseCapabilities(base PolicyCapabilities, stage string) PolicyCapabilities {
	clamp := func(v, max int) int {
		if v <= 0 {
			return 0
		}
		if v > max {
			return max
		}
		return v
	}
	switch stage {
	case "fixed":
		return PolicyCapabilities{
			Manifest:         clamp(base.Manifest, PolicyManifestVersion),
			Selection:        0,
			Reload:           clamp(base.Reload, 1),
			DNS:              clamp(base.DNS, 1),
			ClashGroupImport: 0,
		}
	case "groups":
		clashCap := 0
		if base.Manifest >= PolicyManifestVersion && base.Selection >= 1 && base.Reload >= 1 && base.DNS >= 1 {
			clashCap = 1
		}
		return PolicyCapabilities{
			Manifest:         clamp(base.Manifest, PolicyManifestVersion),
			Selection:        clamp(base.Selection, 1),
			Reload:           clamp(base.Reload, 1),
			DNS:              clamp(base.DNS, 1),
			ClashGroupImport: clashCap,
		}
	default:
		// Unset (""), "legacy", and any unrecognized stage fail closed.
		return PolicyCapabilities{}
	}
}

// ActivePolicyReleaseCapabilities returns CurrentPolicyCapabilities intersected with the build-time stage.
func ActivePolicyReleaseCapabilities() PolicyCapabilities {
	policyReleaseStageMu.RLock()
	provider := policyReleaseStageProvider
	policyReleaseStageMu.RUnlock()
	stage := ""
	if provider != nil {
		stage = provider()
	}
	return IntersectPolicyReleaseCapabilities(CurrentPolicyCapabilities(), stage)
}

// PolicyCapabilities declares the policy runtime features supported by this libXray build.
type PolicyCapabilities struct {
	Manifest         int `json:"manifest"`
	Selection        int `json:"selection"`
	Reload           int `json:"reload"`
	DNS              int `json:"dns"`
	ClashGroupImport int `json:"clashGroupImport"`
}

// CurrentPolicyCapabilities returns the closed capability vector for this libXray build.
// Unimplemented features remain 0 so hosts never negotiate unsupported behavior.
func CurrentPolicyCapabilities() PolicyCapabilities {
	return PolicyCapabilities{
		Manifest:         PolicyManifestVersion,
		Selection:        1,
		Reload:           1,
		DNS:              1,
		ClashGroupImport: 0,
	}
}

// PolicyGroupState describes a policy group's runtime availability state.
type PolicyGroupState string

const (
	PolicyGroupStateInactive PolicyGroupState = "inactive"
	PolicyGroupStateChecking PolicyGroupState = "checking"
	PolicyGroupStateReady    PolicyGroupState = "ready"
	PolicyGroupStateDegraded PolicyGroupState = "degraded"
	PolicyGroupStateBlocked  PolicyGroupState = "blocked"
)

// PolicyMemberState describes a policy member's runtime availability state.
type PolicyMemberState string

const (
	PolicyMemberStateAvailable   PolicyMemberState = "available"
	PolicyMemberStateActive      PolicyMemberState = "active"
	PolicyMemberStateUnavailable PolicyMemberState = "unavailable"
)

// PolicyGroupsSnapshot is the public, tag- and secret-free runtime status of all installed
// policy groups for the active core session.
type PolicyGroupsSnapshot struct {
	Session        string              `json:"session"`
	Revision       uint64              `json:"revision"`
	PolicySequence uint64              `json:"policySequence"`
	Groups         []PolicyGroupStatus `json:"groups"`
}

// PolicyGroupStatus is the public, slot-indexed status of one managed policy group.
type PolicyGroupStatus struct {
	Slot       int                  `json:"slot"`
	Generation uint64               `json:"generation"`
	Strategy   PolicyStrategy       `json:"strategy"`
	State      PolicyGroupState     `json:"state"`
	Active     *int                 `json:"active,omitempty"`
	Reason     string               `json:"reason,omitempty"`
	Members    []PolicyMemberStatus `json:"members"`
}

// PolicyMemberStatus is the public, slot-indexed status of one member inside a policy group.
type PolicyMemberStatus struct {
	Slot        int               `json:"slot"`
	State       PolicyMemberState `json:"state"`
	Reason      string            `json:"reason,omitempty"`
	LatencyMs   *int64            `json:"latencyMs,omitempty"`
	SampleAgeMs *int64            `json:"sampleAgeMs,omitempty"`
}

// PolicySelectRequest names one idempotent manual live selection command.
type PolicySelectRequest struct {
	Session                 string `json:"session"`
	Revision                uint64 `json:"revision"`
	ExpectedGroupGeneration uint64 `json:"expectedGroupGeneration"`
	RequestID               string `json:"requestId"`
	Group                   int    `json:"group"`
	Member                  int    `json:"member"`
}

// PolicyCheckRequest asks for an immediate check of one installed fallback or url-test group.
type PolicyCheckRequest struct {
	Session                 string
	Revision                uint64
	ExpectedGroupGeneration uint64
	Group                   int
}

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
	Slot            int            `json:"slot"`
	Balancer        string         `json:"balancer"`
	Strategy        PolicyStrategy `json:"strategy"`
	Members         []PolicyMember `json:"members"`
	Selected        *int           `json:"selected,omitempty"`
	IntervalSeconds *int           `json:"intervalSeconds,omitempty"`
	ToleranceMs     *int           `json:"toleranceMs,omitempty"`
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

type policyGroupMemberKey struct {
	group int
	tag   string
}

type policyRuleSlotEntry struct {
	slot  int
	group int
}

// policyRevisionMap is an immutable index for one installed PolicyManifest revision in a session,
// mapping internal tags captured at dispatch time back to that revision's session-local slots.
type policyRevisionMap struct {
	revision         uint64
	blockTag         string
	groupByBalancer  map[string]int
	memberByGroupTag map[policyGroupMemberKey]int
	memberTags       map[string]struct{}
	ruleByTag        map[string]policyRuleSlotEntry
}

func buildPolicyRevisionMap(manifest PolicyManifest) *policyRevisionMap {
	groupByBalancer := make(map[string]int, len(manifest.Groups))
	memberByGroupTag := make(map[policyGroupMemberKey]int)
	memberTags := make(map[string]struct{})
	for _, g := range manifest.Groups {
		groupByBalancer[g.Balancer] = g.Slot
		for _, m := range g.Members {
			memberByGroupTag[policyGroupMemberKey{group: g.Slot, tag: m.Tag}] = m.Slot
			memberTags[m.Tag] = struct{}{}
		}
	}
	ruleByTag := make(map[string]policyRuleSlotEntry, len(manifest.Rules))
	for _, r := range manifest.Rules {
		for _, tag := range r.Tags {
			ruleByTag[tag] = policyRuleSlotEntry{slot: r.Slot, group: r.Group}
		}
	}
	return &policyRevisionMap{
		revision:         manifest.Revision,
		blockTag:         manifest.BlockTag,
		groupByBalancer:  groupByBalancer,
		memberByGroupTag: memberByGroupTag,
		memberTags:       memberTags,
		ruleByTag:        ruleByTag,
	}
}

// PolicySession holds the installed policy manifest state for one running core session.
// All manifest/index and revision-history fields are immutable after creation (copy-on-write on
// compatible reloads); replay and manualChoices are exclusively accessed while holding coreServerMu
// and are released automatically when StopXray clears corePolicy.
type PolicySession struct {
	sessionID        string
	manifest         PolicyManifest
	groupsByBalancer map[string]int
	memberTags       map[string]struct{}
	ruleSlotByTag    map[string]int
	ownersByTag      map[string][]PolicyOwner
	revisions        map[uint64]*policyRevisionMap
	revisionOrder    []uint64
	replay           *policyReplayCache
	manualChoices    map[string]string
	scheduler        *ProbeScheduler
}

// corePolicy holds the running core's installed PolicySession under coreServerMu.
var corePolicy *PolicySession

type policySelectKey struct {
	revision                uint64
	expectedGroupGeneration uint64
	group                   int
	member                  int
}

// policyReplayEntry remembers an acknowledged selection by the group generation it left.
type policyReplayEntry struct {
	key        policySelectKey
	generation uint64
}

type policyReplayCache struct {
	limit   int
	order   []string
	entries map[string]policyReplayEntry
}

func newPolicyReplayCache(limit int) *policyReplayCache {
	if limit <= 0 {
		limit = maxPolicyReplayEntries
	}
	return &policyReplayCache{
		limit:   limit,
		order:   make([]string, 0, limit),
		entries: make(map[string]policyReplayEntry, limit),
	}
}

func (c *policyReplayCache) lookup(requestID string) (policyReplayEntry, bool) {
	if c == nil {
		return policyReplayEntry{}, false
	}
	entry, ok := c.entries[requestID]
	return entry, ok
}

func (c *policyReplayCache) record(requestID string, entry policyReplayEntry) {
	if _, exists := c.entries[requestID]; exists {
		return
	}
	if len(c.order) >= c.limit {
		oldest := c.order[0]
		delete(c.entries, oldest)
		copy(c.order, c.order[1:])
		c.order[len(c.order)-1] = requestID
	} else {
		c.order = append(c.order, requestID)
	}
	c.entries[requestID] = entry
}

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

func configDigestHex(configJSON string) string {
	sum := sha256.Sum256([]byte(configJSON))
	return hex.EncodeToString(sum[:])
}

func (s *PolicySession) withConfigDigest(digest string) *PolicySession {
	if s == nil {
		return nil
	}
	next := *s
	next.manifest.ConfigDigest = digest
	return &next
}

func (s *PolicySession) SessionID() string {
	if s == nil {
		return ""
	}
	return s.sessionID
}

// ProbeScheduler returns the core-owned ProbeScheduler bound to this policy session, or nil.
func (s *PolicySession) ProbeScheduler() *ProbeScheduler {
	if s == nil {
		return nil
	}
	return s.scheduler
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

// GroupHasMemberTag reports whether memberTag is a declared member of the managed policy group
// balancer in the currently installed manifest revision.
func (s *PolicySession) GroupHasMemberTag(balancer, memberTag string) bool {
	if s == nil || balancer == "" || memberTag == "" {
		return false
	}
	slot, ok := s.groupsByBalancer[balancer]
	if !ok {
		return false
	}
	for _, m := range s.manifest.Groups[slot].Members {
		if m.Tag == memberTag {
			return true
		}
	}
	return false
}

// revisionMap returns the immutable slot map for an installed revision of this session, or nil.
func (s *PolicySession) revisionMap(revision uint64) (*policyRevisionMap, bool) {
	if s == nil || s.revisions == nil {
		return nil, false
	}
	m, ok := s.revisions[revision]
	return m, ok && m != nil
}

// inheritRevisionHistory copies prev's bounded revision history and appends s's own revision map
// copy-on-write so historical ReadConnections rows resolve against their exact dispatch revision.
func (s *PolicySession) inheritRevisionHistory(prev *PolicySession) {
	if s == nil {
		return
	}
	if prev != nil && s.scheduler == nil {
		s.scheduler = prev.scheduler
	}
	current := buildPolicyRevisionMap(s.manifest)
	if prev == nil || len(prev.revisions) == 0 {
		s.revisions = map[uint64]*policyRevisionMap{current.revision: current}
		s.revisionOrder = []uint64{current.revision}
		return
	}
	revs := maps.Clone(prev.revisions)
	order := slices.Clone(prev.revisionOrder)
	if _, existed := revs[current.revision]; !existed {
		if len(order) >= maxPolicyRevisionHistory {
			oldest := order[0]
			delete(revs, oldest)
			order = append(order[1:], current.revision)
		} else {
			order = append(order, current.revision)
		}
	}
	revs[current.revision] = current
	s.revisions = revs
	s.revisionOrder = order
}

// resolveConnectionSlots populates session-local policy slots on entry strictly from the immutable
// manifest revision map pinned at dispatch time (never from today's live active selection), and
// returns the matched revision map when found.
func (s *PolicySession) resolveConnectionSlots(entry *dispatcher.RecentConnection) *policyRevisionMap {
	if s == nil || entry == nil {
		return nil
	}
	revMap, ok := s.revisionMap(entry.PolicyRevision)
	if !ok || entry.PolicyGroup == "" {
		return revMap
	}
	groupSlot, ok := revMap.groupByBalancer[entry.PolicyGroup]
	if !ok {
		return revMap
	}
	g := groupSlot
	entry.PolicyGroupSlot = &g
	if memberSlot, found := revMap.memberByGroupTag[policyGroupMemberKey{group: groupSlot, tag: entry.Outbound}]; found {
		m := memberSlot
		entry.PolicyMemberSlot = &m
	}
	if entry.PolicyRuleTag != "" {
		if ruleEntry, found := revMap.ruleByTag[entry.PolicyRuleTag]; found && ruleEntry.group == groupSlot {
			r := ruleEntry.slot
			entry.PolicyRuleSlot = &r
			return revMap
		}
	}
	for i := len(entry.Rules) - 1; i >= 0; i-- {
		if ruleEntry, found := revMap.ruleByTag[entry.Rules[i]]; found && ruleEntry.group == groupSlot {
			r := ruleEntry.slot
			entry.PolicyRuleSlot = &r
			return revMap
		}
	}
	return revMap
}

// sanitizeConnectionEntry resolves immutable policy slots (when a PolicySession is active) and
// strips raw internal policy/rule tags from user-visible Outbound and Rules fields so ReadConnections
// exposes session-local slots without leaking internal tag names or sentinel labels.
func sanitizeConnectionEntry(pol *PolicySession, entry *dispatcher.RecentConnection) {
	if entry == nil {
		return
	}
	if pol == nil {
		// Preserve exact legacy non-policy output shape, while still defending against any
		// internal policy or rule tag prefixes if they ever appear.
		entry.RuleSet = ""
		entry.PolicyRevision = 0
		entry.PolicyRouteGeneration = 0
		entry.PolicyGroupGeneration = 0
		entry.PolicyGroupSlot = nil
		entry.PolicyMemberSlot = nil
		entry.PolicyRuleSlot = nil
		if isInternalHistoryTag(entry.Outbound, "", nil, nil) {
			entry.Outbound = ""
		}
		if len(entry.Rules) > 0 {
			entry.Rules = filterPublicRuleTags(entry.Rules, "", nil, nil)
		}
		return
	}
	revMap := pol.resolveConnectionSlots(entry)
	if entry.PolicyGroup != "" || isInternalHistoryTag(entry.Outbound, entry.PolicyRuleTag, revMap, pol) {
		entry.Outbound = ""
	}
	if len(entry.Rules) > 0 {
		entry.Rules = filterPublicRuleTags(entry.Rules, entry.PolicyRuleTag, revMap, pol)
	}
}

func isInternalRuleTag(tag string) bool {
	if tag == "" {
		return false
	}
	lower := strings.ToLower(tag)
	return strings.Contains(lower, policyManagedPrefix) || strings.Contains(lower, "elarni-rule-")
}

func isInternalHistoryTag(tag, policyRuleTag string, revMap *policyRevisionMap, pol *PolicySession) bool {
	if tag == "" {
		return false
	}
	if isInternalRuleTag(tag) {
		return true
	}
	if policyRuleTag != "" && tag == policyRuleTag {
		return true
	}
	if revMap != nil {
		if tag == revMap.blockTag {
			return true
		}
		if _, ok := revMap.memberTags[tag]; ok {
			return true
		}
		if _, ok := revMap.ruleByTag[tag]; ok {
			return true
		}
	}
	if pol != nil {
		if pol.OwnsOutbound(tag) {
			return true
		}
		if _, ok := pol.ruleSlotByTag[tag]; ok {
			return true
		}
	}
	return false
}

func filterPublicRuleTags(rules []string, policyRuleTag string, revMap *policyRevisionMap, pol *PolicySession) []string {
	var kept []string
	for _, r := range rules {
		if isInternalHistoryTag(r, policyRuleTag, revMap, pol) {
			continue
		}
		kept = append(kept, r)
	}
	return kept
}

func (g PolicyGroup) clone() PolicyGroup {
	out := g
	out.Members = slices.Clone(g.Members)
	if g.Selected != nil {
		v := *g.Selected
		out.Selected = &v
	}
	if g.IntervalSeconds != nil {
		v := *g.IntervalSeconds
		out.IntervalSeconds = &v
	}
	if g.ToleranceMs != nil {
		v := *g.ToleranceMs
		out.ToleranceMs = &v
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
	manualChoices := make(map[string]string, len(manifest.Groups))
	for _, g := range manifest.Groups {
		if g.Strategy == PolicyStrategySelect && g.Selected != nil && *g.Selected >= 0 && *g.Selected < len(g.Members) {
			manualChoices[g.Balancer] = g.Members[*g.Selected].Tag
		}
	}
	return newPolicySessionWithID(hex.EncodeToString(id), manifest, newPolicyReplayCache(maxPolicyReplayEntries), manualChoices)
}

func newPolicySessionWithID(sessionID string, manifest *PolicyManifest, replay *policyReplayCache, manualChoices map[string]string) *PolicySession {
	cloned := manifest.clone()
	if replay == nil {
		replay = newPolicyReplayCache(maxPolicyReplayEntries)
	}
	if manualChoices == nil {
		manualChoices = make(map[string]string, len(cloned.Groups))
	}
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
	revMap := buildPolicyRevisionMap(cloned)
	return &PolicySession{
		sessionID: sessionID, manifest: cloned,
		groupsByBalancer: groupsByBalancer, memberTags: memberTags,
		ruleSlotByTag: ruleSlotByTag, ownersByTag: ownersByTag,
		revisions:     map[uint64]*policyRevisionMap{revMap.revision: revMap},
		revisionOrder: []uint64{revMap.revision},
		replay:        replay, manualChoices: manualChoices,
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
		if err := checkClosedKeys(obj, []string{"slot", "balancer", "strategy", "members"}, []string{"selected", "intervalSeconds", "toleranceMs"}, "policy group"); err != nil {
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
		if intervalRaw, ok := obj["intervalSeconds"]; ok {
			if intervalRaw == nil {
				return nil, fmt.Errorf("%w: groups.intervalSeconds must be omitted when unset, not null", ErrPolicyInvalid)
			}
			n, err := strictNonNegInt(intervalRaw, "groups.intervalSeconds")
			if err != nil {
				return nil, err
			}
			g.IntervalSeconds = &n
		}
		if tolRaw, ok := obj["toleranceMs"]; ok {
			if tolRaw == nil {
				return nil, fmt.Errorf("%w: groups.toleranceMs must be omitted when unset, not null", ErrPolicyInvalid)
			}
			n, err := strictNonNegInt(tolRaw, "groups.toleranceMs")
			if err != nil {
				return nil, err
			}
			g.ToleranceMs = &n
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
		if g.Strategy == PolicyStrategySelect && (g.IntervalSeconds != nil || g.ToleranceMs != nil) {
			return fmt.Errorf("%w: select group %d must not carry automatic timing fields", ErrPolicyInvalid, g.Slot)
		}
		if g.IntervalSeconds != nil && (*g.IntervalSeconds < minPolicyGroupIntervalSeconds || *g.IntervalSeconds > maxPolicyGroupIntervalSeconds) {
			return fmt.Errorf("%w: group %d intervalSeconds %d out of range [%d..%d]", ErrPolicyInvalid, g.Slot, *g.IntervalSeconds, minPolicyGroupIntervalSeconds, maxPolicyGroupIntervalSeconds)
		}
		if g.ToleranceMs != nil {
			if g.Strategy != PolicyStrategyURLTest {
				return fmt.Errorf("%w: group %d (%s) does not support toleranceMs", ErrPolicyInvalid, g.Slot, g.Strategy)
			}
			if *g.ToleranceMs < 0 || *g.ToleranceMs > maxPolicyGroupToleranceMs {
				return fmt.Errorf("%w: group %d toleranceMs %d out of range [0..%d]", ErrPolicyInvalid, g.Slot, *g.ToleranceMs, maxPolicyGroupToleranceMs)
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
	actual := configDigestHex(configJSON)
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

func isUsablePolicyMemberHandler(h outbound.Handler) bool {
	return h != nil && !isForbiddenPolicyMemberHandler(h)
}

// decodePolicyCommand strictly decodes a closed live command with the session and the group it is for.
func decodePolicyCommand(raw json.RawMessage, method string, fields ...string) (map[string]any, PolicyCheckRequest, error) {
	var guard PolicyCheckRequest
	if len(raw) > maxPolicySelectPayloadBytes {
		return nil, guard, fmt.Errorf("%w: %s payload exceeds %d bytes", ErrPolicyInvalid, method, maxPolicySelectPayloadBytes)
	}
	val, err := share.DecodeStrictJSONNumbers(bytes.TrimSpace(raw))
	if err != nil {
		return nil, guard, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	root, ok := val.(map[string]any)
	if !ok {
		return nil, guard, fmt.Errorf("%w: %s payload must be a JSON object", ErrPolicyInvalid, method)
	}
	if err := checkClosedKeys(root, append(fields, "session", "revision", "expectedGroupGeneration", "group"), nil, method); err != nil {
		return nil, guard, err
	}
	if guard.Session, err = strictValidTag(root["session"], "session"); err != nil {
		return nil, guard, err
	}
	if len(guard.Session) > maxPolicySessionIDBytes {
		return nil, guard, fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if guard.Revision, err = strictUint64(root["revision"], "revision"); err != nil {
		return nil, guard, err
	}
	if guard.ExpectedGroupGeneration, err = strictUint64(root["expectedGroupGeneration"], "expectedGroupGeneration"); err != nil {
		return nil, guard, err
	}
	guard.Group, err = strictNonNegInt(root["group"], "group")
	return root, guard, err
}

// DecodePolicyCheckRequest strictly decodes a closed checkPolicyGroup JSON payload.
func DecodePolicyCheckRequest(raw json.RawMessage) (PolicyCheckRequest, error) {
	_, req, err := decodePolicyCommand(raw, "checkPolicyGroup")
	return req, err
}

// DecodePolicySelectRequest strictly decodes a closed selectPolicyMember JSON payload.
func DecodePolicySelectRequest(raw json.RawMessage) (PolicySelectRequest, error) {
	root, guard, err := decodePolicyCommand(raw, "selectPolicyMember", "requestId", "member")
	if err != nil {
		return PolicySelectRequest{}, err
	}
	req := PolicySelectRequest{
		Session: guard.Session, Revision: guard.Revision,
		ExpectedGroupGeneration: guard.ExpectedGroupGeneration, Group: guard.Group,
	}
	if req.RequestID, err = strictValidTag(root["requestId"], "requestId"); err != nil {
		return PolicySelectRequest{}, err
	}
	if req.Member, err = strictNonNegInt(root["member"], "member"); err != nil {
		return PolicySelectRequest{}, err
	}
	if err := validatePolicySelectRequest(req); err != nil {
		return PolicySelectRequest{}, err
	}
	return req, nil
}

func validatePolicySelectRequest(req PolicySelectRequest) error {
	if req.Session == "" || len(req.Session) > maxPolicySessionIDBytes || strings.IndexFunc(req.Session, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if req.RequestID == "" || strings.TrimSpace(req.RequestID) == "" || len(req.RequestID) > MaxPolicyRequestIDBytes || strings.IndexFunc(req.RequestID, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: invalid requestId", ErrPolicyInvalid)
	}
	if req.Group < 0 || req.Member < 0 {
		return fmt.Errorf("%w: negative policy slot", ErrPolicyInvalid)
	}
	return nil
}

// ReadPolicyGroups returns a read-only, tag- and secret-free snapshot of the running core's
// installed policy groups, deriving active choices and generations directly from Router.Snapshot()
// and verifying live handler availability in outbound.Manager.
func ReadPolicyGroups() (PolicyGroupsSnapshot, error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || routes == nil || !managed || manager == nil {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy router unavailable", ErrPolicySessionChanged)
	}
	return buildPolicyGroupsSnapshotFromRouter(corePolicy, routes.Snapshot(), manager)
}

// livePolicyGroup is the installed group a live command names, with its present generation, while the core runs the
// session and the revision the command was made for. coreServerMu is held.
type livePolicyGroup struct {
	PolicyGroup
	generation uint64
	routes     *router.Router
	manager    outbound.Manager
}

func findLivePolicyGroup(session string, revision uint64, slot int) (*livePolicyGroup, error) {
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil || corePolicy.sessionID != session {
		return nil, fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
	}
	if revision != corePolicy.manifest.Revision {
		return nil, fmt.Errorf("%w: manifest revision mismatch", ErrPolicyRevisionConflict)
	}
	if slot < 0 || slot >= len(corePolicy.manifest.Groups) {
		return nil, fmt.Errorf("%w: group slot %d out of bounds", ErrPolicyInvalid, slot)
	}
	routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || routes == nil || !managed || manager == nil {
		return nil, fmt.Errorf("%w: policy router unavailable", ErrPolicySessionChanged)
	}
	group := corePolicy.manifest.Groups[slot]
	generation, found := routes.GroupGeneration(group.Balancer)
	if !found {
		return nil, fmt.Errorf("%w: group %d is not installed", ErrPolicySessionChanged, slot)
	}
	return &livePolicyGroup{group, generation, routes, manager}, nil
}

// CheckPolicyGroup starts a coalesced check of one installed fallback or url-test group, whose generation must be the
// one the caller saw. No caller names a probe URL.
func CheckPolicyGroup(req PolicyCheckRequest) (PolicyGroupsSnapshot, error) {
	if ActivePolicyReleaseCapabilities().Selection < 1 {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy group check disabled in this release stage", ErrPolicyRuntimeUnsupported)
	}
	coreServerMu.Lock()
	group, err := findLivePolicyGroup(req.Session, req.Revision, req.Group)
	fallback, latency := corePolicyFallback, corePolicyLatency
	coreServerMu.Unlock()
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if group.Strategy != PolicyStrategyFallback && group.Strategy != PolicyStrategyURLTest {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d strategy %s does not support live checks", ErrPolicyStrategyUnsupported, req.Group, group.Strategy)
	}
	if req.ExpectedGroupGeneration != group.generation {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d generation mismatch", ErrPolicyRevisionConflict, req.Group)
	}
	if group.Strategy == PolicyStrategyFallback && fallback != nil {
		fallback.triggerGroupCheck(req.Group)
	} else if group.Strategy == PolicyStrategyURLTest && latency != nil {
		latency.triggerGroupCheck(req.Group)
	}
	snapshot, err := ReadPolicyGroups()
	if err == nil && snapshot.Session != req.Session {
		err = fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
	}
	return snapshot, err
}

// SelectPolicyMember applies an idempotent live manual selection to a prepared member of a
// select-strategy policy group without invoking global Select, flushing DNS globally, or
// recreating listeners. A repeated requestId is answered while the group still is as that request
// left it, and refused once anything has changed the group since.
func SelectPolicyMember(req PolicySelectRequest) (PolicyGroupsSnapshot, error) {
	if ActivePolicyReleaseCapabilities().Selection < 1 {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy group selection disabled in this release stage", ErrPolicyRuntimeUnsupported)
	}
	if err := validatePolicySelectRequest(req); err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	notify := false
	defer func() {
		if notify {
			policyChanged()
		}
	}()
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	group, err := findLivePolicyGroup(req.Session, req.Revision, req.Group)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if group.Strategy != PolicyStrategySelect {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d strategy %s does not accept manual selection", ErrPolicyStrategyUnsupported, req.Group, group.Strategy)
	}
	if req.Member < 0 || req.Member >= len(group.Members) {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: member slot %d out of bounds for group %d", ErrPolicyInvalid, req.Member, req.Group)
	}
	key := policySelectKey{
		revision:                req.Revision,
		expectedGroupGeneration: req.ExpectedGroupGeneration,
		group:                   req.Group,
		member:                  req.Member,
	}
	if done, found := corePolicy.replay.lookup(req.RequestID); found {
		if done.key != key {
			return PolicyGroupsSnapshot{}, fmt.Errorf("%w: requestId reused with different payload", ErrPolicyInvalid)
		}
		if done.generation != group.generation {
			return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d changed since this request", ErrPolicyRevisionConflict, req.Group)
		}
		return buildPolicyGroupsSnapshotFromRouter(corePolicy, group.routes.Snapshot(), group.manager)
	}
	member := group.Members[req.Member]
	if !member.Prepared || !isUsablePolicyMemberHandler(group.manager.GetHandler(member.Tag)) {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d member %d is unavailable", ErrPolicyMemberUnavailable, req.Group, req.Member)
	}
	if req.ExpectedGroupGeneration != group.generation {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d generation mismatch", ErrPolicyRevisionConflict, req.Group)
	}
	beforeSeq := group.routes.PolicySequence()
	routerSnap, err := group.routes.UpdatePolicySelections([]router.PolicySelectionUpdate{{
		Balancer:           group.Balancer,
		Member:             member.Tag,
		ExpectedGeneration: req.ExpectedGroupGeneration,
	}})
	if err != nil {
		if strings.Contains(err.Error(), "stale generation") {
			return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d generation mismatch", ErrPolicyRevisionConflict, req.Group)
		}
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: group %d selection failed", ErrPolicyInvalid, req.Group)
	}
	if corePolicy.manualChoices == nil {
		corePolicy.manualChoices = make(map[string]string, len(corePolicy.manifest.Groups))
	}
	corePolicy.manualChoices[group.Balancer] = member.Tag
	snapshot, err := buildPolicyGroupsSnapshotFromRouter(corePolicy, routerSnap, group.manager)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if corePolicy.replay == nil {
		corePolicy.replay = newPolicyReplayCache(maxPolicyReplayEntries)
	}
	corePolicy.replay.record(req.RequestID, policyReplayEntry{key, snapshot.Groups[req.Group].Generation})
	notify = routerSnap.PolicySequence() != beforeSeq
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{
			Name: "policy_select",
			Code: "ok",
			Values: map[string]int64{
				"group":      int64(req.Group),
				"member":     int64(req.Member),
				"generation": int64(snapshot.Groups[req.Group].Generation),
				"revision":   int64(snapshot.Revision),
				"sequence":   int64(snapshot.PolicySequence),
			},
		})
	}
	return snapshot, nil
}

type (
	policyGroupOverlay  = policyFallbackGroupOverlay
	policyMemberOverlay = policyFallbackMemberOverlay
)

func buildPolicyGroupsSnapshotFromRouter(session *PolicySession, snap routing.PolicyPinned, manager outbound.Manager) (PolicyGroupsSnapshot, error) {
	if session == nil || snap == nil || !snap.HasPolicies() || manager == nil {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	var fallback *policyFallbackController
	if corePolicyFallback != nil && corePolicyFallback.sessionID == session.sessionID {
		fallback = corePolicyFallback
	}
	var latency *policyLatencyController
	if corePolicyLatency != nil && corePolicyLatency.sessionID == session.sessionID {
		latency = corePolicyLatency
	}
	groups := make([]PolicyGroupStatus, len(session.manifest.Groups))
	for i, g := range session.manifest.Groups {
		choice, hasChoice := snap.PolicySelection(g.Balancer)
		live := make([]bool, len(g.Members))
		anyLive := false
		for j, m := range g.Members {
			if m.Prepared && isUsablePolicyMemberHandler(manager.GetHandler(m.Tag)) {
				live[j] = true
				anyLive = true
			}
		}
		var activeSlot *int
		if hasChoice && choice.Member != "" && choice.EffectiveTag == choice.Member {
			for j, m := range g.Members {
				if m.Tag == choice.Member && live[j] {
					slot := m.Slot
					activeSlot = &slot
					break
				}
			}
		}
		var (
			overlay    policyGroupOverlay
			hasOverlay bool
		)
		switch {
		case g.Strategy == PolicyStrategyFallback && fallback != nil:
			overlay, hasOverlay = fallback.overlayForGroup(g.Slot)
		case g.Strategy == PolicyStrategyURLTest && latency != nil:
			overlay, hasOverlay = latency.overlayForGroup(g.Slot)
		}
		members := make([]PolicyMemberStatus, len(g.Members))
		for j, m := range g.Members {
			var ms PolicyMemberStatus
			switch {
			case activeSlot != nil && *activeSlot == m.Slot:
				ms = PolicyMemberStatus{Slot: m.Slot, State: PolicyMemberStateActive}
			case live[j]:
				if hasOverlay && j < len(overlay.members) && overlay.members[j].failed {
					reason := overlay.members[j].reason
					if reason == "" {
						reason = "unavailable"
					}
					ms = PolicyMemberStatus{Slot: m.Slot, State: PolicyMemberStateUnavailable, Reason: reason}
				} else {
					ms = PolicyMemberStatus{Slot: m.Slot, State: PolicyMemberStateAvailable}
				}
			default:
				reason := "unavailable"
				if !m.Prepared {
					reason = "unprepared"
				}
				ms = PolicyMemberStatus{Slot: m.Slot, State: PolicyMemberStateUnavailable, Reason: reason}
			}
			if hasOverlay && j < len(overlay.members) && overlay.members[j].hasSample && live[j] {
				lat := overlay.members[j].latencyMs
				age := overlay.now.Sub(overlay.members[j].sampledAt).Milliseconds()
				if age < 0 {
					age = 0
				}
				ms.LatencyMs = &lat
				ms.SampleAgeMs = &age
			}
			members[j] = ms
		}
		state := PolicyGroupStateBlocked
		reason := ""
		if activeSlot != nil {
			state = PolicyGroupStateReady
			if g.Strategy == PolicyStrategyFallback && hasOverlay {
				for j := 0; j < *activeSlot && j < len(live); j++ {
					if live[j] {
						state = PolicyGroupStateDegraded
						reason = "higher_priority_unavailable"
						break
					}
				}
			}
		} else {
			switch {
			case len(g.Members) == 0:
				reason = "empty_group"
			case (hasChoice && choice.Member != "") || (g.Strategy == PolicyStrategySelect && session.manualChoices[g.Balancer] != ""):
				reason = "member_unavailable"
			case !anyLive:
				reason = "no_available_members"
			case hasOverlay && overlay.checking:
				state = PolicyGroupStateChecking
				reason = ""
			case hasOverlay && overlay.exhausted:
				reason = "all_members_failed"
			default:
				reason = "unselected"
			}
		}
		groups[i] = PolicyGroupStatus{
			Slot:       g.Slot,
			Generation: choice.Generation,
			Strategy:   g.Strategy,
			State:      state,
			Active:     activeSlot,
			Reason:     reason,
			Members:    members,
		}
	}
	return PolicyGroupsSnapshot{
		Session:        session.sessionID,
		Revision:       session.manifest.Revision,
		PolicySequence: snap.PolicySequence(),
		Groups:         groups,
	}, nil
}

func intPtrEqual(a, b *int) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// policyManifestsEqual reports whether a and b describe the exact same PolicyManifest.
func policyManifestsEqual(a, b *PolicyManifest) bool {
	if a == nil || b == nil {
		return a == b
	}
	if subtle.ConstantTimeCompare([]byte(a.ConfigDigest), []byte(b.ConfigDigest)) != 1 {
		return false
	}
	return policyManifestsEqualIgnoringConfigDigest(a, b)
}

// policyManifestsEqualIgnoringConfigDigest reports whether a and b describe the exact same
// PolicyManifest aside from ConfigDigest (used for equal-revision failover outbound restores).
func policyManifestsEqualIgnoringConfigDigest(a, b *PolicyManifest) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Version != b.Version ||
		a.Revision != b.Revision ||
		a.BlockTag != b.BlockTag ||
		a.RequiresDefaultProxy != b.RequiresDefaultProxy ||
		!slices.Equal(a.RequiredRuleSets, b.RequiredRuleSets) ||
		len(a.Groups) != len(b.Groups) ||
		len(a.Rules) != len(b.Rules) ||
		!slices.Equal(a.Owners, b.Owners) {
		return false
	}
	for i, ag := range a.Groups {
		bg := b.Groups[i]
		if ag.Slot != bg.Slot || ag.Balancer != bg.Balancer || ag.Strategy != bg.Strategy || !slices.Equal(ag.Members, bg.Members) {
			return false
		}
		if !intPtrEqual(ag.Selected, bg.Selected) ||
			!intPtrEqual(ag.IntervalSeconds, bg.IntervalSeconds) ||
			!intPtrEqual(ag.ToleranceMs, bg.ToleranceMs) {
			return false
		}
	}
	for i, ar := range a.Rules {
		br := b.Rules[i]
		if ar.Slot != br.Slot || ar.Group != br.Group || !slices.Equal(ar.Tags, br.Tags) {
			return false
		}
	}
	return true
}

// checkStagedOutboundsBalancerIsolation rejects any live outbound addition whose tag matches an
// existing non-policy balancer selector (or fallbackTag) across primary routing or any installed
// rule set, preventing live traffic from observing staged handlers before router commit.
func checkStagedOutboundsBalancerIsolation(running string, held *ruleSets, pol *PolicySession, added []string) error {
	if len(added) == 0 {
		return nil
	}
	runningGraph, err := parseCompiledPolicyGraph(running)
	if err != nil {
		return ErrRestartNeeded
	}
	checkScope := func(rt compiledRouting) error {
		for btag, bal := range rt.balancers {
			if pol != nil && pol.OwnsBalancer(btag) {
				continue
			}
			if bal.selectorInvalid {
				return ErrRestartNeeded
			}
			for _, sel := range bal.selectors {
				for _, tag := range added {
					if xraySelectorMatches(tag, sel) {
						return ErrRestartNeeded
					}
				}
			}
			if bal.fallbackTag != "" && slices.Contains(added, bal.fallbackTag) {
				return ErrRestartNeeded
			}
		}
		return nil
	}
	if err := checkScope(runningGraph.baseRouting); err != nil {
		return err
	}
	if held != nil {
		for _, place := range held.places {
			if place < 0 || place >= len(runningGraph.ruleSets) {
				return ErrRestartNeeded
			}
			if err := checkScope(runningGraph.ruleSets[place].routing); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkPolicyManifestReloadCompatible ensures a live reload does not alter declared policy
// group membership, strategies, balancers, blockTag, default-proxy requirement, or required rule sets.
func checkPolicyManifestReloadCompatible(current, next *PolicyManifest) error {
	if current == nil || next == nil {
		return ErrRestartNeeded
	}
	if current.BlockTag != next.BlockTag ||
		current.RequiresDefaultProxy != next.RequiresDefaultProxy ||
		!slices.Equal(current.RequiredRuleSets, next.RequiredRuleSets) ||
		len(current.Groups) != len(next.Groups) {
		return ErrRestartNeeded
	}
	for i, cg := range current.Groups {
		ng := next.Groups[i]
		if cg.Slot != ng.Slot ||
			cg.Balancer != ng.Balancer ||
			cg.Strategy != ng.Strategy ||
			!intPtrEqual(cg.IntervalSeconds, ng.IntervalSeconds) ||
			!intPtrEqual(cg.ToleranceMs, ng.ToleranceMs) ||
			len(cg.Members) != len(ng.Members) {
			return ErrRestartNeeded
		}
		for j, cm := range cg.Members {
			nm := ng.Members[j]
			if cm.Slot != nm.Slot || cm.Tag != nm.Tag {
				return ErrRestartNeeded
			}
		}
	}
	return nil
}

// validatePolicyReloadScopes enforces that every required rule set and every installed rule set
// in held carries all declared policy balancers and protected rules of nextManifest.
func validatePolicyReloadScopes(held *ruleSets, graph *compiledPolicyGraph, manifest *PolicyManifest) error {
	declaredBalancers := make(map[string]int, len(manifest.Groups))
	for _, g := range manifest.Groups {
		declaredBalancers[g.Balancer] = g.Slot
	}
	if err := validateScopeRouting("primary", graph.baseRouting, manifest, declaredBalancers); err != nil {
		return err
	}
	requiredPlaces := make(map[int]struct{}, len(manifest.RequiredRuleSets))
	for _, req := range manifest.RequiredRuleSets {
		place, ok := held.placeOf(req)
		if !ok {
			return fmt.Errorf("%w: required rule set %q is not installed in active session", ErrPolicyInvalid, req)
		}
		if place < 0 || place >= len(graph.ruleSets) {
			return fmt.Errorf("%w: required rule set %q resolved to invalid index", ErrPolicyInvalid, req)
		}
		if err := validateScopeRouting("rule set "+req, graph.ruleSets[place].routing, manifest, declaredBalancers); err != nil {
			return err
		}
		requiredPlaces[place] = struct{}{}
	}
	if held != nil {
		for _, place := range held.places {
			if _, isReq := requiredPlaces[place]; isReq || place < 0 || place >= len(graph.ruleSets) {
				continue
			}
			rs := graph.ruleSets[place]
			if err := validateScopeRouting("rule set "+rs.name, rs.routing, manifest, declaredBalancers); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkPolicyFailoverCompatibility verifies an incoming policy manifest and outbound diff do not
// collide with or remove any balancer or outbound owned by an active Recovery failover controller.
func checkPolicyFailoverCompatibility(spec *FailoverSpec, nextSession *PolicySession, removed []string) error {
	if spec == nil {
		return nil
	}
	if nextSession.OwnsBalancer(spec.Balancer) || nextSession.OwnsOutbound(spec.Balancer) || hasPolicyPrefixFold(spec.Balancer) {
		return fmt.Errorf("%w: policy manifest collides with active failover balancer", ErrPolicyInvalid)
	}
	for _, tag := range spec.Members {
		if nextSession.OwnsOutbound(tag) || nextSession.OwnsBalancer(tag) || hasPolicyPrefixFold(tag) {
			return fmt.Errorf("%w: policy manifest collides with active failover member", ErrPolicyInvalid)
		}
		if slices.Contains(removed, tag) {
			return ErrRestartNeeded
		}
	}
	return nil
}

func checkClosedKeys(obj map[string]any, required, optional []string, label string) error {
	for key := range obj {
		if !slices.Contains(required, key) && !slices.Contains(optional, key) {
			return fmt.Errorf("%w: unknown %s field", ErrPolicyInvalid, label)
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

// PolicyMemberProbeRequest configures a single core-owned probe of a prepared policy group
// member through the session's shared ProbeScheduler (internal hook for fallback and url-test).
type PolicyMemberProbeRequest struct {
	GroupSlot               int
	MemberSlot              int
	TargetURL               string
	ProbeType               ProbeType
	Priority                ProbePriority
	NetworkTimeout          time.Duration
	MaxQueueWait            time.Duration
	TransferLimits          nodep.TransferLimits
	DNSView                 string
	ExpectNetworkGeneration *uint64
	BypassCache             bool
	BypassCoalesce          bool
}

func activePolicyDNSViewLocked(server *core.Instance, pol *PolicySession, callerHint string) string {
	var (
		seq       uint64
		activeSet string
	)
	if server != nil {
		if routes, ok := server.GetFeature(routing.RouterType()).(*router.Router); ok && routes != nil {
			seq, activeSet, _, _ = routes.Selected()
		}
	}
	var rev uint64
	if pol != nil {
		rev = pol.manifest.Revision
	}
	view := fmt.Sprintf("rs=%s#%d|rev=%d", activeSet, seq, rev)
	if hint := strings.TrimSpace(callerHint); hint != "" {
		view += "|sub=" + hint
	}
	return view
}

// ProbePolicyMember schedules an ordinary probe or 96,000-byte stall-confirmation transfer check
// for an installed prepared policy group member through the core's shared ProbeScheduler.
// It performs no strategy selection or ranking; callers evaluate the returned ProbeResult.
func ProbePolicyMember(ctx context.Context, req PolicyMemberProbeRequest) (ProbeResult, error) {
	return probePolicyMember(ctx, nil, req)
}

func probePolicyMember(ctx context.Context, schedOverride *ProbeScheduler, req PolicyMemberProbeRequest) (ProbeResult, error) {
	if req.ProbeType == "" {
		req.ProbeType = ProbeTypeOrdinary
	}
	if req.ProbeType != ProbeTypeOrdinary && req.ProbeType != ProbeTypeLatency && req.ProbeType != ProbeTypeTransfer {
		return ProbeResult{}, fmt.Errorf("%w: unsupported probe type", ErrPolicyInvalid)
	}
	parsedURL, err := url.Parse(req.TargetURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Hostname() == "" {
		return ProbeResult{}, fmt.Errorf("%w: invalid probe target URL", ErrPolicyInvalid)
	}

	coreServerMu.Lock()
	server := coreServer
	pol := corePolicy
	sched := schedOverride
	if sched == nil {
		sched = coreProbeScheduler
	}
	cfg := runningConfig
	if server == nil || !server.IsHealthy() || pol == nil || sched == nil {
		coreServerMu.Unlock()
		return ProbeResult{}, fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	if req.GroupSlot < 0 || req.GroupSlot >= len(pol.manifest.Groups) {
		coreServerMu.Unlock()
		return ProbeResult{}, fmt.Errorf("%w: group slot %d out of bounds", ErrPolicyInvalid, req.GroupSlot)
	}
	group := pol.manifest.Groups[req.GroupSlot]
	if req.MemberSlot < 0 || req.MemberSlot >= len(group.Members) {
		coreServerMu.Unlock()
		return ProbeResult{}, fmt.Errorf("%w: member slot %d out of bounds for group %d", ErrPolicyInvalid, req.MemberSlot, req.GroupSlot)
	}
	member := group.Members[req.MemberSlot]
	routes, routed := server.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !routed || routes == nil || !managed || manager == nil {
		coreServerMu.Unlock()
		return ProbeResult{}, fmt.Errorf("%w: policy router unavailable", ErrPolicySessionChanged)
	}
	expectedHandler := manager.GetHandler(member.Tag)
	if !member.Prepared || !isUsablePolicyMemberHandler(expectedHandler) {
		coreServerMu.Unlock()
		return ProbeResult{}, fmt.Errorf("%w: group %d member %d is unavailable", ErrPolicyMemberUnavailable, req.GroupSlot, req.MemberSlot)
	}
	sessionID := pol.sessionID
	expectedRev := pol.manifest.Revision
	expectedBalancer := group.Balancer
	expectedTag := member.Tag
	authoritativeDNSView := activePolicyDNSViewLocked(server, pol, req.DNSView)
	if cfg != "" {
		sched.UpdateConfigDescriptorsVersioned(cfg, coreConfigSeq)
	}
	_, desc, _ := sched.OutboundDescriptorSnapshot(expectedTag)
	coreServerMu.Unlock()

	keys := desc.Keys
	if len(keys) == 0 {
		keys = []string{"outbound:" + strings.ToLower(expectedTag)}
	}
	limits := req.TransferLimits
	if limits.Pass <= 0 || limits.Total <= 0 || limits.Idle <= 0 {
		limits = nodep.DefaultTransferLimits
	}
	headerTimeout := req.NetworkTimeout
	if headerTimeout <= 0 {
		headerTimeout = DefaultProbeNetworkTimeout
	}
	netTimeout := headerTimeout
	if req.ProbeType == ProbeTypeTransfer {
		// Keep headerTimeout strictly separate from the download body limits so an explicit 3 s
		// header timeout never truncates the 4 s idle stall watchdog or 8 s total body budget.
		netTimeout = headerTimeout + limits.Total
	}

	probeReq := ProbeRequest{
		Keys:                    keys,
		OutboundTag:             expectedTag,
		Priority:                req.Priority,
		NetworkTimeout:          netTimeout,
		MaxQueueWait:            req.MaxQueueWait,
		ExpectNetworkGeneration: req.ExpectNetworkGeneration,
		TrackDialStart:          true,
		Compat: ProbeCompatibility{
			EffectiveServerIdentity: desc.EffectiveServerIdentity,
			DNSView:                 authoritativeDNSView,
			Transport:               desc.Transport,
			ProbeTarget:             req.TargetURL,
			ProbeType:               req.ProbeType,
		},
		BypassCache:    req.BypassCache,
		BypassCoalesce: req.BypassCoalesce,
	}

	validateStillInstalled := func() error {
		coreServerMu.Lock()
		defer coreServerMu.Unlock()
		if coreServer != server || server == nil || !server.IsHealthy() || corePolicy == nil || corePolicy.sessionID != sessionID {
			return fmt.Errorf("%w: policy session changed", ErrPolicySessionChanged)
		}
		if corePolicy.manifest.Revision != expectedRev {
			return fmt.Errorf("%w: policy revision changed", ErrPolicySessionChanged)
		}
		if req.GroupSlot < 0 || req.GroupSlot >= len(corePolicy.manifest.Groups) {
			return fmt.Errorf("%w: policy group removed", ErrPolicySessionChanged)
		}
		curGroup := corePolicy.manifest.Groups[req.GroupSlot]
		if curGroup.Balancer != expectedBalancer || req.MemberSlot < 0 || req.MemberSlot >= len(curGroup.Members) {
			return fmt.Errorf("%w: policy membership changed", ErrPolicySessionChanged)
		}
		curMember := curGroup.Members[req.MemberSlot]
		if curMember.Tag != expectedTag || !curMember.Prepared {
			return fmt.Errorf("%w: policy member no longer prepared", ErrPolicySessionChanged)
		}
		curManager, ok := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if !ok || curManager == nil {
			return fmt.Errorf("%w: outbound manager unavailable", ErrPolicySessionChanged)
		}
		curHandler := curManager.GetHandler(expectedTag)
		if !isUsablePolicyMemberHandler(curHandler) || curHandler != expectedHandler {
			return fmt.Errorf("%w: policy member handler changed", ErrPolicySessionChanged)
		}
		if activePolicyDNSViewLocked(server, corePolicy, req.DNSView) != authoritativeDNSView {
			return fmt.Errorf("%w: active DNS view changed", ErrPolicySessionChanged)
		}
		return nil
	}

	owner := proxyman.PolicyGroupHealthOwner(expectedBalancer)
	dialClient := func(check context.Context, heard *atomic.Bool, dialObs session.ProbeDialObserver) *http.Client {
		return &http.Client{
			Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(dialParent context.Context, network, address string) (net.Conn, error) {
				destination, err := xnet.ParseDestination(network + ":" + address)
				if err != nil {
					return nil, err
				}
				dialCtx, dialCancel := context.WithCancel(check)
				stopTransport := context.AfterFunc(dialParent, dialCancel)
				defer stopTransport()
				dialCtx = session.ContextWithContent(dialCtx, &session.Content{SkipDNSResolve: true})
				dialCtx = session.SetForcedOutboundTagToContext(dialCtx, expectedTag)
				dialCtx = routing.ContextWithFlowOwner(dialCtx, owner)
				if dialObs != nil {
					dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
				}
				connection, err := core.Dial(proxyman.ContextWithProbe(dialCtx), server, destination)
				if err != nil {
					dialCancel()
					return nil, err
				}
				return &checkConnection{Conn: connection, heard: heard, cancel: dialCancel,
					release: context.AfterFunc(check, func() {
						dialCancel()
						_ = connection.Close()
					})}, nil
			}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}

	res := sched.Run(ctx, probeReq, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
		if err := validateStillInstalled(); err != nil {
			return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: err}
		}
		var runRes ProbeRunResult
		switch req.ProbeType {
		case ProbeTypeTransfer:
			tr := nodep.TransferHTTPRequestWithHeaderTimeout(dialCtx, dialClient(dialCtx, nil, adm.DialObserver()), req.TargetURL, headerTimeout, limits)
			switch tr.Verdict {
			case nodep.TransferOK:
				runRes = ProbeRunResult{Outcome: ProbeOutcomeSuccess, TransferVerdict: tr.Verdict, TransferBytes: tr.Bytes}
			case nodep.TransferStalled:
				runRes = ProbeRunResult{Outcome: ProbeOutcomeStalled, TransferVerdict: tr.Verdict, TransferBytes: tr.Bytes}
			default:
				runRes = ProbeRunResult{Outcome: ProbeOutcomeInconclusive, TransferVerdict: tr.Verdict, TransferBytes: tr.Bytes, Err: tr.Err}
			}
		case ProbeTypeLatency:
			httpReq, err := http.NewRequestWithContext(dialCtx, http.MethodGet, req.TargetURL, nil)
			if err != nil {
				runRes = ProbeRunResult{Outcome: ProbeOutcomeInconclusive, Err: err}
			} else {
				resp, err := dialClient(dialCtx, nil, adm.DialObserver()).Do(httpReq)
				if resp != nil && resp.Body != nil {
					_ = resp.Body.Close()
				}
				switch {
				case err == nil && resp != nil && resp.StatusCode >= 200 && resp.StatusCode < 400:
					runRes = ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				case err == nil:
					status := 0
					if resp != nil {
						status = resp.StatusCode
					}
					runRes = ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: fmt.Errorf("unexpected HTTP status %d", status)}
				default:
					if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
						runRes = ProbeRunResult{Outcome: mapped, Err: err}
					} else {
						runRes = ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
					}
				}
			}
		default:
			var heard atomic.Bool
			httpReq, err := http.NewRequestWithContext(dialCtx, http.MethodGet, req.TargetURL, nil)
			if err != nil {
				runRes = ProbeRunResult{Outcome: ProbeOutcomeInconclusive, Err: err}
			} else {
				resp, err := dialClient(dialCtx, &heard, adm.DialObserver()).Do(httpReq)
				if err == nil {
					_ = resp.Body.Close()
				}
				if err == nil || heard.Load() {
					runRes = ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				} else if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
					runRes = ProbeRunResult{Outcome: mapped, Err: err}
				} else {
					runRes = ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
			}
		}
		if err := validateStillInstalled(); err != nil {
			return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: err}
		}
		return runRes
	})
	return res, nil
}

func hasPolicySelectorFold(selector string) bool {
	if len(selector) >= len(exactSelectorPrefix) && strings.EqualFold(selector[:len(exactSelectorPrefix)], exactSelectorPrefix) {
		selector = selector[len(exactSelectorPrefix):]
	}
	return hasPolicyPrefixFold(selector)
}
