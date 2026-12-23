package xray

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/infra/conf"
)

// Elarni: a change of per-app routing while connected used to stop the core and start it again,
// which cut every connection for about two seconds. Such a change only replaces routing rules
// and adds or removes the outbounds the rules name, which the running core can take as it is.

// ErrRestartNeeded says the running core cannot take the configuration without a restart: it
// differs in more than its routing rules and the outbounds that come and go with them.
var ErrRestartNeeded = errors.New("restart_needed")

// runningConfig is the configuration the running core was started with, or last reloaded to.
// coreConfigSeq is a monotonically increasing version incremented under coreServerMu whenever
// runningConfig changes so delayed readers can never overwrite newer scheduler descriptors.
var (
	runningConfig string
	coreConfigSeq uint64
)

// routingChange is what a configuration changes against the running one, when the running core
// can take it: the outbounds to add and the tags to remove. The rules are replaced as a whole.
type routingChange struct {
	added   []string
	removed []string
	// reopened are outbounds the running configuration has closed and the next one opens: a
	// reserve policy's missing servers (RestoreFailover), or a restart.
	reopened map[string]json.RawMessage
}

// canonical is the value's JSON with object keys in order, so equal settings compare equal
// however they were written.
func canonical(raw json.RawMessage) string {
	var value any
	if len(raw) == 0 || json.Unmarshal(raw, &value) != nil {
		return string(raw)
	}
	text, err := json.Marshal(value)
	if err != nil {
		return string(raw)
	}
	return string(text)
}

// routingRest is a routing section without its rules, as canonical JSON; ok is false when it
// cannot be read.
func routingRest(raw json.RawMessage) (string, bool) {
	var routing map[string]json.RawMessage
	if len(raw) == 0 {
		return "{}", true
	}
	if json.Unmarshal(raw, &routing) != nil {
		return "", false
	}
	delete(routing, "rules")
	text, err := json.Marshal(routing)
	if err != nil {
		return "", false
	}
	return canonical(text), true
}

// ruleSetsRest is what the rule sets of a configuration (rule_sets.go) are beside their routing
// rules, each as canonical JSON in their order; ok is false when they cannot be read. The server
// a core would start on is left out: a running core is on its server.
func ruleSetsRest(raw json.RawMessage) (rest []string, ok bool) {
	var section struct {
		Sets []json.RawMessage `json:"sets"`
	}
	if len(raw) != 0 && json.Unmarshal(raw, &section) != nil {
		return nil, false
	}
	for _, raw := range section.Sets {
		var set map[string]json.RawMessage
		// What is no rule set, and was left out, is itself.
		if json.Unmarshal(raw, &set) != nil {
			rest = append(rest, canonical(raw))
			continue
		}
		routing, read := routingRest(set["routing"])
		if !read {
			return nil, false
		}
		set["routing"] = json.RawMessage(routing)
		text, err := json.Marshal(set)
		if err != nil {
			return nil, false
		}
		rest = append(rest, canonical(text))
	}
	return rest, true
}

// policyMarkerRest returns the canonical policy marker without its mutable revision field
// so ReloadRoutingWithPolicy can advance revision without relaxing any other top-level check.
func policyMarkerRest(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", false
	}
	if bytes.Equal(trimmed, []byte("true")) {
		return "true", true
	}
	var marker map[string]json.RawMessage
	if json.Unmarshal(trimmed, &marker) != nil {
		return "", false
	}
	delete(marker, "revision")
	text, err := json.Marshal(marker)
	if err != nil {
		return "", false
	}
	return canonical(text), true
}

// routingDiff compares two configurations. Everything but the routing rules, of the tunnel's own
// and of each rule set, and the list of outbounds must be the same; an outbound both have must
// be the same, and so must the first, which takes what no rule matches.
func routingDiff(running, next string) (routingChange, error) {
	return diffRoutingConfigs(running, next, false)
}

func routingDiffForPolicy(running, next string) (routingChange, error) {
	return diffRoutingConfigs(running, next, true)
}

func diffRoutingConfigs(running, next string, allowPolicyMarkerRevision bool) (routingChange, error) {
	var change routingChange
	var before, after map[string]json.RawMessage
	if json.Unmarshal([]byte(running), &before) != nil || json.Unmarshal([]byte(next), &after) != nil {
		return change, ErrRestartNeeded
	}
	keys := map[string]bool{}
	for key := range before {
		keys[key] = true
	}
	for key := range after {
		keys[key] = true
	}
	for key := range keys {
		if key == ruleSetsKey {
			setsBefore, okBefore := ruleSetsRest(before[key])
			setsAfter, okAfter := ruleSetsRest(after[key])
			if !okBefore || !okAfter || !slices.Equal(setsBefore, setsAfter) {
				return change, ErrRestartNeeded
			}
			continue
		}
		if allowPolicyMarkerRevision && key == policyMarkerKey {
			markerBefore, okBefore := policyMarkerRest(before[key])
			markerAfter, okAfter := policyMarkerRest(after[key])
			if !okBefore || !okAfter || markerBefore != markerAfter {
				return change, ErrRestartNeeded
			}
			continue
		}
		// One side without the key compares as different.
		if key != "routing" && key != "outbounds" && canonical(before[key]) != canonical(after[key]) {
			return change, ErrRestartNeeded
		}
	}
	restBefore, okBefore := routingRest(before["routing"])
	restAfter, okAfter := routingRest(after["routing"])
	if !okBefore || !okAfter || restBefore != restAfter {
		return change, ErrRestartNeeded
	}
	outbounds := func(raw json.RawMessage) (tags []string, byTag map[string]string, raws map[string]json.RawMessage, ok bool) {
		var list []json.RawMessage
		if len(raw) > 0 && json.Unmarshal(raw, &list) != nil {
			return nil, nil, nil, false
		}
		byTag = map[string]string{}
		raws = map[string]json.RawMessage{}
		for _, item := range list {
			var named struct {
				Tag string `json:"tag"`
			}
			// One without a tag cannot be told from another, nor removed.
			if json.Unmarshal(item, &named) != nil || named.Tag == "" {
				return nil, nil, nil, false
			}
			if _, repeated := byTag[named.Tag]; repeated {
				return nil, nil, nil, false
			}
			tags = append(tags, named.Tag)
			byTag[named.Tag] = canonical(item)
			raws[named.Tag] = item
		}
		return tags, byTag, raws, true
	}
	tagsBefore, settingsBefore, _, okBefore := outbounds(before["outbounds"])
	tagsAfter, settingsAfter, rawsAfter, okAfter := outbounds(after["outbounds"])
	if !okBefore || !okAfter || len(tagsBefore) == 0 || len(tagsAfter) == 0 || tagsBefore[0] != tagsAfter[0] {
		return change, ErrRestartNeeded
	}
	for _, tag := range tagsAfter {
		settings, kept := settingsBefore[tag]
		if !kept {
			change.added = append(change.added, tag)
		} else if settings != settingsAfter[tag] {
			// Only a closed one may open, and only to a server that is not closed itself.
			if !closedOutbound(json.RawMessage(settings)) || closedOutbound(rawsAfter[tag]) {
				return change, ErrRestartNeeded
			}
			if change.reopened == nil {
				change.reopened = map[string]json.RawMessage{}
			}
			change.reopened[tag] = rawsAfter[tag]
		}
	}
	for _, tag := range tagsBefore {
		if _, kept := settingsAfter[tag]; !kept {
			change.removed = append(change.removed, tag)
		}
	}
	return change, nil
}

// perAppRules returns the per-app rules of a configuration in their order, each as canonical
// JSON, the tunnel's own and then those of each rule set under its place among them; ok is false
// when its rules cannot be read.
func perAppRules(configJSON string) (rules []string, ok bool) {
	type routing struct {
		Rules []json.RawMessage `json:"rules"`
	}
	var config struct {
		Routing routing `json:"routing"`
		Sets    struct {
			Sets []json.RawMessage `json:"sets"`
		} `json:"elarniRuleSets"`
	}
	if json.Unmarshal([]byte(configJSON), &config) != nil {
		return nil, false
	}
	perApp := func(of routing, set string) bool {
		for _, raw := range of.Rules {
			var rule struct {
				RuleTag string `json:"ruleTag"`
			}
			if json.Unmarshal(raw, &rule) != nil {
				return false
			}
			if strings.HasPrefix(rule.RuleTag, "elarni-per-app-") {
				rules = append(rules, set+canonical(raw))
			}
		}
		return true
	}
	if !perApp(config.Routing, "") {
		return nil, false
	}
	for i, raw := range config.Sets.Sets {
		var set struct {
			Routing routing `json:"routing"`
		}
		// What is no rule set has no rules.
		if json.Unmarshal(raw, &set) == nil && !perApp(set.Routing, fmt.Sprintf("rule set %d: ", i)) {
			return nil, false
		}
	}
	return rules, true
}

// ruleSetRules builds the routing rules a configuration has for each rule set the running core
// holds, by its name.
func ruleSetRules(configJSON string, held *ruleSets) (map[string]*router.Config, error) {
	if held == nil || len(held.installed) == 0 {
		return nil, nil
	}
	section, err := readRuleSets(configJSON)
	if err != nil {
		return nil, err
	}
	sets := map[string]*router.Config{}
	for i, name := range held.installed {
		var set ruleSetConfig
		// The rule set is the one at the place the core installed it from: another of its name
		// may have been left out.
		at := held.places[i]
		if section == nil || at >= len(section.Sets) || json.Unmarshal(section.Sets[at], &set) != nil ||
			set.Name != name || set.Routing == nil {
			return nil, ErrRestartNeeded
		}
		// A core has one per-app gate (opened.go): the next one leaves this rule set out.
		if !keepsPerAppGate(configJSON, section.Sets[at]) {
			return nil, ErrRestartNeeded
		}
		if sets[name], err = set.Routing.Build(); err != nil {
			return nil, err
		}
	}
	return sets, nil
}

// perAppRulesChanged reports whether next has other per-app rules than running, or either one's
// rules cannot be read. Only such a change asks the open connections where they go now: that
// asks the rules once for each of them, and may look up the program that owns each one.
func perAppRulesChanged(running, next string) bool {
	before, okBefore := perAppRules(running)
	after, okAfter := perAppRules(next)
	return !okBefore || !okAfter || !slices.Equal(before, after)
}

func loadReloadConfigAndSets(configJSON string, held *ruleSets) (*core.Config, *router.Config, map[string]*router.Config, error) {
	var (
		config *core.Config
		sets   map[string]*router.Config
	)
	if err := WithAssetScope(nil, func() error {
		var loadErr error
		config, loadErr = core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
		if loadErr != nil {
			return coreFailure("xray_config_invalid", loadErr)
		}
		sets, loadErr = ruleSetRules(configJSON, held)
		if errors.Is(loadErr, ErrRestartNeeded) {
			return loadErr
		} else if loadErr != nil {
			return coreFailure("xray_config_invalid", loadErr)
		}
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}
	var rules *router.Config
	for _, app := range config.App {
		if instance, err := app.GetInstance(); err == nil {
			if found, ok := instance.(*router.Config); ok {
				rules = found
			}
		}
	}
	return config, rules, sets, nil
}

// routingAndRuleSetsEqual reports whether routing, elarniRuleSets, and elarniPolicy are
// canonically identical between running and next (used to permit pure failover outbound reopens
// at equal manifest revision without weakening F5).
func routingAndRuleSetsEqual(running, next string) bool {
	var before, after map[string]json.RawMessage
	if json.Unmarshal([]byte(running), &before) != nil || json.Unmarshal([]byte(next), &after) != nil {
		return false
	}
	return canonical(before["routing"]) == canonical(after["routing"]) &&
		canonical(before[ruleSetsKey]) == canonical(after[ruleSetsKey]) &&
		canonical(before[policyMarkerKey]) == canonical(after[policyMarkerKey])
}

func buildReopenedFromRaw(reopenedMap map[string]json.RawMessage) ([]restoring, error) {
	tags := make([]string, 0, len(reopenedMap))
	for tag := range reopenedMap {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	all := make([]restoring, 0, len(tags))
	for _, tag := range tags {
		raw := reopenedMap[tag]
		var detour conf.OutboundDetourConfig
		leads, err := outboundLeads(raw)
		if err != nil || json.Unmarshal(raw, &detour) != nil || detour.Tag != tag || closedOutbound(raw) {
			return nil, errors.New("failover_invalid")
		}
		cfg, err := detour.Build()
		if err != nil {
			return nil, coreFailure("xray_config_invalid", err)
		}
		all = append(all, restoring{tag: tag, config: cfg, leads: leads})
	}
	return all, nil
}

// ReloadRouting gives the running core the routing rules of configJSON, the tunnel's own and
// those of every rule set it holds in one step, with the outbounds they newly name, and takes
// away the outbounds it no longer has. The server in use stays in use. New connections follow
// the new rules. When the per-app rules change, an open connection is ended when the new rules
// of the rule set it was routed by give it another route and a per-app rule gave it the old one
// or gives it the new one, so its app reconnects by the new rule; other open connections keep
// the route they were given, unless it led through an outbound that is taken away and kept them
// in a session of its own.
// ErrRestartNeeded says the configuration differs in more than that, and nothing was changed; a
// reload that fails ends no connection.
func ReloadRouting(configJSON string) error {
	return ReloadRoutingRestoring(configJSON, "")
}

// ReloadRoutingRestoring is ReloadRouting for a configuration that may also open the outbounds of
// a reserve policy's missing servers (RestoreFailover), under restoreToken, the selector's
// FailoverStatus.RestoreToken the host's lookups were made under. A reload that opens one with a
// token of another path or selector changes nothing (ErrRestoreStale); one that opens none takes no
// token. The restored servers, the rules and the outbounds change all together, or nothing does.
func ReloadRoutingRestoring(configJSON, restoreToken string) error {
	coreServerMu.Lock()
	running, held, hasPolicy, alive := runningConfig, coreRuleSets, corePolicy != nil, coreServer != nil && coreServer.IsHealthy()
	coreServerMu.Unlock()
	if !alive {
		return errors.New("xray is not running")
	}
	if hasPolicy {
		return fmt.Errorf("%w: %w: active policy session requires ReloadRoutingWithPolicy", ErrPolicyInvalid, ErrPolicyManifestRequired)
	}
	if marked, err := HasPolicyMarker(configJSON); err == nil && marked {
		return fmt.Errorf("%w: %w: configuration carries policy markers without a policyManifest", ErrPolicyInvalid, ErrPolicyManifestRequired)
	}
	// Comparing and parsing need nothing of the running core, and geodata makes the parse slow:
	// the core's lock, which its metrics and connection readers wait for, is taken after them.
	change, err := routingDiff(running, configJSON)
	if err != nil {
		return err
	}
	if err := checkStagedOutboundsBalancerIsolation(running, held, nil, change.added); err != nil {
		return err
	}
	if err := share.ValidateClientFileAccess([]byte(configJSON)); err != nil {
		return coreFailure("xray_config_invalid", err)
	}
	config, rules, sets, err := loadReloadConfigAndSets(configJSON, held)
	if err != nil {
		return err
	}
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return errors.New("xray is not running")
	}
	if corePolicy != nil {
		return fmt.Errorf("%w: %w: active policy session requires ReloadRoutingWithPolicy", ErrPolicyInvalid, ErrPolicyManifestRequired)
	}
	// Another core, or another reload, came in between: the comparison was with what no longer runs.
	if runningConfig != running || coreRuleSets != held {
		return ErrRestartNeeded
	}
	// A running selector keeps its XDNS members: a check of one under way would pass for an
	// outbound that is gone, and its tag could come back as another outbound, Direct too.
	if coreFailover.holdsXDNS(change.removed) {
		return ErrRestartNeeded
	}
	// An outbound the next configuration opens where the running one is closed is a reserve
	// policy's missing server getting its address: the selector takes it back (RestoreFailover).
	// Any other needs a restart.
	var reopened []restoring
	for tag, raw := range change.reopened {
		leads, err := outboundLeads(raw)
		index := slices.IndexFunc(config.Outbound, func(handler *core.OutboundHandlerConfig) bool { return handler.Tag == tag })
		if err != nil || index < 0 {
			return ErrRestartNeeded
		}
		reopened = append(reopened, restoring{tag: tag, config: config.Outbound[index], leads: leads})
	}
	var restoreTo *failover
	if len(reopened) != 0 {
		if restoreTo, err = restorable(reopened, restoreToken); errors.Is(err, ErrRestoreStale) {
			return err
		} else if err != nil {
			return ErrRestartNeeded
		}
	}
	routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	if rules == nil || !ok {
		return ErrRestartNeeded
	}
	// The outbounds the reload adds and the missing servers' it restores are built first, none of
	// them in the core, and go in place together, in one step, once the rules are built and before
	// any is in use, on the path the restores' lookups were made on, which does not change until
	// the selector has them: rules that fail, a path that changed, or one that does not build leave
	// the core as it was.
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !managed || manager == nil {
		return ErrRestartNeeded
	}
	for _, tag := range change.added {
		if manager.GetHandler(tag) != nil {
			return fmt.Errorf("xray_reload_failed: outbound tag %q already registered", tag)
		}
	}
	var swap *restoreSwap
	if restoreTo != nil {
		swap, err = stageRestore(reopened)
	} else {
		swap, err = stageOutbounds()
	}
	if err != nil {
		if restoreTo != nil {
			return err
		}
		return ErrRestartNeeded
	}
	for _, tag := range change.added {
		for _, handler := range config.Outbound {
			if handler.Tag != tag {
				continue
			}
			built, err := core.CreateObject(coreServer, handler)
			added, isHandler := built.(outbound.Handler)
			if err == nil && !isHandler {
				err = errors.New("not an outbound handler")
			}
			if err != nil {
				if built != nil {
					_ = common.Close(built)
				}
				swap.discard()
				return coreFailure("xray_reload_failed", err)
			}
			swap.staged = append(swap.staged, added)
		}
	}
	// What the selector makes of a check, a move too, comes wholly before the new rules or after
	// their generation (routingCommitMu), which a restore's hold of the selector's path comes after.
	routingCommitMu.Lock()
	if restoreTo != nil && !restoreTo.restoring(restoreToken) {
		routingCommitMu.Unlock()
		swap.discard()
		return ErrRestoreStale
	}
	// Additions, restorations and removals must all precede the own-proxy guard rebuild. Reloading builds geodata
	// matchers from the process asset reader/env, so it must serialize with WithAssetScope (e.g.
	// concurrent profileHostMappings or probe startups).
	swap.removed = change.removed
	var publish func()
	if len(swap.staged) != 0 || len(swap.removed) != 0 {
		publish = swap.commit
	}
	err = WithAssetScope(nil, func() error { return routes.ReloadPublishing(rules, sets, publish) })
	if err != nil {
		swap.discard()
		if restoreTo != nil {
			restoreTo.path.Unlock()
		}
		routingCommitMu.Unlock()
		return coreFailure("xray_reload_failed", err)
	}
	swap.closeReplaced()
	noteRunningConfig(configJSON)
	if restoreTo != nil {
		restoreTo.restoredAll(swap.done)
		restoreTo.path.Unlock()
	}
	routingCommitMu.Unlock()
	replacedGate = &PerAppGate{rules: tunnelRules, rest: tunnelRest}
	tunnelRules, tunnelRest = perAppGate(configJSON)
	// The rules and outbounds are in place: an app whose per-app route changed reconnects by the
	// new one, and the other apps' connections stay.
	if !perAppRulesChanged(running, configJSON) {
		return nil
	}
	if open, ok := coreServer.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher); ok {
		open.CloseMovedPerAppConnections()
	}
	return nil
}

// ReloadRoutingWithPolicy atomically reloads routing rules, rule sets, added/removed non-retained
// outbounds, and the paired PolicyManifest for the active policy session without restarting the
// core or losing compatible live manual policy selections. Declared policy group membership,
// strategy, balancer set, blockTag, and retained outbound settings cannot change live
// (ErrRestartNeeded); on any validation or commit failure nothing in the running core changes.
func ReloadRoutingWithPolicy(configJSON string, manifestRaw json.RawMessage, expectedSession string, expectedRevision uint64) (PolicyGroupsSnapshot, error) {
	return ReloadRoutingWithPolicyRestoring(configJSON, manifestRaw, expectedSession, expectedRevision, "")
}

// ReloadRoutingWithPolicyRestoring is ReloadRoutingWithPolicy for a configuration that may also
// reopen missing reserve failover outbounds (RestoreFailover) under restoreToken. At equal
// revision, only an exact idempotent retry or a pure reopen of missing reserve failover outbounds
// with a valid restoreToken is allowed; any other equal-revision change fails with
// ErrPolicyRevisionConflict. At a strictly newer revision, reopened reserve outbounds commit
// atomically together with added/removed outbounds, rules, and policy state via
// ReloadPublishingWithPolicy.
func ReloadRoutingWithPolicyRestoring(configJSON string, manifestRaw json.RawMessage, expectedSession string, expectedRevision uint64, restoreToken string) (PolicyGroupsSnapshot, error) {
	caps := ActivePolicyReleaseCapabilities()
	if caps.Manifest < PolicyManifestVersion || caps.Reload < 1 {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy reload disabled in this release stage", ErrPolicyRuntimeUnsupported)
	}
	if len(manifestRaw) > MaxPolicyManifestBytes {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: %w: manifest exceeds %d bytes", ErrPolicyInvalid, ErrPolicyManifestOversized, MaxPolicyManifestBytes)
	}
	if !isPolicySessionID(expectedSession) {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if caps.Selection < 1 {
		if manifest, err := DecodePolicyManifest(manifestRaw); err == nil && len(manifest.Groups) > 0 {
			return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy groups disabled in this release stage", ErrPolicyRuntimeUnsupported)
		}
	}

	coreServerMu.Lock()
	alive := coreServer != nil && coreServer.IsHealthy()
	running, held, pol := runningConfig, coreRuleSets, corePolicy
	var failoverSpec *FailoverSpec
	if coreFailover != nil {
		specCopy := coreFailover.spec
		specCopy.Members = slices.Clone(coreFailover.spec.Members)
		failoverSpec = &specCopy
	}
	coreServerMu.Unlock()

	if !alive || pol == nil || pol.sessionID != expectedSession {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
	}
	if pol.manifest.Revision != expectedRevision {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: manifest revision mismatch", ErrPolicyRevisionConflict)
	}

	nextManifest, err := DecodePolicyManifest(manifestRaw)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if nextManifest.Revision < pol.manifest.Revision {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: manifest revision regressed", ErrPolicyRevisionConflict)
	}
	if err := share.ValidateClientFileAccessWithPolicy([]byte(configJSON)); err != nil {
		return PolicyGroupsSnapshot{}, coreFailure("xray_config_invalid", err)
	}
	graph, err := parseCompiledPolicyGraph(configJSON)
	if err != nil {
		return PolicyGroupsSnapshot{}, coreFailure("xray_config_invalid", err)
	}
	if err := validatePolicyGraph(configJSON, graph, nextManifest); err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	// Equal revision is permitted ONLY for (1) an exact idempotent retry of the already-installed
	// config and manifest, or (2) a pure in-place restore of missing reserve failover outbounds
	// carrying a valid restoreToken; any other publication must advance revision strictly (F5).
	if nextManifest.Revision == pol.manifest.Revision {
		if configJSON == running && policyManifestsEqual(&pol.manifest, nextManifest) {
			coreServerMu.Lock()
			defer coreServerMu.Unlock()
			if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil || corePolicy.sessionID != expectedSession {
				return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
			}
			if corePolicy.manifest.Revision != expectedRevision || corePolicy != pol || runningConfig != running || coreRuleSets != held {
				return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy state changed concurrently", ErrPolicyRevisionConflict)
			}
			routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
			manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
			if !ok || routes == nil || !managed || manager == nil {
				return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy router unavailable", ErrPolicySessionChanged)
			}
			return buildPolicyGroupsSnapshotFromRouter(corePolicy, routes.Snapshot(), manager)
		}
		if restoreToken != "" && policyManifestsEqualIgnoringConfigDigest(&pol.manifest, nextManifest) {
			change, diffErr := routingDiffForPolicy(running, configJSON)
			if diffErr == nil && len(change.reopened) > 0 && len(change.added) == 0 && len(change.removed) == 0 && routingAndRuleSetsEqual(running, configJSON) {
				reopened, buildErr := buildReopenedFromRaw(change.reopened)
				if buildErr != nil {
					return PolicyGroupsSnapshot{}, buildErr
				}
				restoreMu.Lock()
				defer restoreMu.Unlock()
				coreServerMu.Lock()
				defer coreServerMu.Unlock()
				if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil || corePolicy.sessionID != expectedSession {
					return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
				}
				if corePolicy.manifest.Revision != expectedRevision || corePolicy != pol || runningConfig != running || coreRuleSets != held {
					return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy state changed concurrently", ErrPolicyRevisionConflict)
				}
				routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
				manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
				if !ok || routes == nil || !managed || manager == nil {
					return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy router unavailable", ErrPolicySessionChanged)
				}
				restoreTo, rErr := restorable(reopened, restoreToken)
				if errors.Is(rErr, ErrRestoreStale) {
					return PolicyGroupsSnapshot{}, rErr
				} else if rErr != nil {
					return PolicyGroupsSnapshot{}, fmt.Errorf("%w: %v", ErrPolicyRevisionConflict, rErr)
				}
				swap, sErr := stageRestore(reopened)
				if sErr != nil {
					return PolicyGroupsSnapshot{}, sErr
				}
				if !restoreTo.restoring(restoreToken) {
					swap.discard()
					return PolicyGroupsSnapshot{}, ErrRestoreStale
				}
				defer restoreTo.path.Unlock()
				swap.commit()
				swap.closeReplaced()
				corePolicy = corePolicy.withConfigDigest(nextManifest.ConfigDigest)
				noteRunningConfig(configJSON)
				restoreTo.restoredAll(swap.done)
				return buildPolicyGroupsSnapshotFromRouter(corePolicy, routes.Snapshot(), manager)
			}
		}
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: changed manifest requires a strictly newer revision", ErrPolicyRevisionConflict)
	}
	if err := checkPolicyManifestReloadCompatible(&pol.manifest, nextManifest); err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	change, err := routingDiffForPolicy(running, configJSON)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if len(change.reopened) != 0 && restoreToken == "" {
		return PolicyGroupsSnapshot{}, ErrRestartNeeded
	}
	if err := checkStagedOutboundsBalancerIsolation(running, held, pol, change.added); err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if err := validatePolicyReloadScopes(held, graph, nextManifest); err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	nextSession := newPolicySessionWithID(pol.sessionID, nextManifest, nil, nil)
	if err := checkPolicyFailoverCompatibility(failoverSpec, nextSession, change.removed); err != nil {
		return PolicyGroupsSnapshot{}, err
	}

	config, rules, sets, err := loadReloadConfigAndSets(configJSON, held)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	var reopened []restoring
	if len(change.reopened) != 0 {
		reopenedTags := make([]string, 0, len(change.reopened))
		for tag := range change.reopened {
			reopenedTags = append(reopenedTags, tag)
		}
		slices.Sort(reopenedTags)
		for _, tag := range reopenedTags {
			leads, lErr := outboundLeads(change.reopened[tag])
			index := slices.IndexFunc(config.Outbound, func(handler *core.OutboundHandlerConfig) bool { return handler.Tag == tag })
			if lErr != nil || index < 0 {
				return PolicyGroupsSnapshot{}, ErrRestartNeeded
			}
			reopened = append(reopened, restoring{tag: tag, config: config.Outbound[index], leads: leads})
		}
	}

	notify := false
	defer func() {
		if notify {
			policyChanged()
		}
	}()
	if len(reopened) != 0 {
		restoreMu.Lock()
		defer restoreMu.Unlock()
	}
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil || corePolicy.sessionID != expectedSession {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy session does not match", ErrPolicySessionChanged)
	}
	if corePolicy.manifest.Revision != expectedRevision {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: manifest revision mismatch", ErrPolicyRevisionConflict)
	}
	if corePolicy != pol || runningConfig != running || coreRuleSets != held {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: active policy state changed concurrently", ErrPolicyRevisionConflict)
	}
	// As without a policy (ReloadRoutingRestoring).
	if coreFailover.holdsXDNS(change.removed) {
		return PolicyGroupsSnapshot{}, ErrRestartNeeded
	}
	if coreFailover != nil {
		if err := checkPolicyFailoverCompatibility(&coreFailover.spec, nextSession, change.removed); err != nil {
			return PolicyGroupsSnapshot{}, err
		}
	}
	var restoreTo *failover
	if len(reopened) != 0 {
		if restoreTo, err = restorable(reopened, restoreToken); errors.Is(err, ErrRestoreStale) {
			return PolicyGroupsSnapshot{}, err
		} else if err != nil {
			return PolicyGroupsSnapshot{}, ErrRestartNeeded
		}
	}
	routes, ok := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if rules == nil || !ok || routes == nil || !managed || manager == nil {
		return PolicyGroupsSnapshot{}, ErrRestartNeeded
	}
	if !isBlackholeHandler(manager.GetHandler(nextManifest.BlockTag)) {
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: blockTag is not a blackhole outbound handler", ErrPolicyInvalid)
	}
	// Refuse any tag already registered in outbound.Manager (for example dynamically registered
	// handlers absent from JSON outbounds) before staging or mutating live manager state.
	for _, tag := range change.added {
		if manager.GetHandler(tag) != nil {
			return PolicyGroupsSnapshot{}, fmt.Errorf("xray_reload_failed: outbound tag %q already registered", tag)
		}
	}
	var swap *restoreSwap
	if restoreTo != nil {
		swap, err = stageRestore(reopened)
	} else {
		swap, err = stageOutbounds()
	}
	if err != nil {
		if restoreTo != nil {
			return PolicyGroupsSnapshot{}, err
		}
		return PolicyGroupsSnapshot{}, ErrRestartNeeded
	}
	stagedByTag := make(map[string]outbound.Handler, len(swap.staged)+len(change.added))
	for _, h := range swap.staged {
		stagedByTag[h.Tag()] = h
	}
	for _, tag := range change.added {
		for _, handlerCfg := range config.Outbound {
			if handlerCfg.Tag != tag {
				continue
			}
			rawHandler, err := core.CreateObject(coreServer, handlerCfg)
			added, isHandler := rawHandler.(outbound.Handler)
			if err == nil && !isHandler {
				err = errors.New("not an OutboundHandler")
			}
			if err != nil {
				if rawHandler != nil {
					_ = common.Close(rawHandler)
				}
				swap.discard()
				return PolicyGroupsSnapshot{}, coreFailure("xray_reload_failed", err)
			}
			swap.staged = append(swap.staged, added)
			stagedByTag[tag] = added
		}
	}

	curSnap := routes.Snapshot()
	if curSnap == nil || !curSnap.HasPolicies() {
		swap.discard()
		return PolicyGroupsSnapshot{}, fmt.Errorf("%w: policy router snapshot unavailable", ErrPolicySessionChanged)
	}
	routerCfg := router.PolicyConfig{
		Revision: nextManifest.Revision,
		BlockTag: nextManifest.BlockTag,
		Groups:   make([]router.PolicyGroupConfig, 0, len(nextManifest.Groups)),
	}
	retainedPolicyTags := map[string]bool{nextManifest.BlockTag: true}
	for _, g := range nextManifest.Groups {
		preparedTags := make([]string, 0, len(g.Members))
		for _, m := range g.Members {
			handler, staged := stagedByTag[m.Tag]
			if !staged {
				handler = manager.GetHandler(m.Tag)
			}
			if m.Prepared {
				if !isUsablePolicyMemberHandler(handler) {
					swap.discard()
					return PolicyGroupsSnapshot{}, fmt.Errorf("%w: prepared member handler unavailable for group %d member %d", ErrPolicyInvalid, g.Slot, m.Slot)
				}
				preparedTags = append(preparedTags, m.Tag)
				retainedPolicyTags[m.Tag] = true
			} else if handler != nil && !isBlackholeHandler(handler) && !slices.Contains(change.removed, m.Tag) {
				swap.discard()
				return PolicyGroupsSnapshot{}, fmt.Errorf("%w: unprepared member handler invalid for group %d member %d", ErrPolicyInvalid, g.Slot, m.Slot)
			}
		}
		liveMember := ""
		if g.Strategy == PolicyStrategySelect {
			intended := corePolicy.manualChoices[g.Balancer]
			if intended == "" {
				if curChoice, found := curSnap.PolicySelection(g.Balancer); found {
					intended = curChoice.Member
				}
			}
			if intended != "" && slices.Contains(preparedTags, intended) {
				liveMember = intended
			}
		} else if curChoice, found := curSnap.PolicySelection(g.Balancer); found && curChoice.Member != "" && slices.Contains(preparedTags, curChoice.Member) {
			liveMember = curChoice.Member
		}
		routerCfg.Groups = append(routerCfg.Groups, router.PolicyGroupConfig{
			Balancer: g.Balancer,
			Member:   liveMember,
			BlockTag: nextManifest.BlockTag,
			Members:  preparedTags,
		})
	}
	for _, tag := range change.removed {
		if retainedPolicyTags[tag] {
			continue
		}
		swap.removed = append(swap.removed, tag)
	}
	routingCommitMu.Lock()
	defer routingCommitMu.Unlock()
	if restoreTo != nil && !restoreTo.restoring(restoreToken) {
		swap.discard()
		return PolicyGroupsSnapshot{}, ErrRestoreStale
	}
	var publish func()
	if len(swap.staged) != 0 || len(swap.removed) != 0 {
		publish = swap.commit
	}
	err = WithAssetScope(nil, func() error {
		return routes.ReloadPublishingWithPolicy(rules, sets, &routerCfg, publish)
	})
	if err != nil {
		swap.discard()
		if restoreTo != nil {
			restoreTo.path.Unlock()
		}
		return PolicyGroupsSnapshot{}, coreFailure("xray_reload_failed", err)
	}
	swap.closeReplaced()
	postSnap := routes.Snapshot()

	nextSession.inheritRevisionHistory(corePolicy)
	nextSession.replay = corePolicy.replay
	nextSession.manualChoices = corePolicy.manualChoices
	corePolicy = nextSession
	noteRunningConfig(configJSON)
	if restoreTo != nil {
		restoreTo.restoredAll(swap.done)
		restoreTo.path.Unlock()
	}
	if corePolicyFallback != nil {
		corePolicyFallback.onReloadLocked(nextSession, postSnap, manager)
	}
	if corePolicyLatency != nil {
		corePolicyLatency.onReloadLocked(nextSession, postSnap, manager)
	}
	replacedGate = &PerAppGate{rules: tunnelRules, rest: tunnelRest}
	tunnelRules, tunnelRest = perAppGate(configJSON)
	if perAppRulesChanged(running, configJSON) {
		if open, ok := coreServer.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher); ok {
			open.CloseMovedPerAppConnections()
		}
	}
	snapshot, err := buildPolicyGroupsSnapshotFromRouter(corePolicy, routes.Snapshot(), manager)
	if err != nil {
		return PolicyGroupsSnapshot{}, err
	}
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{
			Name: "policy_reload",
			Code: "ok",
			Values: map[string]int64{
				"revision": int64(snapshot.Revision),
				"groups":   int64(len(snapshot.Groups)),
				"sequence": int64(snapshot.PolicySequence),
			},
		})
	}
	notify = true
	return snapshot, nil
}
