package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

// Elarni: a change of per-app routing while connected used to stop the core and start it again,
// which cut every connection for about two seconds. Such a change only replaces routing rules
// and adds or removes the outbounds the rules name, which the running core can take as it is.

// ErrRestartNeeded says the running core cannot take the configuration without a restart: it
// differs in more than its routing rules and the outbounds that come and go with them.
var ErrRestartNeeded = errors.New("restart_needed")

// runningConfig is the configuration the running core was started with, or last reloaded to.
var runningConfig string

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

// routingDiff compares two configurations. Everything but the routing rules, of the tunnel's own
// and of each rule set, and the list of outbounds must be the same; an outbound both have must
// be the same, and so must the first, which takes what no rule matches.
func routingDiff(running, next string) (routingChange, error) {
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
	running, held, alive := runningConfig, coreRuleSets, coreServer != nil && coreServer.IsHealthy()
	coreServerMu.Unlock()
	if !alive {
		return errors.New("xray is not running")
	}
	// Comparing and parsing need nothing of the running core, and geodata makes the parse slow:
	// the core's lock, which its metrics and connection readers wait for, is taken after them.
	change, err := routingDiff(running, configJSON)
	if err != nil {
		return err
	}
	if err := share.ValidateClientFileAccess([]byte(configJSON)); err != nil {
		return fmt.Errorf("xray_config_invalid: %w", err)
	}
	var (
		config *core.Config
		sets   map[string]*router.Config
	)
	if err := WithAssetScope(nil, func() error {
		var loadErr error
		config, loadErr = core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
		if loadErr != nil {
			return fmt.Errorf("xray_config_invalid: %w", loadErr)
		}
		sets, loadErr = ruleSetRules(configJSON, held)
		if errors.Is(loadErr, ErrRestartNeeded) {
			return loadErr
		} else if loadErr != nil {
			return fmt.Errorf("xray_config_invalid: %w", loadErr)
		}
		return nil
	}); err != nil {
		return err
	}
	// The router's own configuration, as the core would start with it. Without one the new
	// configuration has no rules, which a running router cannot be told.
	var rules *router.Config
	for _, app := range config.App {
		if instance, err := app.GetInstance(); err == nil {
			if found, ok := instance.(*router.Config); ok {
				rules = found
			}
		}
	}
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return errors.New("xray is not running")
	}
	// Another core, or another reload, came in between: the comparison was with what no longer runs.
	if runningConfig != running || coreRuleSets != held {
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
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if rules == nil || !ok || !managed {
		return ErrRestartNeeded
	}
	// remove takes an outbound out of the core and ends what it holds open by itself: a pooled or
	// multiplexed transport, a WireGuard or TUIC session. Those would otherwise run on, unused,
	// until the tunnel stops.
	remove := func(tag string) {
		handler := manager.GetHandler(tag)
		_ = manager.RemoveHandler(context.Background(), tag)
		if handler != nil {
			_ = common.Close(handler)
		}
	}
	// The outbounds the reload adds and the missing servers' it restores are built first, none of
	// them in the core, and go in place together, in one step, once the rules are built and before
	// any is in use, on the path the restores' lookups were made on, which does not change until
	// the selector has them: rules that fail, a path that changed, or one that does not build leave
	// the core as it was.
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
				return fmt.Errorf("xray_reload_failed: %w", err)
			}
			swap.staged = append(swap.staged, added)
		}
	}
	if restoreTo != nil && !restoreTo.restoring(restoreToken) {
		swap.discard()
		return ErrRestoreStale
	}
	// Rules first, outbounds last: no rule may name an outbound that is gone. With rule sets, all
	// of them or none. The outbounds the rules newly name take their places once every rule is built
	// and before any is in use, and the rules' own-proxy guard sees them. Reloading builds geodata
	// matchers from the process asset reader/env, so it must serialize with WithAssetScope (e.g.
	// concurrent profileHostMappings or probe startups).
	var publish func()
	if len(swap.staged) != 0 {
		publish = swap.commit
	}
	err = WithAssetScope(nil, func() error { return routes.ReloadPublishing(rules, sets, publish) })
	if err != nil {
		swap.discard()
		if restoreTo != nil {
			restoreTo.path.Unlock()
		}
		return fmt.Errorf("xray_reload_failed: %w", err)
	}
	swap.closeReplaced()
	for _, tag := range change.removed {
		remove(tag)
	}
	runningConfig = configJSON
	if restoreTo != nil {
		restoreTo.restoredAll(swap.done)
		restoreTo.path.Unlock()
	}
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
