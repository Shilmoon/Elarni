package share

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/xtls/xray-core/infra/conf"
	"gopkg.in/yaml.v3"
)

type clashGroup struct {
	Name            string   `yaml:"name" json:"name"`
	Type            string   `yaml:"type" json:"type"`
	Options         []string `yaml:"proxies" json:"options"`
	Selected        string   `yaml:"selected" json:"selected,omitempty"`
	IntervalSeconds *int     `yaml:"-" json:"intervalSeconds,omitempty"`
	ToleranceMs     *int     `yaml:"-" json:"toleranceMs,omitempty"`
}

const (
	maxClashGroups               = 1024
	maxClashRules                = 100_000
	maxClashGroupOptions         = 1024
	maxClashDNSServers           = 16
	minClashGroupIntervalSeconds = 60
	maxClashGroupIntervalSeconds = 3600
	maxClashGroupToleranceMs     = 60_000
)

func importClashProfiles(text string) (*ClientImport, error) {
	return importClashProfilesWithOptions(text, ClientImportOptions{})
}

func importClashProfilesWithOptions(text string, opts ClientImportOptions) (*ClientImport, error) {
	if err := opts.validate(); err != nil {
		return nil, err
	}
	var doc yaml.Node
	if yaml.Unmarshal([]byte(text), &doc) != nil {
		return nil, fmt.Errorf("invalid Clash profile")
	}
	// Check the entire YAML AST before typed decoding so aliases anywhere (groups, rules, DNS,
	// proxies) cannot amplify work beyond the alias budget while large alias-free profiles
	// (up to 100k rules + 1024x1024 groups + 1024 proxies) remain within the total node cap.
	if err := validateClashYAMLTree(&doc); err != nil {
		return nil, err
	}
	if err := validateClashRootMapping(&doc); err != nil {
		return nil, err
	}
	var top map[string]yaml.Node
	if doc.Decode(&top) != nil {
		return nil, fmt.Errorf("invalid Clash profile")
	}
	for key := range top {
		switch key {
		case "proxies", "proxy-groups", "rules", "dns", "mode", "port", "socks-port", "mixed-port", "redir-port", "tproxy-port", "allow-lan", "bind-address", "log-level", "external-controller", "external-ui", "secret":
		default:
			return nil, fmt.Errorf("unsupported Clash top-level field %s", key)
		}
	}
	var source struct {
		Proxies []yaml.Node    `yaml:"proxies"`
		Rules   []string       `yaml:"rules"`
		DNS     map[string]any `yaml:"dns"`
		Mode    string         `yaml:"mode"`
	}
	if err := doc.Decode(&source); err != nil || len(source.Proxies) == 0 || len(source.Proxies) > 1024 ||
		len(source.Rules) > maxClashRules {
		return nil, fmt.Errorf("invalid Clash profile")
	}
	// Global mode sends everything through what the GLOBAL group selects: the file's rules do not apply.
	global := source.Mode == "global"
	if source.Mode != "" && source.Mode != "rule" && !global {
		return nil, fmt.Errorf("unsupported Clash mode")
	}
	var (
		sourceGroups            []clashGroup
		builtinProbeSubstituted bool
	)
	if groupsNode, ok := top["proxy-groups"]; ok {
		var err error
		sourceGroups, builtinProbeSubstituted, err = parseClashProxyGroups(groupsNode, opts)
		if err != nil {
			return nil, err
		}
	}
	outbounds := []map[string]any{}
	names := map[string]bool{"DIRECT": true, "REJECT": true, "REJECT-DROP": true}
	clientProxies := map[string]bool{}
	var skipped skippedMembers
	dropped := map[string]bool{}
	for _, node := range source.Proxies {
		var rawMeta struct {
			Name string `yaml:"name"`
			Type string `yaml:"type"`
		}
		_ = node.Decode(&rawMeta)
		if isReservedClashTag(rawMeta.Name) {
			return nil, fmt.Errorf("reserved Clash proxy name")
		}
		outbound, err := clashClientOutbound(node)
		if err == nil {
			// Checked alone too, so a proxy the core refuses is skipped instead of failing the file.
			raw, _ := json.Marshal(map[string]any{"outbounds": []any{outbound}})
			if err = validateClientProfile(raw); err != nil && !errors.Is(err, ErrUnencryptedServer) {
				err = fmt.Errorf("invalid Clash client settings")
			}
		}
		if err != nil {
			skipped.add(rawMeta.Name, rawMeta.Type, "clash", err)
			if rawMeta.Name != "" {
				dropped[rawMeta.Name] = true
			}
			continue
		}
		name, _ := outbound["tag"].(string)
		if name == "" || len(name) > 256 || strings.IndexFunc(name, unicode.IsControl) >= 0 || names[name] || isReservedClashTag(name) {
			return nil, fmt.Errorf("duplicate, empty, or reserved Clash proxy name")
		}
		names[name] = true
		clientProxies[name] = true
		outbounds = append(outbounds, outbound)
	}
	if len(outbounds) == 0 {
		return nil, skipped.failure()
	}
	for name := range names {
		delete(dropped, name) // a kept proxy of the same name stays reachable
	}
	groupByName := make(map[string]clashGroup, len(sourceGroups))
	for _, group := range sourceGroups {
		if group.Name == "" || len(group.Name) > 256 || strings.IndexFunc(group.Name, unicode.IsControl) >= 0 ||
			names[group.Name] || dropped[group.Name] || isReservedClashTag(group.Name) ||
			len(group.Options) == 0 || len(group.Options) > maxClashGroupOptions {
			return nil, fmt.Errorf("invalid Clash group")
		}
		names[group.Name] = true
		groupByName[group.Name] = group
	}
	// Validate ALL branches (including unselected ones and automatic-group restrictions) before pruning
	// so skipped proxies cannot mask dangling references, nested automatic groups, DIRECT/REJECT inside
	// automatic groups, or hidden cycles.
	prePruneOptions := make(map[string][]string, len(sourceGroups))
	for _, group := range sourceGroups {
		seenAutoOpts := map[string]bool{}
		for _, option := range group.Options {
			if option == "" || len(option) > 256 || strings.IndexFunc(option, unicode.IsControl) >= 0 || isReservedClashTag(option) {
				return nil, fmt.Errorf("invalid Clash group")
			}
			if !names[option] && !dropped[option] {
				return nil, fmt.Errorf("Clash group refers to a missing proxy")
			}
			if group.Type != "select" {
				if seenAutoOpts[option] {
					return nil, fmt.Errorf("Clash automatic group has duplicate proxy")
				}
				seenAutoOpts[option] = true
				if _, isGroup := groupByName[option]; isGroup {
					return nil, fmt.Errorf("Clash automatic group cannot reference nested group")
				}
				if option == "DIRECT" || option == "REJECT" || option == "REJECT-DROP" {
					return nil, fmt.Errorf("Clash automatic group cannot include %s", option)
				}
				if !dropped[option] && !clientProxies[option] {
					return nil, fmt.Errorf("Clash automatic group can only include terminal client proxies")
				}
			}
		}
		if group.Type == "select" && group.Selected != "" && !slices.Contains(group.Options, group.Selected) {
			return nil, fmt.Errorf("Clash group selected member is not in proxies")
		}
		prePruneOptions[group.Name] = group.Options
	}
	if err := validateClashGroupCycles(prePruneOptions); err != nil {
		return nil, err
	}
	prePruneResolvesDirect := resolveClashSelectDirectTargets(sourceGroups, groupByName)
	hasExplicitGlobal := slices.ContainsFunc(sourceGroups, func(group clashGroup) bool { return group.Name == "GLOBAL" })
	prePruneGlobalDirect := false
	if global {
		if hasExplicitGlobal {
			prePruneGlobalDirect = prePruneResolvesDirect["GLOBAL"]
		} else if len(sourceGroups) > 0 {
			prePruneGlobalDirect = prePruneResolvesDirect[sourceGroups[0].Name]
		}
	}

	groups := pruneClashGroups(sourceGroups, dropped, names)
	groupOptions := make(map[string][]string, len(groups))
	postGroupByName := make(map[string]clashGroup, len(groups))
	for i := range groups {
		group := &groups[i]
		for _, option := range group.Options {
			if !names[option] {
				return nil, fmt.Errorf("Clash group refers to a missing proxy")
			}
			if group.Type != "select" && !clientProxies[option] {
				return nil, fmt.Errorf("Clash automatic group can only include terminal client proxies")
			}
		}
		if group.Type == "select" {
			if group.Selected == "" {
				group.Selected = group.Options[0]
			} else if !slices.Contains(group.Options, group.Selected) {
				return nil, fmt.Errorf("Clash group selected member is not in proxies")
			}
		} else if group.Selected != "" {
			return nil, fmt.Errorf("Clash automatic group does not support selected")
		}
		groupOptions[group.Name] = group.Options
		postGroupByName[group.Name] = *group
		// Group aliases are resolved from the selected member by the profile compiler.
		outbounds = append(outbounds, map[string]any{"tag": group.Name, "protocol": "blackhole", "settings": map[string]any{}})
	}
	if err := validateClashGroupCycles(groupOptions); err != nil {
		return nil, err
	}
	postResolvesDirect := resolveClashSelectDirectTargets(groups, postGroupByName)
	for _, group := range groups {
		if group.Type == "select" && postResolvesDirect[group.Name] && !prePruneResolvesDirect[group.Name] {
			return nil, fmt.Errorf("Clash group pruning cannot fall back to DIRECT")
		}
	}
	globalGroup := "GLOBAL"
	if global {
		if hasExplicitGlobal {
			// An explicit GLOBAL group emptied by pruning must fail instead of synthesizing a
			// replacement that could silently route catch-all traffic to DIRECT or another group.
			if !slices.ContainsFunc(groups, func(group clashGroup) bool { return group.Name == globalGroup }) {
				return nil, fmt.Errorf("Clash GLOBAL group refers to skipped proxies")
			}
		} else {
			// A file without a GLOBAL group gets the one mihomo builds: every proxy, every group and DIRECT.
			// mihomo's starts on DIRECT, which a client that cannot store a choice before the import would
			// keep; this one starts on the file's first group, or on its first proxy when it has none.
			for names[globalGroup] {
				globalGroup += "_" // a proxy by that name
			}
			options := make([]string, 0, len(groups)+len(outbounds)+1)
			for _, group := range groups {
				options = append(options, group.Name)
			}
			for _, outbound := range outbounds[:len(outbounds)-len(groups)] {
				options = append(options, outbound["tag"].(string))
			}
			options = append(options, "DIRECT")
			if len(options) > maxClashGroupOptions {
				return nil, fmt.Errorf("invalid Clash group")
			}
			if (options[0] == "DIRECT" || postResolvesDirect[options[0]]) && !prePruneGlobalDirect {
				return nil, fmt.Errorf("Clash group pruning cannot fall back to DIRECT")
			}
			groups = append([]clashGroup{{Name: globalGroup, Type: "select", Options: options, Selected: options[0]}}, groups...)
			names[globalGroup] = true
			outbounds = append(outbounds, map[string]any{"tag": globalGroup, "protocol": "blackhole", "settings": map[string]any{}})
		}
	}
	outbounds = append(outbounds, map[string]any{"tag": "DIRECT", "protocol": "freedom", "settings": map[string]any{}},
		map[string]any{"tag": "REJECT", "protocol": "blackhole", "settings": map[string]any{}},
		map[string]any{"tag": "REJECT-DROP", "protocol": "blackhole", "settings": map[string]any{}})
	root := map[string]any{"outbounds": outbounds, "remarks": "Clash profile"}
	if len(groups) > 0 {
		root["elarniGroups"] = groups
	}
	rules := []map[string]any{}
	ipRules, unresolvedIPRules := 0, 0
	if global {
		// The one rule of global mode. Without it the first proxy would carry everything, whatever
		// the groups select.
		matchAll, err := clashRoutingRule("MATCH,"+globalGroup, names)
		if err != nil {
			return nil, err
		}
		rules = append(rules, matchAll)
	}
	for _, rule := range source.Rules {
		if global {
			break
		}
		parts, noResolve := clashRuleParts(rule)
		converted, err := clashRoutingRule(rule, names)
		if err != nil && dropped[parts[len(parts)-1]] {
			if parts[0] == "MATCH" {
				// Blocking what no other rule matched would import a profile that connects and carries
				// nothing, with no word about it.
				return nil, fmt.Errorf("Clash MATCH rule refers to a skipped proxy")
			}
			// A rule to a skipped proxy blocks what it matched, so no later rule sends that traffic another
			// way. It is still read as written: one the import cannot read fails the file.
			blocked := strings.Join(append(parts[:len(parts)-1:len(parts)-1], "REJECT"), ",")
			if noResolve {
				blocked += ",no-resolve"
			}
			converted, err = clashRoutingRule(blocked, names)
		}
		if err != nil {
			return nil, err
		}
		if _, ok := converted["ip"]; ok {
			ipRules++
			if noResolve {
				unresolvedIPRules++
			}
		}
		rules = append(rules, converted)
	}
	if len(rules) > 0 {
		// Xray has no per-rule no-resolve, only the profile's strategy. When every IP rule carries the
		// option no IP rule resolves a domain; a file that mixes both keeps resolving, the closest it gets.
		strategy := "IPOnDemand"
		if ipRules > 0 && unresolvedIPRules == ipRules {
			strategy = "AsIs"
		}
		root["routing"] = map[string]any{"domainStrategy": strategy, "rules": rules}
	}
	if len(source.DNS) > 0 {
		dns, err := clashDNS(source.DNS)
		if err != nil {
			return nil, err
		}
		root["dns"] = dns
	}
	raw, err := json.Marshal(root)
	notice := false
	if err == nil {
		notice, err = checkClientProfileWithOptions(raw, opts)
	}
	if err != nil {
		return nil, fmt.Errorf("invalid Clash client settings")
	}
	result := &ClientImport{
		Profiles:                []ClientProfile{{Format: "xrayProfile", Name: "Clash profile", Config: raw, notice: notice}},
		BuiltinProbeSubstituted: builtinProbeSubstituted,
	}
	skipped.report(result)
	return result, nil
}

func derefClashYAMLNode(node *yaml.Node) *yaml.Node {
	for depth := 0; node != nil && node.Kind == yaml.AliasNode && node.Alias != nil && depth <= maxClashYAMLDepth; depth++ {
		node = node.Alias
	}
	return node
}

func validateClashRootMapping(doc *yaml.Node) error {
	if doc == nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return fmt.Errorf("invalid Clash profile")
	}
	root := derefClashYAMLNode(doc.Content[0])
	if root == nil || root.Kind != yaml.MappingNode || len(root.Content)%2 != 0 {
		return fmt.Errorf("invalid Clash profile")
	}
	seen := make(map[string]bool, len(root.Content)/2)
	for i := 0; i < len(root.Content); i += 2 {
		keyNode := derefClashYAMLNode(root.Content[i])
		if keyNode == nil || keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
			return fmt.Errorf("invalid Clash profile")
		}
		if seen[keyNode.Value] {
			return fmt.Errorf("invalid Clash profile")
		}
		seen[keyNode.Value] = true
	}
	return nil
}

func parseStrictClashYAMLInt(node *yaml.Node) (int, bool) {
	node = derefClashYAMLNode(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag != "!!int" {
		return 0, false
	}
	raw := node.Value
	if raw == "" {
		return 0, false
	}
	start := 0
	if raw[0] == '-' {
		start = 1
		if len(raw) == 1 || raw[1] == '0' {
			return 0, false
		}
	}
	if len(raw)-start > 1 && raw[start] == '0' {
		return 0, false
	}
	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	val, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return 0, false
	}
	return int(val), true
}

// decodeClashYAMLScalarString decodes a non-null YAML scalar (including unquoted numbers,
// timestamps, and booleans like 123, 2025-01-01, true) to its string representation as yaml.v3
// does for Go string struct fields, while rejecting sequences, mappings, and explicit nulls.
func decodeClashYAMLScalarString(node *yaml.Node) (string, bool) {
	node = derefClashYAMLNode(node)
	if node == nil || node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		return "", false
	}
	var s string
	if err := node.Decode(&s); err != nil {
		return "", false
	}
	return s, true
}

func parseClashProxyGroups(node yaml.Node, opts ClientImportOptions) ([]clashGroup, bool, error) {
	seq := derefClashYAMLNode(&node)
	if seq == nil || (seq.Kind == yaml.ScalarNode && seq.Tag == "!!null") {
		return nil, false, nil
	}
	if seq.Kind != yaml.SequenceNode || len(seq.Content) > maxClashGroups {
		return nil, false, fmt.Errorf("invalid Clash groups")
	}
	groups := make([]clashGroup, 0, len(seq.Content))
	builtinProbeSubstituted := false
	for _, rawEntry := range seq.Content {
		entry := derefClashYAMLNode(rawEntry)
		if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content)%2 != 0 {
			return nil, false, fmt.Errorf("invalid Clash groups")
		}
		fields := make(map[string]*yaml.Node, len(entry.Content)/2)
		for i := 0; i < len(entry.Content); i += 2 {
			keyNode := derefClashYAMLNode(entry.Content[i])
			if keyNode == nil || keyNode.Kind != yaml.ScalarNode || keyNode.Tag != "!!str" {
				return nil, false, fmt.Errorf("invalid Clash groups")
			}
			key := keyNode.Value
			if _, dup := fields[key]; dup {
				return nil, false, fmt.Errorf("invalid Clash groups")
			}
			if opts.PolicyGroupImportVersion == PolicyGroupImportDisabled {
				if key != "name" && key != "type" && key != "proxies" && key != "selected" {
					return nil, false, fmt.Errorf("unsupported Clash group field")
				}
			} else {
				switch key {
				case "name", "type", "proxies", "selected", "interval", "tolerance", "url":
				default:
					return nil, false, fmt.Errorf("unsupported Clash group field")
				}
			}
			fields[key] = derefClashYAMLNode(entry.Content[i+1])
		}
		nameNode, ok := fields["name"]
		name, nameOK := decodeClashYAMLScalarString(nameNode)
		if !ok || !nameOK || name == "" {
			return nil, false, fmt.Errorf("invalid Clash group")
		}
		typeNode, ok := fields["type"]
		if !ok || typeNode == nil || typeNode.Kind != yaml.ScalarNode || typeNode.Tag != "!!str" {
			return nil, false, fmt.Errorf("invalid Clash group")
		}
		proxiesNode, ok := fields["proxies"]
		if !ok || proxiesNode == nil || proxiesNode.Kind != yaml.SequenceNode ||
			len(proxiesNode.Content) == 0 || len(proxiesNode.Content) > maxClashGroupOptions {
			return nil, false, fmt.Errorf("invalid Clash group")
		}
		options := make([]string, 0, len(proxiesNode.Content))
		for _, item := range proxiesNode.Content {
			opt, optOK := decodeClashYAMLScalarString(item)
			if !optOK || opt == "" {
				return nil, false, fmt.Errorf("invalid Clash group")
			}
			options = append(options, opt)
		}
		group := clashGroup{
			Name:    name,
			Type:    typeNode.Value,
			Options: options,
		}
		if opts.PolicyGroupImportVersion == PolicyGroupImportDisabled {
			if group.Type != "select" {
				return nil, false, fmt.Errorf("unsupported Clash group type")
			}
		} else {
			switch group.Type {
			case "select", "fallback", "url-test":
			default:
				return nil, false, fmt.Errorf("unsupported Clash group type")
			}
		}
		if selectedNode, hasSelected := fields["selected"]; hasSelected {
			if group.Type != "select" {
				return nil, false, fmt.Errorf("Clash automatic group does not support selected")
			}
			if selectedNode != nil && selectedNode.Kind == yaml.ScalarNode && selectedNode.Tag == "!!null" {
				group.Selected = ""
			} else {
				sel, selOK := decodeClashYAMLScalarString(selectedNode)
				if !selOK {
					return nil, false, fmt.Errorf("invalid Clash group")
				}
				group.Selected = sel
			}
		}
		if intervalNode, hasInterval := fields["interval"]; hasInterval {
			if group.Type == "select" {
				return nil, false, fmt.Errorf("unsupported Clash group field interval")
			}
			interval, ok := parseStrictClashYAMLInt(intervalNode)
			if !ok || interval < minClashGroupIntervalSeconds || interval > maxClashGroupIntervalSeconds {
				return nil, false, fmt.Errorf("invalid Clash group interval")
			}
			group.IntervalSeconds = &interval
		}
		if toleranceNode, hasTolerance := fields["tolerance"]; hasTolerance {
			if group.Type != "url-test" {
				return nil, false, fmt.Errorf("unsupported Clash group field tolerance")
			}
			tolerance, ok := parseStrictClashYAMLInt(toleranceNode)
			if !ok || tolerance < 0 || tolerance > maxClashGroupToleranceMs {
				return nil, false, fmt.Errorf("invalid Clash group tolerance")
			}
			group.ToleranceMs = &tolerance
		}
		if urlNode, hasURL := fields["url"]; hasURL {
			if group.Type == "select" {
				return nil, false, fmt.Errorf("unsupported Clash group field url")
			}
			if urlNode == nil || urlNode.Kind != yaml.ScalarNode || urlNode.Tag != "!!str" {
				return nil, false, fmt.Errorf("invalid Clash group url")
			}
			if _, valid := ProviderURL(urlNode.Value, false); !valid {
				return nil, false, fmt.Errorf("invalid Clash group url")
			}
			if !opts.AllowBuiltinProbeSubstitution {
				return nil, false, ErrClashCustomProbeURLRequiresConsent
			}
			// Explicitly strip and discard the provider's custom probe URL; never store it.
			builtinProbeSubstituted = true
		}
		groups = append(groups, group)
	}
	return groups, builtinProbeSubstituted, nil
}

// resolveClashSelectDirectTargets reports, for every select group in an acyclic group graph,
// whether its effective selection resolves transitively to DIRECT.
func resolveClashSelectDirectTargets(groups []clashGroup, byName map[string]clashGroup) map[string]bool {
	direct := make(map[string]bool, len(groups))
	for _, group := range groups {
		if group.Type != "select" || len(group.Options) == 0 {
			continue
		}
		target := group.Selected
		if target == "" {
			target = group.Options[0]
		}
		for steps := 0; steps <= len(groups); steps++ {
			next, isGroup := byName[target]
			if !isGroup || next.Type != "select" || len(next.Options) == 0 {
				break
			}
			if next.Selected != "" {
				target = next.Selected
			} else {
				target = next.Options[0]
			}
		}
		if target == "DIRECT" {
			direct[group.Name] = true
		}
	}
	return direct
}

// pruneClashGroups takes skipped proxies out of the groups, and a group they leave empty out of the
// groups that name it, until none empties. A selection of a dropped member falls back to the first.
func pruneClashGroups(groups []clashGroup, dropped, names map[string]bool) []clashGroup {
	if len(dropped) == 0 {
		return groups
	}
	// Each dropped name is taken out once: a chain of groups that empty one another costs no more
	// than its options, not one pass over all groups per link.
	left := make([]int, len(groups))  // options of a group not dropped yet
	namedIn := make(map[string][]int) // the groups that name an option, once per mention
	for i, group := range groups {
		left[i] = len(group.Options)
		for _, option := range group.Options {
			namedIn[option] = append(namedIn[option], i)
		}
	}
	pending := slices.Collect(maps.Keys(dropped))
	for len(pending) > 0 {
		name := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, i := range namedIn[name] {
			if left[i]--; left[i] == 0 {
				dropped[groups[i].Name] = true
				delete(names, groups[i].Name)
				pending = append(pending, groups[i].Name)
			}
		}
	}
	kept := groups[:0:0]
	for i, group := range groups {
		if left[i] == 0 {
			continue
		}
		group.Options = slices.DeleteFunc(slices.Clone(group.Options), func(option string) bool { return dropped[option] })
		if group.Type == "select" && dropped[group.Selected] {
			group.Selected = ""
		}
		kept = append(kept, group)
	}
	return kept
}

func validateClashGroupCycles(groups map[string][]string) error {
	done := map[string]bool{}
	var visit func(name string, stack map[string]bool) error
	visit = func(name string, stack map[string]bool) error {
		if done[name] {
			return nil
		}
		if stack[name] {
			return fmt.Errorf("Clash group cycle detected")
		}
		stack[name] = true
		for _, next := range groups[name] {
			if _, isGroup := groups[next]; isGroup {
				if err := visit(next, stack); err != nil {
					return err
				}
			}
		}
		delete(stack, name)
		done[name] = true
		return nil
	}
	for name := range groups {
		if err := visit(name, map[string]bool{}); err != nil {
			return err
		}
	}
	return nil
}

const (
	// Alias-expanded node cap: bounds YAML billion-laughs expansion in any section.
	maxClashExpandedNodes = 250_000
	// Total AST node cap: covers 100k rules + 1024x1024 proxy-groups + 1024 proxies without aliases.
	maxClashTotalNodes = 2_000_000
	// Maximum YAML AST nesting depth (including across alias expansions).
	maxClashYAMLDepth = 128
	// Key comparison cap: yaml.v3 compares every two keys of a mapping it decodes, so one mapping of
	// 300 KB took a second and one as long as an import may be took minutes. Covers the DNS section of a
	// file with 20,000 host names of 60 letters; the settings an import reads have a few dozen keys.
	maxClashKeyComparisons = 1_000_000_000
)

// clashKeyComparisons is about how many comparisons yaml.v3 makes between the keys of node, a long
// key counting for more than one.
func clashKeyComparisons(node *yaml.Node) int {
	if node.Kind != yaml.MappingNode {
		return 0
	}
	keys, weight := len(node.Content)/2, 0
	for i := 0; i < len(node.Content); i += 2 {
		weight += 1 + len(node.Content[i].Value)/16
	}
	return keys * weight / 2
}

type clashYAMLFrame struct {
	node  *yaml.Node
	depth int
}

// validateClashYAMLTree bounds YAML AST depth, key comparisons, total nodes, and alias-expanded nodes separately
// so large alias-free Clash profiles are accepted while deeply nested YAML or alias bombs are
// rejected in bounded memory.
func validateClashYAMLTree(root *yaml.Node) error {
	totalBudget := maxClashTotalNodes
	aliasBudget := maxClashExpandedNodes
	keyBudget := maxClashKeyComparisons
	pending := []clashYAMLFrame{{node: root, depth: 0}}
	for len(pending) > 0 {
		frame := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if frame.depth > maxClashYAMLDepth {
			return fmt.Errorf("invalid Clash profile: YAML exceeds depth limit")
		}
		if totalBudget--; totalBudget < 0 {
			return fmt.Errorf("invalid Clash profile: YAML exceeds node limit")
		}
		node := frame.node
		if keyBudget -= clashKeyComparisons(node); keyBudget < 0 {
			return fmt.Errorf("invalid Clash profile: YAML exceeds key limit")
		}
		if node.Kind == yaml.AliasNode && node.Alias != nil {
			if err := clashAliasNodesWithin(node.Alias, frame.depth+1, &aliasBudget, &totalBudget, &keyBudget); err != nil {
				return err
			}
		}
		if len(node.Content) > 0 {
			if frame.depth+1 > maxClashYAMLDepth {
				return fmt.Errorf("invalid Clash profile: YAML exceeds depth limit")
			}
			if len(pending)+len(node.Content) > totalBudget {
				return fmt.Errorf("invalid Clash profile: YAML exceeds node limit")
			}
			for i, child := range node.Content {
				// No Clash key is a list or a mapping, and yaml.v3 panics on one beside a "<<" merge.
				if node.Kind == yaml.MappingNode && i%2 == 0 {
					if key := derefClashYAMLNode(child); key == nil || key.Kind != yaml.ScalarNode {
						return fmt.Errorf("invalid Clash profile: a key is not text")
					}
				}
				pending = append(pending, clashYAMLFrame{node: child, depth: frame.depth + 1})
			}
		}
	}
	return nil
}

func clashAliasNodesWithin(start *yaml.Node, startDepth int, aliasBudget, totalBudget, keyBudget *int) error {
	pending := []clashYAMLFrame{{node: start, depth: startDepth}}
	for len(pending) > 0 {
		frame := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if frame.depth > maxClashYAMLDepth {
			return fmt.Errorf("invalid Clash profile: aliases expand too far")
		}
		if *aliasBudget--; *aliasBudget < 0 {
			return fmt.Errorf("invalid Clash profile: aliases expand too far")
		}
		if *totalBudget--; *totalBudget < 0 {
			return fmt.Errorf("invalid Clash profile: YAML exceeds node limit")
		}
		node := frame.node
		if *keyBudget -= clashKeyComparisons(node); *keyBudget < 0 {
			return fmt.Errorf("invalid Clash profile: aliases expand too far")
		}
		if node.Kind == yaml.AliasNode && node.Alias != nil {
			if frame.depth+1 > maxClashYAMLDepth {
				return fmt.Errorf("invalid Clash profile: aliases expand too far")
			}
			if len(pending)+1 > *aliasBudget {
				return fmt.Errorf("invalid Clash profile: aliases expand too far")
			}
			if len(pending)+1 > *totalBudget {
				return fmt.Errorf("invalid Clash profile: YAML exceeds node limit")
			}
			pending = append(pending, clashYAMLFrame{node: node.Alias, depth: frame.depth + 1})
		}
		if len(node.Content) > 0 {
			if frame.depth+1 > maxClashYAMLDepth {
				return fmt.Errorf("invalid Clash profile: aliases expand too far")
			}
			if len(pending)+len(node.Content) > *aliasBudget {
				return fmt.Errorf("invalid Clash profile: aliases expand too far")
			}
			if len(pending)+len(node.Content) > *totalBudget {
				return fmt.Errorf("invalid Clash profile: YAML exceeds node limit")
			}
			for _, child := range node.Content {
				pending = append(pending, clashYAMLFrame{node: child, depth: frame.depth + 1})
			}
		}
	}
	return nil
}

func clashClientOutbound(node yaml.Node) (map[string]any, error) {
	var proxy ClashProxy
	var fields map[string]any
	if node.Decode(&proxy) != nil || node.Decode(&fields) != nil || proxy.Server == "" || proxy.Port == 0 {
		return nil, fmt.Errorf("invalid Clash proxy")
	}
	proxy.Network = strings.ToLower(proxy.Network)
	known := map[string]bool{"ip-version": true, "pin-sha256": true, "http-upgrade-opts": true, "alterId": true, "packet-encoding": true,
		"private-key": true, "public-key": true, "pre-shared-key": true, "ip": true, "ipv6": true, "mtu": true, "dns": true, "persistent-keepalive": true, "allowed-ips": true, "reserved": true}
	typ := reflect.TypeOf(proxy)
	for i := 0; i < typ.NumField(); i++ {
		if name := strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]; name != "-" {
			known[name] = true
		}
	}
	if proxy.Type == "shadowquic" {
		// Its own keys, checked with the rest of the proxy when it was decoded.
		for key := range shadowQUICClashFields {
			known[key] = true
		}
	}
	for key := range fields {
		if !known[key] {
			return nil, fmt.Errorf("unsupported Clash proxy field %s", key)
		}
	}
	if err := validateClashSecurityOptions(fields); err != nil {
		return nil, err
	}
	if proxy.UdpOverTcp {
		return nil, fmt.Errorf("unsupported Clash UDP-over-TCP framing; use an Xray JSON profile")
	}
	if alterID, ok := fields["alterId"]; ok && fmt.Sprint(alterID) != "0" {
		return nil, fmt.Errorf("unsupported Clash legacy VMess alterId")
	}
	// Xray carries VLESS and VMess UDP as XUDP; another encoding would not reach the server.
	if encoding, ok := fields["packet-encoding"]; ok && encoding != nil && encoding != "" && encoding != "xudp" {
		return nil, fmt.Errorf("unsupported Clash packet encoding")
	}
	var outbound map[string]any
	if proxy.Type == "wireguard" {
		for _, value := range fields {
			if text, ok := value.(string); ok && strings.ContainsAny(text, "\r\n") {
				return nil, fmt.Errorf("invalid Clash WireGuard field")
			}
		}
		config := "[Interface]\nPrivateKey=" + clashString(fields, "private-key") + "\n"
		addresses := []string{}
		for _, key := range []string{"ip", "ipv6"} {
			if value := clashString(fields, key); value != "" {
				addresses = append(addresses, value)
			}
		}
		config += "Address=" + strings.Join(addresses, ",") + "\n"
		if mtu, ok := fields["mtu"]; ok {
			config += fmt.Sprint("MTU=", mtu, "\n")
		}
		if dns, ok := fields["dns"].([]any); ok {
			servers := []string{}
			for _, server := range dns {
				value, ok := server.(string)
				if !ok || strings.ContainsAny(value, "\r\n#;") {
					return nil, fmt.Errorf("invalid WireGuard DNS")
				}
				servers = append(servers, value)
			}
			config += "DNS=" + strings.Join(servers, ",") + "\n"
		}
		config += "[Peer]\nPublicKey=" + clashString(fields, "public-key") + "\nEndpoint=" + net.JoinHostPort(proxy.Server, fmt.Sprint(proxy.Port)) + "\n"
		if key := clashString(fields, "pre-shared-key"); key != "" {
			config += "PresharedKey=" + key + "\n"
		}
		if keepalive, ok := fields["persistent-keepalive"]; ok {
			config += fmt.Sprint("PersistentKeepalive=", keepalive, "\n")
		}
		if prefixes, ok := fields["allowed-ips"].([]any); ok {
			values := []string{}
			for _, item := range prefixes {
				value, ok := item.(string)
				if !ok || strings.ContainsAny(value, "\r\n") {
					return nil, fmt.Errorf("invalid WireGuard allowed IP")
				}
				values = append(values, value)
			}
			config += "AllowedIPs=" + strings.Join(values, ",") + "\n"
		}
		profile, err := importWireGuard(config, false, proxy.Name)
		if err != nil {
			return nil, err
		}
		var root map[string]any
		json.Unmarshal(profile.Config, &root)
		outbound = root["outbounds"].([]any)[0].(map[string]any)
		if reserved, ok := fields["reserved"]; ok {
			outbound["settings"].(map[string]any)["reserved"] = reserved
		}
	} else if proxy.Type == "http" {
		outbound = map[string]any{"protocol": "http", "settings": map[string]any{"address": proxy.Server, "port": proxy.Port, "user": proxy.Username, "pass": proxy.Password}}
		stream, err := proxy.streamSettings(conf.OutboundDetourConfig{Protocol: "http"})
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(stream)
		var value map[string]any
		json.Unmarshal(raw, &value)
		outbound["streamSettings"] = value
	} else {
		converted, err := proxy.outbound()
		if err != nil {
			return nil, fmt.Errorf("unsupported Clash proxy type %s", proxy.Type)
		}
		converted.SendThrough = nil
		raw, err := json.Marshal(converted)
		if err != nil {
			return nil, err
		}
		json.Unmarshal(raw, &outbound)
	}
	outbound["tag"] = proxy.Name
	// A ShadowQUIC proxy takes only "dual", which is no strategy: Xray refuses one for that protocol.
	if version := clashString(fields, "ip-version"); version != "" && proxy.Type != "shadowquic" {
		strategies := map[string]string{"dual": "AsIs", "ipv4": "ForceIPv4", "ipv6": "ForceIPv6", "ipv4-prefer": "UseIPv4v6", "ipv6-prefer": "UseIPv6v4"}
		strategy, ok := strategies[version]
		if !ok {
			return nil, fmt.Errorf("invalid Clash IP version")
		}
		outbound["targetStrategy"] = strategy
	}
	stream, _ := outbound["streamSettings"].(map[string]any)
	if (proxy.Network == "ws" || proxy.Network == "httpupgrade" || proxy.Network == "xhttp") && stream == nil {
		return nil, fmt.Errorf("incompatible Clash transport")
	}
	if proxy.Network == "ws" {
		if opts, ok := fields["ws-opts"].(map[string]any); ok {
			settings, _ := stream["wsSettings"].(map[string]any)
			if settings == nil {
				return nil, fmt.Errorf("incompatible Clash WebSocket settings")
			}
			for key, value := range opts {
				switch key {
				case "path":
					settings["path"] = value
				case "headers":
					settings["headers"] = value
				default:
					return nil, fmt.Errorf("unsupported Clash WebSocket field")
				}
			}
		}
	}
	if proxy.Network == "httpupgrade" {
		opts, _ := fields["http-upgrade-opts"].(map[string]any)
		for key := range opts {
			if key != "path" && key != "headers" {
				return nil, fmt.Errorf("unsupported Clash HTTPUpgrade field")
			}
		}
		settings := map[string]any{"path": opts["path"]}
		if headers, ok := opts["headers"].(map[string]any); ok {
			remaining := map[string]any{}
			for key, value := range headers {
				if strings.EqualFold(key, "host") {
					host, ok := value.(string)
					if !ok {
						return nil, fmt.Errorf("invalid Clash HTTPUpgrade host")
					}
					if existing, exists := settings["host"]; exists && existing != host {
						return nil, fmt.Errorf("conflicting Clash HTTPUpgrade hosts")
					}
					settings["host"] = host
				} else {
					remaining[key] = value
				}
			}
			settings["headers"] = remaining
		}
		stream["httpupgradeSettings"] = settings
	}
	if pin := clashString(fields, "pin-sha256"); pin != "" {
		tls, ok := stream["tlsSettings"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("certificate pin requires TLS")
		}
		tls["pinnedPeerCertSha256"] = pin
	}
	if proxy.Network == "xhttp" {
		opts, ok := fields["xhttp-opts"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("missing Clash XHTTP options")
		}
		xhttp, err := clashXHTTP(opts)
		if err != nil {
			return nil, err
		}
		if download, ok := opts["download-settings"].(map[string]any); ok {
			if _, nested := download["download-settings"]; nested {
				return nil, fmt.Errorf("nested XHTTP download settings are unsupported")
			}
			if err := validateClashSecurityOptions(download); err != nil {
				return nil, err
			}
			encoded, err := yaml.Marshal(download)
			if err != nil {
				return nil, err
			}
			var legacy ClashProxyXhttpOptsDownloadSettings
			if yaml.Unmarshal(encoded, &legacy) != nil {
				return nil, fmt.Errorf("invalid XHTTP download settings")
			}
			converted, err := parseXHTTPDownloadSettings(&legacy)
			if err != nil {
				return nil, err
			}
			raw, _ := json.Marshal(converted)
			var down map[string]any
			json.Unmarshal(raw, &down)
			transport := map[string]any{}
			for key, value := range download {
				switch key {
				case "server", "port", "tls", "alpn", "ech-opts", "reality-opts", "skip-cert-verify", "fingerprint", "servername", "client-fingerprint", "pin-sha256":
				default:
					transport[key] = value
				}
			}
			details, err := clashXHTTP(transport)
			if err != nil {
				return nil, err
			}
			down["xhttpSettings"] = details
			if pin := clashString(download, "pin-sha256"); pin != "" {
				tls, ok := down["tlsSettings"].(map[string]any)
				if !ok {
					return nil, fmt.Errorf("download pin requires TLS")
				}
				tls["pinnedPeerCertSha256"] = pin
			}
			xhttp["downloadSettings"] = down
		}
		stream["xhttpSettings"] = xhttp
	}
	return outbound, nil
}

func validateClashSecurityOptions(fields map[string]any) error {
	for name, allowed := range map[string]string{
		"ech-opts": "enable config", "reality-opts": "public-key short-id",
		"grpc-opts": "grpc-service-name", "plugin-opts": "mode tls fingerprint ech-opts skip-cert-verify host path mux",
	} {
		raw, present := fields[name]
		if !present {
			continue
		}
		options, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("invalid Clash %s", name)
		}
		for key := range options {
			if !slices.Contains(strings.Fields(allowed), key) {
				return fmt.Errorf("unsupported Clash %s field %s", name, key)
			}
		}
		if name == "plugin-opts" {
			if enabled, _ := options["mux"].(bool); enabled {
				return fmt.Errorf("unsupported Clash plugin multiplexing")
			}
			if err := validateClashSecurityOptions(options); err != nil {
				return err
			}
		}
	}
	return nil
}

func clashString(fields map[string]any, key string) string {
	value, _ := fields[key].(string)
	return value
}

func clashXHTTP(opts map[string]any) (map[string]any, error) {
	fields := map[string]string{"path": "path", "host": "host", "mode": "mode", "headers": "headers", "no-grpc-header": "noGRPCHeader", "x-padding-bytes": "xPaddingBytes",
		"uplink-http-method": "uplinkHTTPMethod", "session-id-placement": "sessionIDPlacement", "session-id-key": "sessionIDKey", "session-id-table": "sessionIDTable", "session-id-length": "sessionIDLength",
		"seq-placement": "seqPlacement", "seq-key": "seqKey", "uplink-data-placement": "uplinkDataPlacement", "uplink-data-key": "uplinkDataKey", "uplink-chunk-size": "uplinkChunkSize",
		"sc-max-each-post-bytes": "scMaxEachPostBytes", "sc-min-posts-interval-ms": "scMinPostsIntervalMs", "x-padding-obfs-mode": "xPaddingObfsMode", "x-padding-key": "xPaddingKey",
		"x-padding-header": "xPaddingHeader", "x-padding-placement": "xPaddingPlacement", "x-padding-method": "xPaddingMethod"}
	result := map[string]any{}
	for key, value := range opts {
		if key == "download-settings" {
			continue
		}
		if field, ok := fields[key]; ok {
			result[field] = value
			continue
		}
		if key == "reuse-settings" {
			reuse, ok := value.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("invalid Clash XHTTP reuse settings")
			}
			xmux := map[string]any{}
			for name, value := range reuse {
				field, ok := map[string]string{"max-concurrency": "maxConcurrency", "max-connections": "maxConnections", "c-max-reuse-times": "cMaxReuseTimes", "h-max-request-times": "hMaxRequestTimes", "h-max-reusable-secs": "hMaxReusableSecs", "h-keep-alive-period": "hKeepAlivePeriod"}[name]
				if !ok {
					return nil, fmt.Errorf("unsupported XHTTP reuse field")
				}
				xmux[field] = value
			}
			result["xmux"] = xmux
			continue
		}
		return nil, fmt.Errorf("unsupported Clash XHTTP field %s", key)
	}
	return result, nil
}

// clashRuleParts is a rule's trimmed comma-separated parts, the target last, without a no-resolve option
// after the target, and whether the rule had one.
func clashRuleParts(text string) ([]string, bool) {
	parts := strings.Split(text, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if len(parts) > 3 && parts[len(parts)-1] == "no-resolve" {
		return parts[:len(parts)-1], true
	}
	return parts, false
}

func clashRoutingRule(text string, names map[string]bool) (map[string]any, error) {
	parts, noResolve := clashRuleParts(text)
	if len(parts) < 2 || !names[parts[len(parts)-1]] {
		return nil, fmt.Errorf("Clash rule has a missing target")
	}
	rule := map[string]any{"type": "field", "outboundTag": parts[len(parts)-1]}
	if parts[0] == "MATCH" && len(parts) == 2 {
		rule["network"] = "tcp,udp"
		return rule, nil
	}
	// Only rules on the destination IP read no-resolve; the caller turns it into the profile's strategy.
	if len(parts) != 3 || (noResolve && parts[0] != "IP-CIDR" && parts[0] != "IP-CIDR6" && parts[0] != "GEOIP") {
		return nil, fmt.Errorf("unsupported Clash rule shape")
	}
	switch parts[0] {
	case "DOMAIN":
		rule["domain"] = []string{"full:" + parts[1]}
	case "DOMAIN-SUFFIX":
		rule["domain"] = []string{"domain:" + parts[1]}
	case "DOMAIN-KEYWORD":
		rule["domain"] = []string{"keyword:" + parts[1]}
	case "DOMAIN-REGEX":
		rule["domain"] = []string{"regexp:" + parts[1]}
	case "GEOSITE":
		rule["domain"] = []string{"geosite:" + parts[1]}
	case "GEOIP":
		// Clash's LAN is the private ranges, which geofiles name "private".
		if strings.EqualFold(parts[1], "LAN") {
			parts[1] = "private"
		}
		rule["ip"] = []string{"geoip:" + parts[1]}
	case "IP-CIDR", "IP-CIDR6":
		rule["ip"] = []string{parts[1]}
	case "SRC-IP-CIDR":
		rule["source"] = []string{parts[1]}
	case "DST-PORT":
		rule["port"] = parts[1]
	case "SRC-PORT":
		rule["sourcePort"] = parts[1]
	case "NETWORK":
		rule["network"] = strings.ToLower(parts[1])
	default:
		return nil, fmt.Errorf("unsupported Clash rule %s", parts[0])
	}
	return rule, nil
}

func clashDNS(source map[string]any) (map[string]any, error) {
	if enabled, ok := source["enable"].(bool); ok && !enabled {
		return nil, nil
	}
	result := map[string]any{}
	servers, ok := source["nameserver"].([]any)
	if !ok || len(servers) == 0 || len(servers) > maxClashDNSServers {
		return nil, fmt.Errorf("Clash DNS requires nameservers")
	}
	for _, entry := range servers {
		text, ok := entry.(string)
		if !ok || strings.TrimSpace(text) == "" {
			return nil, fmt.Errorf("invalid Clash DNS nameserver")
		}
	}
	result["servers"] = servers
	if ipv6, ok := source["ipv6"].(bool); ok && !ipv6 {
		result["queryStrategy"] = "UseIPv4"
	}
	for key := range source {
		switch key {
		case "nameserver", "enable", "ipv6", "listen":
		// Settings of Mihomo's own DNS listener, which this app does not run.
		case "use-hosts", "enhanced-mode", "fake-ip-range", "fake-ip-filter", "default-nameserver":
		default:
			return nil, fmt.Errorf("unsupported Clash DNS field %s", key)
		}
	}
	return result, nil
}
