package share

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The desktop TUN's own addresses. CGNAT 100.64/10 is Tailscale's (its firewall drops
// those sources on other interfaces) and private ranges are LANs and Docker networks;
// the documentation range 198.51.100.0/24 (RFC 5737) appears on no real network.
const (
	TunGateway4 = "198.51.100.254/30"
	TunDNS4     = "198.51.100.253"
	TunGateway6 = "fd76:6f75:7465::2/126"
	TunDNS6     = "fd76:6f75:7465::1"

	// MaxTunnelConfigBytes and MaxTunnelOutbounds enforce the Plan §2.2 common
	// absolute ceilings both before and after platform TUN DNS helper insertion.
	MaxTunnelConfigBytes = 8 * 1024 * 1024
	MaxTunnelOutbounds   = 1024
)

// ErrTunnelBudgetExceeded reports that a policy tunnel config exceeded
// MaxTunnelOutbounds or MaxTunnelConfigBytes after TUN DNS helper insertion.
var ErrTunnelBudgetExceeded = errors.New("policy_budget_exceeded")

// jsonKey folds a key the way encoding/json matches field names, which also
// treats U+017F (long s) as s and U+212A (Kelvin sign) as k.
func jsonKey(key string) string {
	return strings.ToLower(strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, key))
}

func isASCII(text string) bool {
	for i := 0; i < len(text); i++ {
		if text[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// WindowsTunnelConfig is an independent elevation boundary. It accepts the
// compiled client graph but reconstructs every privileged local resource.
func WindowsTunnelConfig(raw []byte, adapter string, policies ...*WindowsRoutePolicy) ([]byte, error) {
	invalid := errors.New("invalid_vpn_config")
	if len(policies) > 1 {
		return nil, invalid
	}
	var policy *WindowsRoutePolicy
	if len(policies) == 1 {
		policy = policies[0]
	}
	routes, err := WindowsRoutes(policy)
	if err != nil {
		return nil, err
	}
	routeStrings := make([]string, len(routes))
	for i, p := range routes {
		routeStrings[i] = p.String()
	}
	if len(raw) == 0 || len(raw) > MaxTunnelConfigBytes || adapter == "" {
		return nil, invalid
	}
	decoded, err := decodeStrictJSON(raw)
	config, ok := decoded.(map[string]any)
	if err != nil || !ok {
		return nil, invalid
	}
	var (
		hasPolicy      bool
		policyBlockTag string
	)
	if marker, present := config["elarniPolicy"]; present {
		policyBlockTag, hasPolicy = validateWindowsPolicyMarker(marker)
		if !hasPolicy {
			return nil, invalid
		}
	}
	if validateClientPolicy(config, "", clientPolicyOptions{
		allowKernelTunRewrite:     true,
		rejectSendThrough:         true,
		rejectReverse:             true,
		strictObservatoryWildcard: true,
		allowInternalPolicyMarker: hasPolicy,
	}) != nil {
		return nil, invalid
	}
	allowed := map[string]bool{"log": true, "inbounds": true, "outbounds": true, "dns": true, "routing": true,
		"policy": true, "stats": true, "observatory": true, "burstObservatory": true, "fakeDns": true, "fakedns": true,
		// The rule sets of the backup servers (xray/rule_sets.go): checked with the rest below,
		// and given what the tunnel's own sections are given.
		"elarniRuleSets": true,
		// Structured policy marker emitted by Rust policy compilation (validated above).
		"elarniPolicy": true}
	for key := range config {
		if !allowed[key] {
			return nil, invalid
		}
	}
	// Validate useSystemHosts == false strictly (rejecting null too) as an elevation invariant.
	var strictHosts func(any) bool
	strictHosts = func(value any) bool {
		switch item := value.(type) {
		case []any:
			for _, child := range item {
				if !strictHosts(child) {
					return false
				}
			}
		case map[string]any:
			for key, child := range item {
				if jsonKey(key) == "usesystemhosts" && child != false {
					return false
				}
				if !strictHosts(child) {
					return false
				}
			}
		}
		return true
	}
	if !strictHosts(config) {
		return nil, invalid
	}
	outbounds, ok := config["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return nil, invalid
	}
	if len(outbounds) > MaxTunnelOutbounds {
		if hasPolicy {
			return nil, ErrTunnelBudgetExceeded
		}
		return nil, invalid
	}
	protocols := map[string]bool{"vless": true, "vmess": true, "shadowsocks": true, "trojan": true, "socks": true, "http": true,
		"hysteria": true, "tuic": true, "shadowquic": true, "wireguard": true, "amneziawg": true, "freedom": true, "blackhole": true, "dns": true, "loopback": true}
	// The compiler asks its DNS outbound to check IPv6 for the IP type Automatic. The TUN's DNS
	// is answered by the outbound below instead, which asks the same.
	checkIPv6 := false
	// The settings of the DNS outbounds, by their tags: a rule set may give them others.
	dnsOutbounds := map[string]any{}
	policyBlockFound := false
	for _, item := range outbounds {
		outbound, ok := item.(map[string]any)
		if !ok {
			return nil, invalid
		}
		protocolVal, _, _, protoDup := foldedField(outbound, "protocol")
		tagVal, _, _, tagDup := foldedField(outbound, "tag")
		if protoDup || tagDup {
			return nil, invalid
		}
		protocol, _ := protocolVal.(string)
		obTag, _ := tagVal.(string)
		if !protocols[protocol] || isReservedWindowsDNSTag(obTag) {
			return nil, invalid
		}
		if psVal, _, hasPS, psDup := foldedField(outbound, "proxysettings"); psDup {
			return nil, invalid
		} else if hasPS && psVal != nil {
			if psMap, ok := psVal.(map[string]any); ok {
				if ptVal, _, hasPT, ptDup := foldedField(psMap, "tag"); ptDup {
					return nil, invalid
				} else if hasPT && ptVal != nil {
					if pt, ok := ptVal.(string); !ok || isReservedWindowsDNSTag(pt) {
						return nil, invalid
					}
				}
			}
		}
		if ssVal, _, hasSS, ssDup := foldedField(outbound, "streamsettings"); ssDup {
			return nil, invalid
		} else if hasSS && ssVal != nil {
			if ssMap, ok := ssVal.(map[string]any); ok {
				if soVal, _, hasSO, soDup := foldedField(ssMap, "sockopt"); soDup {
					return nil, invalid
				} else if hasSO && soVal != nil {
					if soMap, ok := soVal.(map[string]any); ok {
						if dpVal, _, hasDP, dpDup := foldedField(soMap, "dialerproxy"); dpDup {
							return nil, invalid
						} else if hasDP && dpVal != nil {
							if dp, ok := dpVal.(string); !ok || isReservedWindowsDNSTag(dp) {
								return nil, invalid
							}
						}
					}
				}
			}
		}
		if hasPolicy && obTag == policyBlockTag && protocol == "blackhole" {
			policyBlockFound = true
		}
		if protocol == "dns" {
			settingsVal, _, _, sDup := foldedField(outbound, "settings")
			if sDup {
				return nil, invalid
			}
			settings, _ := settingsVal.(map[string]any)
			if obTag != "" {
				dnsOutbounds[obTag] = settings
			}
			if v, _, _, dup := foldedField(settings, "checkipv6"); dup {
				return nil, invalid
			} else if v == true {
				checkIPv6 = true
			}
		}
		if protocol == "wireguard" || protocol == "amneziawg" {
			settings, ok := outbound["settings"].(map[string]any)
			if !ok {
				return nil, invalid
			}
			for key := range settings {
				// A folded duplicate that sorts later would override the forced value.
				if jsonKey(key) == "nokerneltun" {
					delete(settings, key)
				}
			}
			settings["noKernelTun"] = true
		}
	}
	if hasPolicy && !policyBlockFound {
		return nil, invalid
	}
	inbounds, ok := config["inbounds"].([]any)
	if !ok || len(inbounds) < 2 || len(inbounds) > 3 {
		return nil, invalid
	}
	owned := []any{}
	var tunSniffing any
	seen := map[string]bool{}
	ports := map[float64]bool{}
	for _, item := range inbounds {
		inbound, ok := item.(map[string]any)
		if !ok {
			return nil, invalid
		}
		protocol, _ := inbound["protocol"].(string)
		if seen[protocol] {
			return nil, invalid
		}
		seen[protocol] = true
		if protocol == "tun" {
			tunSniffing = inbound["sniffing"]
			continue
		}
		port, ok := inbound["port"].(float64)
		listen, _ := inbound["listen"].(string)
		if !ok || port != float64(int(port)) || port < 1 || port > 65535 || ports[port] ||
			(protocol != "socks" && protocol != "http") || (listen != "127.0.0.1" && listen != "0.0.0.0") {
			return nil, invalid
		}
		ports[port] = true
		settings := map[string]any{}
		input, _ := inbound["settings"].(map[string]any)
		accounts, present := input["accounts"]
		if present {
			values, ok := accounts.([]any)
			if !ok || len(values) != 1 {
				return nil, invalid
			}
			account, ok := values[0].(map[string]any)
			if !ok {
				return nil, invalid
			}
			for _, key := range []string{"user", "pass"} {
				value, ok := account[key].(string)
				if !ok || len(value) == 0 || len(value) > 255 || strings.ContainsAny(value, "\r\n\x00") {
					return nil, invalid
				}
			}
			settings["accounts"] = []any{map[string]any{"user": account["user"], "pass": account["pass"]}}
		}
		if listen == "0.0.0.0" && !present {
			return nil, invalid
		}
		if protocol == "socks" {
			settings["auth"] = "noauth"
			if present {
				if input["auth"] != "password" {
					return nil, invalid
				}
				settings["auth"] = "password"
			} else if input["auth"] != nil && input["auth"] != "noauth" {
				return nil, invalid
			}
			settings["udp"] = true
		}
		owned = append(owned, map[string]any{"tag": "elarni-" + protocol, "protocol": protocol, "listen": listen, "port": port, "settings": settings,
			"sniffing": inbound["sniffing"]})
	}
	if !seen["tun"] || !seen["socks"] {
		return nil, invalid
	}
	// MTU 9000, as sing-box and the Android VpnService use: six times fewer packets through
	// Wintun, Windows TCP and gVisor per MB. Elarni's own sockets bypass the TUN, so the path MTU is unchanged.
	owned = append([]any{map[string]any{"tag": "elarni-tun", "port": 0, "protocol": "tun",
		"sniffing": tunSniffing,
		"settings": map[string]any{"name": adapter, "desc": "Elarni", "mtu": 9000,
			"gateway":                []string{TunGateway4, TunGateway6},
			"dns":                    []string{TunDNS4, TunDNS6},
			"autoSystemRoutingTable": routeStrings,
			"autoOutboundsInterface": ""}}}, owned...)
	config["inbounds"] = owned
	config["log"] = map[string]any{"loglevel": "none"}
	// DNS requests arriving from Windows use the profile's Xray DNS policy. Xray answers only
	// A and AAAA itself, so SRV, MX, TXT and the rest go to a configured plain/TCP resolver along
	// the route its own queries take; when no configured forwarding IP exists (e.g., named DoH
	// only), non-A/AAAA types return empty without inventing an unconfigured resolver. HTTPS
	// records stay empty: their address hints bypass FakeDNS.
	dns, _ := config["dns"].(map[string]any)
	dnsTagVal, _, _, dnsTagDup := foldedField(dns, "tag")
	dnsServersVal, _, _, dnsServersDup := foldedField(dns, "servers")
	if dnsTagDup || dnsServersDup {
		return nil, invalid
	}
	dnsTag, _ := dnsTagVal.(string)
	tunDNS := func(servers any, checkIPv6 bool) map[string]any {
		address, port, network := dnsForwardTarget(servers)
		var settings map[string]any
		if address == "" {
			settings = map[string]any{"rules": []any{
				map[string]any{"action": "hijack", "qType": "1,28"},
				map[string]any{"action": "return"},
			}}
		} else {
			settings = map[string]any{"address": address, "port": port, "network": network, "rules": []any{
				map[string]any{"action": "hijack", "qType": "1,28"},
				map[string]any{"action": "return", "qType": "64,65"},
				map[string]any{"action": "direct"},
			}}
		}
		if checkIPv6 {
			settings["checkIPv6"] = true
		}
		return settings
	}
	finalOutbounds := append(outbounds,
		map[string]any{"tag": "elarni-windows-dns-forward", "protocol": "loopback", "settings": map[string]any{"inboundTag": dnsTag}},
		// Linux renames the last outbound, so the DNS outbound stays last.
		map[string]any{"tag": "elarni-windows-dns", "protocol": "dns",
			"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "elarni-windows-dns-forward"}},
			"settings":       tunDNS(dnsServersVal, checkIPv6)})
	if len(finalOutbounds) > MaxTunnelOutbounds {
		if hasPolicy {
			return nil, ErrTunnelBudgetExceeded
		}
		return nil, invalid
	}
	config["outbounds"] = finalOutbounds
	routing, ok := config["routing"].(map[string]any)
	if !ok {
		routing = map[string]any{}
		config["routing"] = routing
	}
	if !validateWindowsPolicyRouting(routing, hasPolicy, policyBlockTag) {
		return nil, invalid
	}
	tunDNSRule := func() map[string]any {
		return map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "port": "53", "network": "tcp,udp", "outboundTag": "elarni-windows-dns"}
	}
	rules, _ := routing["rules"].([]any)
	routing["rules"] = append([]any{tunDNSRule()}, rules...)
	// Under a backup's rule set the TUN's DNS is answered the same way, by that rule set's DNS:
	// its rules get the rule above, and the outbound the settings it has in that server's own tunnel.
	if section, present := config["elarniRuleSets"]; present {
		object, ok := section.(map[string]any)
		if !ok {
			return nil, invalid
		}
		setsVal, setsKey, hasSets, setsDup := foldedField(object, "sets")
		if setsDup || !hasSets || setsKey != "sets" {
			return nil, invalid
		}
		sets, ok := setsVal.([]any)
		if !ok {
			return nil, invalid
		}
		for _, item := range sets {
			set, ok := item.(map[string]any)
			if !ok {
				return nil, invalid
			}
			setRoutingVal, setRoutingKey, hasSetRouting, setRoutingDup := foldedField(set, "routing")
			if setRoutingDup || !hasSetRouting || setRoutingKey != "routing" {
				return nil, invalid
			}
			setRouting, ok := setRoutingVal.(map[string]any)
			if !ok {
				return nil, invalid
			}
			if !validateWindowsPolicyRouting(setRouting, hasPolicy, policyBlockTag) {
				return nil, invalid
			}
			setRules, ok := setRouting["rules"].([]any)
			if !ok && setRouting["rules"] != nil {
				return nil, invalid
			}
			setDNSVal, setDNSKey, hasSetDNS, setDNSDup := foldedField(set, "dns")
			if setDNSDup || (hasSetDNS && setDNSKey != "dns") {
				return nil, invalid
			}
			setDNS, ok := setDNSVal.(map[string]any)
			if !ok && setDNSVal != nil {
				return nil, invalid
			}
			setDNSTagVal, _, _, setDNSTagDup := foldedField(setDNS, "tag")
			setDNSServersVal, _, _, setDNSServersDup := foldedField(setDNS, "servers")
			if setDNSTagDup || setDNSServersDup {
				return nil, invalid
			}
			// What the outbound sends on re-enters the rules with the tunnel's DNS tag.
			if tag, _ := setDNSTagVal.(string); tag != dnsTag {
				return nil, invalid
			}
			itsVal, itsKey, hasIts, itsDup := foldedField(set, "dnsoutbounds")
			if itsDup || (hasIts && itsKey != "dnsOutbounds") {
				return nil, invalid
			}
			its, ok := itsVal.(map[string]any)
			if !ok {
				if itsVal != nil {
					return nil, invalid
				}
				its = map[string]any{}
				set["dnsOutbounds"] = its
			}
			if its["elarni-windows-dns"] != nil || its["elarni-windows-dns-forward"] != nil {
				return nil, invalid
			}
			setCheckIPv6 := false
			for tag, settings := range dnsOutbounds {
				if given, has := its[tag]; has {
					settings = given
				}
				if settingsMap, _ := settings.(map[string]any); settingsMap != nil {
					if v, _, _, dup := foldedField(settingsMap, "checkipv6"); dup {
						return nil, invalid
					} else if v == true {
						setCheckIPv6 = true
					}
				}
			}
			its["elarni-windows-dns"] = tunDNS(setDNSServersVal, setCheckIPv6)
			setRouting["rules"] = append([]any{tunDNSRule()}, setRules...)
		}
	}
	marshaled, err := json.Marshal(config)
	if err != nil {
		return nil, invalid
	}
	if len(marshaled) > MaxTunnelConfigBytes {
		if hasPolicy {
			return nil, ErrTunnelBudgetExceeded
		}
		return nil, invalid
	}
	return marshaled, nil
}

// dnsForwardTarget picks the first of Xray's DNS servers that has an IP address: a plain
// one, a tcp:// one, or the IP host of a DoH or DoQ URL on port 53, where the public
// resolvers that serve those by IP also answer. Returns ("", 0, "") when no configured
// forwarding IP exists so callers never invent an unconfigured plaintext resolver. An empty
// network keeps each query's own, so a TCP retry of a truncated answer is not truncated again.
func dnsForwardTarget(servers any) (string, int, string) {
	list, _ := servers.([]any)
	for _, server := range list {
		address, _ := server.(string)
		port, network := 53, ""
		if object, ok := server.(map[string]any); ok {
			// One that skips fallback serves only its domains, as in the Rust compiler.
			skip := false
			for key, value := range object {
				switch jsonKey(key) {
				case "skipfallback":
					if value == true {
						skip = true
					}
				case "address":
					address, _ = value.(string)
				case "port":
					if num, ok := value.(float64); ok && num >= 1 && num <= 65535 && num == float64(int(num)) {
						port = int(num)
					}
				}
			}
			if skip {
				continue
			}
		}
		if strings.Contains(address, "://") {
			parsed, err := url.Parse(address)
			if err != nil {
				continue
			}
			address, port = parsed.Hostname(), 53
			if strings.HasPrefix(strings.ToLower(parsed.Scheme), "tcp") {
				network = "tcp"
				if value, err := strconv.Atoi(parsed.Port()); err == nil && value >= 1 && value <= 65535 {
					port = value
				}
			}
		}
		if ip := net.ParseIP(address); ip != nil {
			return ip.String(), port, network
		}
	}
	return "", 0, ""
}

// foldedField looks up canonical (already folded via jsonKey) inside obj using Xray's
// encoding/json key-folding rules, reporting duplicates if multiple keys fold to canonical.
func foldedField(obj map[string]any, canonical string) (val any, actualKey string, exists bool, dup bool) {
	for k, v := range obj {
		if jsonKey(k) == canonical {
			if exists {
				return nil, "", true, true
			}
			val, actualKey, exists = v, k, true
		}
	}
	return val, actualKey, exists, false
}

// validateWindowsPolicyMarker enforces the exact structured top-level `elarniPolicy` schema
// emitted by Rust policy compilation (`{"version": 1, "revision": <uint>, "blockTag": "elarni-policy-..."}`).
// Forged booleans (e.g. `"elarniPolicy": true`), missing `revision`, duplicate folded keys,
// unknown fields, or malformed values are rejected.
func validateWindowsPolicyMarker(marker any) (string, bool) {
	obj, ok := marker.(map[string]any)
	if !ok {
		return "", false
	}
	var (
		hasVersion  bool
		hasRevision bool
		blockTag    string
	)
	seen := make(map[string]bool, len(obj))
	for key, val := range obj {
		folded := jsonKey(key)
		if seen[folded] {
			return "", false
		}
		seen[folded] = true
		switch folded {
		case "version":
			num, ok := val.(float64)
			if !ok || num != 1 {
				return "", false
			}
			hasVersion = true
		case "revision":
			num, ok := val.(float64)
			if !ok || num < 0 || num > 9007199254740991 || num != float64(uint64(num)) {
				return "", false
			}
			hasRevision = true
		case "blocktag":
			tag, ok := val.(string)
			if !ok || len(tag) == 0 || len(tag) > 256 || !isASCII(tag) || !isReservedPolicyTag(tag) ||
				tag == "elarni-windows-dns" || tag == "elarni-windows-dns-forward" {
				return "", false
			}
			for i := 0; i < len(tag); i++ {
				if tag[i] < 0x20 || tag[i] == 0x7f {
					return "", false
				}
			}
			blockTag = tag
		default:
			return "", false
		}
	}
	if !hasVersion || !hasRevision || blockTag == "" {
		return "", false
	}
	return blockTag, true
}

func isReservedWindowsDNSTag(tag string) bool {
	return tag == "elarni-windows-dns" || tag == "elarni-windows-dns-forward"
}

// selectorTargetsReservedWindowsDNS mirrors Xray's outbound.Manager.Select matching so no caller
// balancer (ordinary or managed) can resolve to the elevated Windows DNS helpers via exact or
// prefix selector matching.
func selectorTargetsReservedWindowsDNS(selector string) bool {
	if exact, isExact := strings.CutPrefix(selector, exactSelectorPrefix); isExact {
		return isReservedWindowsDNSTag(exact)
	}
	return strings.HasPrefix("elarni-windows-dns", selector) ||
		strings.HasPrefix("elarni-windows-dns-forward", selector)
}

// validateWindowsPolicyRouting verifies using jsonKey-consistent lookup that caller rules and
// balancers (ordinary and managed) never target elevated DNS helpers directly or via selectors/
// fallbacks, and that managed policy balancers stay fail-closed on `["elarni-exact:<blockTag>"]`.
func validateWindowsPolicyRouting(routing map[string]any, hasPolicy bool, policyBlockTag string) bool {
	seenRouting := make(map[string]bool, len(routing))
	for k := range routing {
		folded := jsonKey(k)
		if seenRouting[folded] {
			return false
		}
		seenRouting[folded] = true
	}
	if rawRules, rulesKey, exists, dup := foldedField(routing, "rules"); dup {
		return false
	} else if exists && rawRules != nil {
		// Reject alternate casing (e.g. "Rules") because WindowsTunnelConfig prepends into
		// canonical "rules" and Xray decodes keys case-insensitively.
		if rulesKey != "rules" {
			return false
		}
		rules, ok := rawRules.([]any)
		if !ok {
			return false
		}
		for _, item := range rules {
			rule, ok := item.(map[string]any)
			if !ok {
				return false
			}
			seenRule := make(map[string]bool, len(rule))
			for rk, rv := range rule {
				folded := jsonKey(rk)
				if seenRule[folded] {
					return false
				}
				seenRule[folded] = true
				if folded == "outboundtag" || folded == "balancertag" {
					if rv == nil {
						continue
					}
					tag, ok := rv.(string)
					if !ok || isReservedWindowsDNSTag(tag) {
						return false
					}
				}
			}
		}
	}
	rawBalancers, _, exists, dup := foldedField(routing, "balancers")
	if dup {
		return false
	}
	if !exists || rawBalancers == nil {
		return true
	}
	balancers, ok := rawBalancers.([]any)
	if !ok {
		return false
	}
	wantSelector := exactSelectorPrefix + policyBlockTag
	for _, item := range balancers {
		bal, ok := item.(map[string]any)
		if !ok {
			return false
		}
		seenBal := make(map[string]bool, len(bal))
		var (
			tag         string
			hasTag      bool
			hasFallback bool
			fallbackVal any
			hasStrategy bool
			strategyVal any
			hasSelector bool
			selectorVal any
		)
		for bk, bv := range bal {
			folded := jsonKey(bk)
			if seenBal[folded] {
				return false
			}
			seenBal[folded] = true
			switch folded {
			case "tag":
				s, ok := bv.(string)
				if !ok {
					return false
				}
				tag, hasTag = s, true
			case "fallbacktag":
				fallbackVal, hasFallback = bv, true
			case "strategy":
				strategyVal, hasStrategy = bv, true
			case "selector":
				selectorVal, hasSelector = bv, true
			}
		}
		// Reject reserved Windows DNS destinations across ALL balancers (ordinary and managed),
		// covering both Xray StringList selector forms (string or []string) and fallbackTag.
		if hasTag && isReservedWindowsDNSTag(tag) {
			return false
		}
		if hasFallback && fallbackVal != nil {
			fb, ok := fallbackVal.(string)
			if !ok || isReservedWindowsDNSTag(fb) {
				return false
			}
		}
		if hasSelector && selectorVal != nil {
			switch sel := selectorVal.(type) {
			case string:
				// Match Xray StringList.UnmarshalJSON (`infra/conf/common.go:37`), which splits
				// string selectors on "," before passing each selector to outbound.Manager.Select.
				for _, part := range strings.Split(sel, ",") {
					if selectorTargetsReservedWindowsDNS(part) {
						return false
					}
				}
			case []any:
				for _, entry := range sel {
					s, ok := entry.(string)
					if !ok || selectorTargetsReservedWindowsDNS(s) {
						return false
					}
				}
			default:
				return false
			}
		}
		if !hasPolicy || !hasTag || !isReservedPolicyTag(tag) {
			continue
		}
		if hasFallback && fallbackVal != nil && fallbackVal != "" {
			return false
		}
		if hasStrategy && strategyVal != nil {
			return false
		}
		if !hasSelector {
			return false
		}
		sel, ok := selectorVal.([]any)
		if !ok || len(sel) != 1 {
			return false
		}
		if first, _ := sel[0].(string); first != wantSelector {
			return false
		}
	}
	return true
}
