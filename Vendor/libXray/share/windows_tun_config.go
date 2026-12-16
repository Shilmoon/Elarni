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
)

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
	if len(raw) == 0 || len(raw) > 8*1024*1024 || adapter == "" {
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
	if !ok || len(outbounds) == 0 || len(outbounds) > 1024 {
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
		protocol, _ := outbound["protocol"].(string)
		if !protocols[protocol] || outbound["tag"] == "elarni-windows-dns" || outbound["tag"] == "elarni-windows-dns-forward" {
			return nil, invalid
		}
		if hasPolicy && outbound["tag"] == policyBlockTag && protocol == "blackhole" {
			policyBlockFound = true
		}
		if protocol == "dns" {
			settings, _ := outbound["settings"].(map[string]any)
			if tag, _ := outbound["tag"].(string); tag != "" {
				dnsOutbounds[tag] = settings
			}
			if settings["checkIPv6"] == true {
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
	// A and AAAA itself, so SRV, MX, TXT and the rest go to the profile's resolver along the
	// route its own queries take. HTTPS records stay empty: their address hints bypass FakeDNS.
	dns, _ := config["dns"].(map[string]any)
	dnsTag, _ := dns["tag"].(string)
	tunDNS := func(servers any, checkIPv6 bool) map[string]any {
		address, port, network := dnsForwardTarget(servers)
		settings := map[string]any{"address": address, "port": port, "network": network, "rules": []any{
			map[string]any{"action": "hijack", "qType": "1,28"},
			map[string]any{"action": "return", "qType": "64,65"},
			map[string]any{"action": "direct"}}}
		if checkIPv6 {
			settings["checkIPv6"] = true
		}
		return settings
	}
	config["outbounds"] = append(outbounds,
		map[string]any{"tag": "elarni-windows-dns-forward", "protocol": "loopback", "settings": map[string]any{"inboundTag": dnsTag}},
		// Linux renames the last outbound, so the DNS outbound stays last.
		map[string]any{"tag": "elarni-windows-dns", "protocol": "dns",
			"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "elarni-windows-dns-forward"}},
			"settings":       tunDNS(dns["servers"], checkIPv6)})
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
		object, _ := section.(map[string]any)
		sets, ok := object["sets"].([]any)
		if !ok {
			return nil, invalid
		}
		for _, item := range sets {
			set, _ := item.(map[string]any)
			setRouting, ok := set["routing"].(map[string]any)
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
			setDNS, ok := set["dns"].(map[string]any)
			if !ok && set["dns"] != nil {
				return nil, invalid
			}
			// What the outbound sends on re-enters the rules with the tunnel's DNS tag.
			if tag, _ := setDNS["tag"].(string); tag != dnsTag {
				return nil, invalid
			}
			its, ok := set["dnsOutbounds"].(map[string]any)
			if !ok {
				if set["dnsOutbounds"] != nil {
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
				if settings, _ := settings.(map[string]any); settings["checkIPv6"] == true {
					setCheckIPv6 = true
				}
			}
			its["elarni-windows-dns"] = tunDNS(setDNS["servers"], setCheckIPv6)
			setRouting["rules"] = append([]any{tunDNSRule()}, setRules...)
		}
	}
	return json.Marshal(config)
}

// dnsForwardTarget picks the first of Xray's DNS servers that has an IP address: a plain
// one, a tcp:// one, or the IP host of a DoH or DoQ URL on port 53, where the public
// resolvers that serve those by IP also answer. 1.1.1.1 otherwise. An empty network keeps
// each query's own, so a TCP retry of a truncated answer is not truncated again.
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
	return "1.1.1.1", 53, ""
}

// validateWindowsPolicyMarker enforces the exact structured top-level `elarniPolicy` schema
// emitted by Rust policy compilation (`{"version": 1, "revision": <uint>, "blockTag": "elarni-policy-..."}`).
// Forged booleans (e.g. `"elarniPolicy": true`), unknown fields, or malformed values are rejected.
func validateWindowsPolicyMarker(marker any) (string, bool) {
	obj, ok := marker.(map[string]any)
	if !ok {
		return "", false
	}
	var (
		hasVersion bool
		blockTag   string
	)
	for key, val := range obj {
		switch key {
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
		case "blockTag":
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
	if !hasVersion || blockTag == "" {
		return "", false
	}
	return blockTag, true
}

// validateWindowsPolicyRouting verifies that managed policy balancers stay fail-closed on
// `["elarni-exact:<blockTag>"]` and that caller rules never target elevated DNS tags directly.
func validateWindowsPolicyRouting(routing map[string]any, hasPolicy bool, policyBlockTag string) bool {
	if rawRules, exists := routing["rules"]; exists && rawRules != nil {
		rules, ok := rawRules.([]any)
		if !ok {
			return false
		}
		for _, item := range rules {
			rule, ok := item.(map[string]any)
			if !ok {
				return false
			}
			if tag, _ := rule["outboundTag"].(string); tag == "elarni-windows-dns" || tag == "elarni-windows-dns-forward" {
				return false
			}
		}
	}
	if !hasPolicy {
		return true
	}
	rawBalancers, exists := routing["balancers"]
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
		tag, _ := bal["tag"].(string)
		if !isReservedPolicyTag(tag) {
			continue
		}
		if fb, exists := bal["fallbackTag"]; exists && fb != nil && fb != "" {
			return false
		}
		if st, exists := bal["strategy"]; exists && st != nil {
			return false
		}
		sel, ok := bal["selector"].([]any)
		if !ok || len(sel) != 1 {
			return false
		}
		if first, _ := sel[0].(string); first != wantSelector {
			return false
		}
	}
	return true
}
