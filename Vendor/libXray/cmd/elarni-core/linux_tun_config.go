package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/xtls/libxray/share"
)

func linuxPolicy(policy *share.WindowsRoutePolicy) *share.WindowsRoutePolicy {
	if policy == nil {
		return nil
	}
	copy := *policy
	copy.HideVPNIcon = false // Linux has no hide-icon route workaround.
	return &copy
}

const linuxExactSelectorPrefix = "elarni-exact:"

func isReservedLinuxDNSTag(tag string) bool {
	return tag == "elarni-linux-dns" || tag == "elarni-linux-dns0" || tag == "elarni-linux-dns1"
}

// linuxJSONKey matches share.jsonKey / Go encoding/json key-folding so alternate
// casing (e.g. "Selector", "FallbackTag", "OutboundTag") cannot bypass Linux validation.
func linuxJSONKey(key string) string {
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

func linuxFoldedField(obj map[string]any, canonical string) (val any, exists bool, dup bool) {
	for k, v := range obj {
		if linuxJSONKey(k) == canonical {
			if exists {
				return nil, true, true
			}
			val, exists = v, true
		}
	}
	return val, exists, false
}

// selectorTargetsReservedLinuxDNS mirrors share.selectorTargetsReservedWindowsDNS and Xray's
// outbound.Manager.Select so no balancer (ordinary or managed) can match the elevated Linux DNS
// outbound via exact or prefix selectors.
func selectorTargetsReservedLinuxDNS(selector string) bool {
	if exact, isExact := strings.CutPrefix(selector, linuxExactSelectorPrefix); isExact {
		return isReservedLinuxDNSTag(exact)
	}
	return strings.HasPrefix("elarni-linux-dns", selector)
}

func validateLinuxRoutingRules(rules []any) bool {
	for _, entry := range rules {
		rule, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if rawOut, hasOut, dup := linuxFoldedField(rule, "outboundtag"); dup {
			return false
		} else if hasOut && rawOut != nil {
			if tag, ok := rawOut.(string); !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
		if rawBal, hasBal, dup := linuxFoldedField(rule, "balancertag"); dup {
			return false
		} else if hasBal && rawBal != nil {
			if tag, ok := rawBal.(string); !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
	}
	return true
}

func validateLinuxRoutingBalancers(routing map[string]any) bool {
	rawBalancers, exists, dup := linuxFoldedField(routing, "balancers")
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
	for _, entry := range balancers {
		b, ok := entry.(map[string]any)
		if !ok {
			return false
		}
		if rawTag, hasTag, dup := linuxFoldedField(b, "tag"); dup {
			return false
		} else if hasTag && rawTag != nil {
			tag, ok := rawTag.(string)
			if !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
		if rawFB, hasFB, dup := linuxFoldedField(b, "fallbacktag"); dup {
			return false
		} else if hasFB && rawFB != nil {
			fb, ok := rawFB.(string)
			if !ok || isReservedLinuxDNSTag(fb) {
				return false
			}
		}
		if rawSel, hasSel, dup := linuxFoldedField(b, "selector"); dup {
			return false
		} else if hasSel && rawSel != nil {
			switch sel := rawSel.(type) {
			case string:
				// Match Xray StringList.UnmarshalJSON (`infra/conf/common.go:37`), which splits
				// string selectors on "," before passing each selector to outbound.Manager.Select.
				for _, part := range strings.Split(sel, ",") {
					if selectorTargetsReservedLinuxDNS(part) {
						return false
					}
				}
			case []any:
				for _, item := range sel {
					s, ok := item.(string)
					if !ok || selectorTargetsReservedLinuxDNS(s) {
						return false
					}
				}
			default:
				return false
			}
		}
	}
	return true
}

// rejectCallerReservedLinuxInbounds checks caller inbound tags BEFORE share.WindowsTunnelConfig
// replaces caller inbounds with synthesized elarni-tun/socks/http entries.
func rejectCallerReservedLinuxInbounds(raw []byte) error {
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) != nil || parsed == nil {
		return nil // share.WindowsTunnelConfig rejects malformed JSON strictly.
	}
	rawInbounds, exists, dup := linuxFoldedField(parsed, "inbounds")
	if dup {
		return errors.New("invalid_vpn_config")
	}
	if !exists || rawInbounds == nil {
		return nil
	}
	inbounds, ok := rawInbounds.([]any)
	if !ok {
		return nil
	}
	for _, entry := range inbounds {
		inbound, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		rawTag, hasTag, dup := linuxFoldedField(inbound, "tag")
		if dup {
			return errors.New("invalid_vpn_config")
		}
		if hasTag && rawTag != nil {
			tag, ok := rawTag.(string)
			if !ok || isReservedLinuxDNSTag(tag) {
				return errors.New("invalid_vpn_config")
			}
		}
	}
	return nil
}

// captureLinuxDNS leads the queries of the inbounds tags to the Linux DNS outbound: the first of rules is
// the DNS rule. The outbound asks for a name by the rule its connection will follow (proxy/dns
// dnsContextFor), found from the inbound the query came by: the rules of the TUN name these inbounds too.
func captureLinuxDNS(rules []any, tags []string) {
	first := rules[0].(map[string]any)
	first["outboundTag"], first["inboundTag"] = "elarni-linux-dns", tags
	for _, entry := range rules[1:] {
		rule, _ := entry.(map[string]any)
		if inbounds, _ := rule["inboundTag"].([]any); slices.Contains(inbounds, any("elarni-tun")) {
			for _, tag := range tags[1:] {
				inbounds = append(inbounds, tag)
			}
			rule["inboundTag"] = inbounds
		}
	}
}

func buildLinuxTunnelConfig(raw []byte, adapter string, dnsPort int, noIPv6 bool, policy *share.WindowsRoutePolicy) ([]byte, error) {
	if err := rejectCallerReservedLinuxInbounds(raw); err != nil {
		return nil, err
	}
	validated, err := share.WindowsTunnelConfig(raw, adapter, linuxPolicy(policy))
	if err != nil {
		return nil, err
	}
	var config map[string]any
	if json.Unmarshal(validated, &config) != nil {
		return nil, errors.New("invalid_vpn_config")
	}
	hasPolicy := false
	if rawPolicy, exists, dup := linuxFoldedField(config, "elarnipolicy"); dup {
		return nil, errors.New("invalid_vpn_config")
	} else if exists && rawPolicy != nil {
		hasPolicy = true
		if pm, _ := rawPolicy.(map[string]any); pm != nil {
			if btVal, hasBT, btDup := linuxFoldedField(pm, "blocktag"); btDup {
				return nil, errors.New("invalid_vpn_config")
			} else if hasBT && btVal != nil {
				if bt, ok := btVal.(string); !ok || isReservedLinuxDNSTag(bt) {
					return nil, errors.New("invalid_vpn_config")
				}
			}
		}
	}
	outbounds := config["outbounds"].([]any)
	for i, entry := range outbounds {
		outbound := entry.(map[string]any)
		if tagVal, hasTag, dup := linuxFoldedField(outbound, "tag"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasTag && tagVal != nil {
			if tag, ok := tagVal.(string); !ok || isReservedLinuxDNSTag(tag) {
				return nil, errors.New("invalid_vpn_config")
			}
		}
		if psVal, hasPS, dup := linuxFoldedField(outbound, "proxysettings"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasPS && psVal != nil {
			if ps, ok := psVal.(map[string]any); ok {
				if ptVal, hasPT, ptDup := linuxFoldedField(ps, "tag"); ptDup {
					return nil, errors.New("invalid_vpn_config")
				} else if hasPT && ptVal != nil {
					if pt, ok := ptVal.(string); !ok || isReservedLinuxDNSTag(pt) {
						return nil, errors.New("invalid_vpn_config")
					}
				}
			}
		}
		if ssVal, hasSS, dup := linuxFoldedField(outbound, "streamsettings"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasSS && ssVal != nil {
			if ss, ok := ssVal.(map[string]any); ok {
				if soVal, hasSO, soDup := linuxFoldedField(ss, "sockopt"); soDup {
					return nil, errors.New("invalid_vpn_config")
				} else if hasSO && soVal != nil {
					if so, ok := soVal.(map[string]any); ok {
						if dpVal, hasDP, dpDup := linuxFoldedField(so, "dialerproxy"); dpDup {
							return nil, errors.New("invalid_vpn_config")
						} else if hasDP && dpVal != nil {
							if dp, ok := dpVal.(string); !ok || isReservedLinuxDNSTag(dp) {
								return nil, errors.New("invalid_vpn_config")
							}
						}
					}
				}
			}
		}
		if i == len(outbounds)-1 {
			outbound["tag"] = "elarni-linux-dns"
		}
	}
	inbounds := config["inbounds"].([]any)
	for _, entry := range inbounds {
		if inbound, _ := entry.(map[string]any); inbound != nil {
			if tagVal, hasTag, dup := linuxFoldedField(inbound, "tag"); dup {
				return nil, errors.New("invalid_vpn_config")
			} else if hasTag && tagVal != nil {
				if tag, ok := tagVal.(string); !ok || isReservedLinuxDNSTag(tag) {
					return nil, errors.New("invalid_vpn_config")
				}
			}
		}
	}
	settings := inbounds[0].(map[string]any)["settings"].(map[string]any)
	settings["autoSystemRoutingTable"] = []string{} // Only the owned policy table captures traffic.
	dnsAddresses := []string{"127.0.0.1", "::1"}
	dnsTags := []string{"elarni-tun", "elarni-linux-dns0", "elarni-linux-dns1"}
	if noIPv6 {
		// The kernel refuses IPv6 addresses and listeners; IPv4 still works.
		for _, key := range []string{"gateway", "dns"} {
			values, _ := settings[key].([]any)
			kept := []any{}
			for _, value := range values {
				if address, _ := value.(string); !strings.Contains(address, ":") {
					kept = append(kept, value)
				}
			}
			settings[key] = kept
		}
		dnsAddresses, dnsTags = dnsAddresses[:1], dnsTags[:2]
	}
	for i, address := range dnsAddresses {
		inbounds = append(inbounds, map[string]any{"tag": fmt.Sprintf("elarni-linux-dns%d", i), "protocol": "dokodemo-door", "listen": address,
			"port": dnsPort, "settings": map[string]any{"address": share.TunDNS4, "port": 53, "network": "tcp,udp"}})
	}
	config["inbounds"] = inbounds
	routing := config["routing"].(map[string]any)
	rules := routing["rules"].([]any)
	if !validateLinuxRoutingRules(rules[1:]) || !validateLinuxRoutingBalancers(routing) {
		return nil, errors.New("invalid_vpn_config")
	}
	captureLinuxDNS(rules, dnsTags)
	// Under a backup's rule set (xray/rule_sets.go) the DNS is captured as under the tunnel's
	// own rules; the validation above gave every rule set that rule and the outbound's settings.
	if section, _ := config["elarniRuleSets"].(map[string]any); section != nil {
		sets, _ := section["sets"].([]any)
		for _, entry := range sets {
			set := entry.(map[string]any)
			its := set["dnsOutbounds"].(map[string]any)
			for k := range its {
				if isReservedLinuxDNSTag(k) {
					return nil, errors.New("invalid_vpn_config")
				}
			}
			its["elarni-linux-dns"] = its["elarni-windows-dns"]
			delete(its, "elarni-windows-dns")
			setRouting := set["routing"].(map[string]any)
			setRules := setRouting["rules"].([]any)
			if !validateLinuxRoutingRules(setRules[1:]) || !validateLinuxRoutingBalancers(setRouting) {
				return nil, errors.New("invalid_vpn_config")
			}
			captureLinuxDNS(setRules, dnsTags)
		}
	}
	// Recheck outbound count and serialized byte budgets after Linux TUN DNS insertion.
	if len(outbounds) > share.MaxTunnelOutbounds {
		if hasPolicy {
			return nil, share.ErrTunnelBudgetExceeded
		}
		return nil, errors.New("invalid_vpn_config")
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, errors.New("invalid_vpn_config")
	}
	if len(encoded) > share.MaxTunnelConfigBytes {
		if hasPolicy {
			return nil, share.ErrTunnelBudgetExceeded
		}
		return nil, errors.New("invalid_vpn_config")
	}
	return encoded, nil
}
