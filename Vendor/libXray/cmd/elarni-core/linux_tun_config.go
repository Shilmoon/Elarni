package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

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
		if rawOut, _, hasOut, dup := share.FoldedField(rule, "outboundtag"); dup {
			return false
		} else if hasOut && rawOut != nil {
			if tag, ok := rawOut.(string); !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
		if rawBal, _, hasBal, dup := share.FoldedField(rule, "balancertag"); dup {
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
	rawBalancers, _, exists, dup := share.FoldedField(routing, "balancers")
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
		if rawTag, _, hasTag, dup := share.FoldedField(b, "tag"); dup {
			return false
		} else if hasTag && rawTag != nil {
			tag, ok := rawTag.(string)
			if !ok || isReservedLinuxDNSTag(tag) {
				return false
			}
		}
		if rawFB, _, hasFB, dup := share.FoldedField(b, "fallbacktag"); dup {
			return false
		} else if hasFB && rawFB != nil {
			fb, ok := rawFB.(string)
			if !ok || isReservedLinuxDNSTag(fb) {
				return false
			}
		}
		if rawSel, _, hasSel, dup := share.FoldedField(b, "selector"); dup {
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
	rawInbounds, _, exists, dup := share.FoldedField(parsed, "inbounds")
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
		rawTag, _, hasTag, dup := share.FoldedField(inbound, "tag")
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
	if rawPolicy, _, exists, dup := share.FoldedField(config, "elarnipolicy"); dup {
		return nil, errors.New("invalid_vpn_config")
	} else if exists && rawPolicy != nil {
		hasPolicy = true
		if pm, _ := rawPolicy.(map[string]any); pm != nil {
			if btVal, _, hasBT, btDup := share.FoldedField(pm, "blocktag"); btDup {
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
		if tagVal, _, hasTag, dup := share.FoldedField(outbound, "tag"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasTag && tagVal != nil {
			if tag, ok := tagVal.(string); !ok || isReservedLinuxDNSTag(tag) {
				return nil, errors.New("invalid_vpn_config")
			}
		}
		if psVal, _, hasPS, dup := share.FoldedField(outbound, "proxysettings"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasPS && psVal != nil {
			if ps, ok := psVal.(map[string]any); ok {
				if ptVal, _, hasPT, ptDup := share.FoldedField(ps, "tag"); ptDup {
					return nil, errors.New("invalid_vpn_config")
				} else if hasPT && ptVal != nil {
					if pt, ok := ptVal.(string); !ok || isReservedLinuxDNSTag(pt) {
						return nil, errors.New("invalid_vpn_config")
					}
				}
			}
		}
		if ssVal, _, hasSS, dup := share.FoldedField(outbound, "streamsettings"); dup {
			return nil, errors.New("invalid_vpn_config")
		} else if hasSS && ssVal != nil {
			if ss, ok := ssVal.(map[string]any); ok {
				if soVal, _, hasSO, soDup := share.FoldedField(ss, "sockopt"); soDup {
					return nil, errors.New("invalid_vpn_config")
				} else if hasSO && soVal != nil {
					if so, ok := soVal.(map[string]any); ok {
						if dpVal, _, hasDP, dpDup := share.FoldedField(so, "dialerproxy"); dpDup {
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
	// A policy's budgets hold with the TUN's DNS inserted (share.MaxTunnelOutbounds).
	if hasPolicy && len(outbounds) > share.MaxTunnelOutbounds {
		return nil, share.ErrTunnelBudgetExceeded
	}
	encoded, err := json.Marshal(config)
	if err != nil {
		return nil, errors.New("invalid_vpn_config")
	}
	if hasPolicy && len(encoded) > share.MaxTunnelConfigBytes {
		return nil, share.ErrTunnelBudgetExceeded
	}
	return encoded, nil
}
