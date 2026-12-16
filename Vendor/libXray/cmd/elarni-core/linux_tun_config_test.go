package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/xtls/libxray/share"
)

func TestBuildLinuxTunnelConfigPostTunDNSBudgetAndReservedTags(t *testing.T) {
	makeCfg := func(outboundCount int, withPolicy bool) []byte {
		outbounds := make([]any, 0, outboundCount)
		for i := range outboundCount {
			tag := fmt.Sprintf("out-%d", i)
			if withPolicy && i == 0 {
				tag = "elarni-policy-block"
			}
			outbounds = append(outbounds, map[string]any{"tag": tag, "protocol": "blackhole"})
		}
		cfg := map[string]any{
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun", "settings": map[string]any{}}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": outbounds,
			"dns":       map[string]any{"servers": []string{"localhost"}},
		}
		if withPolicy {
			cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"}
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := buildLinuxTunnelConfig(makeCfg(share.MaxTunnelOutbounds-2, true), "rv0123456789ab", 35123, false, nil); err != nil {
		t.Fatalf("1022 outbounds + 2 Linux TUN DNS rejected: %v", err)
	}
	if _, err := buildLinuxTunnelConfig(makeCfg(share.MaxTunnelOutbounds-1, true), "rv0123456789ab", 35123, false, nil); !errors.Is(err, share.ErrTunnelBudgetExceeded) {
		t.Fatalf("policy 1023 outbounds err = %v, want ErrTunnelBudgetExceeded", err)
	}
	stdInbounds := []any{
		map[string]any{"tag": "elarni-tun", "protocol": "tun"},
		map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890},
	}
	stdOutbounds := []any{map[string]any{"tag": "direct", "protocol": "freedom"}}
	for name, cfg := range map[string]map[string]any{
		"reserved inbound tag": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-linux-dns0", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": stdOutbounds,
		},
		"reserved inbound tag alternate case": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"Tag": "elarni-linux-dns1", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": stdOutbounds,
		},
		"reserved rule OutboundTag alternate case": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp", "OutboundTag": "elarni-linux-dns"}}},
		},
		"reserved rule BalancerTag alternate case": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp", "BalancerTag": "elarni-linux-dns"}}},
		},
		"reserved balancer Selector alternate case string": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "Selector": "elarni-linux-dns"}}},
		},
		"reserved balancer Selector alternate case exact array": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"Balancers": []any{map[string]any{"tag": "b1", "Selector": []any{"elarni-exact:elarni-linux-dns"}}}},
		},
		"reserved balancer FallbackTag alternate case": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": []any{"direct"}, "FallbackTag": "elarni-linux-dns"}}},
		},
		"reserved balancer Tag alternate case": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"routing":   map[string]any{"balancers": []any{map[string]any{"Tag": "elarni-linux-dns", "selector": []any{"direct"}}}},
		},
		"reserved outbound DialerProxy alternate case": {
			"inbounds": stdInbounds,
			"outbounds": []any{map[string]any{
				"tag": "proxy", "protocol": "freedom",
				"StreamSettings": map[string]any{"Sockopt": map[string]any{"DialerProxy": "elarni-linux-dns"}},
			}},
		},
		"reserved outbound ProxySettings alternate case": {
			"inbounds": stdInbounds,
			"outbounds": []any{map[string]any{
				"tag": "proxy", "protocol": "freedom",
				"ProxySettings": map[string]any{"Tag": "elarni-linux-dns"},
			}},
		},
		"reserved rule-set balancer Selector alternate case": {
			"inbounds":  stdInbounds,
			"outbounds": stdOutbounds,
			"elarniRuleSets": map[string]any{
				"sets": []any{map[string]any{
					"name":         "rs1",
					"members":      []any{"direct"},
					"dns":          map[string]any{"servers": []any{"localhost"}},
					"dnsOutbounds": map[string]any{},
					"routing": map[string]any{
						"Balancers": []any{map[string]any{"tag": "b-rs", "Selector": "direct,elarni-linux"}},
						"rules":     []any{},
					},
				}},
			},
		},
	} {
		raw, _ := json.Marshal(cfg)
		if _, err := buildLinuxTunnelConfig(raw, "rv0123456789ab", 35123, false, nil); err == nil {
			t.Errorf("%s: accepted forbidden elarni-linux-dns reference", name)
		}
	}
	okCfg, _ := json.Marshal(map[string]any{
		"inbounds":  stdInbounds,
		"outbounds": []any{map[string]any{"tag": "proxy", "protocol": "freedom"}, map[string]any{"tag": "direct", "protocol": "freedom"}},
		"routing": map[string]any{
			"balancers": []any{
				map[string]any{"tag": "b-exact", "selector": []any{"elarni-exact:proxy"}},
				map[string]any{"tag": "b-str", "selector": "proxy,direct"},
			},
		},
	})
	if _, err := buildLinuxTunnelConfig(okCfg, "rv0123456789ab", 35123, false, nil); err != nil {
		t.Fatalf("legitimate balancer selectors rejected: %v", err)
	}
}
