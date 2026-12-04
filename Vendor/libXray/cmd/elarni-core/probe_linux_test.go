//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	libxray "github.com/xtls/libxray"
)

func TestLinuxProbeConfigRejectsPrivilegedPorts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		config string
		proxy  string
	}{
		{
			name:   "socks port 80",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":80}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:80",
		},
		{
			name:   "http port 443",
			config: `{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":443}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "http://127.0.0.1:443",
		},
		{
			name:   "socks port 1023",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":1023}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:1023",
		},
		{
			name:   "secondary inbound privileged port",
			config: `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890},{"protocol":"http","listen":"127.0.0.1","port":80}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:  "socks5://127.0.0.1:10890",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := linuxProbeConfig(tc.config, tc.proxy); err == nil {
				t.Fatalf("%s: privileged port accepted", tc.name)
			}
		})
	}
}

func TestLinuxProbeConfigInjectsPrivateEphemeralCredentials(t *testing.T) {
	type parsedConfig struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
			Listen   string `json:"listen"`
			Port     int    `json:"port"`
			Settings struct {
				Auth     string `json:"auth"`
				Accounts []struct {
					User string `json:"user"`
					Pass string `json:"pass"`
				} `json:"accounts"`
			} `json:"settings"`
		} `json:"inbounds"`
	}
	for _, tc := range []struct {
		name     string
		config   string
		proxy    string
		protocol string
		scheme   string
	}{
		{
			name:     "noauth socks5",
			config:   `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "socks5://127.0.0.1:10890",
			protocol: "socks",
			scheme:   "socks5",
		},
		{
			name:     "caller-authenticated socks5",
			config:   `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890,"settings":{"auth":"password","accounts":[{"user":"caller","pass":"secret"}]}}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "socks5://caller:secret@127.0.0.1:10890",
			protocol: "socks",
			scheme:   "socks5",
		},
		{
			name:     "noauth http",
			config:   `{"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":18091}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`,
			proxy:    "http://127.0.0.1:18091",
			protocol: "http",
			scheme:   "http",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			firstConfig, firstProxy, err := linuxProbeConfig(tc.config, tc.proxy)
			if err != nil {
				t.Fatalf("first call failed: %v", err)
			}
			secondConfig, secondProxy, err := linuxProbeConfig(tc.config, tc.proxy)
			if err != nil {
				t.Fatalf("second call failed: %v", err)
			}
			if firstProxy == secondProxy || firstConfig == secondConfig {
				t.Fatal("probe credentials were not randomized per request")
			}
			var decoded parsedConfig
			if err := json.Unmarshal([]byte(firstConfig), &decoded); err != nil {
				t.Fatal(err)
			}
			if len(decoded.Inbounds) != 1 {
				t.Fatalf("expected 1 inbound, got %d", len(decoded.Inbounds))
			}
			inbound := decoded.Inbounds[0]
			if inbound.Protocol != tc.protocol || inbound.Listen != "127.0.0.1" {
				t.Fatalf("unexpected inbound: %+v", inbound)
			}
			if tc.protocol == "socks" && inbound.Settings.Auth != "password" {
				t.Fatalf("socks inbound auth = %q, want password", inbound.Settings.Auth)
			}
			if len(inbound.Settings.Accounts) != 1 {
				t.Fatalf("expected 1 account, got %+v", inbound.Settings.Accounts)
			}
			account := inbound.Settings.Accounts[0]
			if len(account.User) < 32 || len(account.Pass) < 32 || account.User == "caller" || account.Pass == "secret" {
				t.Fatalf("credentials were not replaced with ephemeral secrets: %+v", account)
			}
			u, err := url.Parse(firstProxy)
			if err != nil || u.Scheme != tc.scheme || u.User == nil {
				t.Fatalf("rewritten proxy invalid: %q (%v)", firstProxy, err)
			}
			gotPass, hasPass := u.User.Password()
			if u.User.Username() != account.User || !hasPass || gotPass != account.Pass {
				t.Fatalf("rewritten proxy credentials do not match inbound account")
			}
		})
	}
}

func TestLinuxProbeConfigRejectsMismatchedProxyAndDirectPrimaryOutbounds(t *testing.T) {
	validSocks := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`
	for name, proxy := range map[string]string{
		"empty proxy":         "",
		"wrong port":          "socks5://127.0.0.1:10891",
		"wrong scheme":        "http://127.0.0.1:10890",
		"non-loopback host":   "socks5://192.0.2.1:10890",
		"extra path":          "socks5://127.0.0.1:10890/path",
		"unsupported scheme":  "https://127.0.0.1:10890",
		"privileged port url": "socks5://127.0.0.1:80",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := linuxProbeConfig(validSocks, proxy); err == nil {
				t.Fatalf("%s: mismatched proxy %q accepted", name, proxy)
			}
		})
	}
	for _, protocol := range []string{"freedom", "blackhole", "dns", "loopback"} {
		t.Run("primary "+protocol, func(t *testing.T) {
			raw := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"direct","protocol":"` + protocol + `"}]}`
			if _, _, err := linuxProbeConfig(raw, "socks5://127.0.0.1:10890"); err == nil {
				t.Fatalf("primary %s outbound accepted", protocol)
			}
		})
	}
}

func TestLinuxProbeConfigForcesTrafficToPrimaryOutboundAndBlocksFreedomRouting(t *testing.T) {
	// Duplicate tag shadowing the primary proxy with a secondary freedom outbound must be rejected.
	duplicate := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],` +
		`"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}},{"tag":"proxy","protocol":"freedom"}]}`
	if _, _, err := linuxProbeConfig(duplicate, "socks5://127.0.0.1:10890"); err == nil {
		t.Fatal("duplicate primary tag shadowing with freedom accepted")
	}

	// Caller routing rules and balancers targeting a secondary freedom outbound must be stripped
	// and replaced with an unconditional rule routing the kept probe inbound to outbounds[0].
	var directHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		directHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	// Reserve two unused loopback ports: one for the probe listener, one closed port for the dummy VLESS server.
	probeListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	probePort := probeListener.Addr().(*net.TCPAddr).Port
	_ = probeListener.Close()

	closedListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedListener.Addr().(*net.TCPAddr).Port
	_ = closedListener.Close()

	attack := fmt.Sprintf(`{
		"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":%d}],
		"outbounds":[
			{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}},
			{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}
		],
		"routing":{
			"domainStrategy":"AsIs",
			"balancers":[{"tag":"escape","selector":["direct"]}],
			"rules":[
				{"type":"field","network":"tcp,udp","outboundTag":"direct"},
				{"type":"field","network":"tcp,udp","balancerTag":"escape"}
			]
		}
	}`, probePort, closedPort)

	rewritten, rewrittenProxy, err := linuxProbeConfig(attack, fmt.Sprintf("socks5://127.0.0.1:%d", probePort))
	if err != nil {
		t.Fatalf("linuxProbeConfig failed: %v", err)
	}

	var decoded struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
		Routing struct {
			DomainStrategy string `json:"domainStrategy"`
			Balancers      []any  `json:"balancers"`
			Rules          []struct {
				InboundTag  []string `json:"inboundTag"`
				OutboundTag string   `json:"outboundTag"`
				BalancerTag string   `json:"balancerTag"`
			} `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(rewritten), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Outbounds) != 2 || decoded.Outbounds[0].Tag == "" || decoded.Outbounds[0].Protocol != "vless" {
		t.Fatalf("unexpected outbounds: %+v", decoded.Outbounds)
	}
	if len(decoded.Routing.Balancers) != 0 || len(decoded.Routing.Rules) != 1 {
		t.Fatalf("caller routing rules or balancers survived: %+v", decoded.Routing)
	}
	rule := decoded.Routing.Rules[0]
	if len(rule.InboundTag) != 1 || rule.InboundTag[0] != "elarni-socks" ||
		rule.OutboundTag != decoded.Outbounds[0].Tag || rule.BalancerTag != "" {
		t.Fatalf("unexpected forced probe rule: %+v", rule)
	}

	// Execute the rewritten probe config through libXray.Invoke: the dummy VLESS server is closed,
	// so if routing had escaped to the secondary freedom outbound, target would have been hit.
	req, _ := json.Marshal(map[string]any{
		"apiVersion": 1,
		"method":     "ping",
		"payload": libxray.PingRequest{
			ConfigJSON: rewritten,
			Proxy:      rewrittenProxy,
			URL:        target.URL,
			Method:     "GET",
			Mode:       "default",
			Timeout:    2,
		},
	})
	var resp struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal([]byte(libxray.Invoke(string(req))), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Success || directHits.Load() != 0 {
		t.Fatalf("probe escaped to secondary freedom outbound: success=%v directHits=%d", resp.Success, directHits.Load())
	}
}
