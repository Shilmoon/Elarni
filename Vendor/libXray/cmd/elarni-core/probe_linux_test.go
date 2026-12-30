//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"io"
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
			if len(account.User) < 26 || len(account.Pass) < 26 || account.User == "caller" || account.Pass == "secret" {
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

// The compiler leads a test to the server it chose, which need not be the first outbound: the probe tests that
// one, and still refuses to test Direct.
func TestLinuxProbeConfigTestsTheServerTheCompilerLeadsTo(t *testing.T) {
	const guard = `{"type":"field","inboundTag":["elarni-socks"],"ip":["192.0.2.0/30"],"outboundTag":"elarni-block"}`
	const lead = `{"type":"field","network":"tcp,udp","inboundTag":["elarni-socks"],`
	for _, tc := range []struct{ name, first, lead, want string }{
		{"another server", "vless", lead + `"outboundTag":"two"}`, "two"},
		{"a server after Direct", "freedom", lead + `"outboundTag":"two"}`, "two"},
		{"a balancer", "freedom", lead + `"balancerTag":"pool"}`, "two"},
		{"Direct", "vless", lead + `"outboundTag":"direct"}`, ""},
		{"no such outbound", "vless", lead + `"outboundTag":"gone"}`, ""},
		{"a list of sites", "vless", `{"type":"field","inboundTag":["elarni-socks"],"domain":["a.example"],"outboundTag":"two"}`, "one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"inbounds":[{"tag":"elarni-socks","protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[` +
				`{"tag":"one","protocol":"` + tc.first + `","settings":{}},` +
				`{"tag":"two","protocol":"vless","settings":{},"streamSettings":{"sockopt":{"dialerProxy":"hop"}}},` +
				`{"tag":"hop","protocol":"trojan","settings":{}},{"tag":"direct","protocol":"freedom"},{"tag":"elarni-block","protocol":"blackhole"}],` +
				`"routing":{"balancers":[{"tag":"pool","selector":["elarni-exact:two","elarni-exact:hop"]}],"rules":[` + guard + `,` + tc.lead + `]}}`
			text, _, err := linuxProbeConfig(raw, "socks5://127.0.0.1:10890")
			if tc.want == "" {
				if err == nil {
					t.Fatalf("accepted: %s", text)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Outbounds []struct{ Tag, Protocol string } `json:"outbounds"`
				Routing   struct {
					Balancers []any                          `json:"balancers"`
					Rules     []struct{ OutboundTag string } `json:"rules"`
				} `json:"routing"`
			}
			if err := json.Unmarshal([]byte(text), &config); err != nil {
				t.Fatal(err)
			}
			if len(config.Routing.Rules) != 1 || config.Routing.Rules[0].OutboundTag != tc.want || len(config.Routing.Balancers) != 0 {
				t.Fatalf("routing: %+v", config.Routing)
			}
			if config.Outbounds[0].Tag != tc.want {
				t.Fatalf("outbounds: %+v", config.Outbounds)
			}
			for _, outbound := range config.Outbounds {
				if outbound.Protocol == "freedom" || tc.want == "two" && outbound.Tag == "one" {
					t.Fatalf("an outbound the server does not need stayed: %+v", config.Outbounds)
				}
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

	// An unused loopback port.
	reservePort := func() int {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.Addr().(*net.TCPAddr).Port
	}
	// One for the probe listener, one closed port for the dummy VLESS server.
	probePort, closedPort := reservePort(), reservePort()

	type pingReply struct {
		Success bool                  `json:"success"`
		Error   string                `json:"error"`
		Data    *libxray.PingResponse `json:"data"`
	}
	// ping probes target through libXray.Invoke with a valid response contract.
	ping := func(config, proxy string, timeout int) (reply pingReply) {
		t.Helper()
		emptyBody := ""
		request, _ := json.Marshal(map[string]any{
			"apiVersion": 1,
			"method":     "ping",
			"payload": libxray.PingRequest{
				ConfigJSON:     config,
				Proxy:          proxy,
				URL:            target.URL,
				Method:         "GET",
				Mode:           "default",
				Timeout:        timeout,
				ExpectedStatus: http.StatusOK,
				ExpectedBody:   &emptyBody,
			},
		})
		if err := json.Unmarshal([]byte(libxray.Invoke(string(request))), &reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}

	attack := fmt.Sprintf(`{
		"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":%d}],
		"outbounds":[
			{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}},
			{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}
		],
		"observatory":{"subjectSelector":["direct"],"probeURL":%q,"probeInterval":"100ms"},
		"burstObservatory":{"subjectSelector":["direct"],"pingConfig":{"destination":%q,"interval":"100ms"}},
		"routing":{
			"domainStrategy":"AsIs",
			"balancers":[{"tag":"escape","selector":["direct"]}],
			"rules":[
				{"type":"field","network":"tcp,udp","outboundTag":"direct"},
				{"type":"field","network":"tcp,udp","balancerTag":"escape"}
			]
		}
	}`, probePort, closedPort, target.URL, target.URL)

	rewritten, rewrittenProxy, err := linuxProbeConfig(attack, fmt.Sprintf("socks5://127.0.0.1:%d", probePort))
	if err != nil {
		t.Fatalf("linuxProbeConfig failed: %v", err)
	}

	var decoded struct {
		Observatory      any `json:"observatory"`
		BurstObservatory any `json:"burstObservatory"`
		Outbounds        []struct {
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
	if decoded.Observatory != nil || decoded.BurstObservatory != nil {
		t.Fatalf("observatory sections survived: obs=%v burst=%v", decoded.Observatory, decoded.BurstObservatory)
	}
	if len(decoded.Outbounds) != 1 || decoded.Outbounds[0].Tag == "" || decoded.Outbounds[0].Protocol != "vless" {
		t.Fatalf("unreferenced secondary outbound survived: %+v", decoded.Outbounds)
	}
	if len(decoded.Routing.Balancers) != 0 || len(decoded.Routing.Rules) != 1 {
		t.Fatalf("caller routing rules or balancers survived: %+v", decoded.Routing)
	}
	rule := decoded.Routing.Rules[0]
	if len(rule.InboundTag) != 1 || rule.InboundTag[0] != "elarni-socks" ||
		rule.OutboundTag != decoded.Outbounds[0].Tag || rule.BalancerTag != "" {
		t.Fatalf("unexpected forced probe rule: %+v", rule)
	}

	// Chained dialerProxy outbounds must be preserved while observatory targeting them is still stripped.
	chained := fmt.Sprintf(`{
		"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":%d}],
		"outbounds":[
			{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":%d,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},"streamSettings":{"sockopt":{"dialerProxy":"fragment"}}},
			{"tag":"fragment","protocol":"freedom","settings":{"fragment":{"packets":"tlshello","length":"10-20","interval":"1-2"}}},
			{"tag":"unused-direct","protocol":"freedom"}
		],
		"observatory":{"subjectSelector":["fragment","unused-direct"],"probeURL":%q,"probeInterval":"100ms"}
	}`, probePort, closedPort, target.URL)
	chainedRewritten, _, err := linuxProbeConfig(chained, fmt.Sprintf("socks5://127.0.0.1:%d", probePort))
	if err != nil {
		t.Fatalf("chained linuxProbeConfig failed: %v", err)
	}
	var chainedDecoded struct {
		Observatory any `json:"observatory"`
		Outbounds   []struct {
			Tag string `json:"tag"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(chainedRewritten), &chainedDecoded); err != nil {
		t.Fatal(err)
	}
	if chainedDecoded.Observatory != nil {
		t.Fatalf("observatory survived on chained config: %v", chainedDecoded.Observatory)
	}
	if len(chainedDecoded.Outbounds) != 2 || chainedDecoded.Outbounds[0].Tag != "proxy" || chainedDecoded.Outbounds[1].Tag != "fragment" {
		t.Fatalf("unexpected chained outbounds: %+v", chainedDecoded.Outbounds)
	}

	// Execute the rewritten probe config through libXray.Invoke with a valid response contract:
	// Xray must start cleanly and fail trying to reach the closed VLESS primary rather than
	// rejecting the config or escaping through freedom/observatory to target.
	resp := ping(rewritten, rewrittenProxy, 2)
	if resp.Success || directHits.Load() != 0 {
		t.Fatalf("probe escaped to secondary freedom outbound: success=%v directHits=%d", resp.Success, directHits.Load())
	}
	if resp.Data == nil || resp.Data.Diagnostics == nil {
		t.Fatalf("probe failed before core diagnostics (error=%q): %+v", resp.Error, resp)
	}
	diag := resp.Data.Diagnostics
	if diag.Stage == "" || diag.Stage == "config" || diag.Stage == "core_start" || diag.Stage == "admission" || diag.Code == "invalid_response_contract" {
		t.Fatalf("probe failed before reaching primary outbound: stage=%q code=%q error=%q", diag.Stage, diag.Code, resp.Error)
	}

	// Positive control: a working primary HTTP proxy outbound reaches target through the rewritten config.
	var proxyHits atomic.Int32
	primaryProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if r.Method == http.MethodConnect {
			upstream, err := net.Dial("tcp", r.Host)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upstream.Close()
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			clientConn, _, err := hj.Hijack()
			if err != nil {
				_ = upstream.Close()
				return
			}
			_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(upstream, clientConn)
			}()
			go func() {
				defer upstream.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, upstream)
			}()
			return
		}
	}))
	defer primaryProxy.Close()

	primaryPort := primaryProxy.Listener.Addr().(*net.TCPAddr).Port
	goodProbePort := reservePort()

	goodConfig := fmt.Sprintf(`{
		"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":%d}],
		"outbounds":[
			{"protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}},
			{"tag":"direct","protocol":"freedom"}
		]
	}`, goodProbePort, primaryPort)
	goodRewritten, goodRewrittenProxy, err := linuxProbeConfig(goodConfig, fmt.Sprintf("socks5://127.0.0.1:%d", goodProbePort))
	if err != nil {
		t.Fatalf("positive linuxProbeConfig failed: %v", err)
	}
	goodResp := ping(goodRewritten, goodRewrittenProxy, 5)
	if !goodResp.Success || proxyHits.Load() == 0 || directHits.Load() == 0 {
		t.Fatalf("positive probe failed: success=%v err=%q proxyHits=%d targetHits=%d diag=%+v",
			goodResp.Success, goodResp.Error, proxyHits.Load(), directHits.Load(), goodResp.Data)
	}
}

// A same-user probe runs as root with the tunnel's mark: an XDNS server is refused there too, as
// the probe's server and as the hop its dialer goes through, while the same server as plain mKCP is
// probed.
func TestLinuxProbeRefusesXDNSServers(t *testing.T) {
	inbounds := []any{map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": 10890}}
	for name, outbounds := range linuxXDNSCandidates(t) {
		var server map[string]any
		for _, outbound := range outbounds {
			if candidate := outbound.(map[string]any); candidate["protocol"] == "vless" && server == nil {
				server = candidate
			}
		}
		hop := map[string]any{"tag": "xdns-hop"}
		for key, value := range server {
			if key != "tag" {
				hop[key] = value
			}
		}
		front := map[string]any{"tag": "front", "protocol": "vless", "settings": server["settings"],
			"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "xdns-hop"}}}
		for shape, graph := range map[string][]any{"server": {server}, "dialer hop": {front, hop}} {
			for _, masked := range []bool{false, true} {
				probed := graph
				if !masked {
					probed = withoutFinalMask(graph).([]any)
				}
				raw, err := json.Marshal(map[string]any{"inbounds": inbounds, "outbounds": probed})
				if err != nil {
					t.Fatal(err)
				}
				_, _, err = linuxProbeConfig(string(raw), "socks5://127.0.0.1:10890")
				if masked && err == nil {
					t.Errorf("%s as the probe's %s: admitted", name, shape)
				} else if !masked && err != nil {
					t.Errorf("%s as the probe's %s, as plain mKCP: refused: %v", name, shape, err)
				}
			}
		}
	}
}
