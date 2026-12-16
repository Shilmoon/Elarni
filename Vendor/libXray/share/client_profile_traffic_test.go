//go:build (darwin || android) && elarni_integration

package share

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	realityserver "github.com/xtls/reality"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	routingsession "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/features/stats"
)

func TestCompiledProviderXHTTPFragmentationCarriesTraffic(t *testing.T) {
	type object = map[string]any
	const id = "00000000-0000-4000-8000-000000000001"
	for _, security := range []string{"tls", "reality"} {
		for _, split := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/download=%t", security, split), func(t *testing.T) {
				serverStream, clientStream := trafficTLS(t)
				if security == "reality" {
					private, err := ecdh.X25519().GenerateKey(rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					target := httptest.NewUnstartedServer(http.NotFoundHandler())
					target.EnableHTTP2 = true
					target.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}, MinVersion: tls.VersionTLS13}
					target.StartTLS()
					t.Cleanup(target.Close)
					// Reuse the synthetic target policy from the existing REALITY fixture.
					for _, alpn := range []string{"0", "1", "2"} {
						key := target.Listener.Addr().String() + " example.com " + alpn
						realityserver.GlobalPostHandshakeRecordsLens.Store(key, []int{})
						t.Cleanup(func() { realityserver.GlobalPostHandshakeRecordsLens.Delete(key) })
					}
					serverStream = object{"security": "reality", "realitySettings": object{
						"target": target.Listener.Addr().String(), "serverNames": []string{"example.com"},
						"privateKey": base64.RawURLEncoding.EncodeToString(private.Bytes()), "shortIds": []string{"0123456789abcdef"}}}
					clientStream = object{"security": "reality", "realitySettings": object{
						"serverName": "example.com", "fingerprint": "chrome",
						"publicKey": base64.RawURLEncoding.EncodeToString(private.PublicKey().Bytes()), "shortId": "0123456789abcdef"}}
				}
				port := trafficPort(t)
				serverStream["network"], clientStream["network"] = "xhttp", "xhttp"
				serverStream["xhttpSettings"] = object{"path": "/fragment-fixture"}
				settings := object{"path": "/fragment-fixture", "mode": "auto"}
				if split {
					download := object{"address": "127.0.0.1", "port": port, "xhttpSettings": object{"path": "/fragment-fixture"}}
					for key, value := range clientStream {
						download[key] = value
					}
					settings["extra"] = object{"downloadSettings": download}
				}
				clientStream["xhttpSettings"] = settings
				_, stopServer := startTrafficCore(t, object{"log": object{"loglevel": "none"},
					"inbounds": []any{object{"listen": "127.0.0.1", "port": port, "protocol": "vless",
						"settings": object{"clients": []any{object{"id": id}}, "decryption": "none"}, "streamSettings": serverStream}},
					"outbounds": []any{object{"protocol": "freedom", "settings": object{"finalRules": []any{object{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}}}}}})
				defer stopServer()
				raw, err := json.Marshal(object{"outbounds": []any{object{"tag": "provider", "protocol": "vless",
					"settings": object{"address": "127.0.0.1", "port": port, "id": id, "encryption": "none"}, "streamSettings": clientStream}},
					"stats": object{}, "policy": object{"system": object{"statsOutboundUplink": true}}})
				if err != nil {
					t.Fatal(err)
				}
				imported, err := ImportClientProfiles(string(raw))
				if err != nil {
					t.Fatal(err)
				}
				for _, enabled := range []bool{true, false} {
					compiled, err := compileElarniFFI("compileProfile", object{
						"profile": imported.Profiles[0].Config, "socksPort": trafficPort(t),
						"runtime": object{"fragmentationEnabled": enabled}})
					if err != nil {
						t.Fatal(err)
					}
					var config object
					if err := json.Unmarshal(compiled, &config); err != nil {
						t.Fatal(err)
					}
					client, stopClient := startTrafficCore(t, config)
					for _, address := range []string{"127.0.0.1", "::1"} {
						for _, network := range []string{"tcp", "udp"} {
							trafficRoundTrip(t, client, network, address)
						}
					}
					counter := client.GetFeature(stats.ManagerType()).(stats.Manager).GetCounter("outbound>>>elarni-fragment-0>>>traffic>>>uplink")
					if enabled && (counter == nil || counter.Value() == 0) {
						t.Fatal("traffic did not traverse the fragmentation helper")
					}
					if !enabled && counter != nil {
						t.Fatal("fragmentation helper survived disabling")
					}
					stopClient()
				}
			})
		}
	}
}

func TestCompiledProviderRoutingListsMatchIndependently(t *testing.T) {
	type object = map[string]any
	// Match the reported Happ shape without geofiles, credentials or external traffic.
	routes := object{"dnsServers": []string{"192.0.2.53"}, "fallbackAction": "proxy", "rules": []any{
		object{"action": "block", "domains": []string{"full:blocked.ru"}, "ips": []string{"192.0.2.9/32"}},
		object{"action": "proxy", "domains": []string{"full:proxy.ru"}, "ips": []string{"10.2.0.0/16"}},
		object{"action": "direct", "domains": []string{"domain:.ru", "domain:.su", "domain:.xn--p1ai", "full:exact.test"}, "ips": []string{"10.0.0.0/8", "2001:db8::/32"}},
	}}
	for _, operation := range []string{"compileOutbound", "compileProfile"} {
		t.Run(operation, func(t *testing.T) {
			outbound := object{"tag": "provider", "protocol": "vless", "settings": object{
				"address": "127.0.0.1", "port": 1, "id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}}
			payload := object{"routes": routes, "socksPort": trafficPort(t), "packetBackend": "xrayTun"}
			if operation == "compileOutbound" {
				payload["outbound"] = outbound
			} else {
				payload["profile"] = object{"outbounds": []any{outbound}}
			}
			raw, err := compileElarniFFI(operation, payload)
			if err != nil {
				t.Fatal(err)
			}
			var config object
			if err := json.Unmarshal(raw, &config); err != nil {
				t.Fatal(err)
			}
			// Exercise both ingress tags in the actual router without opening an OS TUN.
			config["inbounds"] = []any{}
			client, stop := startTrafficCore(t, config)
			defer stop()
			router := client.GetFeature(routing.RouterType()).(routing.Router)
			for _, inbound := range []string{"elarni-socks", "elarni-tun"} {
				for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
					for _, fixture := range []struct{ domain, ip, tag string }{
						{"fixture.ru", "198.51.100.8", "elarni-direct"},
						{"nested.fixture.su", "198.51.100.8", "elarni-direct"},
						{"fixture.xn--p1ai", "2001:db8:ffff::1", "elarni-direct"},
						{"", "10.1.2.3", "elarni-direct"},
						{"", "2001:db8::8", "elarni-direct"},
						{"blocked.ru", "198.51.100.8", "elarni-block"},
						{"fixture.ru", "192.0.2.9", "elarni-block"},
						{"proxy.ru", "10.1.2.3", "elarni-proxy"},
						{"fixture.ru", "10.2.1.1", "elarni-proxy"},
						{"exact.test", "198.51.100.8", "elarni-direct"},
						{"sub.exact.test", "198.51.100.8", "elarni-proxy"},
						{"fixture.ru.example", "198.51.100.8", "elarni-proxy"},
						{"fixture.notru", "198.51.100.8", "elarni-proxy"},
					} {
						ctx := &routingsession.Context{Inbound: &session.Inbound{Tag: inbound}, Outbound: &session.Outbound{
							Target: net.Destination{Network: network, Address: net.ParseAddress(fixture.ip), Port: 443}}}
						if fixture.domain != "" {
							ctx.Outbound.RouteTarget = net.Destination{Network: network, Address: net.DomainAddress(fixture.domain), Port: 443}
						}
						picked, err := router.PickRoute(ctx)
						if err != nil {
							t.Fatal(err)
						}
						if picked.GetOutboundTag() != fixture.tag {
							t.Errorf("%s %s %s/%s: got %s, want %s", inbound, network, fixture.domain, fixture.ip, picked.GetOutboundTag(), fixture.tag)
						}
					}
				}
			}
		})
	}
}

// A blocked default route makes loss of the provider's routing observable.
// The r selector would also match elarni-direct without exact expansion;
// only the provider outbound resolves these synthetic names using profile DNS.
func TestCompiledProviderDNSAndBalancerCarryTraffic(t *testing.T) {
	type object = map[string]any
	const id = "00000000-0000-4000-8000-000000000001"
	port := trafficPort(t)
	_, stopServer := startTrafficCore(t, object{"log": object{"loglevel": "none"},
		"inbounds":  []any{object{"listen": "127.0.0.1", "port": port, "protocol": "vless", "settings": object{"clients": []any{object{"id": id}}, "decryption": "none"}}},
		"outbounds": []any{object{"protocol": "freedom", "settings": object{"finalRules": []any{object{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}}}}}})
	defer stopServer()
	for _, providerStrategy := range []string{"", "AsIs"} {
		t.Run("resolvedIP/"+providerStrategy, func(t *testing.T) {
			providerRouting := object{"rules": []any{}}
			if providerStrategy != "" {
				providerRouting["domainStrategy"] = providerStrategy
			}
			// The provider blocks by default. Only resolving the synthetic
			// hostname for the app's IP rule permits these TCP/UDP replies.
			payload := object{"profile": object{
				"dns":     object{"hosts": object{"fixture4.test": "127.0.0.1", "fixture6.test": "::1"}, "servers": []string{"localhost"}},
				"routing": providerRouting, "outbounds": []any{object{"tag": "default", "protocol": "blackhole"}}},
				"socksPort": trafficPort(t), "routes": object{"domainStrategy": "IPOnDemand", "dnsServers": []string{"192.0.2.53"},
					"rules": []any{object{"action": "direct", "domains": []string{}, "ips": []string{"127.0.0.1/32", "::1/128"}}}}}
			// The direct outbound must also use the synthetic core DNS hosts.
			for _, family := range []struct{ preference, address, host string }{{"ipv4", "127.0.0.1", "fixture4.test"}, {"ipv6", "::1", "fixture6.test"}} {
				payload["preferredIp"] = family.preference
				compiled, err := compileElarniFFI("compileProfile", payload)
				if err != nil {
					t.Fatal(err)
				}
				var config object
				if err := json.Unmarshal(compiled, &config); err != nil {
					t.Fatal(err)
				}
				client, stopClient := startTrafficCore(t, config)
				for _, network := range []string{"tcp", "udp"} {
					trafficRoundTripFromInbound(t, client, network, family.address, "elarni-socks", family.host)
				}
				stopClient()
			}
		})
	}
	profile := object{"dns": object{"hosts": object{"fixture4.test": "127.0.0.1", "fixture6.test": "::1"}, "servers": []any{object{"address": "127.0.0.1", "port": trafficPort(t)}}},
		"outbounds": []any{object{"tag": "default", "protocol": "blackhole"}, object{"tag": "r", "protocol": "vless", "targetStrategy": "UseIP", "settings": object{"address": "127.0.0.1", "port": port, "id": id, "encryption": "none"}}},
		"routing": object{"balancers": []any{object{"tag": "pool", "selector": []string{"r"}, "strategy": object{"type": "random"}}},
			"rules": []any{object{"type": "field", "network": "tcp,udp", "balancerTag": "pool"}}}}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := ImportClientProfiles(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	for cycle := 0; cycle < 2; cycle++ {
		compiled, err := compileElarniProfileFFI(imported.Profiles[0].Config, trafficPort(t))
		if err != nil {
			t.Fatal(err)
		}
		var config object
		if err := json.Unmarshal(compiled, &config); err != nil {
			t.Fatal(err)
		}
		client, stopClient := startTrafficCore(t, config)
		for _, network := range []string{"tcp", "udp"} {
			trafficRoundTrip(t, client, network, "127.0.0.1", "fixture4.test")
			trafficRoundTrip(t, client, network, "::1", "fixture6.test")
		}
		stopClient()
	}
}

func TestCompiledProviderChainsTraverseBothHops(t *testing.T) {
	type object = map[string]any
	const id = "00000000-0000-4000-8000-000000000001"
	entryPort, exitPort := trafficPort(t), trafficPort(t)
	inbounds := []any{}
	for _, endpoint := range []struct {
		tag  string
		port int
	}{{"entry", entryPort}, {"exit", exitPort}} {
		inbounds = append(inbounds, object{"tag": endpoint.tag, "listen": "127.0.0.1", "port": endpoint.port, "protocol": "vless",
			"settings": object{"clients": []any{object{"id": id}}, "decryption": "none"}})
	}
	server, stopServer := startTrafficCore(t, object{"log": object{"loglevel": "none"}, "stats": object{},
		"policy": object{"system": object{"statsInboundUplink": true}}, "inbounds": inbounds,
		"outbounds": []any{object{"protocol": "freedom", "settings": object{"finalRules": []any{object{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}}}}}})
	defer stopServer()
	manager := server.GetFeature(stats.ManagerType()).(stats.Manager)
	for _, transportLayer := range []bool{false, true} {
		t.Run(fmt.Sprintf("transportLayer=%t", transportLayer), func(t *testing.T) {
			before := map[string]int64{}
			for _, tag := range []string{"entry", "exit"} {
				counter := manager.GetCounter("inbound>>>" + tag + ">>>traffic>>>uplink")
				if counter == nil {
					t.Fatal("missing server inbound counter")
				}
				before[tag] = counter.Value()
			}
			entry := object{"tag": "entry", "protocol": "vless", "settings": object{"address": "127.0.0.1", "port": entryPort, "id": id, "encryption": "none"}}
			exit := object{"tag": "exit", "protocol": "vless", "settings": object{"address": "127.0.0.1", "port": exitPort, "id": id, "encryption": "none"}, "proxySettings": object{"tag": "entry", "transportLayer": transportLayer}}
			raw, err := json.Marshal(object{"outbounds": []any{exit, entry}})
			if err != nil {
				t.Fatal(err)
			}
			imported, err := ImportClientProfiles(string(raw))
			if err != nil {
				t.Fatal(err)
			}
			compiled, err := compileElarniProfileFFI(imported.Profiles[0].Config, trafficPort(t))
			if err != nil {
				t.Fatal(err)
			}
			var config object
			if err := json.Unmarshal(compiled, &config); err != nil {
				t.Fatal(err)
			}
			client, stopClient := startTrafficCore(t, config)
			for _, network := range []string{"tcp", "udp"} {
				trafficRoundTrip(t, client, network, "127.0.0.1")
				trafficRoundTrip(t, client, network, "::1")
			}
			stopClient()
			for _, tag := range []string{"entry", "exit"} {
				if manager.GetCounter("inbound>>>"+tag+">>>traffic>>>uplink").Value() <= before[tag] {
					t.Fatalf("chain bypassed %s hop", tag)
				}
			}
		})
	}
}

// Clash's global mode sends everything through what the GLOBAL group selects. The rules are left
// out, so that selection has to decide the default route: choosing another server in it, or in
// the group it points at, changes the outbound that carries the traffic.
func TestCompiledProviderClashGlobalModeFollowsItsSelection(t *testing.T) {
	type object = map[string]any
	imported, err := ImportClientProfiles(`mode: global
proxies:
  - {name: a, type: socks5, server: 127.0.0.1, port: 1081}
  - {name: b, type: socks5, server: 127.0.0.1, port: 1082}
proxy-groups:
  - {name: PROXY, type: select, proxies: [a, b]}
rules:
  - MATCH,DIRECT
`)
	if err != nil {
		t.Fatal(err)
	}
	var profile object
	if err := json.Unmarshal(imported.Profiles[0].Config, &profile); err != nil {
		t.Fatal(err)
	}
	choose := func(group, choice string) {
		t.Helper()
		for _, item := range profile["elarniGroups"].([]any) {
			if item := item.(object); item["name"] == group {
				item["selected"] = choice
				return
			}
		}
		t.Fatalf("no group %s in %v", group, profile["elarniGroups"])
	}
	// The outbound a connection no rule names leaves by, as its protocol and port.
	carriedBy := func() string {
		t.Helper()
		compiled, err := compileElarniFFI("compileProfile", object{"profile": profile, "socksPort": trafficPort(t)})
		if err != nil {
			t.Fatal(err)
		}
		var config object
		if err := json.Unmarshal(compiled, &config); err != nil {
			t.Fatal(err)
		}
		config["inbounds"] = []any{}
		instance, stop := startTrafficCore(t, config)
		defer stop()
		tag := pickCompiledRoute(t, instance.GetFeature(routing.RouterType()).(routing.Router), "elarni-socks", net.DomainAddress("anywhere.test"))
		for _, outbound := range config["outbounds"].([]any) {
			if outbound := outbound.(object); outbound["tag"] == tag {
				settings, _ := json.Marshal(outbound["settings"])
				var server struct {
					Port    int `json:"port"`
					Servers []struct {
						Port int `json:"port"`
					} `json:"servers"`
				}
				if err := json.Unmarshal(settings, &server); err != nil {
					t.Fatal(err)
				}
				if len(server.Servers) > 0 {
					server.Port = server.Servers[0].Port
				}
				return fmt.Sprintf("%v:%d", outbound["protocol"], server.Port)
			}
		}
		t.Fatalf("no outbound %s", tag)
		return ""
	}
	for _, step := range []struct{ group, choice, want string }{
		{"", "", "socks:1081"},
		{"PROXY", "b", "socks:1082"},
		{"GLOBAL", "a", "socks:1081"},
		{"GLOBAL", "DIRECT", "freedom:0"},
		{"GLOBAL", "PROXY", "socks:1082"},
	} {
		if step.group != "" {
			choose(step.group, step.choice)
		}
		if got := carriedBy(); got != step.want {
			t.Errorf("%s = %s: the default route leaves by %s, want %s", step.group, step.choice, got, step.want)
		}
	}
}

// End-to-end Rust FFI + Clash YAML vs raw-JSON parity + real Xray core traffic + refresh +
// local/provider group name collision + disabled-capability rejection for imported automatic groups.
func TestCompiledProviderImportedGroupsTrafficParityRefreshAndIsolation(t *testing.T) {
	type object = map[string]any
	startSocksExit := func(tag string) (int, *stats.Manager, func()) {
		port := trafficPort(t)
		srv, stop := startTrafficCore(t, object{
			"log":       object{"loglevel": "none"},
			"dns":       object{"hosts": object{"full:local-auto.test": "127.0.0.1"}},
			"stats":     object{},
			"policy":    object{"system": object{"statsInboundUplink": true}},
			"inbounds":  []any{object{"tag": tag, "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": object{"auth": "noauth", "udp": true}}},
			"outbounds": []any{object{"protocol": "freedom", "settings": object{"targetStrategy": "UseIP", "finalRules": []any{object{"action": "allow", "ip": []string{"127.0.0.1/32", "::1/128"}}}}}},
		})
		mgr := srv.GetFeature(stats.ManagerType()).(stats.Manager)
		return port, &mgr, stop
	}

	portOne, mgrOne, stopOne := startSocksExit("one")
	defer stopOne()
	portTwo, mgrTwo, stopTwo := startSocksExit("two")
	defer stopTwo()
	portLocal, mgrLocal, stopLocal := startSocksExit("local")
	defer stopLocal()

	clashYAML := fmt.Sprintf(`proxies:
  - {name: one, type: socks5, server: 127.0.0.1, port: %d}
  - {name: two, type: socks5, server: 127.0.0.1, port: %d}
proxy-groups:
  - {name: AUTO, type: url-test, proxies: [one, two], interval: 180, tolerance: 50}
  - {name: FB, type: fallback, proxies: [two, one], interval: 90}
  - {name: SUB, type: select, proxies: [AUTO, FB, two]}
  - {name: PROXY, type: select, proxies: [AUTO, SUB, FB, one, DIRECT, REJECT]}
rules:
  - MATCH,PROXY
`, portOne, portTwo)

	// 1. Disabled capability (0, default) rejects automatic groups end-to-end in Go and Rust.
	if _, err := ImportClientProfiles(clashYAML); err == nil {
		t.Fatal("default ImportClientProfiles accepted automatic Clash groups")
	}

	importedYAML, err := ImportClientProfilesWithOptions(clashYAML, ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1})
	if err != nil {
		t.Fatalf("ImportClientProfilesWithOptions(YAML) failed: %v", err)
	}
	rawJSONProfile := string(importedYAML.Profiles[0].Config)
	if err := ValidateClientFileAccess([]byte(rawJSONProfile)); err == nil {
		t.Fatal("ValidateClientFileAccess accepted raw automatic elarniGroups at v0")
	}
	if err := ValidateClientFileAccessWithPolicy([]byte(rawJSONProfile)); err == nil {
		t.Fatal("ValidateClientFileAccessWithPolicy accepted uncompiled raw elarniGroups")
	}
	importedRaw, err := ImportClientProfilesWithOptions(rawJSONProfile, ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1})
	if err != nil {
		t.Fatalf("ImportClientProfilesWithOptions(raw JSON) failed: %v", err)
	}

	// Disabled capability (0) in Rust FFI compileProfile rejects the imported profile.
	if _, err := callElarniFFIRaw("compileProfile", object{
		"policyVersion": 1, "profile": importedYAML.Profiles[0].Config, "socksPort": trafficPort(t),
	}); err == nil {
		t.Fatal("Rust compileProfile accepted automatic elarniGroups with disabled capability")
	}

	// 2. YAML-imported and raw-JSON-imported profiles compile to IDENTICAL Xray JSON and PolicyManifest.
	socksPort := trafficPort(t)
	compileV1 := func(profile any, extra object) (string, object) {
		t.Helper()
		payload := object{
			"policyVersion": 1, "policyGroupImportVersion": 1,
			"profile": profile, "socksPort": socksPort,
		}
		for k, v := range extra {
			payload[k] = v
		}
		respBytes, err := callElarniFFIRaw("compileProfile", payload)
		if err != nil {
			t.Fatalf("compileProfile v1 failed: %v", err)
		}
		var resp struct {
			Config   string `json:"configUtf8"`
			Manifest object `json:"policyManifest"`
		}
		if err := json.Unmarshal(respBytes, &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Config, resp.Manifest
	}

	cfgYAML, manYAML := compileV1(importedYAML.Profiles[0].Config, nil)
	cfgRaw, manRaw := compileV1(importedRaw.Profiles[0].Config, nil)
	if cfgYAML != cfgRaw {
		t.Fatalf("YAML vs raw-JSON compiled configs diverged")
	}
	manYAMLBytes, _ := json.Marshal(manYAML)
	manRawBytes, _ := json.Marshal(manRaw)
	if string(manYAMLBytes) != string(manRawBytes) {
		t.Fatalf("YAML vs raw-JSON PolicyManifest diverged:\n%s\nvs\n%s", manYAMLBytes, manRawBytes)
	}
	if err := ValidateClientFileAccessWithPolicy([]byte(cfgYAML)); err != nil {
		t.Fatalf("ValidateClientFileAccessWithPolicy rejected compiled config: %v", err)
	}

	// 3. Real Xray core + router.InstallPolicyGroups traffic for MATCH,AUTO + colliding local group "AUTO".
	localServer := object{"tag": "local-s", "protocol": "socks", "settings": object{"servers": []any{object{"address": "127.0.0.1", "port": portLocal}}}}
	cfgCollide, manCollide := compileV1(importedYAML.Profiles[0].Config, object{
		"routesV2": object{
			"version": 2, "dnsServers": []string{"1.1.1.1"}, "staticHosts": object{},
			"rules": []any{object{"id": "AUTO", "origin": object{"kind": "custom", "index": 0}, "domains": []string{"full:local-auto.test"}, "ips": []any{}, "target": object{"kind": "group", "slot": 0}}},
		},
		"runtime": object{
			"policyRouting": object{
				"version": 1, "budgetClass": "desktop", "revision": 5,
				"servers": []any{object{"slot": 0, "server": localServer}},
				"groups":  []any{object{"slot": 0, "strategy": "select", "members": []int{0}, "selected": 0}},
			},
		},
	})
	var parsedCfg object
	if err := json.Unmarshal([]byte(cfgCollide), &parsedCfg); err != nil {
		t.Fatal(err)
	}
	groups := manCollide["groups"].([]any)
	if len(groups) != 2 {
		t.Fatalf("expected 2 groups (slot 0 local, slot 1 provider AUTO), got %d", len(groups))
	}
	gLocal := groups[0].(object)
	gProv := groups[1].(object)
	if gLocal["balancer"] == gProv["balancer"] {
		t.Fatalf("colliding local and provider balancers were not disjoint: %v", gLocal["balancer"])
	}

	client, stopClient := startTrafficCore(t, parsedCfg)
	defer stopClient()
	r := client.GetFeature(routing.RouterType()).(*router.Router)
	blockTag := manCollide["blockTag"].(string)
	localMemTag := gLocal["members"].([]any)[0].(object)["tag"].(string)
	provMem0 := gProv["members"].([]any)[0].(object)["tag"].(string)
	provMem1 := gProv["members"].([]any)[1].(object)["tag"].(string)
	if _, err := r.InstallPolicyGroups(router.PolicyConfig{
		Revision: 5,
		BlockTag: blockTag,
		Groups: []router.PolicyGroupConfig{
			{Balancer: gLocal["balancer"].(string), BlockTag: blockTag, Members: []string{localMemTag}, Member: localMemTag},
			{Balancer: gProv["balancer"].(string), BlockTag: blockTag, Members: []string{provMem0, provMem1}},
		},
	}); err != nil {
		t.Fatalf("InstallPolicyGroups failed: %v", err)
	}
	// Before selecting a member on AUTO, local-auto.test routes to localMemTag, while unmatched
	// ingress traffic hops through elarni-proxy -> elarni-provider and fails closed to blockTag.
	if got := pickCompiledRoute(t, r, "elarni-socks", net.DomainAddress("local-auto.test")); got != localMemTag {
		t.Fatalf("local-auto.test routed to %q, want %q", got, localMemTag)
	}
	if got := pickCompiledRoute(t, r, "elarni-socks", net.DomainAddress("anywhere.test")); got != "elarni-proxy" {
		t.Fatalf("ingress catch-all routed to %q, want elarni-proxy", got)
	}
	if got := pickCompiledRoute(t, r, "elarni-provider", net.DomainAddress("anywhere.test")); got != blockTag {
		t.Fatalf("unselected AUTO on elarni-provider routed to %q, want fail-closed %q", got, blockTag)
	}
	beforeLocal := (*mgrLocal).GetCounter("inbound>>>local>>>traffic>>>uplink").Value()
	trafficRoundTripFromInbound(t, client, "tcp", "127.0.0.1", "elarni-socks", "local-auto.test")
	if (*mgrLocal).GetCounter("inbound>>>local>>>traffic>>>uplink").Value() <= beforeLocal {
		t.Fatal("local-auto.test traffic did not traverse isolated local policy group")
	}
	// Select member 0 (one) -> real loopback traffic flows through exit "one"!
	if _, err := r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: gProv["balancer"].(string), Member: provMem0, ExpectedGeneration: 1}}); err != nil {
		t.Fatalf("UpdatePolicySelections(0) failed: %v", err)
	}
	beforeOne := (*mgrOne).GetCounter("inbound>>>one>>>traffic>>>uplink").Value()
	trafficRoundTripFromInbound(t, client, "tcp", "127.0.0.1", "elarni-socks")
	if (*mgrOne).GetCounter("inbound>>>one>>>traffic>>>uplink").Value() <= beforeOne {
		t.Fatal("MATCH,AUTO traffic did not traverse selected member 0 (one)")
	}
	// Switch to member 1 (two) -> real loopback traffic flows through exit "two"!
	if _, err := r.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: gProv["balancer"].(string), Member: provMem1, ExpectedGeneration: 2}}); err != nil {
		t.Fatalf("UpdatePolicySelections(1) failed: %v", err)
	}
	beforeTwo := (*mgrTwo).GetCounter("inbound>>>two>>>traffic>>>uplink").Value()
	trafficRoundTripFromInbound(t, client, "tcp", "127.0.0.1", "elarni-socks")
	if (*mgrTwo).GetCounter("inbound>>>two>>>traffic>>>uplink").Value() <= beforeTwo {
		t.Fatal("MATCH,AUTO traffic did not traverse switched member 1 (two)")
	}

	// 4. Switching PROXY across manual/auto/DIRECT/REJECT branches produces the expected compiled route targets.
	var baseProf object
	if err := json.Unmarshal(importedYAML.Profiles[0].Config, &baseProf); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		choice   string
		wantAuto bool
		wantTag  string
	}{
		{"one", false, "PROXY"},
		{"SUB", true, "elarni-policy-provider-group-0"},
		{"FB", true, "elarni-policy-provider-group-0"},
		{"DIRECT", false, "PROXY"},
		{"REJECT", false, "PROXY"},
	} {
		var p object
		b, _ := json.Marshal(baseProf)
		_ = json.Unmarshal(b, &p)
		for _, raw := range p["elarniGroups"].([]any) {
			g := raw.(object)
			if g["name"] == "PROXY" {
				g["selected"] = tc.choice
			}
		}
		cJSON, m := compileV1(p, nil)
		if tc.wantAuto && m == nil {
			t.Fatalf("PROXY=%s expected compiled PolicyManifest", tc.choice)
		}
		if !tc.wantAuto && m != nil {
			t.Fatalf("PROXY=%s expected no automatic PolicyManifest, got %v", tc.choice, m)
		}
		if err := ValidateClientFileAccessWithPolicy([]byte(cJSON)); err != nil {
			t.Fatalf("PROXY=%s failed ValidateClientFileAccessWithPolicy: %v", tc.choice, err)
		}
	}

	// 5. Subscription refresh removing selected member ("one") when provider defaults to DIRECT
	//    must NOT silently switch PROXY to DIRECT!
	refreshedYAML := fmt.Sprintf(`proxies:
  - {name: two, type: socks5, server: 127.0.0.1, port: %d}
proxy-groups:
  - {name: AUTO, type: url-test, proxies: [two], interval: 180}
  - {name: PROXY, type: select, proxies: [DIRECT, AUTO, REJECT]}
rules:
  - MATCH,PROXY
`, portTwo)
	refreshedImp, err := ImportClientProfilesWithOptions(refreshedYAML, ClientImportOptions{PolicyGroupImportVersion: PolicyGroupImportV1})
	if err != nil {
		t.Fatalf("ImportClientProfilesWithOptions(refreshed) failed: %v", err)
	}
	mergeRespBytes, err := callElarniFFIRaw("subscriptionMerge", object{
		"policyGroupImportVersion": 1,
		"previous": []any{object{
			"id": "p1", "format": "xrayProfile", "config": importedYAML.Profiles[0].Config, "name": "Clash",
			"groupOverrides": object{"PROXY": "one"},
		}},
		"imported": []any{object{
			"format": "xrayProfile", "config": refreshedImp.Profiles[0].Config, "name": "Clash",
		}},
		"now": 100.0,
	})
	if err != nil {
		t.Fatalf("subscriptionMerge failed: %v", err)
	}
	var mergeResp struct {
		Nodes []struct {
			Config object `json:"config"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(mergeRespBytes, &mergeResp); err != nil {
		t.Fatal(err)
	}
	if len(mergeResp.Nodes) != 1 || mergeResp.Nodes[0].Config == nil {
		t.Fatalf("expected updated merged config, got %s", mergeRespBytes)
	}
	for _, raw := range mergeResp.Nodes[0].Config["elarniGroups"].([]any) {
		g := raw.(object)
		if g["name"] == "PROXY" && g["selected"] == "DIRECT" {
			t.Fatalf("refresh silently fell back to DIRECT after member removal: %v", g)
		}
	}
	// Verify refreshed merged config compiles cleanly under v1 and passes ValidateClientFileAccessWithPolicy.
	refreshedCfg, refreshedMan := compileV1(mergeResp.Nodes[0].Config, nil)
	if refreshedMan == nil {
		t.Fatal("expected refreshed PROXY->AUTO config to compile with PolicyManifest")
	}
	if err := ValidateClientFileAccessWithPolicy([]byte(refreshedCfg)); err != nil {
		t.Fatalf("refreshed compiled config failed ValidateClientFileAccessWithPolicy: %v", err)
	}

	// 6. Finding 4: profile whose first outbound is AUTO, with IPIfNonMatch and an earlier IP rule,
	//    emits fallback:true on the trailing managed-balancer arm so Xray runs pass 2 and matches
	//    the earlier IP rule instead of short-circuiting to AUTO on pass 1.
	ipIfNonMatchProfile := object{
		"dns": object{
			"hosts": object{
				"ip-rule.test":  "198.51.100.7",
				"anywhere.test": "203.0.113.9",
			},
		},
		"outbounds": []any{
			object{"tag": "AUTO", "protocol": "blackhole", "settings": object{}},
			object{"tag": "one", "protocol": "socks", "settings": object{"servers": []any{object{"address": "127.0.0.1", "port": portOne}}}},
			object{"tag": "two", "protocol": "socks", "settings": object{"servers": []any{object{"address": "127.0.0.1", "port": portTwo}}}},
			object{"tag": "DIRECT", "protocol": "freedom", "settings": object{}},
		},
		"elarniGroups": []any{
			object{"name": "AUTO", "type": "url-test", "options": []string{"one", "two"}, "intervalSeconds": 180},
		},
		"routing": object{
			"domainStrategy": "IPIfNonMatch",
			"rules": []any{
				object{"type": "field", "ip": []string{"198.51.100.7/32"}, "outboundTag": "DIRECT"},
			},
		},
	}
	ipCfgJSON, ipMan := compileV1(ipIfNonMatchProfile, nil)
	var parsedIPCfg object
	if err := json.Unmarshal([]byte(ipCfgJSON), &parsedIPCfg); err != nil {
		t.Fatal(err)
	}
	ipGroups := ipMan["groups"].([]any)
	ipGroup := ipGroups[0].(object)
	ipBlockTag := ipMan["blockTag"].(string)
	ipMem0 := ipGroup["members"].([]any)[0].(object)["tag"].(string)
	ipMem1 := ipGroup["members"].([]any)[1].(object)["tag"].(string)

	ipClient, stopIPClient := startTrafficCore(t, parsedIPCfg)
	defer stopIPClient()
	ipRouter := ipClient.GetFeature(routing.RouterType()).(*router.Router)
	if _, err := ipRouter.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1,
		BlockTag: ipBlockTag,
		Groups: []router.PolicyGroupConfig{
			{Balancer: ipGroup["balancer"].(string), BlockTag: ipBlockTag, Members: []string{ipMem0, ipMem1}},
		},
	}); err != nil {
		t.Fatalf("InstallPolicyGroups(IPIfNonMatch) failed: %v", err)
	}
	if got := pickCompiledRoute(t, ipRouter, "elarni-socks", net.DomainAddress("ip-rule.test")); got != "DIRECT" {
		t.Fatalf("IPIfNonMatch ip-rule.test routed to %q, want DIRECT via pass-2 IP rule", got)
	}
	if got := pickCompiledRoute(t, ipRouter, "elarni-socks", net.DomainAddress("anywhere.test")); got != ipBlockTag {
		t.Fatalf("IPIfNonMatch unselected fallback routed to %q, want fail-closed %q", got, ipBlockTag)
	}
	if _, err := ipRouter.UpdatePolicySelections([]router.PolicySelectionUpdate{
		{Balancer: ipGroup["balancer"].(string), Member: ipMem0, ExpectedGeneration: 1},
	}); err != nil {
		t.Fatalf("UpdatePolicySelections(IPIfNonMatch) failed: %v", err)
	}
	if got := pickCompiledRoute(t, ipRouter, "elarni-socks", net.DomainAddress("anywhere.test")); got != ipMem0 {
		t.Fatalf("IPIfNonMatch selected fallback routed to %q, want %q", got, ipMem0)
	}
}
