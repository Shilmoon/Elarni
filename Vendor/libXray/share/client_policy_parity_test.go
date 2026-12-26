package share

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// Embedded because check-android runs the test binary on a device, away from testdata/.
//
//go:embed testdata/provider_policy_cases.json
var providerPolicyCasesJSON []byte

type providerPolicyCorpus struct {
	ECHConfigList []struct {
		Name        string `json:"name"`
		Value       string `json:"value"`
		RepeatCount int    `json:"repeatCount"`
		Accept      bool   `json:"accept"`
	} `json:"echConfigList"`
	FinalmaskAndTransport []struct {
		Name   string `json:"name"`
		Value  any    `json:"value"`
		Accept bool   `json:"accept"`
	} `json:"finalmaskAndTransport"`
	ObservatoryURL []struct {
		Name   string `json:"name"`
		Value  string `json:"value"`
		Accept bool   `json:"accept"`
	} `json:"observatoryUrl"`
	ObservatoryDuration []struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Value  any    `json:"value"`
		Accept bool   `json:"accept"`
	} `json:"observatoryDuration"`
	ObservatorySection []struct {
		Name                   string         `json:"name"`
		Section                string         `json:"section"`
		Outbounds              []any          `json:"outbounds"`
		Value                  map[string]any `json:"value"`
		Accept                 bool           `json:"accept"`
		AcceptStrict           *bool          `json:"acceptStrict"`
		WantRewrittenSelectors []string       `json:"wantRewrittenSelectors"`
	} `json:"observatorySection"`
	PolicyCases []struct {
		Name   string `json:"name"`
		Value  any    `json:"value"`
		Accept bool   `json:"accept"`
	} `json:"policyCases"`
}

func TestProviderPolicyListsEmbeddedAndCaseSemantics(t *testing.T) {
	toSet := func(items ...string) map[string]bool {
		m := make(map[string]bool, len(items))
		for _, item := range items {
			m[item] = true
		}
		return m
	}
	for name, tc := range map[string]struct {
		got, want map[string]bool
	}{
		"safeTCPFinalMasks":       {safeTCPFinalMasks, toSet("filter", "fragment", "header-custom", "sudoku", "xmc")},
		"safeUDPFinalMasks":       {safeUDPFinalMasks, toSet("filter", "mkcp-legacy", "noise", "salamander", "sudoku", "udphop")},
		"allowedClientTransports": {allowedClientTransports, toSet("", "raw", "tcp", "xhttp", "splithttp", "kcp", "mkcp", "grpc", "ws", "websocket", "httpupgrade", "hysteria")},
		"clientProxyProtocols":    {clientProxyProtocols, toSet("vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "tuic", "shadowquic", "wireguard", "amneziawg")},
		"envFields":               {envFields, toSet("address", "port", "listen", "rewriteaddress", "clientip", "ip", "sourceport", "localport", "vlessroute", "remoteports", "qtype", "servers", "hosts")},
	} {
		if !maps.Equal(tc.got, tc.want) {
			t.Fatalf("%s mismatch: got %v, want %v", name, tc.got, tc.want)
		}
	}

	// Pin Go's case-insensitive clientProxyProtocols lookup in validateObservatorySection
	// (distinct from Rust compiler::is_client_protocol's exact-lowercase check), while import
	// still rejects uppercase outbound protocols via checkClientProfile.
	if err := validateObservatorySection(
		map[string]any{"subjectSelector": []any{"proxy"}}, false,
		[]any{map[string]any{"tag": "proxy", "protocol": "VLESS"}}, true,
	); err != nil {
		t.Fatalf("validateObservatorySection should keep strings.ToLower(proto): %v", err)
	}
	upperRaw := []byte(`{"outbounds":[{"tag":"proxy","protocol":"VLESS","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]}`)
	if _, err := checkClientProfile(upperRaw); err == nil {
		t.Fatal("checkClientProfile unexpectedly accepted uppercase protocol")
	}
}

func TestProviderPolicyParityCorpus(t *testing.T) {
	dec := json.NewDecoder(bytes.NewReader(providerPolicyCasesJSON))
	dec.DisallowUnknownFields()
	var corpus providerPolicyCorpus
	if err := dec.Decode(&corpus); err != nil {
		t.Fatalf("decode provider_policy_cases.json: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		t.Fatalf("unexpected trailing token in provider_policy_cases.json: %v", err)
	}
	if len(corpus.ECHConfigList) < 25 || len(corpus.FinalmaskAndTransport) < 70 ||
		len(corpus.ObservatoryURL) < 35 || len(corpus.ObservatoryDuration) < 25 ||
		len(corpus.ObservatorySection) < 18 || len(corpus.PolicyCases) < 40 {
		t.Fatalf("unexpectedly small corpus: ech=%d finalmask=%d url=%d dur=%d obs=%d policy=%d",
			len(corpus.ECHConfigList), len(corpus.FinalmaskAndTransport), len(corpus.ObservatoryURL),
			len(corpus.ObservatoryDuration), len(corpus.ObservatorySection), len(corpus.PolicyCases))
	}

	for _, tc := range corpus.ECHConfigList {
		input := tc.Value
		if tc.RepeatCount > 1 {
			input = strings.Repeat(tc.Value, tc.RepeatCount)
		}
		if err := validateStaticECHConfigList(input); (err == nil) != tc.Accept {
			t.Errorf("echConfigList/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
		}
	}
	for _, tc := range corpus.FinalmaskAndTransport {
		if err := validateClientPolicy(tc.Value, "", clientPolicyOptions{}); (err == nil) != tc.Accept {
			t.Errorf("finalmaskAndTransport/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
		}
	}
	for _, tc := range corpus.ObservatoryURL {
		if err := validatePublicObservatoryURL(tc.Value, http.MethodGet); (err == nil) != tc.Accept {
			t.Errorf("observatoryUrl/%s (%q): err=%v, want accept=%v", tc.Name, tc.Value, err, tc.Accept)
		}
	}

	proxyOutbounds := []any{map[string]any{"tag": "proxy", "protocol": "vless"}}
	for _, tc := range corpus.ObservatoryDuration {
		switch tc.Kind {
		case "interval":
			if err := validateObservatorySection(map[string]any{"probeInterval": tc.Value}, false, proxyOutbounds, false); (err == nil) != tc.Accept {
				t.Errorf("observatoryDuration/probeInterval/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
			}
			if err := validateObservatorySection(map[string]any{"pingConfig": map[string]any{"interval": tc.Value}}, true, proxyOutbounds, false); (err == nil) != tc.Accept {
				t.Errorf("observatoryDuration/pingConfig.interval/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
			}
		case "timeout":
			if err := validateObservatorySection(map[string]any{"pingConfig": map[string]any{"timeout": tc.Value}}, true, proxyOutbounds, false); (err == nil) != tc.Accept {
				t.Errorf("observatoryDuration/pingConfig.timeout/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
			}
		default:
			t.Fatalf("unexpected observatoryDuration kind %q", tc.Kind)
		}
	}

	for _, tc := range corpus.ObservatorySection {
		isBurst := tc.Section == "burstObservatory"
		if !isBurst && tc.Section != "observatory" {
			t.Fatalf("unexpected observatorySection %q", tc.Section)
		}
		if err := validateObservatorySection(tc.Value, isBurst, tc.Outbounds, false); (err == nil) != tc.Accept {
			t.Errorf("observatorySection/import/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
		}
		wantStrict := tc.Accept
		if tc.AcceptStrict != nil {
			wantStrict = *tc.AcceptStrict
		}
		if err := validateObservatorySection(tc.Value, isBurst, tc.Outbounds, true); (err == nil) != wantStrict {
			t.Errorf("observatorySection/strict/%s: err=%v, want acceptStrict=%v", tc.Name, err, wantStrict)
		}
		if len(tc.WantRewrittenSelectors) > 0 {
			rewritten := maps.Clone(tc.Value)
			sel := make([]any, len(tc.WantRewrittenSelectors))
			for i, s := range tc.WantRewrittenSelectors {
				sel[i] = s
			}
			rewritten["subjectSelector"] = sel
			if err := validateObservatorySection(rewritten, isBurst, tc.Outbounds, true); err != nil {
				t.Errorf("observatorySection/rewritten-strict/%s: %v", tc.Name, err)
			}
		}
	}
	for _, tc := range corpus.PolicyCases {
		if err := validateClientPolicy(tc.Value, "", clientPolicyOptions{}); (err == nil) != tc.Accept {
			t.Errorf("policyCases/%s: err=%v, want accept=%v", tc.Name, err, tc.Accept)
		}
	}
}

func compiledRoutingEntries(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(compiledRoutingJSON, &top); err != nil {
		t.Fatalf("unmarshal compiled_routing.json: %v", err)
	}
	entries := make(map[string]json.RawMessage)
	for name, raw := range top {
		switch name {
		case "rule-sets":
			var ruleSets struct {
				Combined json.RawMessage   `json:"combined"`
				Alone    []json.RawMessage `json:"alone"`
			}
			if err := json.Unmarshal(raw, &ruleSets); err != nil {
				t.Fatalf("unmarshal rule-sets: %v", err)
			}
			entries["rule-sets/combined"] = ruleSets.Combined
			for i, alone := range ruleSets.Alone {
				entries[fmt.Sprintf("rule-sets/alone/%d", i)] = alone
			}
		case "policy-dns-pin-variants", "doh-spellings":
			var variants map[string]json.RawMessage
			if err := json.Unmarshal(raw, &variants); err != nil {
				t.Fatalf("unmarshal %s: %v", name, err)
			}
			for variant, cfg := range variants {
				entries[name+"/"+variant] = cfg
			}
		case "policy-explain-parity":
			var parity struct {
				Main struct {
					Config json.RawMessage `json:"config"`
				} `json:"main"`
				MissingGeoConfig json.RawMessage `json:"missingGeoConfig"`
				OnDemand         struct {
					Config json.RawMessage `json:"config"`
				} `json:"onDemand"`
			}
			if err := json.Unmarshal(raw, &parity); err != nil {
				t.Fatalf("unmarshal policy-explain-parity: %v", err)
			}
			entries["policy-explain-parity/main"] = parity.Main.Config
			entries["policy-explain-parity/missingGeoConfig"] = parity.MissingGeoConfig
			entries["policy-explain-parity/onDemand"] = parity.OnDemand.Config
		case "policy-fakedns-inherited-dual-stack":
			var bundle struct {
				Config json.RawMessage `json:"config"`
			}
			if err := json.Unmarshal(raw, &bundle); err != nil {
				t.Fatalf("unmarshal policy-fakedns-inherited-dual-stack: %v", err)
			}
			entries["policy-fakedns-inherited-dual-stack/config"] = bundle.Config
		default:
			entries[name] = raw
		}
	}
	return entries
}

func isTunnelShapedConfig(raw []byte) bool {
	var cfg struct {
		Inbounds []struct {
			Protocol string `json:"protocol"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &cfg) != nil {
		return false
	}
	var hasTun, hasSocks bool
	for _, in := range cfg.Inbounds {
		hasTun = hasTun || in.Protocol == "tun"
		hasSocks = hasSocks || in.Protocol == "socks"
	}
	return hasTun && hasSocks
}

func TestExecutionBoundaryAcceptsCompiledRoutingFixtures(t *testing.T) {
	entries := compiledRoutingEntries(t)
	if len(entries) < 15 {
		t.Fatalf("expected compiled routing fixtures, got %d", len(entries))
	}
	tunnelCount := 0
	for _, name := range slices.Sorted(maps.Keys(entries)) {
		raw := entries[name]
		var top map[string]json.RawMessage
		_, hasPolicy := top["elarniPolicy"]
		if json.Unmarshal(raw, &top) == nil {
			_, hasPolicy = top["elarniPolicy"]
		}
		if hasPolicy {
			if err := ValidateClientFileAccessWithPolicy(raw); err != nil {
				t.Errorf("ValidateClientFileAccessWithPolicy rejected compiled fixture %s: %v", name, err)
			}
			if err := ValidateClientFileAccess(raw); err == nil {
				t.Errorf("ValidateClientFileAccess unexpectedly accepted policy-marked fixture %s", name)
			}
		} else if err := ValidateClientFileAccess(raw); err != nil {
			t.Errorf("ValidateClientFileAccess rejected compiled fixture %s: %v", name, err)
		}
		if isTunnelShapedConfig(raw) {
			tunnelCount++
			if out, err := WindowsTunnelConfig(raw, "elarni-fixture", nil); err != nil {
				t.Errorf("WindowsTunnelConfig rejected compiled tunnel fixture %s: %v", name, err)
			} else if !json.Valid(out) {
				t.Errorf("WindowsTunnelConfig produced invalid JSON for %s", name)
			}
		}
	}
	if tunnelCount < 10 {
		t.Fatalf("expected at least 10 tunnel-shaped compiled fixtures, got %d", tunnelCount)
	}
}

func TestExecutionBoundaryAcceptsStaticECHAndUserspaceWireGuard(t *testing.T) {
	server := []byte(`{"inbounds":` + string(mustMarshal(t, tunnelInbounds())) + `,"outbounds":[` + vlessServer("proxy", `,"streamSettings":{"network":"ws","security":"tls",
		"tlsSettings":{"echConfigList":"AD7+DQA6AAAgACABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIAAEAAEAAUALZXhhbXBsZS5jb20AAA=="},
		"wsSettings":{"path":"/ws","headers":{"Interface":"v2","Address":"/api/v1","Host":"cdn.example.com"}},
		"finalmask":{"tcp":[{"type":"fragment"}],"udp":[{"type":"salamander","settings":{"password":"pw"}},{"type":"noise","settings":{"noise":[]}}]}}`) + `]}`)
	if err := ValidateClientFileAccess(server); err != nil {
		t.Errorf("ValidateClientFileAccess rejected safe config: %v", err)
	}
	if _, err := WindowsTunnelConfig(server, "elarni-fixture", nil); err != nil {
		t.Errorf("WindowsTunnelConfig rejected safe config: %v", err)
	}
	if err := ValidateClientFileAccess([]byte(`{"outbounds":[{"tag":"proxy","protocol":"wireguard","settings":{"noKernelTun":true}}]}`)); err != nil {
		t.Errorf("ValidateClientFileAccess rejected wireguard with noKernelTun: true: %v", err)
	}
}

func TestExecutionBoundaryRejectsPostCompilationMutations(t *testing.T) {
	baseRaw := compiledRoutingEntries(t)["tun-profile"]
	if len(baseRaw) == 0 {
		t.Fatal("missing tun-profile compiled fixture")
	}
	if err := ValidateClientFileAccess(baseRaw); err != nil {
		t.Fatalf("baseline ValidateClientFileAccess failed: %v", err)
	}
	if _, err := WindowsTunnelConfig(baseRaw, "elarni-fixture", nil); err != nil {
		t.Fatalf("baseline WindowsTunnelConfig failed: %v", err)
	}

	cloneBase := func() map[string]any {
		var cfg map[string]any
		if err := json.Unmarshal(baseRaw, &cfg); err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	ensureMap := func(parent map[string]any, key string) map[string]any {
		if m, ok := parent[key].(map[string]any); ok {
			return m
		}
		m := map[string]any{}
		parent[key] = m
		return m
	}

	t.Run("ValidateClientFileAccess", func(t *testing.T) {
		mutations := map[string]struct {
			mutate        func(map[string]any)
			importAccepts bool
		}{
			"wireguard omitted noKernelTun": {importAccepts: true, mutate: func(c map[string]any) {
				c["outbounds"] = append(c["outbounds"].([]any), map[string]any{
					"tag": "wg", "protocol": "wireguard", "settings": map[string]any{"peers": []any{map[string]any{"endpoint": "wg.example:51820"}}},
				})
			}},
			"wireguard null noKernelTun": {importAccepts: true, mutate: func(c map[string]any) {
				c["outbounds"] = append(c["outbounds"].([]any), map[string]any{
					"tag": "wg", "protocol": "wireguard", "settings": map[string]any{"noKernelTun": nil, "peers": []any{map[string]any{"endpoint": "wg.example:51820"}}},
				})
			}},
			"amneziawg omitted noKernelTun": {importAccepts: true, mutate: func(c map[string]any) {
				c["outbounds"] = append(c["outbounds"].([]any), map[string]any{
					"tag": "awg", "protocol": "amneziawg", "settings": map[string]any{"peers": []any{map[string]any{"endpoint": "awg.example:51820"}}},
				})
			}},
			"observatory empty wildcard matching freedom": {importAccepts: true, mutate: func(c map[string]any) {
				c["observatory"] = map[string]any{"subjectSelector": []any{""}, "probeURL": "https://probe.example/generate_204"}
			}},
			"observatory loopback probeURL": {mutate: func(c map[string]any) {
				c["observatory"] = map[string]any{"probeURL": "http://127.0.0.1/admin"}
			}},
			"burstObservatory POST method": {mutate: func(c map[string]any) {
				c["burstObservatory"] = map[string]any{"pingConfig": map[string]any{"httpMethod": "POST"}}
			}},
			"top-level inbound tproxy": {importAccepts: true, mutate: func(c map[string]any) {
				c["inbounds"].([]any)[1].(map[string]any)["streamSettings"] = map[string]any{"sockopt": map[string]any{"tproxy": "tproxy"}}
			}},
			"injected script": {mutate: func(c map[string]any) {
				c["routing"].(map[string]any)["script"] = "return 'direct'"
			}},
			"injected webhook": {mutate: func(c map[string]any) {
				c["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)["webhook"] = map[string]any{"url": "http://127.0.0.1/hook"}
			}},
		}
		for name, tc := range mutations {
			t.Run(name, func(t *testing.T) {
				cfg := cloneBase()
				tc.mutate(cfg)
				raw := mustMarshal(t, cfg)
				if tc.importAccepts {
					if err := validateImportClientPolicy(raw); err != nil {
						t.Fatalf("expected import policy to accept %s before execution boundary: %v", name, err)
					}
				}
				if err := ValidateClientFileAccess(raw); err == nil {
					t.Fatalf("ValidateClientFileAccess unexpectedly accepted %s", name)
				}
			})
		}
	})

	t.Run("WindowsTunnelConfig", func(t *testing.T) {
		mutations := map[string]func(map[string]any){
			"sendThrough set": func(c map[string]any) {
				c["outbounds"].([]any)[0].(map[string]any)["sendThrough"] = "192.0.2.1"
			},
			"reverse section set": func(c map[string]any) {
				c["reverse"] = map[string]any{"bridges": []any{map[string]any{"tag": "b", "domain": "rev.example"}}}
			},
			"useSystemHosts null": func(c map[string]any) {
				ensureMap(c, "dns")["useSystemHosts"] = nil
			},
			"disallowed top-level section key": func(c map[string]any) {
				c["api"] = map[string]any{"tag": "api"}
			},
			"observatory wildcard matching freedom": func(c map[string]any) {
				c["observatory"] = map[string]any{"subjectSelector": []any{""}, "probeURL": "https://probe.example/generate_204"}
			},
			"env in dns hosts": func(c map[string]any) {
				ensureMap(ensureMap(c, "dns"), "hosts")["secret.example"] = "env:SECRET"
			},
			"env in outbound address": func(c map[string]any) {
				ensureMap(c["outbounds"].([]any)[0].(map[string]any), "settings")["address"] = "env:SECRET"
			},
			"invalid ECH dynamic resolver": func(c map[string]any) {
				stream := ensureMap(c["outbounds"].([]any)[0].(map[string]any), "streamSettings")
				stream["security"] = "tls"
				ensureMap(stream, "tlsSettings")["echConfigList"] = "https://dns.example/dns-query"
			},
			"invalid finalmask xdns": func(c map[string]any) {
				ensureMap(c["outbounds"].([]any)[0].(map[string]any), "streamSettings")["finalmask"] = map[string]any{
					"udp": []any{map[string]any{"type": "xdns"}},
				}
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				cfg := cloneBase()
				mutate(cfg)
				if _, err := WindowsTunnelConfig(mustMarshal(t, cfg), "elarni-fixture", nil); err == nil {
					t.Fatalf("WindowsTunnelConfig unexpectedly accepted %s", name)
				}
			})
		}
	})
}

// A 1 MB profile took 40 seconds to refuse when each selector was compared with each outbound.
func TestLongObservatorySelectorListIsReadOnce(t *testing.T) {
	const entries = 125_000
	list := func(item string) string { return strings.TrimSuffix(strings.Repeat(item+",", entries), ",") }
	for _, section := range []string{"observatory", "burstObservatory"} {
		started := time.Now()
		_, err := ImportClientProfiles(`{"outbounds":[` + list("{}") + `],"` + section + `":{"subjectSelector":[` + list(`"x"`) + `]}}`)
		if elapsed := time.Since(started); err == nil || elapsed > 10*time.Second {
			t.Errorf("%s: %v after %v", section, err, elapsed)
		}
	}
}

// Seconds went by when every automatic group read each selector, option or shared member again.
func TestAutomaticGroupsReadEachEntryOnce(t *testing.T) {
	const count = 1000
	name := func(i int) string { return fmt.Sprintf("g%04d", i) + strings.Repeat("x", 200) }
	repeat := func(item any, n int) []any { return slices.Repeat([]any{item}, n) }
	automatic := func(int) map[string]any { return map[string]any{"type": "fallback", "options": []any{"a"}} }
	nested := func(step int) func(int) map[string]any {
		return func(i int) map[string]any {
			if i+step < 0 || i+step == count {
				return automatic(i)
			}
			return map[string]any{"type": "select", "selected": "a", "options": append(repeat("a", 1000), name(i+step))}
		}
	}
	for test, input := range map[string]struct {
		group     func(int) map[string]any
		selectors []any
		alpn      []any
	}{
		"selectors":       {automatic, repeat("b", 1_000_000), nil},
		"nested upwards":  {nested(1), []any{"b"}, nil},
		"nested downward": {nested(-1), []any{"b"}, nil},
		"shared member":   {automatic, []any{"b"}, repeat("h2", 3_000_000)},
	} {
		groups := make([]any, count)
		outbounds := []any{map[string]any{"tag": "a", "protocol": "vless", "streamSettings": map[string]any{"alpn": input.alpn}}}
		for i := range groups {
			group := input.group(i)
			group["name"] = name(i)
			groups[i] = group
			outbounds = append(outbounds, map[string]any{"tag": name(i), "protocol": "blackhole"})
		}
		balancer := map[string]any{"tag": "b", "selector": input.selectors}
		root := map[string]any{"outbounds": outbounds, "routing": map[string]any{"balancers": []any{balancer}}}
		started := time.Now()
		if err := validateElarniGroups(groups, root, PolicyGroupImportV1); err != nil {
			t.Errorf("%s: %v", test, err)
		}
		elapsed := time.Since(started)
		// The race detector slows both down, a busy machine too.
		started = time.Now()
		if _, err := json.Marshal([]any{groups, root}); err != nil {
			t.Fatal(err)
		}
		if writing := time.Since(started); elapsed > max(time.Second, 10*writing) {
			t.Errorf("%s took %v, writing its JSON %v", test, elapsed, writing)
		}
		for _, selector := range []any{[]any{"b", name(0)}, []any{"elarni-exact:" + name(count-1)}, []any{"g05"}, []any{""}, "b,g05"} {
			balancer["selector"] = selector
			if validateElarniGroups(groups, root, PolicyGroupImportV1) == nil {
				t.Errorf("%s: %v picks an automatic group", test, selector)
			}
		}
	}
}

func TestLongProviderMessageIsReadOnce(t *testing.T) {
	list := func(item string, n int) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	started := time.Now()
	_, _ = ImportClientProfiles(`{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[` +
		list(`{"address":"1.1.1.1","port":443}`, 20_000) + `]},"streamSettings":{"network":"tcp","tcpSettings":{"header":` +
		`{"type":"http","request":{"headers":{"Host":[` + list(`"1.1.1.1"`, 100_000) + `]}}}}}}]}`)
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("took %v", elapsed)
	}
}
