package share

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestR2ConvertShareLinksValidatesBeforeBuilding(t *testing.T) {
	// Write a real file on disk so a build-time read would succeed unless blocked first.
	certPath := filepath.Join(t.TempDir(), "secret.pem")
	if err := os.WriteFile(certPath, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":%q}]}}}]}`, certPath)
	if _, err := ConvertShareLinksToXrayJson(payload); err == nil {
		t.Fatal("ConvertShareLinksToXrayJson accepted certificateFile in raw JSON")
	}
	wrapped := base64.StdEncoding.EncodeToString([]byte(payload))
	if _, err := ConvertShareLinksToXrayJson(wrapped); err == nil {
		t.Fatal("ConvertShareLinksToXrayJson accepted certificateFile in base64 JSON")
	}
}

func TestR2UppercaseProtocolAndSecurityAndVMessScheme(t *testing.T) {
	// R2-2.6: uppercase protocol rejected at import (including chain member).
	upper := `{"outbounds":[{"tag":"p","protocol":"VLESS","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}]}`
	if _, err := ImportClientProfiles(upper); err == nil {
		t.Fatal("ImportClientProfiles accepted uppercase VLESS protocol")
	}
	upperChain := `{"outbounds":[
		{"tag":"p","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"sockopt":{"dialerProxy":"hop"}}},
		{"tag":"hop","protocol":"SOCKS","settings":{"address":"127.0.0.1","port":1080}}
	]}`
	if _, err := ImportClientProfiles(upperChain); err == nil {
		t.Fatal("ImportClientProfiles accepted uppercase chain member protocol")
	}

	// R2-2.8: uppercase ?security=TLS preserves TLS settings.
	pcs := strings.Repeat("01", 32)
	link := "vless://00000000-0000-4000-8000-000000000001@example.com:443?encryption=none&security=TLS&sni=front.example&pcs=" + pcs + "&vcn=verify.example#upper"
	imported, err := ImportClientProfiles(link)
	if err != nil || len(imported.Profiles) != 1 {
		t.Fatalf("uppercase security=TLS import failed: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(imported.Profiles[0].Config, &root); err != nil {
		t.Fatal(err)
	}
	tlsSettings := root["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if tlsSettings["pinnedPeerCertSha256"] != pcs || tlsSettings["serverName"] != "front.example" || tlsSettings["verifyPeerCertByName"] != "verify.example" {
		t.Fatalf("uppercase security=TLS lost TLS settings: %v", tlsSettings)
	}

	// R2-2.8: uppercase VMESS:// and "tls": "TLS" preserve TLS settings.
	vmessJSON := fmt.Sprintf(`{"ps":"v","add":"example.com","port":443,"id":"00000000-0000-4000-8000-000000000001","net":"tcp","tls":"TLS","sni":"vmess.example","pcs":"%s"}`, pcs)
	vmessLink := "VMESS://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON))
	vImported, err := ImportClientProfiles(vmessLink)
	if err != nil || len(vImported.Profiles) != 1 {
		t.Fatalf("uppercase VMESS:// import failed: %v", err)
	}
	var vRoot map[string]any
	if err := json.Unmarshal(vImported.Profiles[0].Config, &vRoot); err != nil {
		t.Fatal(err)
	}
	vTLS := vRoot["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	if vTLS["pinnedPeerCertSha256"] != pcs || vTLS["serverName"] != "vmess.example" {
		t.Fatalf("VMess tls=TLS lost TLS settings: %v", vTLS)
	}
	if _, err := ConvertShareLinksToXrayJson(vmessLink); err != nil {
		t.Fatalf("ConvertShareLinksToXrayJson failed on uppercase VMESS://: %v", err)
	}
}

func TestR2ClashKeywordPrefixAliasBudgetCyclesAndObfsPath(t *testing.T) {
	// R2-2.7: DOMAIN-KEYWORD emits explicit keyword: prefix.
	clash := `
proxies:
  - {name: p1, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-256-gcm, password: pw, plugin: obfs, plugin-opts: {mode: http, host: cdn.example, path: /obfs}}
rules:
  - DOMAIN-KEYWORD,regexp:.*,DIRECT
  - MATCH,p1
`
	imported, err := ImportClientProfiles(clash)
	if err != nil || len(imported.Profiles) != 1 {
		t.Fatalf("Clash import failed: %v", err)
	}
	var root map[string]any
	if err := json.Unmarshal(imported.Profiles[0].Config, &root); err != nil {
		t.Fatal(err)
	}
	rule := root["routing"].(map[string]any)["rules"].([]any)[0].(map[string]any)
	if domain := rule["domain"].([]any)[0].(string); domain != "keyword:regexp:.*" {
		t.Fatalf("DOMAIN-KEYWORD got %q, want %q", domain, "keyword:regexp:.*")
	}
	// R2-2.12: obfs plugin-opts.path forwarded.
	header := root["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["rawSettings"].(map[string]any)["header"].(map[string]any)
	paths := header["request"].(map[string]any)["path"].([]any)
	if len(paths) != 1 || paths[0] != "/obfs" {
		t.Fatalf("obfs path not forwarded: %v", paths)
	}

	// Build a nested alias bomb in dns section to trigger clashNodesWithin before decode.
	var sb strings.Builder
	sb.WriteString("proxies:\n  - {name: p1, type: socks5, server: 127.0.0.1, port: 1080}\ndns:\n  enable: true\n  nameserver:\n    - &a0 [1.1.1.1, 1.1.1.1, 1.1.1.1, 1.1.1.1]\n")
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&sb, "    - &a%d [*a%d, *a%d, *a%d, *a%d]\n", i, i-1, i-1, i-1, i-1)
	}
	if _, err := ImportClientProfiles(sb.String()); err == nil {
		t.Fatal("Clash alias bomb in dns was accepted")
	}
	if _, err := tryToParseClashYaml(sb.String()); err == nil {
		t.Fatal("tryToParseClashYaml accepted alias bomb")
	}

	// R2-2.12: group cycle and invalid selected rejected at import.
	cycle := `
proxies:
  - {name: p1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: g1, type: select, proxies: [g2]}
  - {name: g2, type: select, proxies: [g1]}
`
	if _, err := ImportClientProfiles(cycle); err == nil {
		t.Fatal("Clash group cycle was accepted")
	}
	badSelected := `
proxies:
  - {name: p1, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: g1, type: select, proxies: [p1], selected: missing}
`
	if _, err := ImportClientProfiles(badSelected); err == nil {
		t.Fatal("Clash invalid selected was accepted")
	}

	// R2-2.12: overflow guards in clashBandwidth and parseInt32RangeString.
	if got := clashBandwidth("9999999999999999999 TBps"); got != "" {
		t.Fatalf("clashBandwidth overflow returned %q, want empty", got)
	}
	if _, err := parseInt32RangeString("3000000000"); err == nil {
		t.Fatal("parseInt32RangeString accepted out-of-int32 value")
	}
}

func TestR2GenerateSharePreservesSectionsAndStreamFieldsAndExportsHTTP(t *testing.T) {
	// R2-2.13: profile-level routing/dns/policy on VLESS must preserve profile JSON.
	withRouting := `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}],"routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}`
	if exported, err := ConvertXrayJsonToShareLinks([]byte(withRouting)); err != nil || exported != withRouting {
		t.Fatalf("expected routing profile to stay JSON, got %q (%v)", exported, err)
	}
	withDNS := `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}}],"dns":{"servers":["1.1.1.1"]}}`
	if exported, err := ConvertXrayJsonToShareLinks([]byte(withDNS)); err != nil || exported != withDNS {
		t.Fatalf("expected DNS profile to stay JSON, got %q (%v)", exported, err)
	}
	// Multi-outbound proxy + direct helper profile carrying custom routing & DNS MUST stay JSON.
	proxyPlusHelper := `{"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}},{"tag":"direct","protocol":"freedom","settings":{}}],"routing":{"rules":[{"type":"field","domain":["geosite:private"],"outboundTag":"direct"}]},"dns":{"servers":["1.1.1.1"]}}`
	if exported, err := ConvertXrayJsonToShareLinks([]byte(proxyPlusHelper)); err != nil || exported != proxyPlusHelper {
		t.Fatalf("expected multi-outbound proxy+helper profile with routing/DNS to stay JSON, got %q (%v)", exported, err)
	}

	// R2-2.13: omitted TLS / transport fields trigger streamLoses -> profile JSON preserved.
	for _, field := range []string{
		`"maxVersion":"1.3"`,
		`"cipherSuites":"TLS_AES_128_GCM_SHA256"`,
		`"curvePreferences":["X25519"]`,
		`"rejectUnknownSni":true`,
		`"enableSessionResumption":true`,
		`"useSystemCA":true`,
		`"echSockopt":{"dialerProxy":"hop"}`,
	} {
		raw := `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"network":"raw","security":"tls","tlsSettings":{` + field + `}}}]}`
		if exported, err := ConvertXrayJsonToShareLinks([]byte(raw)); err != nil || exported != raw {
			t.Fatalf("TLS field %s lost on export: got %q (%v)", field, exported, err)
		}
	}

	// R2-2.13: HTTP / HTTPS export preserves HTTPS & credentials round-trip.
	for _, link := range []string{
		"http://alice:secret@proxy.example.com:8080#Plain",
		"https://alice:secret@proxy.example.com:443?sni=proxy.example.com#Secure",
	} {
		imp, err := ImportClientProfiles(link)
		if err != nil || len(imp.Profiles) != 1 {
			t.Fatalf("import %s failed: %v", link, err)
		}
		exported, err := ConvertXrayJsonToShareLinks(imp.Profiles[0].Config)
		if err != nil || strings.HasPrefix(exported, "{") {
			t.Fatalf("export %s failed or fell back to JSON: %q (%v)", link, exported, err)
		}
		if strings.HasPrefix(link, "https://") && !strings.HasPrefix(exported, "https://") {
			t.Fatalf("HTTPS proxy exported without https:// scheme: %q", exported)
		}
		if !strings.Contains(exported, "alice:secret@") {
			t.Fatalf("HTTP proxy export dropped credentials: %q", exported)
		}
	}
}

func TestR2ImportClientProfilesCapsRecordsInLoop(t *testing.T) {
	// R2-2.14: more than 1024 valid profiles fails fast; more than 4096 invalid lines fails fast.
	var valid strings.Builder
	for i := 0; i < 1026; i++ {
		fmt.Fprintf(&valid, "socks://127.0.0.1:%d#s%d\n", 1000+(i%50000), i)
	}
	if _, err := ImportClientProfiles(valid.String()); err == nil {
		t.Fatal("expected > 1024 profiles to fail")
	}

	// The limit is what the feed is refused for, whatever follows the last profile it allows.
	for name, feed := range map[string]string{
		"array": "[" + strings.Repeat(`{"protocol":"socks","settings":{"address":"127.0.0.1","port":1080}},`, 1025) + `{"policyManifest":{}}]`,
		"links": valid.String() + strings.Repeat("not-a-valid-link\n", 4100),
	} {
		if _, err := ImportClientProfiles(feed); err == nil || !strings.Contains(err.Error(), "1 to 1024 client profiles") {
			t.Fatalf("%s: expected the profile limit, got %v", name, err)
		}
	}

	var invalid strings.Builder
	for i := 0; i < 4100; i++ {
		invalid.WriteString("not-a-valid-link\n")
	}
	if _, err := ImportClientProfiles(invalid.String()); err == nil || !strings.Contains(err.Error(), "too many entries") {
		t.Fatalf("expected > 4096 records to hit record cap, got %v", err)
	}
}

func TestR2DuplicateJSONKeysRejectedBeforeStructMerge(t *testing.T) {
	// Duplicate identical nested objects would be overwritten in map[string]any but merged on Go
	// struct unmarshal: reject them at the JSON token layer across all entry points.
	payloads := map[string]string{
		"duplicate streamSettings": `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificateFile":"/etc/passwd"}]}},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
		"duplicate tlsSettings":    `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"masterKeyLog":"/tmp/keys.log"},"tlsSettings":{"serverName":"example.com"}}}]}`,
		"duplicate case-folded":    `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"},"StreamSettings":{"security":"tls","tlsSettings":{"masterKeyLog":"/tmp/keys.log"}},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`,
	}
	for name, raw := range payloads {
		t.Run(name, func(t *testing.T) {
			if err := ValidateClientFileAccess([]byte(raw)); err == nil {
				t.Fatalf("ValidateClientFileAccess unexpectedly accepted %s", name)
			}
			if _, err := WindowsTunnelConfig([]byte(raw), "elarni-fixture", nil); err == nil {
				t.Fatalf("WindowsTunnelConfig unexpectedly accepted %s", name)
			}
			if _, err := ImportClientProfiles(raw); err == nil {
				t.Fatalf("ImportClientProfiles unexpectedly accepted %s", name)
			}
			if _, err := ConvertShareLinksToXrayJson(raw); err == nil {
				t.Fatalf("ConvertShareLinksToXrayJson unexpectedly accepted %s", name)
			}
		})
	}
}

func TestR2ClashLargeAliasFreeProfileAcceptedWhileAliasBombRejected(t *testing.T) {
	// Build an alias-free Clash profile exceeding the 250k alias budget (>280k AST nodes via
	// 300 proxy-groups x 950 options + 1000 rules) and confirm it imports without hitting the alias cap.
	var sb strings.Builder
	sb.WriteString("proxies:\n")
	sb.WriteString("  - {name: node0, type: socks5, server: 127.0.0.1, port: 1080}\n")
	sb.WriteString("proxy-groups:\n")
	for g := 0; g < 300; g++ {
		fmt.Fprintf(&sb, "  - name: G%d\n    type: select\n    proxies: [", g)
		for i := 0; i < 950; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString("node0")
		}
		sb.WriteString("]\n")
	}
	sb.WriteString("rules:\n")
	for r := 0; r < 1000; r++ {
		fmt.Fprintf(&sb, "  - DOMAIN-SUFFIX,example%d.test,DIRECT\n", r)
	}
	sb.WriteString("  - MATCH,node0\n")

	if _, err := ImportClientProfiles(sb.String()); err != nil {
		t.Fatalf("large alias-free Clash profile rejected: %v", err)
	}

	// Alias bomb in rules must still fail with "aliases expand too far".
	aliasBomb := `proxies:
  - {name: node0, type: socks5, server: 127.0.0.1, port: 1080}
rules:
  - &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]
  - &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
  - &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
  - &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
  - &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
  - &f [*e, *e, *e, *e, *e, *e, *e, *e, *e, *e]
`
	if _, err := ImportClientProfiles(aliasBomb); err == nil || !strings.Contains(err.Error(), "aliases expand too far") {
		t.Fatalf("expected alias bomb to fail with alias error, got %v", err)
	}
}

func TestR2ObservatoryRejectsTrailingDotLocalhostNumericIPv4AndCGNAT(t *testing.T) {
	for _, bad := range []string{
		"http://localhost./admin",
		"https://sub.localhost./check",
		"http://2130706433/",
		"http://0x7f.1/",
		"http://0177.0.0.1/",
		"http://0x7f000001./",
		"http://0.1.2.3/",
		"http://100.64.0.1/",
		"http://100.127.255.254/",
		"http://[::ffff:100.64.0.1]/",
		"http://[::ffff:0.1.2.3]/",
		"http://.../",
	} {
		if err := validatePublicObservatoryURL(bad, "GET"); err == nil {
			t.Fatalf("validatePublicObservatoryURL unexpectedly accepted %q", bad)
		}
	}
	for _, ok := range []string{
		"https://connectivitycheck.gstatic.com/generate_204",
		"https://1.1.1.1/generate_204",
		"https://100.128.0.1/check",
	} {
		if err := validatePublicObservatoryURL(ok, "GET"); err != nil {
			t.Fatalf("validatePublicObservatoryURL rejected valid public URL %q: %v", ok, err)
		}
	}
}

func TestR2TrojanWhitespaceSecurityDefaultsToTLS(t *testing.T) {
	imported, err := ImportClientProfiles("trojan://secret@example.com:443?security=+#TrojanWS")
	if err != nil || len(imported.Profiles) != 1 {
		t.Fatalf("ImportClientProfiles trojan whitespace security failed: %+v (%v)", imported, err)
	}
	var cfg struct {
		Outbounds []struct {
			StreamSettings struct {
				Security string `json:"security"`
			} `json:"streamSettings"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(imported.Profiles[0].Config, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Outbounds) != 1 || cfg.Outbounds[0].StreamSettings.Security != "tls" {
		t.Fatalf("trojan ?security=+ got security %q, want tls", cfg.Outbounds[0].StreamSettings.Security)
	}
}

// tunnelInbounds makes a client config one that WindowsTunnelConfig takes.
func tunnelInbounds() []any {
	return []any{
		map[string]any{"protocol": "tun"},
		map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": float64(10890)},
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// vlessServer is a VLESS outbound; more is JSON after its settings.
func vlessServer(tag, more string) string {
	return `{"tag":"` + tag + `","protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}` + more + `}`
}

func TestClientPolicyRejectsForgedInternalPolicyFields(t *testing.T) {
	baseOutbound := map[string]any{
		"tag":      "proxy",
		"protocol": "vless",
		"settings": map[string]any{
			"address": "127.0.0.1", "port": float64(443),
			"id": "00000000-0000-4000-8000-000000000001", "encryption": "none",
		},
	}
	base := func() map[string]any {
		return map[string]any{"inbounds": tunnelInbounds(), "outbounds": []any{baseOutbound}}
	}

	if _, err := WindowsTunnelConfig(mustMarshal(t, base()), "elarni-fixture", nil); err != nil {
		t.Fatalf("WindowsTunnelConfig rejected the unmodified config: %v", err)
	}

	// Forged manifest/policy fields must be rejected at EVERY boundary (import, raw execution,
	// policy-aware execution, and Windows TUN).
	alwaysForbidden := []string{
		"elarniPolicyManifest", "ELARNIPOLICYMANIFEST", "policyManifest", "PolicyManifest",
		"elarniPolicyGroups", "elarniPolicyRouting", "elarniPolicyManife\u017ft",
	}
	for _, key := range alwaysForbidden {
		t.Run("always_forbidden_"+key, func(t *testing.T) {
			cfg := base()
			cfg[key] = map[string]any{"version": 1}
			raw := mustMarshal(t, cfg)
			if _, err := ImportClientProfiles(string(raw)); err == nil {
				t.Fatalf("ImportClientProfiles accepted forged %q", key)
			}
			if _, err := ConvertShareLinksToXrayJson(string(raw)); err == nil {
				t.Fatalf("ConvertShareLinksToXrayJson accepted forged %q", key)
			}
			if err := ValidateClientFileAccess(raw); err == nil {
				t.Fatalf("ValidateClientFileAccess accepted forged %q", key)
			}
			if err := ValidateClientFileAccessWithPolicy(raw); err == nil {
				t.Fatalf("ValidateClientFileAccessWithPolicy accepted forged %q", key)
			}
			if _, err := WindowsTunnelConfig(raw, "elarni-fixture", nil); err == nil {
				t.Fatalf("WindowsTunnelConfig accepted forged %q", key)
			}
		})
	}

	// Internal markers (elarniPolicy and elarniRuleSets) must NEVER pass untrusted provider import.
	// At execution boundary: ValidateClientFileAccess allows top-level elarniRuleSets (Recovery)
	// and rejects elarniPolicy; ValidateClientFileAccessWithPolicy allows both at top level only,
	// and rejects nested placements everywhere.
	for _, key := range []string{"elarniPolicy", "ELARNIPOLICY", "elarniRuleSets"} {
		t.Run("import_rejects_"+key, func(t *testing.T) {
			cfg := base()
			cfg[key] = true
			raw := mustMarshal(t, cfg)
			if _, err := ImportClientProfiles(string(raw)); err == nil {
				t.Fatalf("ImportClientProfiles accepted internal field %q", key)
			}
			if _, err := ConvertShareLinksToXrayJson(string(raw)); err == nil {
				t.Fatalf("ConvertShareLinksToXrayJson accepted internal field %q", key)
			}
		})
	}

	withMarker := base()
	withMarker["elarniPolicy"] = true
	withMarkerRaw := mustMarshal(t, withMarker)
	if err := ValidateClientFileAccess(withMarkerRaw); err == nil {
		t.Fatal("ValidateClientFileAccess accepted top-level elarniPolicy without policy validation")
	}
	if err := ValidateClientFileAccessWithPolicy(withMarkerRaw); err != nil {
		t.Fatalf("ValidateClientFileAccessWithPolicy rejected top-level elarniPolicy: %v", err)
	}
	if _, err := WindowsTunnelConfig(withMarkerRaw, "elarni-fixture", nil); err == nil {
		t.Fatal("WindowsTunnelConfig accepted top-level elarniPolicy")
	}

	withRuleSets := base()
	withRuleSets["elarniRuleSets"] = map[string]any{"sets": []any{}}
	withRuleSetsRaw := mustMarshal(t, withRuleSets)
	if err := ValidateClientFileAccess(withRuleSetsRaw); err != nil {
		t.Fatalf("ValidateClientFileAccess rejected compiled elarniRuleSets: %v", err)
	}
	if err := ValidateClientFileAccessWithPolicy(withRuleSetsRaw); err != nil {
		t.Fatalf("ValidateClientFileAccessWithPolicy rejected compiled elarniRuleSets: %v", err)
	}

	// Nested elarniPolicy / elarniRuleSets must be rejected even under ValidateClientFileAccessWithPolicy.
	for _, key := range []string{"elarniPolicy", "elarniRuleSets"} {
		nested := `{"outbounds":[` + vlessServer("proxy", `,"`+key+`":true`) + `]}`
		if err := ValidateClientFileAccessWithPolicy([]byte(nested)); err == nil {
			t.Fatalf("ValidateClientFileAccessWithPolicy accepted nested %q", key)
		}
	}

	// HTTP headers remain arbitrary key-value pairs and are unaffected.
	headers := `{"outbounds":[` + vlessServer("proxy", `,"streamSettings":{"network":"ws","wsSettings":{"path":"/ws","headers":{"PolicyManifest":"ok"}}}`) + `]}`
	if _, err := ImportClientProfiles(headers); err != nil {
		t.Fatalf("ImportClientProfiles rejected HTTP header named PolicyManifest: %v", err)
	}
}

func TestReservedPolicyTagsRejectedAtUntrustedImportBoundaries(t *testing.T) {
	// Untrusted JSON profiles declaring elarni-policy-* (any case) in outbound tags, balancer
	// tags/selectors/fallbackTag, routing rule tags/targets, or dialerProxy must be rejected.
	proxy := `"outbounds":[` + vlessServer("proxy", "") + `]`
	badJSONCases := map[string]string{
		"outbound tag lowercase":         `"outbounds":[` + vlessServer("elarni-policy-client-a", "") + `]`,
		"outbound tag mixed case":        `"outbounds":[` + vlessServer("ELARNI-POLICY-Client-A", "") + `]`,
		"balancer tag":                   proxy + `,"routing":{"balancers":[{"tag":"elarni-policy-media","selector":["proxy"]}]}`,
		"balancer tag mixed case":        proxy + `,"routing":{"balancers":[{"tag":"Elarni-Policy-Media","selector":["proxy"]}]}`,
		"balancer selector array":        proxy + `,"routing":{"balancers":[{"tag":"bal","selector":["elarni-policy-client-a"]}]}`,
		"balancer selector exact":        proxy + `,"routing":{"balancers":[{"tag":"bal","selector":["elarni-exact:ELARNI-POLICY-block"]}]}`,
		"balancer selector comma string": proxy + `,"routing":{"balancers":[{"tag":"bal","selector":"proxy,elarni-policy-client-a"}]}`,
		"balancer fallbackTag":           proxy + `,"routing":{"balancers":[{"tag":"bal","selector":["proxy"],"fallbackTag":"elarni-policy-block"}]}`,
		"rule ruleTag":                   proxy + `,"routing":{"rules":[{"type":"field","ruleTag":"elarni-policy-r0","domain":["example.com"],"outboundTag":"proxy"}]}`,
		"rule inboundTag array":          proxy + `,"routing":{"rules":[{"type":"field","inboundTag":["ELARNI-POLICY-Test"],"domain":["example.com"],"outboundTag":"proxy"}]}`,
		"rule inboundTag comma string":   proxy + `,"routing":{"rules":[{"type":"field","inboundTag":"proxy,elarni-policy-test","domain":["example.com"],"outboundTag":"proxy"}]}`,
		"rule outboundTag":               proxy + `,"routing":{"rules":[{"type":"field","domain":["example.com"],"outboundTag":"elarni-policy-client-a"}]}`,
		"rule balancerTag":               proxy + `,"routing":{"rules":[{"type":"field","domain":["example.com"],"balancerTag":"ELARNI-POLICY-MEDIA"}]}`,
		"dialerProxy":                    `"outbounds":[` + vlessServer("proxy", `,"streamSettings":{"sockopt":{"dialerProxy":"elarni-policy-hop"}}`) + `]`,
	}
	for name, body := range badJSONCases {
		t.Run("json_"+name, func(t *testing.T) {
			raw := []byte("{" + body + "}")
			if _, err := ImportClientProfiles(string(raw)); err == nil {
				t.Fatalf("ImportClientProfiles accepted reserved policy tag (%s)", name)
			}
			if _, err := ConvertShareLinksToXrayJson(string(raw)); err == nil {
				t.Fatalf("ConvertShareLinksToXrayJson accepted reserved policy tag (%s)", name)
			}
			if err := ValidateClientFileAccess(raw); err == nil {
				t.Fatalf("ValidateClientFileAccess accepted reserved policy tag (%s)", name)
			}
			tunnel := []byte(`{"inbounds":` + string(mustMarshal(t, tunnelInbounds())) + "," + body + "}")
			if _, err := WindowsTunnelConfig(tunnel, "elarni-fixture", nil); err == nil {
				t.Fatalf("WindowsTunnelConfig accepted reserved policy tag (%s)", name)
			}
			// The tag alone is refused: the same config without the reserved prefix is taken.
			plain := regexp.MustCompile("(?i)elarni-policy-").ReplaceAll(tunnel, []byte("plain-"))
			if _, err := WindowsTunnelConfig(plain, "elarni-fixture", nil); err != nil {
				t.Fatalf("WindowsTunnelConfig rejected the config without a reserved tag (%s): %v", name, err)
			}
		})
	}

	// Clash YAML proxies and proxy-groups declaring elarni-policy-* (any case) must be rejected
	// even when another legitimate proxy is present in the file.
	clashProxy := func(name string) string {
		return "  - {name: " + name + ", type: socks5, server: 127.0.0.1, port: 1080}\n"
	}
	badClashCases := map[string]string{
		"clash proxy lowercase":                        "proxies:\n" + clashProxy("elarni-policy-client-a"),
		"clash proxy mixed case alongside valid proxy": "proxies:\n" + clashProxy("Elarni-Policy-Client-A") + clashProxy("legit-proxy"),
		"clash group lowercase":                        "proxies:\n" + clashProxy("legit-proxy") + "proxy-groups:\n  - {name: elarni-policy-media, type: select, proxies: [legit-proxy]}\n",
		"clash group mixed case":                       "proxies:\n" + clashProxy("legit-proxy") + "proxy-groups:\n  - {name: ELARNI-POLICY-MEDIA, type: select, proxies: [legit-proxy]}\n",
	}
	for name, yamlText := range badClashCases {
		t.Run("clash_"+name, func(t *testing.T) {
			if _, err := ImportClientProfiles(yamlText); err == nil {
				t.Fatalf("ImportClientProfiles accepted reserved policy tag in %s", name)
			}
		})
	}

	// Trusted compiled policy config passes ValidateClientFileAccessWithPolicy.
	compiledPolicy := `{"elarniPolicy":true,"outbounds":[` + vlessServer("primary", "") + `,{"tag":"elarni-policy-block","protocol":"blackhole"},` + vlessServer("elarni-policy-client-a", "") + `],
		"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:primary"]},{"tag":"elarni-policy-media","selector":["elarni-exact:elarni-policy-block"]}],
			"rules":[{"type":"field","ruleTag":"elarni-rule-0","domain":["example.com"],"balancerTag":"elarni-policy-media"}]}}`
	if err := ValidateClientFileAccessWithPolicy([]byte(compiledPolicy)); err != nil {
		t.Fatalf("ValidateClientFileAccessWithPolicy rejected legitimate compiled policy config: %v", err)
	}

	// Untrusted JSON with arbitrary HTTP headers, top-level remarks, or discarded provider
	// top-level inbounds naming elarni-policy-* remains allowed.
	headerAndRemarks := `{"remarks":"elarni-policy-display-note","inbounds":[{"tag":"elarni-policy-discarded-inbound","listen":"127.0.0.1","port":1080,"protocol":"socks"}],
		"outbounds":[` + vlessServer("proxy", `,"streamSettings":{"network":"ws","wsSettings":{"path":"/ws","headers":{"tag":"elarni-policy-header-value","elarni-policy-header":"ok"}}}`) + `]}`
	if _, err := ImportClientProfiles(headerAndRemarks); err != nil {
		t.Fatalf("ImportClientProfiles rejected HTTP headers / remarks containing elarni-policy-*: %v", err)
	}
}
