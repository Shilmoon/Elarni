package share

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCatalogBackupRoundTripAndAuthentication(t *testing.T) {
	const password = "synthetic backup password"
	const catalog = `{"version":1,"subscriptions":[{"id":"source","name":"Fixture","url":"https://provider.invalid/secret-token","nodes":[]}]}`
	first, err := SealCatalogBackup(json.RawMessage(catalog), password)
	if err != nil || strings.Contains(first, "secret-token") {
		t.Fatal("backup leaked plaintext", err)
	}
	second, err := SealCatalogBackup(json.RawMessage(catalog), password)
	if err != nil || first == second {
		t.Fatal("backup reused encryption randomness", err)
	}
	plain, err := OpenCatalogBackup(first, password)
	if err != nil || string(plain) != catalog {
		t.Fatal("backup round trip failed", err)
	}
	if _, err = OpenCatalogBackup(first, "incorrect password"); err == nil {
		t.Fatal("wrong password accepted")
	}
	var envelope backupEnvelope
	if err = json.Unmarshal([]byte(first), &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Data[0] ^= 1
	tampered, _ := json.Marshal(envelope)
	if _, err = OpenCatalogBackup(string(tampered), password); err == nil {
		t.Fatal("modified backup accepted")
	}
	if _, err = SealCatalogBackup(json.RawMessage(catalog), "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if _, err = SealCatalogBackup(json.RawMessage(catalog), "пароль"); err == nil {
		t.Fatal("short multibyte password accepted")
	}
}

func TestCatalogBackupValidatesPortableReferencesAndProfiles(t *testing.T) {
	fixture := func() CatalogBackup {
		return CatalogBackup{Version: 1, Subscriptions: []BackupSubscription{{
			ID: "source", Name: "Fixture", URL: "https://provider.invalid/feed",
			Nodes: []BackupNode{{ID: "node", Name: "Direct", Format: "xrayProfile",
				Config: map[string]any{"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "proxy"}}}}},
		}}, SelectedNodeID: "node"}
	}
	valid := fixture()
	valid.Subscriptions[0].Nodes[0].IPPreference = "ipv6"
	data, _ := json.Marshal(valid)
	result, err := ValidateCatalogBackup(data)
	if err != nil || result.SelectedNodeID != "node" || result.Routes == nil || result.Assignments == nil || result.Subscriptions[0].Nodes[0].IPPreference != "ipv6" {
		t.Fatal("valid portable catalog rejected or empty collections not normalized", err)
	}
	for name, mutate := range map[string]func(*CatalogBackup){
		"invalid IP preference": func(b *CatalogBackup) { b.Subscriptions[0].Nodes[0].IPPreference = "prefer6" },
		"duplicate sources":     func(b *CatalogBackup) { b.Subscriptions = append(b.Subscriptions, b.Subscriptions[0]) },
		"duplicate nodes": func(b *CatalogBackup) {
			b.Subscriptions[0].Nodes = append(b.Subscriptions[0].Nodes, b.Subscriptions[0].Nodes[0])
		},
		"broken profile": func(b *CatalogBackup) {
			b.Subscriptions[0].Nodes[0].Config = map[string]any{"outbounds": []any{map[string]any{"protocol": "unsupported"}}}
		},
		"unknown selection": func(b *CatalogBackup) { b.SelectedNodeID = "missing" },
		"missing route":     func(b *CatalogBackup) { b.Assignments = map[string]string{"source": "missing"} },
		"provider original missing": func(b *CatalogBackup) {
			b.Routes = []BackupRoute{{ID: "route", Profile: map[string]any{}, ProviderSubscriptionID: "source"}}
		},
		"mismatched share link": func(b *CatalogBackup) { b.Subscriptions[0].ShareLink = "https://other.invalid/feed" },
		"invalid fetch host":    func(b *CatalogBackup) { b.Subscriptions[0].FetchOptions = map[string]string{"httpHost": "bad/host"} },
		"telegram selection": func(b *CatalogBackup) {
			b.Subscriptions[0].Nodes[0] = BackupNode{ID: "node", Name: "Telegram", Format: "telegram", Config: map[string]any{"url": "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := fixture()
			mutate(&bad)
			data, _ := json.Marshal(bad)
			if _, err := ValidateCatalogBackup(data); err == nil {
				t.Fatal("invalid catalog accepted")
			}
		})
	}
}

// A Telegram proxy is its link alone: what else a backup says about it would reach the saved subscriptions unread.
func TestCatalogBackupTelegramIsItsLinkAlone(t *testing.T) {
	for _, extra := range []string{"", "elarniGroups", "policyGroupImportVersion"} {
		for _, hidden := range []bool{false, true} {
			node := BackupNode{ID: "node", Name: "Telegram", Format: "telegram", Config: map[string]any{"url": "tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"}}
			if extra != "" {
				node.Config[extra] = map[string]any{}
			}
			source := BackupSubscription{ID: "source", Name: "Fixture", URL: "https://provider.invalid/feed"}
			if hidden {
				source.HiddenNodes = []BackupNode{node}
			} else {
				source.Nodes = []BackupNode{node}
			}
			data, _ := json.Marshal(CatalogBackup{Version: 1, Subscriptions: []BackupSubscription{source}})
			if _, err := ValidateCatalogBackup(data); (err == nil) != (extra == "") {
				t.Errorf("extra field %q, hidden %v: %v", extra, hidden, err)
			}
		}
	}
}

func TestCatalogBackupKeepsANormalizedCatalog(t *testing.T) {
	first, err := ValidateCatalogBackup([]byte(`{"version":1,"subscriptions":[{"id":"s","name":"S","nodes":[
		{"id":"n","name":"N","format":"xrayProfile","config":{"protocol":"freedom","tag":"proxy"}}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	normalized, _ := json.Marshal(first)
	second, err := ValidateCatalogBackup(normalized)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := json.Marshal(second); !bytes.Equal(again, normalized) || first.Subscriptions[0].Nodes[0].Config["protocol"] != nil {
		t.Fatalf("normalized to %s, then to %s", normalized, again)
	}
}

// Export must refuse what restore would reject, or the user learns too late.
func TestCatalogBackupSealRejectsWhatRestoreRejects(t *testing.T) {
	const password = "synthetic backup password"
	node := func(id, name string) BackupNode {
		return BackupNode{ID: id, Name: name, Format: "xrayProfile",
			Config: map[string]any{"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "proxy"}}}}
	}
	seal := func(nodes ...BackupNode) error {
		data, _ := json.Marshal(CatalogBackup{Version: 1, Subscriptions: []BackupSubscription{{ID: "source", Name: "Fixture", Nodes: nodes}}})
		_, err := SealCatalogBackup(data, password)
		return err
	}
	if err := seal(node("node", "Direct")); err != nil {
		t.Fatal("valid catalog was not sealed", err)
	}
	if err := seal(node("node", strings.Repeat("n", 1025))); err == nil {
		t.Fatal("sealed a server name that restore rejects")
	}
	many := make([]BackupNode, 4097)
	for i := range many {
		many[i] = node(fmt.Sprintf("node-%d", i), "Direct")
	}
	if err := seal(many...); err == nil {
		t.Fatal("sealed more servers than restore accepts")
	}
}

// A user's refresh interval overrides the provider's, in whole hours up to a week.
func TestCatalogBackupKeepsTheRefreshOverride(t *testing.T) {
	const catalog = `{"version":1,"subscriptions":[{"id":"source","name":"Fixture","url":"https://provider.invalid/feed","fetchOptions":{"refreshHours":"HOURS"},"nodes":[]}]}`
	for _, hours := range []string{"1", "12", "168"} {
		if _, err := ValidateCatalogBackup([]byte(strings.Replace(catalog, "HOURS", hours, 1))); err != nil {
			t.Fatalf("%s hours rejected: %v", hours, err)
		}
	}
	for _, hours := range []string{"", "0", "169", "1.5", "-1", " 2", "012"} {
		if _, err := ValidateCatalogBackup([]byte(strings.Replace(catalog, "HOURS", hours, 1))); err == nil {
			t.Fatalf("%q hours accepted", hours)
		}
	}
}

// Android offers a per-subscription user agent, which fetches accept.
func TestCatalogBackupKeepsTheSubscriptionUserAgent(t *testing.T) {
	const catalog = `{"version":1,"subscriptions":[{"id":"source","name":"Fixture","url":"https://provider.invalid/feed","fetchOptions":{"userAgent":"Fixture/1.0"},"nodes":[]}]}`
	if _, err := ValidateCatalogBackup([]byte(catalog)); err != nil {
		t.Fatal(err)
	}
	sealed, err := SealCatalogBackup(json.RawMessage(catalog), "synthetic backup password")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := OpenCatalogBackup(sealed, "synthetic backup password"); err != nil || !strings.Contains(string(plain), "Fixture/1.0") {
		t.Fatal("user agent lost", err)
	}
	invalid := strings.Replace(catalog, "Fixture/1.0", `Fixture\r\nX-Injected: 1`, 1)
	if _, err := ValidateCatalogBackup([]byte(invalid)); err == nil {
		t.Fatal("header injection accepted")
	}
}

// A restore must not undo the user's choices: a renamed server keeps the provider's
// name beside the user's, favorites stay, and hidden servers stay hidden.
func TestCatalogBackupKeepsRenamesFavoritesAndHiddenServers(t *testing.T) {
	const node = `{"id":"ID","name":"NAME","format":"xrayProfile","config":{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}EXTRA}`
	server := func(id, name, extra string) string {
		return strings.NewReplacer("ID", id, "NAME", name, "EXTRA", extra).Replace(node)
	}
	catalog := func(selected, visible, hidden string) []byte {
		return []byte(`{"version":1,"selectedNodeId":"` + selected + `","subscriptions":[{"id":"source","name":"Fixture","url":"https://provider.invalid/feed","nodes":[` +
			visible + `],"hiddenNodes":[` + hidden + `]}]}`)
	}
	valid := catalog("mine", server("mine", "Mine", `,"providerName":"NL-1","favorite":true`), server("gone", "NL-2", ""))
	result, err := ValidateCatalogBackup(valid)
	if err != nil {
		t.Fatal(err)
	}
	source := result.Subscriptions[0]
	if len(source.Nodes) != 1 || source.Nodes[0].ProviderName != "NL-1" || !source.Nodes[0].Favorite ||
		len(source.HiddenNodes) != 1 || source.HiddenNodes[0].ID != "gone" {
		t.Fatalf("user choices lost: %+v", source)
	}
	for name, invalid := range map[string][]byte{
		"hidden selection":      catalog("gone", server("mine", "Mine", ""), server("gone", "NL-2", "")),
		"hidden duplicate":      catalog("mine", server("mine", "Mine", ""), server("mine", "NL-2", "")),
		"long provider name":    catalog("mine", server("mine", "Mine", `,"providerName":"`+strings.Repeat("n", 1025)+`"`), ""),
		"broken hidden profile": catalog("mine", server("mine", "Mine", ""), `{"id":"gone","name":"NL-2","format":"xrayProfile","config":{"outbounds":[{"protocol":"unsupported"}]}}`),
	} {
		if _, err := ValidateCatalogBackup(invalid); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSubscriptionFetchOptionsFixtureParity(t *testing.T) {
	path := filepath.Join("..", "..", "..", "native", "elarni-domain", "tests", "fixtures", "subscription_fetch_options.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	var fixture struct {
		RefreshHoursCases []struct {
			Value string `json:"value"`
			Valid bool   `json:"valid"`
		} `json:"refreshHoursCases"`
		FallbackHostCases []struct {
			Host  string `json:"host"`
			Valid bool   `json:"valid"`
		} `json:"fallbackHostCases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if len(fixture.RefreshHoursCases) == 0 || len(fixture.FallbackHostCases) == 0 {
		t.Fatal("fixture cases unexpectedly empty")
	}
	backupWith := func(options map[string]string, hosts []string) error {
		data, err := json.Marshal(CatalogBackup{
			Version: 1,
			Subscriptions: []BackupSubscription{{
				ID:            "source",
				Name:          "Fixture",
				URL:           "https://provider.invalid/feed",
				FallbackHosts: hosts,
				FetchOptions:  options,
				Nodes:         []BackupNode{},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ValidateCatalogBackup(data)
		return err
	}
	if err := backupWith(map[string]string{}, nil); err != nil {
		t.Fatalf("missing refreshHours override rejected: %v", err)
	}
	for _, tc := range fixture.RefreshHoursCases {
		if got := validRefreshHours.MatchString(tc.Value); got != tc.Valid {
			t.Errorf("validRefreshHours(%q) = %v, want %v", tc.Value, got, tc.Valid)
		}
		err := backupWith(map[string]string{"refreshHours": tc.Value}, nil)
		if (err == nil) != tc.Valid {
			t.Errorf("ValidateCatalogBackup refreshHours=%q: err=%v, want valid=%v", tc.Value, err, tc.Valid)
		}
	}
	for _, tc := range fixture.FallbackHostCases {
		err := (SubscriptionFetchRequest{
			URL:           "https://provider.invalid/feed",
			FallbackHosts: []string{tc.Host},
		}).ValidateOptions()
		if (err == nil) != tc.Valid {
			t.Errorf("ValidateOptions fallbackHost=%q: err=%v, want valid=%v", tc.Host, err, tc.Valid)
		}
	}
	eight := make([]string, 8)
	for i := range eight {
		eight[i] = fmt.Sprintf("mirror%d.example", i+1)
	}
	if err := (SubscriptionFetchRequest{URL: "https://provider.invalid/feed", FallbackHosts: eight}).ValidateOptions(); err != nil {
		t.Fatalf("8 valid fallback hosts rejected: %v", err)
	}
	nine := append(append([]string{}, eight...), "mirror9.example")
	if err := (SubscriptionFetchRequest{URL: "https://provider.invalid/feed", FallbackHosts: nine}).ValidateOptions(); err == nil {
		t.Fatal("9 fallback hosts accepted")
	}
}

// Backups written by Desktop Dart, Android Kotlin, and Apple Swift (with hidden nodes,
// renamed servers, favorites, providerProfile, manualRouting, groupOverrides, and host-specific
// null/empty optional fields) must all validate, seal, open, and round-trip identically.
func TestCatalogBackupCrossWriterRoundTripAndInvalidPassword(t *testing.T) {
	const password = "cross-writer-backup-password"
	const xrayConfig = `{"outbounds":[{"tag":"one","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1081}]}},{"tag":"two","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1082}]}},{"tag":"PROXY","protocol":"blackhole"}],"elarniGroups":[{"name":"PROXY","type":"select","options":["one","two"],"selected":"one"}],"routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"PROXY"}]}}`
	const tgConfig = `{"url":"tg://proxy?server=proxy.example&port=443&secret=000102030405060708090a0b0c0d0e0f"}`
	const routeProfile = `{"Name":"Shared Rules","GlobalProxy":true,"BlockSites":["example.invalid"],"RemoteDNSType":"DoU","DomesticDNSType":"DoU","RemoteDNSIP":"1.1.1.1","DomesticDNSIP":"1.1.1.1"}`

	writers := map[string]string{
		// Desktop Dart emits hiddenNodes: [] on local groups and omits null optional fields.
		"desktop": `{"version":1,"selectedNodeId":"desk-n1","subscriptions":[` +
			`{"id":"desk-local","name":"My servers","manualRouting":true,"nodes":[{"id":"desk-n1","name":"Custom NL","providerName":"NL-1","format":"xrayProfile","config":` + xrayConfig + `,"groupOverrides":{"PROXY":"two"},"ipPreference":"ipv6","favorite":true},{"id":"desk-tg","name":"TG","format":"telegram","config":` + tgConfig + `}],"hiddenNodes":[{"id":"desk-h1","name":"Hidden NL","format":"xrayProfile","config":` + xrayConfig + `}]}],` +
			`"routes":[{"id":"desk-r1","profile":` + routeProfile + `,"providerProfile":` + routeProfile + `,"providerSubscriptionId":"desk-local","enabled":true,"edited":true}],` +
			`"assignments":{"desk-local":"desk-r1"}}`,
		// Android Kotlin emits selectedNodeId: null when unset and omits empty hiddenNodes.
		"android": `{"version":1,"selectedNodeId":null,"subscriptions":[` +
			`{"id":"and-remote","name":"Provider","url":"https://provider.invalid/sub","shareLink":"https://provider.invalid/sub","fallbackHosts":["fallback.invalid"],"fetchOptions":{"userAgent":"Elarni/1.0","refreshHours":"12"},"manualRouting":true,"nodes":[{"id":"and-n1","name":"Renamed","providerName":"Orig","format":"xrayProfile","config":` + xrayConfig + `,"groupOverrides":{"PROXY":"two"},"ipPreference":"ipv4","favorite":true}],"hiddenNodes":[{"id":"and-h1","name":"Hidden","format":"xrayProfile","config":` + xrayConfig + `}]}],` +
			`"routes":[{"id":"and-r1","profile":` + routeProfile + `,"providerProfile":` + routeProfile + `,"providerSubscriptionId":"and-remote","enabled":true,"edited":false},{"id":"and-r2","profile":` + routeProfile + `,"enabled":false,"edited":true}],` +
			`"assignments":{"and-remote":"and-r1"}}`,
		// Apple Swift emits ipPreference: null and empty groupOverrides: {} / fallbackHosts: [] / fetchOptions: {}.
		"apple": `{"version":1,"selectedNodeId":"app-n1","subscriptions":[` +
			`{"id":"app-sub","name":"Apple Sub","url":"https://provider.invalid/feed","fallbackHosts":[],"fetchOptions":{},"manualRouting":true,"nodes":[{"id":"app-n1","name":"My Apple Node","providerName":"NL-Apple","format":"xrayProfile","config":` + xrayConfig + `,"groupOverrides":{"PROXY":"two"},"ipPreference":null,"favorite":true},{"id":"app-tg","name":"TG","format":"telegram","config":` + tgConfig + `,"groupOverrides":{},"ipPreference":null}],"hiddenNodes":[{"id":"app-h1","name":"Hidden Apple","format":"xrayProfile","config":` + xrayConfig + `,"groupOverrides":{},"ipPreference":null}]}],` +
			`"routes":[{"id":"app-r1","profile":` + routeProfile + `,"providerProfile":` + routeProfile + `,"providerSubscriptionId":"app-sub","enabled":true,"edited":true}],` +
			`"assignments":{"app-sub":"app-r1"}}`,
	}

	for writer, doc := range writers {
		t.Run(writer, func(t *testing.T) {
			sealed, err := SealCatalogBackup(json.RawMessage(doc), password)
			if err != nil {
				t.Fatalf("%s seal failed: %v", writer, err)
			}
			if strings.Contains(sealed, "provider.invalid") || strings.Contains(sealed, "Shared Rules") {
				t.Fatalf("%s backup leaked plaintext", writer)
			}
			if _, err := OpenCatalogBackup(sealed, "wrong-cross-writer-password"); err == nil || err.Error() != "invalid_backup" {
				t.Fatalf("%s wrong password expected invalid_backup, got %v", writer, err)
			}
			if _, err := OpenCatalogBackup(sealed, "short"); err == nil || err.Error() != "invalid_backup_password" {
				t.Fatalf("%s short password expected invalid_backup_password, got %v", writer, err)
			}
			opened, err := OpenCatalogBackup(sealed, password)
			if err != nil {
				t.Fatalf("%s open failed: %v", writer, err)
			}
			validated, err := ValidateCatalogBackup(opened)
			if err != nil {
				t.Fatalf("%s validate after open failed: %v", writer, err)
			}
			if len(validated.Subscriptions) != 1 || !validated.Subscriptions[0].ManualRouting ||
				len(validated.Subscriptions[0].HiddenNodes) != 1 ||
				validated.Subscriptions[0].Nodes[0].ProviderName == "" ||
				!validated.Subscriptions[0].Nodes[0].Favorite ||
				validated.Subscriptions[0].Nodes[0].GroupOverrides["PROXY"] != "two" ||
				len(validated.Routes) < 1 || validated.Routes[0].ProviderProfile == nil ||
				len(validated.Assignments) != 1 {
				t.Fatalf("%s round-trip lost fields: %+v", writer, validated)
			}
		})
	}
}

// The domain library checks a version 2 catalog (policy_references.rs); Go only seals and opens it.
func TestCatalogBackupV2SealsWhatTheDomainLibraryReturned(t *testing.T) {
	const password = "synthetic backup v2 password"
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "native", "elarni-domain", "tests", "fixtures", "policy_backup.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		ExportInput        json.RawMessage `json:"exportInput"`
		ExpectedNormalized json.RawMessage `json:"expectedNormalized"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	if err := json.Compact(&want, fixture.ExpectedNormalized); err != nil {
		t.Fatal(err)
	}
	sealed, err := SealCatalogBackup(want.Bytes(), password)
	if err != nil || strings.Contains(sealed, "eligible.invalid") {
		t.Fatalf("seal failed or leaked plaintext: %v", err)
	}
	// Sealed by the build that still checked version 2 catalogs in Go.
	earlier, err := os.ReadFile(filepath.Join("testdata", "backup_v2.sealed.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"this build": sealed, "an earlier build": string(earlier)} {
		if plain, err := OpenCatalogBackup(text, password); err != nil || !bytes.Equal(plain, want.Bytes()) {
			t.Fatalf("a backup sealed by %s opened as %s (%v)", name, plain, err)
		}
	}
	for name, catalog := range map[string]string{
		"an export not sanitized yet": string(fixture.ExportInput),
		"a hidden route":              `{"version":2,"subscriptions":[],"routes":[{"id":"r","hideURL":true}]}`,
		"an unknown version":          `{"version":3,"subscriptions":[]}`,
		"no version":                  `{"subscriptions":[]}`,
		"no JSON":                     `{"version":2`,
		"more than 8 MiB":             `{"version":2,"subscriptions":[],"pad":"` + strings.Repeat("a", maxBackupBytes) + `"}`,
	} {
		if _, err := SealCatalogBackup(json.RawMessage(catalog), password); err == nil || err.Error() != "invalid_backup" {
			t.Fatalf("sealing %s: got %v, want invalid_backup", name, err)
		}
	}
	if _, err := SealCatalogBackup(want.Bytes(), "short"); err == nil || err.Error() != "invalid_backup_password" {
		t.Fatalf("a short password: got %v, want invalid_backup_password", err)
	}
}

// The domain library, which checks the rest of a version 2 catalog, does not know what the core accepts.
func TestCatalogBackupV2RefusesServersTheCoreRefuses(t *testing.T) {
	const password = "synthetic backup v2 password"
	server := func(address string) string {
		return `{"id":"n","name":"N","format":"xrayProfile","config":{"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"` + address +
			`","port":443,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]}}]}}`
	}
	catalog := func(nodes, hidden string) string {
		return `{"version":2,"subscriptions":[{"id":"s","name":"S","nodes":[` + nodes + `],"hiddenNodes":[` + hidden + `]}],"routes":[],"assignments":{},"policyGroups":[]}`
	}
	private, public := server("10.0.0.1"), server("8.8.8.8")
	var envelope backupEnvelope
	for _, valid := range []string{catalog(private, ""), catalog("", private)} {
		sealed, err := SealCatalogBackup(json.RawMessage(valid), password)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := OpenCatalogBackup(sealed, password); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(sealed), &envelope); err != nil {
			t.Fatal(err)
		}
	}
	aead, err := backupCipher(password, envelope.Salt)
	if err != nil {
		t.Fatal(err)
	}
	for name, unencrypted := range map[string]string{"a server": catalog(public, ""), "a hidden server": catalog("", public)} {
		if _, err := SealCatalogBackup(json.RawMessage(unencrypted), password); err == nil || err.Error() != "invalid_backup" {
			t.Fatalf("sealing %s without encryption: got %v, want invalid_backup", name, err)
		}
		envelope.Data = aead.Seal(nil, envelope.Nonce, []byte(unencrypted), []byte(backupAAD[2]))
		raw, _ := json.Marshal(envelope)
		if _, err := OpenCatalogBackup(string(raw), password); err == nil || err.Error() != "invalid_backup" {
			t.Fatalf("opening %s without encryption: got %v, want invalid_backup", name, err)
		}
	}
}

func TestCatalogBackupEnvelopeAuthenticatesItsVersion(t *testing.T) {
	const password = "synthetic backup v2 password"
	catalogs := map[int]string{
		1: `{"version":1,"subscriptions":[{"id":"s1","name":"V1","nodes":[]}],"routes":[],"assignments":{}}`,
		2: `{"version":2,"subscriptions":[{"id":"s1","name":"V2","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}`,
	}
	for version, catalog := range catalogs {
		other := 3 - version
		sealed, err := SealCatalogBackup(json.RawMessage(catalog), password)
		if err != nil {
			t.Fatal(err)
		}
		if plain, err := OpenCatalogBackup(sealed, password); err != nil || string(plain) != catalog {
			t.Fatalf("version %d opened as %s (%v)", version, plain, err)
		}
		reseal := func(e *backupEnvelope, catalog, aad string) {
			aead, err := backupCipher(password, e.Salt)
			if err != nil {
				t.Fatal(err)
			}
			e.Data = aead.Seal(nil, e.Nonce, []byte(catalog), []byte(aad))
		}
		for name, change := range map[string]func(*backupEnvelope){
			"an altered ciphertext":          func(e *backupEnvelope) { e.Data[0] ^= 0xff },
			"an altered nonce":               func(e *backupEnvelope) { e.Nonce[0] ^= 0xff },
			"an altered salt":                func(e *backupEnvelope) { e.Salt[0] ^= 0xff },
			"the other version":              func(e *backupEnvelope) { e.Version = other },
			"an unknown version":             func(e *backupEnvelope) { e.Version = 3 },
			"another format":                 func(e *backupEnvelope) { e.Format = "other" },
			"the other version's AAD":        func(e *backupEnvelope) { reseal(e, catalog, backupAAD[other]) },
			"a catalog of the other version": func(e *backupEnvelope) { reseal(e, catalogs[other], backupAAD[version]) },
		} {
			var envelope backupEnvelope
			if err := json.Unmarshal([]byte(sealed), &envelope); err != nil {
				t.Fatal(err)
			}
			change(&envelope)
			raw, _ := json.Marshal(envelope)
			if _, err := OpenCatalogBackup(string(raw), password); err == nil || err.Error() != "invalid_backup" {
				t.Fatalf("version %d with %s: got %v, want invalid_backup", version, name, err)
			}
		}
		var written backupEnvelope
		if err := json.Unmarshal([]byte(sealed), &written); err != nil {
			t.Fatal(err)
		}
		// The same 16 bytes in other forms: as numbers, and with one of the four bits set that the last
		// character does not use.
		numbers := strings.ReplaceAll(fmt.Sprint(written.Salt), " ", ",")
		salt := base64.StdEncoding.EncodeToString(written.Salt)
		loose := salt[:21] + string(salt[21]+1) + "=="
		for name, text := range map[string]string{
			"an unknown key":        strings.Replace(sealed, `"version":`, `"extra":1,"version":`, 1),
			"a boolean version":     strings.Replace(sealed, fmt.Sprintf(`"version":%d`, version), `"version":true`, 1),
			"text after the end":    sealed + "{}",
			"a brace after the end": sealed + "}",
			"a repeated version":    strings.Replace(sealed, `"version":`, fmt.Sprintf(`"Version":%d,"version":`, version), 1),
			"another case":          strings.Replace(sealed, `"format":`, `"Format":`, 1),
			"a salt of numbers":     strings.Replace(sealed, `"`+salt+`"`, numbers, 1),
			"a loose salt":          strings.Replace(sealed, salt, loose, 1),
		} {
			if text == sealed {
				t.Fatalf("version %d with %s: the backup is unchanged", version, name)
			}
			if _, err := OpenCatalogBackup(text, password); err == nil || err.Error() != "invalid_backup" {
				t.Fatalf("version %d with %s: got %v, want invalid_backup", version, name, err)
			}
		}
		if _, err := OpenCatalogBackup(sealed, "wrong backup v2 password"); err == nil || err.Error() != "invalid_backup" {
			t.Fatalf("version %d with a wrong password: got %v, want invalid_backup", version, err)
		}
	}
}
