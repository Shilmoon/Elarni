package share

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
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

type backupV2Fixture struct {
	ExportInput        json.RawMessage       `json:"exportInput"`
	ExpectedNormalized json.RawMessage       `json:"expectedNormalized"`
	ForbiddenSentinels []string              `json:"forbiddenSentinels"`
	ExpectedExcluded   BackupExclusionCounts `json:"expectedExcluded"`
	RejectCases        []struct {
		Name string `json:"name"`
		JSON string `json:"json"`
	} `json:"rejectCases"`
}

func loadBackupV2Fixture(t *testing.T) backupV2Fixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "native", "elarni-domain", "tests", "fixtures", "policy_backup.json"))
	if err != nil {
		t.Fatalf("read policy_backup.json: %v", err)
	}
	var f backupV2Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse policy_backup.json: %v", err)
	}
	return f
}

func TestCatalogBackupV2FixtureSanitizeSealInspectAndRemap(t *testing.T) {
	const password = "synthetic backup v2 password"
	f := loadBackupV2Fixture(t)

	sealed, err := ExportCatalogBackupV2(f.ExportInput, password, BackupOptions{})
	if err != nil {
		t.Fatalf("ExportCatalogBackupV2 failed: %v", err)
	}
	if sealed.Version != 2 || sealed.Excluded == nil || *sealed.Excluded != f.ExpectedExcluded {
		t.Fatalf("unexpected export summary: ver=%d excluded=%+v want=%+v", sealed.Version, sealed.Excluded, f.ExpectedExcluded)
	}
	if strings.Contains(sealed.Text, "eligible.invalid") {
		t.Fatal("ciphertext leaked eligible URL")
	}

	// Inspect raw decrypted plaintext bytes directly for zero forbidden sentinels & normalized DTO.
	ver, plainBytes, err := openAuthenticatedBackupEnvelope(sealed.Text, password, backupVersionV2)
	if err != nil || ver != 2 {
		t.Fatalf("openAuthenticatedBackupEnvelope failed: ver=%d err=%v", ver, err)
	}
	plainText := string(plainBytes)
	for _, sentinel := range f.ForbiddenSentinels {
		if strings.Contains(plainText, sentinel) {
			t.Fatalf("decrypted backup v2 plaintext leaked forbidden sentinel %q", sentinel)
		}
	}
	if strings.Contains(plainText, "  Manual Blocked  ") || !strings.Contains(plainText, `"Manual Blocked"`) {
		t.Fatalf("decrypted plaintext did not seal normalized group name: %s", plainText)
	}
	if strings.Contains(plainText, "totalExcludedSources") {
		t.Fatal("exclusion counts must stay outside encrypted payload")
	}
	if strings.Contains(plainText, `\u0026`) {
		t.Fatalf("decrypted plaintext unexpectedly HTML-escaped '&': %s", plainText)
	}
	// Cross-language byte-for-byte parity: Go's sealed plaintext matches expectedNormalized exactly.
	var gotNorm, wantNorm any
	if err := json.Unmarshal(plainBytes, &gotNorm); err != nil {
		t.Fatalf("unmarshal plaintext: %v", err)
	}
	if err := json.Unmarshal(f.ExpectedNormalized, &wantNorm); err != nil {
		t.Fatalf("unmarshal expectedNormalized: %v", err)
	}
	if !reflect.DeepEqual(gotNorm, wantNorm) {
		t.Fatalf("Go normalized catalog differs from expectedNormalized:\ngot:  %s\nwant: %s", plainBytes, f.ExpectedNormalized)
	}
	if len(plainBytes) != 3281 {
		t.Fatalf("Go normalized plaintext length = %d, want 3281 (matching Rust exact byte output)", len(plainBytes))
	}
	var compactWant bytes.Buffer
	if err := json.Compact(&compactWant, f.ExpectedNormalized); err != nil {
		t.Fatalf("compact expectedNormalized: %v", err)
	}
	if !bytes.Equal(plainBytes, compactWant.Bytes()) {
		t.Fatalf("Go normalized bytes differ from expectedNormalized bytes:\ngot (%d):  %s\nwant (%d): %s", len(plainBytes), plainBytes, compactWant.Len(), compactWant.Bytes())
	}

	// OpenCatalogBackupV2 and OpenCatalogBackupAny both open and validate v2.
	opened, err := OpenCatalogBackupV2(sealed.Text, password, BackupOptions{})
	if err != nil {
		t.Fatalf("OpenCatalogBackupV2 failed: %v", err)
	}
	openedAny, err := OpenCatalogBackupAny(sealed.Text, password, BackupOptions{})
	if err != nil || openedAny.Version != 2 || openedAny.V2 == nil {
		t.Fatalf("OpenCatalogBackupAny failed: %+v %v", openedAny, err)
	}
	if len(opened.Subscriptions) != 2 || len(opened.Routes) != 2 || len(opened.PolicyGroups) != 4 ||
		len(opened.Assignments) != 2 || opened.SelectedNodeID != "" {
		t.Fatalf("unexpected sanitized graph shape: subs=%d routes=%d groups=%d assign=%d sel=%q",
			len(opened.Subscriptions), len(opened.Routes), len(opened.PolicyGroups), len(opened.Assignments), opened.SelectedNodeID)
	}
	if len(opened.Subscriptions[0].HiddenNodes) != 1 || opened.Subscriptions[0].HiddenNodes[0].ID != "node-hidden-ok" {
		t.Fatalf("eligible hidden node lost: %+v", opened.Subscriptions[0].HiddenNodes)
	}
	groupByID := map[string]BackupPolicyGroup{}
	for _, g := range opened.PolicyGroups {
		groupByID[g.ID] = g
	}
	if g := groupByID["grp-manual-blocked"]; g.SelectedMemberID != "" || g.BlockedReason != "excluded" || len(g.Members) != 1 || g.Members[0].ID != "mem-mb-2" {
		t.Fatalf("manual blocked group failed invariant: %+v", g)
	}
	if g := groupByID["grp-manual-ok"]; g.SelectedMemberID != "mem-mk-1" || g.BlockedReason != "" || len(g.Members) != 1 {
		t.Fatalf("manual kept group failed invariant: %+v", g)
	}
	if g := groupByID["grp-auto-partial"]; len(g.Members) != 1 || g.BlockedReason != "" {
		t.Fatalf("auto partial group failed invariant: %+v", g)
	}
	if g := groupByID["grp-auto-empty-ref"]; len(g.Members) != 0 || g.BlockedReason != "excluded" {
		t.Fatalf("referenced empty group failed repair invariant: %+v", g)
	}

	// Restore two-pass remapping with fresh disjoint IDs, preserving blocked manual choice and unavailable targets.
	opened.SelectedNodeID = "node-eu-1"
	restored, err := RemapCatalogBackupV2(opened, BackupOptions{}, nil)
	if err != nil {
		t.Fatalf("RemapCatalogBackupV2 failed: %v", err)
	}
	wantRepair := BackupRepairSummary{UnavailableTargets: 2, BlockedManualGroups: 1, EmptyGroups: 1}
	if restored.Repair != wantRepair {
		t.Fatalf("repair summary = %+v, want %+v", restored.Repair, wantRepair)
	}
	collectIDs := func(c *CatalogBackupV2) map[string]bool {
		ids := map[string]bool{}
		for _, s := range c.Subscriptions {
			ids[s.ID] = true
			for _, n := range append(append([]BackupNode{}, s.Nodes...), s.HiddenNodes...) {
				ids[n.ID] = true
			}
		}
		for _, r := range c.Routes {
			ids[r.ID] = true
			if r.Policy != nil {
				for _, rule := range r.Policy.Rules {
					if rule.Kind == "custom" {
						ids[rule.ID] = true
					}
				}
			}
		}
		for _, g := range c.PolicyGroups {
			ids[g.ID] = true
			for _, m := range g.Members {
				ids[m.ID] = true
			}
		}
		return ids
	}
	origIDs, newIDs := collectIDs(opened), collectIDs(restored.Catalog)
	if len(origIDs) != len(newIDs) {
		t.Fatalf("ID count mismatch after remap: orig=%d new=%d", len(origIDs), len(newIDs))
	}
	for id := range newIDs {
		if origIDs[id] {
			t.Fatalf("remapped ID %q collided with original ID", id)
		}
	}
	if restored.Catalog.SelectedNodeID != restored.Remap.Nodes["node-eu-1"] {
		t.Fatalf("selectedNodeId not remapped: got %q want %q", restored.Catalog.SelectedNodeID, restored.Remap.Nodes["node-eu-1"])
	}
	if restored.Catalog.Assignments[restored.Remap.Subscriptions["sub-eligible"]] != restored.Remap.Routes["route-retained"] {
		t.Fatalf("assignment not rewritten: %+v", restored.Catalog.Assignments)
	}
	if restored.Catalog.Routes[0].ProviderSubscriptionID != restored.Remap.Subscriptions["sub-eligible"] {
		t.Fatalf("providerSubscriptionId not rewritten: %q", restored.Catalog.Routes[0].ProviderSubscriptionID)
	}
	// Verify lost manual choice stays blocked and unavailable targets are never recovered by same-name local node "Restricted-Primary".
	for _, g := range restored.Catalog.PolicyGroups {
		if g.ID == restored.Remap.PolicyGroups["grp-manual-blocked"] {
			if g.SelectedMemberID != "" || g.BlockedReason != "excluded" || len(g.Members) != 1 ||
				g.Members[0].Server.SubscriptionID != restored.Remap.Subscriptions["sub-eligible"] ||
				g.Members[0].Server.NodeID != restored.Remap.Nodes["node-eu-1"] {
				t.Fatalf("remapped manual blocked group broken: %+v", g)
			}
		}
		if g.ID == restored.Remap.PolicyGroups["grp-manual-ok"] {
			wantSel := restored.Remap.GroupMembers["grp-manual-ok"]["mem-mk-1"]
			if g.SelectedMemberID != wantSel || g.BlockedReason != "" {
				t.Fatalf("remapped manual selection broken: %+v want %q", g, wantSel)
			}
		}
	}
	unavailCount := 0
	for _, rule := range restored.Catalog.Routes[0].Policy.Rules {
		if rule.Target != nil && rule.Target.Kind == "unavailable" && rule.Target.Reason == "excluded" {
			unavailCount++
		}
		if rule.Kind == "custom" && rule.ID == restored.Remap.Rules["route-retained"]["rule-fixed-ok"] {
			if rule.Target.Kind != "server" || rule.Target.Server.SubscriptionID != restored.Remap.Subscriptions["sub-eligible"] ||
				rule.Target.Server.NodeID != restored.Remap.Nodes["node-eu-1"] {
				t.Fatalf("fixed server target not rewritten: %+v", rule.Target)
			}
		}
	}
	if unavailCount != 2 {
		t.Fatalf("unavailable targets recovered or lost: count=%d want 2", unavailCount)
	}

	// Reject every malformed/closed-schema case in the golden fixture.
	// Cases that rely on Validate-only semantics (export-only fields, unused empty group dropped by sanitize,
	// or unconfirmed remote subscriptions excluded by sanitize) are asserted against ValidateCatalogBackupV2;
	// all other cases (including nested unknown fields in retained profile/providerProfile/node config) must
	// also fail SanitizeCatalogBackupV2 and SealCatalogBackupV2.
	validateOnly := map[string]bool{
		"unknown field inside subscription": true,
		"mismatched subscription shareLink": true,
		"invalid fetchOptions httpHost":     true,
		"unused empty policy group":         true,
	}
	for _, tc := range f.RejectCases {
		t.Run("reject/"+tc.Name, func(t *testing.T) {
			if _, err := ValidateCatalogBackupV2(json.RawMessage(tc.JSON), BackupOptions{}); err == nil {
				t.Fatalf("ValidateCatalogBackupV2 accepted %s", tc.Name)
			}
			if !validateOnly[tc.Name] {
				if _, err := SanitizeCatalogBackupV2(json.RawMessage(tc.JSON), BackupOptions{}); err == nil {
					t.Fatalf("SanitizeCatalogBackupV2 accepted %s", tc.Name)
				}
				if _, err := SealCatalogBackupV2(json.RawMessage(tc.JSON), password, BackupOptions{}); err == nil {
					t.Fatalf("SealCatalogBackupV2 accepted %s", tc.Name)
				}
			}
		})
	}
}

func TestCatalogBackupV2CryptoAuthenticationAndVersionMismatch(t *testing.T) {
	const password = "synthetic backup v2 password"
	const v1Catalog = `{"version":1,"subscriptions":[{"id":"s1","name":"V1","nodes":[]}],"routes":[],"assignments":{}}`
	const v2Catalog = `{"version":2,"subscriptions":[{"id":"s1","name":"V2","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}`

	sealedV1, err := SealCatalogBackup(json.RawMessage(v1Catalog), password)
	if err != nil {
		t.Fatal(err)
	}
	sealedV2Res, err := SealCatalogBackupV2(json.RawMessage(v2Catalog), password, BackupOptions{})
	if err != nil {
		t.Fatal(err)
	}
	sealedV2 := sealedV2Res.Text
	// Wrong password.
	if _, err := OpenCatalogBackupV2(sealedV2, "wrong backup v2 password", BackupOptions{}); err == nil {
		t.Fatal("wrong password accepted for v2")
	}
	// Cross-version API isolation (v1 API refuses v2, v2 API refuses v1, Any accepts both).
	if _, err := OpenCatalogBackup(sealedV2, password); err == nil {
		t.Fatal("v1 OpenCatalogBackup accepted v2 ciphertext")
	}
	if _, err := OpenCatalogBackupV2(sealedV1, password, BackupOptions{}); err == nil {
		t.Fatal("v2 OpenCatalogBackupV2 accepted v1 ciphertext")
	}
	if opened, err := OpenCatalogBackupAny(sealedV1, password, BackupOptions{}); err != nil || opened.Version != 1 {
		t.Fatalf("OpenCatalogBackupAny v1 failed: %+v %v", opened, err)
	}
	// Tampered ciphertext, nonce, salt, and swapped envelope version (AAD mismatch BEFORE plaintext decode).
	var env backupEnvelope
	if err := json.Unmarshal([]byte(sealedV2), &env); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*backupEnvelope){
		"altered ciphertext": func(e *backupEnvelope) { e.Data[0] ^= 0xff },
		"altered nonce":      func(e *backupEnvelope) { e.Nonce[0] ^= 0xff },
		"altered salt":       func(e *backupEnvelope) { e.Salt[0] ^= 0xff },
		"swapped version":    func(e *backupEnvelope) { e.Version = 1 },
		"unknown version":    func(e *backupEnvelope) { e.Version = 3 },
		"wrong format":       func(e *backupEnvelope) { e.Format = "other" },
	} {
		copyEnv := backupEnvelope{
			Format: env.Format, Version: env.Version,
			Salt: append([]byte(nil), env.Salt...), Nonce: append([]byte(nil), env.Nonce...), Data: append([]byte(nil), env.Data...),
		}
		mutate(&copyEnv)
		raw, _ := json.Marshal(copyEnv)
		if _, err := OpenCatalogBackupAny(string(raw), password, BackupOptions{}); err == nil {
			t.Fatalf("%s unexpectedly accepted", name)
		}
	}
	// Altered AAD: encrypt v2 plaintext under v1 AAD inside a version-2 envelope -> must fail auth!
	aead, err := backupCipher(password, env.Salt)
	if err != nil {
		t.Fatal(err)
	}
	wrongAADEnv := env
	wrongAADEnv.Data = aead.Seal(nil, env.Nonce, []byte(v2Catalog), []byte(backupAAD))
	wrongAADBytes, _ := json.Marshal(wrongAADEnv)
	if _, err := OpenCatalogBackupV2(string(wrongAADBytes), password, BackupOptions{}); err == nil {
		t.Fatal("v2 envelope sealed with v1 AAD unexpectedly accepted")
	}
	// Envelope duplicate/extra keys rejected.
	if _, err := OpenCatalogBackupV2(strings.Replace(sealedV2, `"version":2`, `"version":2,"Version":2`, 1), password, BackupOptions{}); err == nil {
		t.Fatal("duplicate case-folded envelope key accepted")
	}
	if _, err := OpenCatalogBackupV2(strings.Replace(sealedV2, `"version":2`, `"version":2,"extra":1`, 1), password, BackupOptions{}); err == nil {
		t.Fatal("unknown envelope key accepted")
	}
	// Inner payload version mismatch (v2 envelope sealing v1 payload) rejected.
	mismatchText, err := sealBackupBytes([]byte(v1Catalog), password, backupVersionV2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCatalogBackupV2(mismatchText, password, BackupOptions{}); err == nil {
		t.Fatal("v2 envelope with inner version 1 accepted")
	}
	// Oversized (>8 MiB) input rejected.
	huge := append([]byte(`{"version":2,"subscriptions":[{"id":"s1","name":"`), bytes.Repeat([]byte("a"), maxBackupBytes+1)...)
	huge = append(huge, []byte(`","nodes":[]}],"routes":[],"assignments":{},"policyGroups":[]}`)...)
	if _, err := ValidateCatalogBackupV2(huge, BackupOptions{}); err == nil {
		t.Fatal("oversized >8 MiB v2 backup accepted")
	}
	if _, err := SanitizeCatalogBackupV2(huge, BackupOptions{}); err == nil {
		t.Fatal("oversized >8 MiB export v2 backup accepted")
	}
}

func TestCatalogBackupV2CapabilityGatingF7(t *testing.T) {
	socks := `{"tag":"one","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":1080}]}}`
	autoCfg := `{"outbounds":[` + socks + `,{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["one"],"intervalSeconds":300,"toleranceMs":50}]}`
	selectCfg := `{"outbounds":[` + socks + `,{"tag":"PROXY","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"PROXY","type":"select","options":["one"],"selected":"one"}]}`
	forgedCfg := `{"policyGroupImportVersion":1,"outbounds":[` + socks + `,{"tag":"AUTO","protocol":"blackhole","settings":{}}],"elarniGroups":[{"name":"AUTO","type":"url-test","options":["one"],"intervalSeconds":300,"toleranceMs":50}]}`

	wrapVisible := func(cfg string) json.RawMessage {
		return json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N","format":"xrayProfile","config":` + cfg + `}]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	}
	wrapHidden := func(cfg string) json.RawMessage {
		return json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[],"hiddenNodes":[{"id":"nh1","name":"H","format":"xrayProfile","config":` + cfg + `}]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	}
	// Default capability 0 rejects automatic groups in visible AND hidden nodes, allows select-only.
	if _, err := ValidateCatalogBackupV2(wrapVisible(autoCfg), BackupOptions{}); !errors.Is(err, ErrInvalidElarniGroups) {
		t.Fatalf("visible auto elarniGroups v=0: got %v, want ErrInvalidElarniGroups", err)
	}
	if _, err := ValidateCatalogBackupV2(wrapHidden(autoCfg), BackupOptions{}); !errors.Is(err, ErrInvalidElarniGroups) {
		t.Fatalf("hidden auto elarniGroups v=0: got %v, want ErrInvalidElarniGroups", err)
	}
	if _, err := ValidateCatalogBackupV2(wrapVisible(selectCfg), BackupOptions{}); err != nil {
		t.Fatalf("select-only elarniGroups v=0 rejected: %v", err)
	}
	// Explicit trusted capability 1 accepts valid automatic DTOs; forged capability inside config still rejected.
	if _, err := ValidateCatalogBackupV2(wrapVisible(autoCfg), BackupOptions{PolicyGroupImportVersion: 1}); err != nil {
		t.Fatalf("visible auto elarniGroups v=1 failed: %v", err)
	}
	if _, err := ValidateCatalogBackupV2(wrapHidden(autoCfg), BackupOptions{PolicyGroupImportVersion: 1}); err != nil {
		t.Fatalf("hidden auto elarniGroups v=1 failed: %v", err)
	}
	for _, capVer := range []int{0, 1} {
		if _, err := ValidateCatalogBackupV2(wrapVisible(forgedCfg), BackupOptions{PolicyGroupImportVersion: capVer}); err == nil {
			t.Fatalf("forged policyGroupImportVersion inside node config accepted at v=%d", capVer)
		}
	}
	// Out-of-range capability versions fail closed with ErrUnsupportedPolicyGroupImport.
	for _, badCap := range []int{-1, 2} {
		if _, err := ValidateCatalogBackupV2(wrapVisible(selectCfg), BackupOptions{PolicyGroupImportVersion: badCap}); !errors.Is(err, ErrUnsupportedPolicyGroupImport) {
			t.Fatalf("bad capability %d: got %v, want ErrUnsupportedPolicyGroupImport", badCap, err)
		}
	}
	// Unknown derivedFromSubscriptionIds rejected during sanitization.
	badDeriv := json.RawMessage(`{"version":2,"subscriptions":[],"routes":[{"id":"r1","profile":{"RouteOrder":"block-proxy-direct"},"enabled":true,"edited":false,"derivedFromSubscriptionIds":["missing-sub"]}],"assignments":{},"policyGroups":[]}`)
	if _, err := SanitizeCatalogBackupV2(badDeriv, BackupOptions{}); err == nil {
		t.Fatal("unknown derivedFromSubscriptionIds accepted")
	}
}

func TestCatalogBackupV2ReviewRegressions(t *testing.T) {
	const password = "synthetic backup v2 password"

	// Finding #2: public SealCatalogBackupV2 unconditionally excludes unconfirmed remote sources.
	unconfirmed := json.RawMessage(`{"version":2,"subscriptions":[{"id":"sub-unc","name":"Unconfirmed","url":"https://unconfirmed-seal.invalid/tok","nodes":[{"id":"n-u","name":"N","format":"xrayProfile","config":{"outbounds":[{"protocol":"freedom","tag":"proxy"}]}}]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	sealed, err := SealCatalogBackupV2(unconfirmed, password, BackupOptions{})
	if err != nil {
		t.Fatalf("SealCatalogBackupV2 failed: %v", err)
	}
	if sealed.Excluded == nil || sealed.Excluded.UnconfirmedSources != 1 || sealed.Excluded.TotalExcludedSources != 1 {
		t.Fatalf("unconfirmed source not excluded by SealCatalogBackupV2: %+v", sealed.Excluded)
	}
	_, plain, err := openAuthenticatedBackupEnvelope(sealed.Text, password, backupVersionV2)
	if err != nil || strings.Contains(string(plain), "unconfirmed-seal.invalid") || strings.Contains(string(plain), "sub-unc") {
		t.Fatalf("unconfirmed source leaked into sealed plaintext: err=%v plain=%s", err, plain)
	}

	// Finding #3: empty profile/providerProfile rejected; non-empty providerProfile round-trips seal -> open.
	emptyProv := json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[]}],"routes":[{"id":"r1","profile":{"RouteOrder":"block-proxy-direct"},"providerSubscriptionId":"s1","providerProfile":{},"enabled":true,"edited":false}],"assignments":{},"policyGroups":[]}`)
	if _, err := SealCatalogBackupV2(emptyProv, password, BackupOptions{}); err == nil {
		t.Fatal("empty providerProfile unexpectedly accepted")
	}
	validProv := json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[]}],"routes":[{"id":"r1","profile":{"RouteOrder":"block-proxy-direct"},"providerSubscriptionId":"s1","providerProfile":{"RouteOrder":"block-proxy-direct"},"enabled":true,"edited":false}],"assignments":{},"policyGroups":[]}`)
	sealedProv, err := SealCatalogBackupV2(validProv, password, BackupOptions{})
	if err != nil {
		t.Fatalf("valid providerProfile seal failed: %v", err)
	}
	openedProv, err := OpenCatalogBackupV2(sealedProv.Text, password, BackupOptions{})
	if err != nil || len(openedProv.Routes) != 1 || openedProv.Routes[0].ProviderProfile["RouteOrder"] != "block-proxy-direct" {
		t.Fatalf("valid providerProfile seal->open round-trip failed: %+v %v", openedProv, err)
	}

	// Finding #5: post-remap serialized catalog exceeding 8 MiB is rejected (even when pre-remap <= 8 MiB).
	// Build a valid catalog with 4096 short-ID nodes whose serialized JSON sits just under 8 MiB so
	// expanding each short ID to a 36-byte UUIDv4 pushes the post-remap JSON over maxBackupBytes.
	nodes := make([]BackupNode, 4096)
	padCfg := map[string]any{"outbounds": []any{map[string]any{"protocol": "freedom", "tag": "proxy"}}}
	for i := range nodes {
		nodes[i] = BackupNode{ID: fmt.Sprintf("n%d", i), Name: strings.Repeat("x", 1024), ProviderName: strings.Repeat("y", 935), Format: "xrayProfile", Config: padCfg}
	}
	nearMax := &CatalogBackupV2{
		Version:       2,
		Subscriptions: []BackupSubscription{{ID: "s1", Name: "S", Nodes: nodes}},
		Routes:        []BackupRouteV2{},
		Assignments:   map[string]string{},
		PolicyGroups:  []BackupPolicyGroup{},
	}
	rawNear, err := json.Marshal(nearMax)
	if err != nil {
		t.Fatal(err)
	}
	// Trim across nodes until rawNear is exactly maxBackupBytes - 10 bytes.
	if rem := len(rawNear) - (maxBackupBytes - 10); rem > 0 {
		for i := 0; i < len(nodes) && rem > 0; i++ {
			pn := nearMax.Subscriptions[0].Nodes[i].ProviderName
			if len(pn) <= 1 {
				continue
			}
			cut := min(rem, len(pn)-1)
			nearMax.Subscriptions[0].Nodes[i].ProviderName = pn[:len(pn)-cut]
			rem -= cut
		}
	}
	rawNear, _ = json.Marshal(nearMax)
	if len(rawNear) > maxBackupBytes || len(rawNear) < maxBackupBytes-64 {
		t.Fatalf("expected pre-remap size near 8 MiB, got %d", len(rawNear))
	}
	if _, err := ValidateCatalogBackupV2(rawNear, BackupOptions{}); err != nil {
		t.Fatalf("pre-remap catalog (%d bytes) should validate: %v", len(rawNear), err)
	}
	if _, err := RemapCatalogBackupV2(nearMax, BackupOptions{}, nil); err == nil {
		t.Fatalf("RemapCatalogBackupV2 accepted catalog whose remapped output exceeds 8 MiB")
	}

	// R2 regressions under #1: decode_routing profiles with null Name/LastUpdated and Xray log.logLevel/loglevel.
	nullAndLog := json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N1","format":"xrayProfile","config":{"log":{"logLevel":"warning"},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}},{"id":"n2","name":"N2","format":"xrayProfile","config":{"log":{"loglevel":"none"},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}}]}],"routes":[{"id":"r1","profile":{"Name":null,"LastUpdated":null,"RouteOrder":"block-proxy-direct","GlobalProxy":"true","DomainStrategy":"AsIs","FakeDNS":"false","UseChunkFiles":"true","RemoteDNSType":"DoH","RemoteDNSDomain":"","RemoteDNSIP":"","RemoteDns":"","DomesticDNSType":"DoH","DomesticDNSDomain":"","DomesticDNSIP":"","DomesticDns":"","Geoipurl":"","Geositeurl":"","DnsHosts":{},"DirectSites":[],"DirectIp":[],"ProxySites":[],"ProxyIp":[],"BlockSites":[],"BlockIp":[]},"enabled":true,"edited":false}],"assignments":{},"policyGroups":[]}`)
	sealedNullLog, err := SealCatalogBackupV2(nullAndLog, password, BackupOptions{})
	if err != nil {
		t.Fatalf("null Name/LastUpdated + log.logLevel failed seal: %v", err)
	}
	openedNullLog, err := OpenCatalogBackupV2(sealedNullLog.Text, password, BackupOptions{})
	if err != nil {
		t.Fatalf("null Name/LastUpdated + log.logLevel failed open: %v", err)
	}
	if _, hasName := openedNullLog.Routes[0].Profile["Name"]; hasName {
		t.Fatalf("null Name should be omitted from normalized profile: %+v", openedNullLog.Routes[0].Profile)
	}
	if _, hasLU := openedNullLog.Routes[0].Profile["LastUpdated"]; hasLU {
		t.Fatalf("null LastUpdated should be omitted from normalized profile: %+v", openedNullLog.Routes[0].Profile)
	}
	badLog := json.RawMessage(`{"version":2,"subscriptions":[{"id":"s1","name":"S","nodes":[{"id":"n1","name":"N","format":"xrayProfile","config":{"log":{"logLevel":{"leak":"tok-hide-999"}},"outbounds":[{"protocol":"freedom","tag":"proxy"}]}}]}],"routes":[],"assignments":{},"policyGroups":[]}`)
	if _, err := ValidateCatalogBackupV2(badLog, BackupOptions{}); err == nil {
		t.Fatal("object inside log.logLevel unexpectedly accepted")
	}
}
