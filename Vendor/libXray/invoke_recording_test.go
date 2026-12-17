//go:build elarni_recording || elarni_diagnostics

package libXray

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
)

func TestEmptyRecordingExportReturnsItsCode(t *testing.T) {
	directory := t.TempDir()
	request, err := json.Marshal(map[string]any{"apiVersion": 1, "method": "diagnostics", "payload": map[string]any{
		"action": "export", "directory": directory, "destination": filepath.Join(t.TempDir(), "recording.zip"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal([]byte(Invoke(string(request))), &response); err != nil {
		t.Fatal(err)
	}
	if response.Success || response.Error != "recording_empty" {
		t.Fatalf("empty export = %+v", response)
	}
}

func TestPolicyRecordingAndLogsRedactSensitiveSentinels(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() {
		_, _ = invokePolicyCall(t, "diagnostics", map[string]any{"action": "stop"})
		_ = xray.StopXray()
		_ = xray.SetLogLevel("warning")
	})

	recDir := t.TempDir()
	destZip := filepath.Join(t.TempDir(), "policy-recording.zip")
	if resp, _ := invokePolicyCall(t, "diagnostics", map[string]any{
		"action": "start", "directory": recDir, "role": "host",
	}); !resp.Success {
		t.Fatalf("diagnostics start failed: %+v", resp)
	}
	if err := xray.SetLogLevel("info"); err != nil {
		t.Fatal(err)
	}
	logCursor := xray.LastLogSeq()

	exitA := startTestHTTPConnectExit(t, "exit-a")
	exitB := startTestHTTPConnectExit(t, "exit-b")
	socksPort := freeTCPPort(t)

	// Embed distinct high-entropy sentinels across domain, IP, embedded mixed-case rule tags,
	// punctuated policy outbound tags, UUID, URL/token, and proxy credentials; NONE may appear in
	// flightrecorder output, logs, policy status JSON, or (for tags/secrets) readConnections JSON.
	const (
		sentinelDomain   = "secret-media-sentinel.invalid"
		sentinelProvider = "sentinel-provider.invalid"
		sentinelIP       = "198.51.100.77"
		sentinelBalancer = "elarni-policy-media:sentinelGroup"
		sentinelTagA     = "elarni-policy-client:alpha@privateLabel"
		sentinelTagB     = "elarni-policy-client[bracketPrivate]"
		sentinelRule     = "outer_ElArNi-RuLe-sentinel-media"
		sentinelUUID     = "9f8e7d6c-5b4a-4321-89ab-cdef01234567"
		sentinelToken    = "SecretTokenSentinel987654321"
		sentinelUser     = "sentineluser"
		sentinelPass     = "SuperSecretPass99"
	)

	buildConfig := func(rev uint64, extraDomain string) (string, map[string]any) {
		domains := []string{"full:" + sentinelDomain}
		if extraDomain != "" {
			domains = append(domains, "full:"+extraDomain)
		}
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
			"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": []any{
				map[string]any{"tag": "direct", "protocol": "freedom"},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": sentinelTagA, "protocol": "http", "settings": map[string]any{
					"address": "127.0.0.1", "port": exitA, "user": sentinelUser, "pass": sentinelPass,
					"headers": map[string]string{
						"X-Source": "https://" + sentinelProvider + "/" + sentinelToken,
						"X-Id":     sentinelUUID,
					},
				}},
				map[string]any{"tag": sentinelTagB, "protocol": "http", "settings": map[string]any{
					"address": "127.0.0.1", "port": exitB, "user": sentinelUser, "pass": sentinelPass,
				}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers": []any{
					map[string]any{"tag": sentinelBalancer, "selector": []string{"elarni-exact:elarni-policy-block"}},
				},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": sentinelRule + "-domain", "domain": domains, "balancerTag": sentinelBalancer},
					map[string]any{"type": "field", "ruleTag": sentinelRule + "-ip", "ip": []string{sentinelIP + "/32"}, "balancerTag": sentinelBalancer},
				},
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cfgBytes)
		manifest := map[string]any{
			"version": 1, "revision": rev, "configDigest": hex.EncodeToString(sum[:]),
			"blockTag": "elarni-policy-block", "requiresDefaultProxy": false,
			"groups": []any{
				map[string]any{
					"slot": 0, "balancer": sentinelBalancer, "strategy": "select", "selected": 0,
					"members": []any{
						map[string]any{"slot": 0, "tag": sentinelTagA, "prepared": true},
						map[string]any{"slot": 1, "tag": sentinelTagB, "prepared": true},
					},
				},
			},
			"rules": []any{map[string]any{"slot": 0, "tags": []string{sentinelRule + "-domain", sentinelRule + "-ip"}, "group": 0}},
			"owners": []any{
				map[string]any{"tag": sentinelTagA, "group": 0, "member": 0},
				map[string]any{"tag": sentinelTagB, "group": 0, "member": 1},
			},
		}
		return string(cfgBytes), manifest
	}

	cfg1, manifest1 := buildConfig(10, "")
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": cfg1, "policyManifest": manifest1, "logLevel": "info",
	}); !resp.Success {
		t.Fatalf("runXrayFromJson failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, sentinelDomain, 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("initial policy dial = (%q, %v), want exit-a", body, err)
	}
	if body, err := dialSOCKSHTTP(socksPort, sentinelIP, 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("IP policy dial = (%q, %v), want exit-a", body, err)
	}

	respGroups, groupsRaw := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	if !respGroups.Success {
		t.Fatalf("readPolicyGroups failed: %+v", respGroups)
	}
	var snap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(groupsRaw, &snap); err != nil {
		t.Fatal(err)
	}
	if resp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 1,
		"requestId": "rec-switch-1", "group": 0, "member": 1,
	}); !resp.Success {
		t.Fatalf("selectPolicyMember failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, sentinelDomain, 3*time.Second); err != nil || body != "exit-b" {
		t.Fatalf("post-switch policy dial = (%q, %v), want exit-b", body, err)
	}

	cfg2, manifest2 := buildConfig(11, sentinelProvider)
	if resp, _ := invokePolicyCall(t, "reloadRoutingWithPolicy", map[string]any{
		"session": snap.Session, "expectedRevision": 10,
		"configJSON": cfg2, "policyManifest": manifest2,
	}); !resp.Success {
		t.Fatalf("reloadRoutingWithPolicy failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, sentinelProvider, 3*time.Second); err != nil || body != "exit-b" {
		t.Fatalf("post-reload policy dial = (%q, %v), want exit-b", body, err)
	}

	respConns, connsRaw := invokePolicyCall(t, "readConnections", map[string]any{"epoch": 0, "after": 0})
	if !respConns.Success {
		t.Fatalf("readConnections failed: %+v", respConns)
	}
	var conns xray.ConnectionsResult
	if err := json.Unmarshal(connsRaw, &conns); err != nil || len(conns.Connections) < 4 {
		t.Fatalf("unexpected readConnections during sentinel test: len=%d err=%v raw=%s", len(conns.Connections), err, connsRaw)
	}

	if resp, _ := invokePolicyCall(t, "diagnostics", map[string]any{"action": "mark"}); !resp.Success {
		t.Fatalf("diagnostics mark failed: %+v", resp)
	}
	if resp, _ := invokePolicyCall(t, "diagnostics", map[string]any{"action": "stop"}); !resp.Success {
		t.Fatalf("diagnostics stop failed: %+v", resp)
	}
	if resp, _ := invokePolicyCall(t, "diagnostics", map[string]any{
		"action": "export", "directory": recDir, "destination": destZip,
	}); !resp.Success {
		t.Fatalf("diagnostics export failed: %+v", resp)
	}

	zr, err := zip.OpenReader(destZip)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	var recordingText strings.Builder
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		recordingText.Write(data)
		recordingText.WriteByte('\n')
	}
	recorded := recordingText.String()
	for _, wantEvent := range []string{"core_start", "core_start_done", "policy_select", "policy_reload", "user_stall_marker"} {
		if !strings.Contains(recorded, wantEvent) {
			t.Fatalf("exported recording missing allowlisted event %q:\n%s", wantEvent, recorded)
		}
	}

	logs := xray.ReadLogs(logCursor)
	if len(logs.Entries) == 0 {
		t.Fatal("expected non-empty redacted info logs during policy traffic")
	}
	var logText strings.Builder
	for _, entry := range logs.Entries {
		logText.WriteString(entry.Text)
		logText.WriteByte('\n')
	}

	tagAndSecretSentinels := []string{
		sentinelBalancer, sentinelTagA, sentinelTagB, sentinelRule,
		"outer_ElArNi", "ElArNi-RuLe", "privateLabel", "bracketPrivate", "sentinelGroup", "sentinel-media",
		"elarni-policy-", "elarni-rule-",
		sentinelUUID, sentinelToken, sentinelUser, sentinelPass,
	}
	allSentinels := append([]string{sentinelDomain, sentinelProvider, sentinelIP}, tagAndSecretSentinels...)
	surfaces := map[string]string{
		"flightrecorder_zip": recorded,
		"read_logs":          logText.String(),
		"read_policy_groups": string(groupsRaw),
	}
	for surface, text := range surfaces {
		for _, sentinel := range allSentinels {
			if strings.Contains(text, sentinel) {
				t.Errorf("%s leaked sentinel %q", surface, sentinel)
			}
		}
	}
	// Private ReadConnections intentionally exposes the routed destination host for the local
	// Connections view, but MUST never leak raw internal policy/rule tags, labels, or secrets.
	connsJSON := string(connsRaw)
	for _, sentinel := range tagAndSecretSentinels {
		if strings.Contains(connsJSON, sentinel) {
			t.Errorf("read_connections leaked sentinel %q in %s", sentinel, connsJSON)
		}
	}
}
