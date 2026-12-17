package libXray

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/transport/internet"
)

func invokePolicyCallRaw(t *testing.T, raw string) (invokeResponse, json.RawMessage) {
	t.Helper()
	out := Invoke(raw)
	var wire struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
		Err     string          `json:"error"`
	}
	if err := json.Unmarshal([]byte(out), &wire); err != nil {
		t.Fatalf("invalid invoke response %q: %v", out, err)
	}
	return invokeResponse{Success: wire.Success, Err: wire.Err}, wire.Data
}

func invokePolicyCall(t *testing.T, method string, payload any) (invokeResponse, json.RawMessage) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"apiVersion": 1, "method": method, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return invokePolicyCallRaw(t, string(body))
}

func makeInvokePolicyFixture(rev uint64, extraOutbounds []any, extraRules []any) (string, []byte) {
	outbounds := []any{
		map[string]any{"tag": "primary-secret-label", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18080, "user": "secret-user", "pass": "super-secret-pass"}},
		map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
		map[string]any{"tag": "elarni-policy-client-alpha-secret", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18081, "user": "u-alpha", "pass": "p-alpha-secret"}},
		map[string]any{"tag": "elarni-policy-client-beta-secret", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18082, "user": "u-beta", "pass": "p-beta-secret"}},
		map[string]any{"tag": "elarni-policy-unprepared-secret", "protocol": "blackhole", "settings": map[string]any{}},
	}
	outbounds = append(outbounds, extraOutbounds...)
	rules := append([]any{}, extraRules...)
	rules = append(rules,
		map[string]any{"type": "field", "ruleTag": "elarni-rule-media", "domain": []string{"full:media.secret.example"}, "balancerTag": "elarni-policy-media-group"},
		map[string]any{"type": "field", "ruleTag": "elarni-rule-auto", "domain": []string{"full:auto.secret.example"}, "balancerTag": "elarni-policy-auto-group"},
	)
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
		"outbounds":    outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-media-group", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-auto-group", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": rules,
		},
	}
	cfgBytes, _ := json.Marshal(cfg)
	sum := sha256.Sum256(cfgBytes)
	manifest := map[string]any{
		"version":              1,
		"revision":             rev,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-media-group", "strategy": "select", "selected": 0,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-alpha-secret", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-client-beta-secret", "prepared": true},
					map[string]any{"slot": 2, "tag": "elarni-policy-unprepared-secret", "prepared": false},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-auto-group", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-alpha-secret", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"elarni-rule-media"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"elarni-rule-auto"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-client-alpha-secret", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-client-beta-secret", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-client-alpha-secret", "group": 1, "member": 0},
		},
	}
	manifestBytes, _ := json.Marshal(manifest)
	return string(cfgBytes), manifestBytes
}

func withPolicyReleaseStage(t *testing.T, stage string) {
	t.Helper()
	orig := policyReleaseStage
	policyReleaseStage = stage
	t.Cleanup(func() { policyReleaseStage = orig })
}

func TestInvokePolicyCapabilitiesReadSelectAndReload(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	// 1. policyCapabilities accepts omitted, null, or empty object and returns exact closed keys.
	for name, raw := range map[string]string{
		"omitted": `{"apiVersion":1,"method":"policyCapabilities"}`,
		"null":    `{"apiVersion":1,"method":"policyCapabilities","payload":null}`,
		"empty":   `{"apiVersion":1,"method":"policyCapabilities","payload":{}}`,
	} {
		resp, data := invokePolicyCallRaw(t, raw)
		if !resp.Success {
			t.Fatalf("policyCapabilities (%s) failed: %+v", name, resp)
		}
		var obj map[string]int
		if err := json.Unmarshal(data, &obj); err != nil {
			t.Fatalf("policyCapabilities (%s) bad data %s: %v", name, data, err)
		}
		want := map[string]int{"manifest": 1, "selection": 1, "reload": 1, "dns": 1, "clashGroupImport": 1}
		if len(obj) != len(want) {
			t.Fatalf("policyCapabilities (%s) keys = %v, want %v", name, obj, want)
		}
		for k, v := range want {
			if obj[k] != v {
				t.Fatalf("policyCapabilities (%s)[%q] = %d, want %d", name, k, obj[k], v)
			}
		}
	}
	for name, raw := range map[string]string{
		"unknown field": `{"apiVersion":1,"method":"policyCapabilities","payload":{"extra":1}}`,
		"array":         `{"apiVersion":1,"method":"policyCapabilities","payload":[]}`,
		"bad version":   `{"apiVersion":2,"method":"policyCapabilities"}`,
	} {
		if resp, _ := invokePolicyCallRaw(t, raw); resp.Success {
			t.Fatalf("policyCapabilities (%s) unexpectedly succeeded", name)
		}
	}

	// 2. readPolicyGroups fails cleanly when stopped and rejects unknown payload keys.
	if resp, _ := invokePolicyCallRaw(t, `{"apiVersion":1,"method":"readPolicyGroups"}`); resp.Success || !strings.Contains(resp.Err, "policy_session_changed") {
		t.Fatalf("readPolicyGroups while stopped = %+v, want policy_session_changed", resp)
	}
	if resp, _ := invokePolicyCallRaw(t, `{"apiVersion":1,"method":"readPolicyGroups","payload":{"extra":true}}`); resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
		t.Fatalf("readPolicyGroups unknown payload = %+v, want policy_invalid", resp)
	}

	// Start policy core via Invoke.
	cfg10, manifest10 := makeInvokePolicyFixture(10, nil, nil)
	startResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg10,
		"policyManifest": json.RawMessage(manifest10),
	})
	if !startResp.Success {
		t.Fatalf("runXrayFromJson with policyManifest failed: %+v", startResp)
	}

	// 3. readPolicyGroups returns status without leaking raw tags, labels, credentials, or hostnames.
	readResp, readData := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	if !readResp.Success {
		t.Fatalf("readPolicyGroups failed: %+v", readResp)
	}
	for _, secret := range []string{
		"elarni-policy-", "primary-secret", "secret-user", "super-secret-pass",
		"u-alpha", "p-alpha", "u-beta", "p-beta", "127.0.0.1", "media.secret.example", "elarni-rule-",
	} {
		if strings.Contains(string(readData), secret) {
			t.Fatalf("readPolicyGroups JSON leaked %q: %s", secret, readData)
		}
	}
	var snap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(readData, &snap); err != nil {
		t.Fatalf("unmarshal readPolicyGroups data: %v", err)
	}
	if snap.Session == "" || snap.Revision != 10 || len(snap.Groups) != 2 ||
		snap.Groups[0].State != xray.PolicyGroupStateReady || snap.Groups[0].Active == nil || *snap.Groups[0].Active != 0 ||
		snap.Groups[1].State != xray.PolicyGroupStateBlocked || snap.Groups[1].Active != nil {
		t.Fatalf("unexpected readPolicyGroups snapshot: %+v", snap)
	}

	// 4. selectPolicyMember strict closed-JSON rejections.
	badSelects := map[string]string{
		"null payload":       `{"apiVersion":1,"method":"selectPolicyMember","payload":null}`,
		"array payload":      `{"apiVersion":1,"method":"selectPolicyMember","payload":[]}`,
		"unknown key":        fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":1,"extra":1}}`, snap.Session),
		"duplicate key":      fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":1}}`, snap.Session, snap.Session),
		"folded ASCII key":   fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"Session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":1}}`, snap.Session),
		"folded Unicode key": fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"\u017fession":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":1}}`, snap.Session),
		"explicit null":      fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":null}}`, snap.Session),
		"missing requestId":  fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"group":0,"member":1}}`, snap.Session),
		"negative member":    fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":-1}}`, snap.Session),
		"float revision":     fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10.0,"expectedGroupGeneration":1,"requestId":"r1","group":0,"member":1}}`, snap.Session),
		"string group":       fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"r1","group":"0","member":1}}`, snap.Session),
		"empty requestId":    fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"","group":0,"member":1}}`, snap.Session),
		"oversized reqId":    fmt.Sprintf(`{"apiVersion":1,"method":"selectPolicyMember","payload":{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":%q,"group":0,"member":1}}`, snap.Session, strings.Repeat("a", xray.MaxPolicyRequestIDBytes+1)),
	}
	for name, raw := range badSelects {
		if resp, _ := invokePolicyCallRaw(t, raw); resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
			t.Errorf("bad selectPolicyMember (%s) = %+v, want policy_invalid", name, resp)
		}
	}

	// 5. selectPolicyMember live switch + lost-ack replay + different-payload refusal via Invoke.
	sel1Payload := map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 1,
		"requestId": "invoke-req-1", "group": 0, "member": 1,
	}
	sel1Resp, sel1Data := invokePolicyCall(t, "selectPolicyMember", sel1Payload)
	if !sel1Resp.Success {
		t.Fatalf("selectPolicyMember failed: %+v", sel1Resp)
	}
	var ack1 xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(sel1Data, &ack1); err != nil {
		t.Fatal(err)
	}
	if ack1.Groups[0].Active == nil || *ack1.Groups[0].Active != 1 || ack1.Groups[0].Generation != 2 {
		t.Fatalf("unexpected selectPolicyMember result: %+v", ack1.Groups[0])
	}
	// Advance to member 0 (generation 3), then replay invoke-req-1.
	sel2Resp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 2,
		"requestId": "invoke-req-2", "group": 0, "member": 0,
	})
	if !sel2Resp.Success {
		t.Fatalf("second selectPolicyMember failed: %+v", sel2Resp)
	}
	replayResp, replayData := invokePolicyCall(t, "selectPolicyMember", sel1Payload)
	if !replayResp.Success {
		t.Fatalf("lost-ack replay via Invoke failed: %+v", replayResp)
	}
	var replaySnap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(replayData, &replaySnap); err != nil {
		t.Fatal(err)
	}
	if replaySnap.Groups[0].Generation != 2 || replaySnap.Groups[0].Active == nil || *replaySnap.Groups[0].Active != 1 {
		t.Fatalf("lost-ack replay returned wrong snapshot: %+v", replaySnap.Groups[0])
	}
	// Reusing invoke-req-1 with a different payload must fail with policy_invalid.
	dupBadResp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 1,
		"requestId": "invoke-req-1", "group": 0, "member": 0,
	})
	if dupBadResp.Success || !strings.Contains(dupBadResp.Err, "policy_invalid") {
		t.Fatalf("duplicate requestId with different payload = %+v, want policy_invalid", dupBadResp)
	}
	// Automatic group (slot 1, url-test) rejects manual selection with policy_strategy_unsupported.
	autoResp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 1,
		"requestId": "invoke-req-auto", "group": 1, "member": 0,
	})
	if autoResp.Success || !strings.Contains(autoResp.Err, "policy_strategy_unsupported") {
		t.Fatalf("manual selection on url-test = %+v, want policy_strategy_unsupported", autoResp)
	}

	// Switch back to member 1 (generation 3 -> 4), then reload via reloadRoutingWithPolicy adding
	// a Per-App outbound and verify live choice 1 survives reload!
	if resp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 10, "expectedGroupGeneration": 3,
		"requestId": "invoke-req-3", "group": 0, "member": 1,
	}); !resp.Success {
		t.Fatalf("third selectPolicyMember failed: %+v", resp)
	}

	cfg11, manifest11 := makeInvokePolicyFixture(11,
		[]any{map[string]any{"tag": "elarni-app-invoke", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18090}}},
		[]any{map[string]any{"type": "field", "ruleTag": "elarni-per-app-listed-0", "domain": []string{"full:app.example"}, "outboundTag": "elarni-app-invoke"}},
	)
	reloadResp, reloadData := invokePolicyCall(t, "reloadRoutingWithPolicy", map[string]any{
		"configJSON":       cfg11,
		"policyManifest":   json.RawMessage(manifest11),
		"session":          snap.Session,
		"expectedRevision": 10,
	})
	if !reloadResp.Success {
		t.Fatalf("reloadRoutingWithPolicy via Invoke failed: %+v", reloadResp)
	}
	var reloaded xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(reloadData, &reloaded); err != nil {
		t.Fatal(err)
	}
	if reloaded.Session != snap.Session || reloaded.Revision != 11 || reloaded.Groups[0].Active == nil || *reloaded.Groups[0].Active != 1 {
		t.Fatalf("unexpected reloadRoutingWithPolicy snapshot: %+v", reloaded)
	}

	// Strict closed-JSON rejections for reloadRoutingWithPolicy.
	badReloads := map[string]string{
		"null payload":      `{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":null}`,
		"null manifest":     fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":null,"session":%q,"expectedRevision":11}}`, cfg11, snap.Session),
		"unknown field":     fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":%s,"session":%q,"expectedRevision":11,"extra":1}}`, cfg11, manifest11, snap.Session),
		"duplicate field":   fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":%s,"session":%q,"session":%q,"expectedRevision":11}}`, cfg11, manifest11, snap.Session, snap.Session),
		"folded field":      fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"PolicyManifest":%s,"session":%q,"expectedRevision":11}}`, cfg11, manifest11, snap.Session),
		"missing revision":  fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":%s,"session":%q}}`, cfg11, manifest11, snap.Session),
		"float revision":    fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":%s,"session":%q,"expectedRevision":11.5}}`, cfg11, manifest11, snap.Session),
		"negative revision": fmt.Sprintf(`{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":%q,"policyManifest":%s,"session":%q,"expectedRevision":-1}}`, cfg11, manifest11, snap.Session),
	}
	for name, raw := range badReloads {
		if resp, _ := invokePolicyCallRaw(t, raw); resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
			t.Errorf("bad reloadRoutingWithPolicy (%s) = %+v, want policy_invalid", name, resp)
		}
	}
	if _, err := decodeReloadRoutingWithPolicyPayload([]byte(`{"configJSON":"{}","policyManifest":{},"session":"s","expectedRevision":1}{}`)); !errors.Is(err, xray.ErrPolicyInvalid) {
		t.Fatalf("trailing token in reloadRoutingWithPolicy = %v, want ErrPolicyInvalid", err)
	}
}

func TestInvokeReloadRoutingWithPolicyManifestSizeBoundary(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	cfg10, manifest10 := makeInvokePolicyFixture(10, nil, nil)
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": cfg10, "policyManifest": json.RawMessage(manifest10),
	}); !resp.Success {
		t.Fatalf("startup failed: %+v", resp)
	}
	sess := xray.ActivePolicySession()
	if sess == nil {
		t.Fatal("expected active session")
	}

	cfg11, baseManifest := makeInvokePolicyFixture(11, nil, nil)
	padManifest := func(targetLen int) []byte {
		pad := targetLen - len(baseManifest)
		if pad < 0 {
			t.Fatalf("base manifest %d exceeds targetLen %d", len(baseManifest), targetLen)
		}
		out := make([]byte, 0, targetLen)
		out = append(out, baseManifest[:len(baseManifest)-1]...)
		out = append(out, bytes.Repeat([]byte(" "), pad)...)
		out = append(out, '}')
		return out
	}
	buildPayload := func(manifest []byte) []byte {
		cfgQuoted, _ := json.Marshal(cfg11)
		sessQuoted, _ := json.Marshal(sess.SessionID())
		var buf bytes.Buffer
		buf.Grow(len(cfgQuoted) + len(manifest) + 96)
		buf.WriteString(`{"configJSON":`)
		buf.Write(cfgQuoted)
		buf.WriteString(`,"policyManifest":`)
		buf.Write(manifest)
		buf.WriteString(`,"session":`)
		buf.Write(sessQuoted)
		buf.WriteString(`,"expectedRevision":10}`)
		return buf.Bytes()
	}

	// 1. Exact MaxPolicyManifestBytes slices zero-copy and succeeds end-to-end via Invoke.
	exactPayload := buildPayload(padManifest(xray.MaxPolicyManifestBytes))
	req, err := decodeReloadRoutingWithPolicyPayload(exactPayload)
	if err != nil || len(req.PolicyManifest) != xray.MaxPolicyManifestBytes {
		t.Fatalf("exact boundary decode = (len=%d, err=%v)", len(req.PolicyManifest), err)
	}
	pStart := uintptr(unsafe.Pointer(&exactPayload[0]))
	pEnd := pStart + uintptr(len(exactPayload))
	mStart := uintptr(unsafe.Pointer(&req.PolicyManifest[0]))
	if mStart < pStart || mStart >= pEnd {
		t.Fatal("reloadRoutingWithPolicy copied policyManifest instead of slicing zero-copy")
	}
	exactResp, _ := invokePolicyCallRaw(t, `{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":`+string(exactPayload)+`}`)
	if !exactResp.Success {
		t.Fatalf("exact MaxPolicyManifestBytes reload failed: %+v", exactResp)
	}

	// 2. MaxPolicyManifestBytes + 1 rejected before decoding with ErrPolicyManifestOversized.
	overOne := buildPayload(padManifest(xray.MaxPolicyManifestBytes + 1))
	if _, err := decodeReloadRoutingWithPolicyPayload(overOne); !errors.Is(err, xray.ErrPolicyManifestOversized) {
		t.Fatalf("MaxPolicyManifestBytes+1 decode = %v, want ErrPolicyManifestOversized", err)
	}
	if resp, _ := invokePolicyCallRaw(t, `{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":`+string(overOne)+`}`); resp.Success || !strings.Contains(resp.Err, "policy_manifest_oversized") {
		t.Fatalf("MaxPolicyManifestBytes+1 Invoke = %+v, want policy_manifest_oversized", resp)
	}

	// 3. Multi-MiB policyManifest aborts during bounded zero-copy scan with constant allocations.
	multiMiBFirst := make([]byte, 0, 4*1024*1024+128)
	multiMiBFirst = append(multiMiBFirst, `{"policyManifest":{"version":1,"pad":"`...)
	multiMiBFirst = append(multiMiBFirst, bytes.Repeat([]byte("a"), 4*1024*1024)...)
	multiMiBFirst = append(multiMiBFirst, `"},"configJSON":"{}","session":"s","expectedRevision":11}`...)
	if _, err := decodeReloadRoutingWithPolicyPayload(multiMiBFirst); !errors.Is(err, xray.ErrPolicyManifestOversized) {
		t.Fatalf("multi-MiB (manifest first) decode = %v, want ErrPolicyManifestOversized", err)
	}
	if allocs := testing.AllocsPerRun(5, func() {
		_, _ = decodeReloadRoutingWithPolicyPayload(multiMiBFirst)
	}); allocs > 16 {
		t.Fatalf("multi-MiB oversized manifest (first) triggered %v allocations (expected <= 16)", allocs)
	}

	multiMiBLast := make([]byte, 0, 4*1024*1024+128)
	multiMiBLast = append(multiMiBLast, `{"configJSON":"{}","session":"s","expectedRevision":11,"policyManifest":{"version":1,"pad":"`...)
	multiMiBLast = append(multiMiBLast, bytes.Repeat([]byte("a"), 4*1024*1024)...)
	multiMiBLast = append(multiMiBLast, `"}}`...)
	if _, err := decodeReloadRoutingWithPolicyPayload(multiMiBLast); !errors.Is(err, xray.ErrPolicyManifestOversized) {
		t.Fatalf("multi-MiB (manifest last) decode = %v, want ErrPolicyManifestOversized", err)
	}
	if allocs := testing.AllocsPerRun(5, func() {
		_, _ = decodeReloadRoutingWithPolicyPayload(multiMiBLast)
	}); allocs > 32 {
		t.Fatalf("multi-MiB oversized manifest (last) triggered %v allocations (expected <= 32)", allocs)
	}
}

// Finding 5 regression: public Invoke(...) enforces strict closed outer envelopes, explicit
// apiVersion == 1, and zero-copy MaxPolicyManifestBytes rejection before materializing Payload.
func TestInvokePublicBoundaryZeroCopyOversizedManifestAndStrictOuterEnvelope(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	cfg10, manifest10 := makeInvokePolicyFixture(10, nil, nil)
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": cfg10, "policyManifest": json.RawMessage(manifest10),
	}); !resp.Success {
		t.Fatalf("startup failed: %+v", resp)
	}
	sess := xray.ActivePolicySession()
	if sess == nil {
		t.Fatal("expected active session")
	}

	// 1. Public Invoke(...) rejects 4 MiB oversized manifests for both reloadRoutingWithPolicy and
	// runXrayFromJson (with payload after or before method, and even when preceded by a 4 MiB
	// configJSON) with constant bounded allocations and without copying either large field.
	pad4MiB := strings.Repeat("a", 4*1024*1024)
	cfg4MiB := strings.Repeat("x", 4*1024*1024)
	oversizedEnvelopes := map[string]string{
		"reload payload after method":               `{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"policyManifest":{"version":1,"pad":"` + pad4MiB + `"},"configJSON":"{}","session":"s","expectedRevision":10}}`,
		"reload payload before method":              `{"payload":{"policyManifest":{"version":1,"pad":"` + pad4MiB + `"},"configJSON":"{}","session":"s","expectedRevision":10},"method":"reloadRoutingWithPolicy","apiVersion":1}`,
		"reload 4MiB configJSON before manifest":    `{"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":"` + cfg4MiB + `","policyManifest":{"version":1,"pad":"` + pad4MiB + `"},"session":"s","expectedRevision":10}}`,
		"runXray payload after method":              `{"apiVersion":1,"method":"runXrayFromJson","payload":{"policyManifest":{"version":1,"pad":"` + pad4MiB + `"},"configJSON":"{}"}}`,
		"runXray 4MiB configJSON before manifest":   `{"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":"` + cfg4MiB + `","policyManifest":{"version":1,"pad":"` + pad4MiB + `"}}}`,
		"runXray payload before method 4MiB config": `{"payload":{"configJSON":"` + cfg4MiB + `","policyManifest":{"version":1,"pad":"` + pad4MiB + `"}},"method":"runXrayFromJson","apiVersion":1}`,
	}
	assertBoundedInvoke := func(t *testing.T, name, env, wantErr string) {
		t.Helper()
		resp, _ := invokePolicyCallRaw(t, env)
		if resp.Success || !strings.Contains(resp.Err, wantErr) {
			t.Fatalf("%s: got %+v, want error containing %q", name, resp, wantErr)
		}
		// Warm up once, then measure both allocation count and total bytes allocated.
		_ = Invoke(env)
		allocs := testing.AllocsPerRun(5, func() {
			_ = Invoke(env)
		})
		if allocs > 48 {
			t.Fatalf("%s: Invoke triggered %v allocations (expected <= 48)", name, allocs)
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		for range 5 {
			_ = Invoke(env)
		}
		runtime.ReadMemStats(&after)
		bytesPerCall := (after.TotalAlloc - before.TotalAlloc) / 5
		if bytesPerCall >= 64*1024 {
			t.Fatalf("%s: Invoke allocated %d bytes/call (expected < 64 KiB; large field was copied)", name, bytesPerCall)
		}
	}
	for name, env := range oversizedEnvelopes {
		t.Run("oversized_"+name, func(t *testing.T) {
			assertBoundedInvoke(t, name, env, "policy_manifest_oversized")
		})
	}

	// 1b. Incomplete outer envelope scan (129 nested arrays in an unknown outer field preceding
	// method) must reject directly without falling back to permissive json.Unmarshal or copying
	// a subsequent 4 MiB manifest.
	deep129Empty := strings.Repeat("[", 129) + strings.Repeat("]", 129)
	deep129Val := strings.Repeat("[", 129) + "0" + strings.Repeat("]", 129)
	deepOuterCases := map[string]string{
		"129-deep empty unknown before policyCapabilities":   `{"extra":` + deep129Empty + `,"apiVersion":1,"method":"policyCapabilities"}`,
		"129-deep value unknown before policyCapabilities":   `{"extra":` + deep129Val + `,"apiVersion":1,"method":"policyCapabilities"}`,
		"129-deep unknown before reload with 4MiB manifest":  `{"extra":` + deep129Val + `,"apiVersion":1,"method":"reloadRoutingWithPolicy","payload":{"configJSON":"` + cfg4MiB + `","policyManifest":{"version":1,"pad":"` + pad4MiB + `"},"session":"s","expectedRevision":10}}`,
		"129-deep unknown before runXray with 4MiB manifest": `{"extra":` + deep129Empty + `,"apiVersion":1,"method":"runXrayFromJson","payload":{"configJSON":"` + cfg4MiB + `","policyManifest":{"version":1,"pad":"` + pad4MiB + `"}}}`,
	}
	for name, env := range deepOuterCases {
		t.Run("deep_outer_"+name, func(t *testing.T) {
			assertBoundedInvoke(t, name, env, "policy_invalid")
		})
	}

	// 2. Strict closed outer envelope and explicit apiVersion == 1 across all policy methods.
	cfgQuoted, _ := json.Marshal(cfg10)
	selectPayload := fmt.Sprintf(`{"session":%q,"revision":10,"expectedGroupGeneration":1,"requestId":"outer-1","group":0,"member":1}`, sess.SessionID())
	reloadPayload := fmt.Sprintf(`{"configJSON":%s,"policyManifest":%s,"session":%q,"expectedRevision":10}`, cfgQuoted, manifest10, sess.SessionID())
	runPolicyPayload := fmt.Sprintf(`{"configJSON":%s,"policyManifest":%s}`, cfgQuoted, manifest10)

	badOuter := map[string]string{
		"policyCapabilities omitted apiVersion": `{"method":"policyCapabilities"}`,
		"policyCapabilities zero apiVersion":    `{"apiVersion":0,"method":"policyCapabilities"}`,
		"policyCapabilities float apiVersion":   `{"apiVersion":1.0,"method":"policyCapabilities"}`,
		"policyCapabilities string apiVersion":  `{"apiVersion":"1","method":"policyCapabilities"}`,
		"policyCapabilities duplicate apiVer":   `{"apiVersion":1,"apiVersion":1,"method":"policyCapabilities"}`,
		"policyCapabilities duplicate method":   `{"apiVersion":1,"method":"policyCapabilities","method":"policyCapabilities"}`,
		"policyCapabilities folded Method":      `{"apiVersion":1,"Method":"policyCapabilities"}`,
		"policyCapabilities escaped method":     `{"apiVersion":0,"method":"\u0070olicyCapabilities"}`,
		"policyCapabilities unknown outer key":  `{"apiVersion":1,"method":"policyCapabilities","extra":1}`,
		"policyCapabilities trailing token":     `{"apiVersion":1,"method":"policyCapabilities"}{}`,
		"readPolicyGroups omitted apiVersion":   `{"method":"readPolicyGroups"}`,
		"readPolicyGroups zero apiVersion":      `{"apiVersion":0,"method":"readPolicyGroups"}`,
		"readPolicyGroups unknown outer key":    `{"apiVersion":1,"method":"readPolicyGroups","extra":true}`,
		"selectPolicyMember omitted apiVersion": `{"method":"selectPolicyMember","payload":` + selectPayload + `}`,
		"selectPolicyMember zero apiVersion":    `{"apiVersion":0,"method":"selectPolicyMember","payload":` + selectPayload + `}`,
		"selectPolicyMember duplicate payload":  `{"apiVersion":1,"method":"selectPolicyMember","payload":{},"payload":` + selectPayload + `}`,
		"selectPolicyMember folded Payload":     `{"apiVersion":1,"method":"selectPolicyMember","Payload":` + selectPayload + `}`,
		"reloadPolicy omitted apiVersion":       `{"method":"reloadRoutingWithPolicy","payload":` + reloadPayload + `}`,
		"reloadPolicy zero apiVersion":          `{"apiVersion":0,"method":"reloadRoutingWithPolicy","payload":` + reloadPayload + `}`,
		"reloadPolicy unknown outer key":        `{"apiVersion":1,"method":"reloadRoutingWithPolicy","extra":1,"payload":` + reloadPayload + `}`,
		"runXray policy omitted apiVersion":     `{"method":"runXrayFromJson","payload":` + runPolicyPayload + `}`,
		"runXray policy zero apiVersion":        `{"apiVersion":0,"method":"runXrayFromJson","payload":` + runPolicyPayload + `}`,
		"runXray policy unknown outer key":      `{"apiVersion":1,"method":"runXrayFromJson","extra":1,"payload":` + runPolicyPayload + `}`,
		"runXray policy duplicate payload":      `{"apiVersion":1,"method":"runXrayFromJson","payload":{},"payload":` + runPolicyPayload + `}`,
	}
	for name, raw := range badOuter {
		t.Run("outer_"+name, func(t *testing.T) {
			resp, _ := invokePolicyCallRaw(t, raw)
			if resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
				t.Fatalf("%s: got %+v, want policy_invalid failure", name, resp)
			}
		})
	}

	// Direct InvokeRequest callers must also provide apiVersion == 1 for policy methods.
	for _, method := range []LibXrayMethod{
		LibXrayMethodPolicyCapabilities,
		LibXrayMethodReadPolicyGroups,
		LibXrayMethodSelectPolicyMember,
		LibXrayMethodReloadRoutingWithPolicy,
		LibXrayMethodReserveProbeStart,
		LibXrayMethodReleaseProbeStart,
	} {
		var resp invokeResponse
		if err := json.Unmarshal([]byte(InvokeRequest(LibXrayInvokeRequest{APIVersion: 0, Method: method})), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
			t.Fatalf("InvokeRequest(%s, apiVersion=0) = %+v, want policy_invalid", method, resp)
		}
	}

	// 3. Legacy unrelated methods and legacy runXrayFromJson (without policyManifest) keep full
	// backward compatibility (including omitted/zero apiVersion).
	if resp, _ := invokePolicyCallRaw(t, `{"method":"xrayVersion"}`); !resp.Success {
		t.Fatalf("legacy xrayVersion with omitted apiVersion failed: %+v", resp)
	}
	if err := xray.StopXray(); err != nil {
		t.Fatal(err)
	}
	if resp, _ := invokePolicyCallRaw(t, `{"method":"runXrayFromJson","payload":{"configJSON":"{\"log\":{\"loglevel\":\"none\"},\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}"}}`); !resp.Success {
		t.Fatalf("legacy runXrayFromJson with omitted apiVersion failed: %+v", resp)
	}
}

func TestInvokeReserveAndReleaseProbeStart(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	// 1. Stopped core rejects reserveProbeStart and releaseProbeStart with policy_session_changed.
	if resp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session": "missing-session", "networkGeneration": 0, "target": map[string]any{"outboundTag": "primary-secret-label"},
	}); resp.Success || !strings.Contains(resp.Err, "policy_session_changed") {
		t.Fatalf("reserveProbeStart while stopped = %+v, want policy_session_changed", resp)
	}
	if resp, _ := invokePolicyCall(t, "releaseProbeStart", map[string]any{
		"session": "missing-session", "permitId": "0123456789abcdef",
	}); resp.Success || !strings.Contains(resp.Err, "policy_session_changed") {
		t.Fatalf("releaseProbeStart while stopped = %+v, want policy_session_changed", resp)
	}

	// Start a policy core via Invoke.
	cfg, manifest := makeInvokePolicyFixture(20, nil, nil)
	if startResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg,
		"policyManifest": json.RawMessage(manifest),
	}); !startResp.Success {
		t.Fatalf("runXrayFromJson failed: %+v", startResp)
	}
	_, readData := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	var snap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(readData, &snap); err != nil {
		t.Fatal(err)
	}
	netGen := internet.PathGeneration()

	// 2. Strict envelope and closed payload rejections (unknown keys, bad apiVersion, missing/uninstalled target,
	// URLs, ports, bounds, and ZERO echoing of sensitive caller values in validation errors).
	tooManyKeys := make([]string, 17)
	for i := range tooManyKeys {
		tooManyKeys[i] = fmt.Sprintf("k%d.example", i)
	}
	tooManyRaw, _ := json.Marshal(tooManyKeys)
	const secretToken = "s3cr3t-probe-token-999"
	const secretURL = "https://user:" + secretToken + "@secret-host.invalid/probe"
	badCalls := map[string]string{
		"reserve omitted apiVersion":  fmt.Sprintf(`{"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0}}}`, snap.Session, netGen),
		"reserve bad apiVersion":      fmt.Sprintf(`{"apiVersion":2,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0}}}`, snap.Session, netGen),
		"reserve unknown outer key":   fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart",%q:1,"payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0}}}`, secretURL, snap.Session, netGen),
		"reserve unknown field":       fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},%q:%q}}`, snap.Session, netGen, secretURL, secretURL),
		"reserve duplicate field":     fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0}}}`, snap.Session, snap.Session, netGen),
		"reserve folded key":          fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"Session":%q,"networkGeneration":%d,"target":{"group":0,"member":0}}}`, snap.Session, netGen),
		"reserve missing target":      fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"keys":["a.example"]}}`, snap.Session, netGen),
		"reserve mixed target":        fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"outboundTag":"primary-secret-label","group":0,"member":0}}}`, snap.Session, netGen),
		"reserve unknown target key":  fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0,%q:1}}}`, snap.Session, netGen, secretURL),
		"reserve uninstalled target":  fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"outboundTag":"nonexistent-outbound"}}}`, snap.Session, netGen),
		"reserve group out of bounds": fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":99,"member":0}}}`, snap.Session, netGen),
		"reserve too many keys":       fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"keys":%s}}`, snap.Session, netGen, tooManyRaw),
		"reserve URL key":             fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"keys":[%q]}}`, snap.Session, netGen, secretURL),
		"reserve port key":            fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"keys":["example.com:443"]}}`, snap.Session, netGen),
		"reserve secret priority":     fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"priority":%q}}`, snap.Session, netGen, secretURL),
		"reserve zero ttl":            fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"ttlMs":0}}`, snap.Session, netGen),
		"reserve negative ttl":        fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"ttlMs":-100}}`, snap.Session, netGen),
		"reserve huge ttl":            fmt.Sprintf(`{"apiVersion":1,"method":"reserveProbeStart","payload":{"session":%q,"networkGeneration":%d,"target":{"group":0,"member":0},"ttlMs":999999}}`, snap.Session, netGen),
		"release omitted apiVersion":  fmt.Sprintf(`{"method":"releaseProbeStart","payload":{"session":%q,"permitId":"abc"}}`, snap.Session),
		"release unknown field":       fmt.Sprintf(`{"apiVersion":1,"method":"releaseProbeStart","payload":{"session":%q,"permitId":"abc",%q:true}}`, snap.Session, secretURL),
		"release empty permitId":      fmt.Sprintf(`{"apiVersion":1,"method":"releaseProbeStart","payload":{"session":%q,"permitId":""}}`, snap.Session),
	}
	for name, raw := range badCalls {
		t.Run(name, func(t *testing.T) {
			resp, _ := invokePolicyCallRaw(t, raw)
			if resp.Success || !strings.Contains(resp.Err, "policy_invalid") {
				t.Fatalf("%s = %+v, want policy_invalid", name, resp)
			}
			if strings.Contains(resp.Err, secretToken) || strings.Contains(resp.Err, "secret-host.invalid") {
				t.Fatalf("%s leaked sensitive caller input in error: %q", name, resp.Err)
			}
		})
	}

	// Unprepared policy member target must be rejected cleanly with policy_member_unavailable.
	if resp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session": snap.Session, "networkGeneration": netGen, "target": map[string]any{"group": 0, "member": 2},
	}); resp.Success || !strings.Contains(resp.Err, "policy_member_unavailable") {
		t.Fatalf("unprepared target = %+v, want policy_member_unavailable", resp)
	}

	// 3. Session mismatch & stale networkGeneration rejections.
	if resp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session": "wrong-session", "networkGeneration": netGen, "target": map[string]any{"group": 0, "member": 0},
	}); resp.Success || !strings.Contains(resp.Err, "policy_session_changed") {
		t.Fatalf("wrong session = %+v, want policy_session_changed", resp)
	}
	if resp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session": snap.Session, "networkGeneration": netGen + 7, "target": map[string]any{"group": 0, "member": 0},
	}); resp.Success || !strings.Contains(resp.Err, "probe_network_changed") {
		t.Fatalf("stale netGen = %+v, want probe_network_changed", resp)
	}

	// 4. Valid reserveProbeStart bound to installed target caps oversized TTL (90s -> 30s),
	// enforces the target's real host/IP keys even when caller omits keys, and never echoes secrets.
	resResp, resData := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session":           snap.Session,
		"networkGeneration": netGen,
		"target":            map[string]any{"group": 0, "member": 0},
		"priority":          "outage",
		"ttlMs":             90_000,
	})
	if !resResp.Success {
		t.Fatalf("reserveProbeStart failed: %+v", resResp)
	}
	for _, forbidden := range []string{"127.0.0.1", "secret-user", "p-alpha-secret", "elarni-policy-"} {
		if strings.Contains(strings.ToLower(string(resData)), forbidden) {
			t.Fatalf("reserveProbeStart response leaked %q: %s", forbidden, resData)
		}
	}
	var permit xray.ProbeReserveResponse
	if err := json.Unmarshal(resData, &permit); err != nil {
		t.Fatal(err)
	}
	if permit.PermitID == "" || permit.Session != snap.Session || permit.NetworkGeneration != netGen ||
		permit.TTLMs != xray.MaxExternalReservationTTL.Milliseconds() {
		t.Fatalf("unexpected permit response: %+v", permit)
	}

	// 5. Group 0 Member 1 (and primary-secret-label) share 127.0.0.1 with Member 0 even though the
	// caller omitted keys: zero-wait reserve MUST fail immediately with probe_queue_timeout,
	// and queued reserve MUST wait >= 500ms!
	if immResp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session":           snap.Session,
		"networkGeneration": netGen,
		"target":            map[string]any{"group": 0, "member": 1},
		"maxQueueWaitMs":    0,
	}); immResp.Success || !strings.Contains(immResp.Err, "probe_queue_timeout") {
		t.Fatalf("overlapping target zero-wait reserve (omitted keys) = %+v, want probe_queue_timeout", immResp)
	}

	waitStart := time.Now()
	waitResp, waitData := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session":           snap.Session,
		"networkGeneration": netGen,
		"target":            map[string]any{"outboundTag": "primary-secret-label"},
		"keys":              []string{"extra-key.example"},
		"maxQueueWaitMs":    2000,
		"ttlMs":             5000,
	})
	elapsed := time.Since(waitStart)
	if !waitResp.Success {
		t.Fatalf("overlapping queued reserve failed: %+v", waitResp)
	}
	if elapsed < 400*time.Millisecond {
		t.Fatalf("overlapping target reserve bypassed 500ms spacing: elapsed=%v", elapsed)
	}
	var permit2 xray.ProbeReserveResponse
	if err := json.Unmarshal(waitData, &permit2); err != nil {
		t.Fatal(err)
	}

	// 6. Release is idempotent: first returns released=true, second returns released=false.
	rel1Resp, rel1Data := invokePolicyCall(t, "releaseProbeStart", map[string]any{
		"session": snap.Session, "permitId": permit.PermitID,
	})
	var rel1 xray.ProbeReleaseResponse
	if !rel1Resp.Success || json.Unmarshal(rel1Data, &rel1) != nil || !rel1.Released {
		t.Fatalf("first releaseProbeStart = (%+v, %s), want released=true", rel1Resp, rel1Data)
	}
	rel2Resp, rel2Data := invokePolicyCall(t, "releaseProbeStart", map[string]any{
		"session": snap.Session, "permitId": permit.PermitID,
	})
	var rel2 xray.ProbeReleaseResponse
	if !rel2Resp.Success || json.Unmarshal(rel2Data, &rel2) != nil || rel2.Released {
		t.Fatalf("duplicate releaseProbeStart = (%+v, %s), want released=false", rel2Resp, rel2Data)
	}

	// 7. socketPathChanged invalidates active permits and advances network generation.
	if spResp, _ := invokePolicyCall(t, "socketPathChanged", map[string]any{}); !spResp.Success {
		t.Fatalf("socketPathChanged failed: %+v", spResp)
	}
	relAfterNetResp, relAfterNetData := invokePolicyCall(t, "releaseProbeStart", map[string]any{
		"session": snap.Session, "permitId": permit2.PermitID,
	})
	var relAfterNet xray.ProbeReleaseResponse
	if !relAfterNetResp.Success || json.Unmarshal(relAfterNetData, &relAfterNet) != nil || relAfterNet.Released {
		t.Fatalf("releaseProbeStart after socketPathChanged = (%+v, %s), want released=false", relAfterNetResp, relAfterNetData)
	}
	if staleResp, _ := invokePolicyCall(t, "reserveProbeStart", map[string]any{
		"session": snap.Session, "networkGeneration": netGen, "target": map[string]any{"group": 0, "member": 0},
	}); staleResp.Success || !strings.Contains(staleResp.Err, "probe_network_changed") {
		t.Fatalf("reserveProbeStart with old generation after socketPathChanged = %+v, want probe_network_changed", staleResp)
	}
}

func makeFixedOnlyInvokePolicyFixture(rev uint64) (string, []byte) {
	cfgMap := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{"tag": "primary-default", "protocol": "socks", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": 18080}}}},
			map[string]any{"tag": "elarni-policy-fixed-a", "protocol": "socks", "settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": 18081}}}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{"response": map[string]any{"type": "none"}}},
		},
		"routing": map[string]any{
			"rules": []any{
				map[string]any{"type": "field", "domain": []any{"full:fixed.example"}, "outboundTag": "elarni-policy-fixed-a", "ruleTag": "elarni-policy-r0"},
			},
		},
		"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
	}
	cfgBytes, err := json.Marshal(cfgMap)
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(cfgBytes)
	manifest, err := json.Marshal(map[string]any{
		"version":              1,
		"revision":             rev,
		"configDigest":         hex.EncodeToString(sum[:]),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups":               []any{},
		"rules":                []any{},
		"owners":               []any{},
	})
	if err != nil {
		panic(err)
	}
	return string(cfgBytes), manifest
}

func TestPolicyReleaseStageCapabilitiesAndGating(t *testing.T) {
	origStage := policyReleaseStage
	t.Cleanup(func() {
		policyReleaseStage = origStage
		_ = xray.StopXray()
	})

	cases := []struct {
		stage string
		want  xray.PolicyCapabilities
	}{
		{"", xray.PolicyCapabilities{}},
		{"legacy", xray.PolicyCapabilities{}},
		{"fixed", xray.PolicyCapabilities{Manifest: 1, Selection: 0, Reload: 1, DNS: 1, ClashGroupImport: 0}},
		{"groups", xray.PolicyCapabilities{Manifest: 1, Selection: 1, Reload: 1, DNS: 1, ClashGroupImport: 1}},
		{"unknown-stage", xray.PolicyCapabilities{}},
		{"GROUPS", xray.PolicyCapabilities{}},
	}
	for _, tc := range cases {
		policyReleaseStage = tc.stage
		resp, data := invokePolicyCall(t, "policyCapabilities", map[string]any{})
		var got xray.PolicyCapabilities
		if !resp.Success || json.Unmarshal(data, &got) != nil || got != tc.want {
			t.Fatalf("stage %q: policyCapabilities = (%+v, %+v), want %+v", tc.stage, resp, got, tc.want)
		}
	}

	groupCfg, groupManifest := makeInvokePolicyFixture(31, nil, nil)
	fixedCfg, fixedManifest := makeFixedOnlyInvokePolicyFixture(32)
	selPayload := map[string]any{
		"session": "sess-1", "revision": 31, "expectedGroupGeneration": 1,
		"requestId": "req-stage-1", "group": 0, "member": 1,
	}

	// Unset (""), legacy, and unknown stages all fail closed on policy manifest startup, SelectPolicyMember, CheckPolicyGroup, and F7 import/backup.
	for _, stage := range []string{"", "legacy", "unknown-build-flag"} {
		policyReleaseStage = stage
		if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
			"configJSON": fixedCfg, "policyManifest": json.RawMessage(fixedManifest),
		}); resp.Success || !strings.Contains(resp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage %q fixed manifest start = %+v, want policy_runtime_unsupported", stage, resp)
		}
		if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
			"configJSON": groupCfg, "policyManifest": json.RawMessage(groupManifest),
		}); resp.Success || !strings.Contains(resp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage %q group manifest start = %+v, want policy_runtime_unsupported", stage, resp)
		}
		if resp, _ := invokePolicyCall(t, "selectPolicyMember", selPayload); resp.Success || !strings.Contains(resp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage %q selectPolicyMember = %+v, want policy_runtime_unsupported", stage, resp)
		}
		if err := xray.CheckPolicyFallbackGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
			t.Fatalf("stage %q CheckPolicyFallbackGroup err = %v, want ErrPolicyRuntimeUnsupported", stage, err)
		}
		if err := xray.CheckPolicyLatencyGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
			t.Fatalf("stage %q CheckPolicyLatencyGroup err = %v, want ErrPolicyRuntimeUnsupported", stage, err)
		}
		if resp, _ := invokePolicyCall(t, "importClientProfiles", map[string]any{
			"text": "socks://127.0.0.1:1080", "policyGroupImportVersion": 1,
		}); resp.Success || !strings.Contains(resp.Err, "unsupported policyGroupImportVersion") {
			t.Fatalf("stage %q importClientProfiles(ver=1) = %+v, want refusal", stage, resp)
		}
		if resp, _ := invokePolicyCall(t, "validateCatalogBackupV2", map[string]any{
			"catalog":                  json.RawMessage(`{"version":2,"subscriptions":[],"routes":[],"assignments":{},"policyGroups":[]}`),
			"policyGroupImportVersion": 1,
		}); resp.Success || !strings.Contains(resp.Err, "unsupported policyGroupImportVersion") {
			t.Fatalf("stage %q validateCatalogBackupV2(ver=1) = %+v, want refusal", stage, resp)
		}
	}

	// Fixed stage allows fixed-only manifest startup, while rejecting group manifests, live selection/check, and F7 import.
	policyReleaseStage = "fixed"
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": groupCfg, "policyManifest": json.RawMessage(groupManifest),
	}); resp.Success || !strings.Contains(resp.Err, "policy_runtime_unsupported") {
		t.Fatalf("fixed stage group manifest start = %+v, want policy_runtime_unsupported", resp)
	}
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": fixedCfg, "policyManifest": json.RawMessage(fixedManifest),
	}); !resp.Success {
		t.Fatalf("fixed stage fixed-only manifest start failed: %+v", resp)
	}
	if resp, _ := invokePolicyCall(t, "selectPolicyMember", selPayload); resp.Success || !strings.Contains(resp.Err, "policy_runtime_unsupported") {
		t.Fatalf("fixed stage selectPolicyMember = %+v, want policy_runtime_unsupported", resp)
	}
	if err := xray.CheckPolicyFallbackGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
		t.Fatalf("fixed stage CheckPolicyFallbackGroup err = %v, want ErrPolicyRuntimeUnsupported", err)
	}
	if err := xray.CheckPolicyLatencyGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
		t.Fatalf("fixed stage CheckPolicyLatencyGroup err = %v, want ErrPolicyRuntimeUnsupported", err)
	}
	if resp, _ := invokePolicyCall(t, "importClientProfiles", map[string]any{
		"text": "socks://127.0.0.1:1080", "policyGroupImportVersion": 1,
	}); resp.Success {
		t.Fatalf("fixed stage accepted policyGroupImportVersion=1: %+v", resp)
	}
	_ = xray.StopXray()

	// Groups stage enables full F7 vector, group manifest startup, and live manual selection.
	policyReleaseStage = "groups"
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON": groupCfg, "policyManifest": json.RawMessage(groupManifest),
	}); !resp.Success {
		t.Fatalf("groups stage group manifest start failed: %+v", resp)
	}
	_, readData := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	var snap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(readData, &snap); err != nil {
		t.Fatal(err)
	}
	if selResp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": snap.Revision,
		"expectedGroupGeneration": snap.Groups[0].Generation,
		"requestId":               "req-groups-1", "group": 0, "member": 1,
	}); !selResp.Success {
		t.Fatalf("groups stage selectPolicyMember failed: %+v", selResp)
	}
	if resp, _ := invokePolicyCall(t, "importClientProfiles", map[string]any{
		"text": "socks://127.0.0.1:1080", "policyGroupImportVersion": 1,
	}); !resp.Success {
		t.Fatalf("groups stage importClientProfiles(ver=1) failed: %+v", resp)
	}
}

func TestBuildTimePolicyReleaseStageLDFlags(t *testing.T) {
	t.Cleanup(func() { _ = xray.StopXray() })
	// Independent hardcoded expected capability vectors (never derived from IntersectPolicyReleaseCapabilities).
	var want xray.PolicyCapabilities
	switch policyReleaseStage {
	case "fixed":
		want = xray.PolicyCapabilities{Manifest: 1, Selection: 0, Reload: 1, DNS: 1, ClashGroupImport: 0}
	case "groups":
		want = xray.PolicyCapabilities{Manifest: 1, Selection: 1, Reload: 1, DNS: 1, ClashGroupImport: 1}
	default:
		// Unset (""), "legacy", and any unknown value MUST fail closed to all zeros.
		want = xray.PolicyCapabilities{Manifest: 0, Selection: 0, Reload: 0, DNS: 0, ClashGroupImport: 0}
	}
	resp, data := invokePolicyCall(t, "policyCapabilities", map[string]any{})
	var got xray.PolicyCapabilities
	if !resp.Success || json.Unmarshal(data, &got) != nil || got != want {
		t.Fatalf("compiled policyReleaseStage=%q: got %+v, want %+v", policyReleaseStage, got, want)
	}
	fixedCfg, fixedManifest := makeFixedOnlyInvokePolicyFixture(41)
	groupCfg, groupManifest := makeInvokePolicyFixture(42, nil, nil)
	if want.Manifest == 0 {
		if runResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
			"configJSON": fixedCfg, "policyManifest": json.RawMessage(fixedManifest),
		}); runResp.Success || !strings.Contains(runResp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage=%q allowed fixed manifest start: %+v", policyReleaseStage, runResp)
		}
	}
	if want.Selection == 0 {
		if runResp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
			"configJSON": groupCfg, "policyManifest": json.RawMessage(groupManifest),
		}); runResp.Success || !strings.Contains(runResp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage=%q allowed group manifest start: %+v", policyReleaseStage, runResp)
		}
		if selResp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
			"session": "s", "revision": 1, "expectedGroupGeneration": 1,
			"requestId": "req-ld", "group": 0, "member": 0,
		}); selResp.Success || !strings.Contains(selResp.Err, "policy_runtime_unsupported") {
			t.Fatalf("stage=%q allowed selectPolicyMember: %+v", policyReleaseStage, selResp)
		}
		if err := xray.CheckPolicyFallbackGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
			t.Fatalf("stage=%q allowed CheckPolicyFallbackGroup: %v", policyReleaseStage, err)
		}
		if err := xray.CheckPolicyLatencyGroup(0); !errors.Is(err, xray.ErrPolicyRuntimeUnsupported) {
			t.Fatalf("stage=%q allowed CheckPolicyLatencyGroup: %v", policyReleaseStage, err)
		}
	}
	if want.ClashGroupImport == 0 {
		if impResp, _ := invokePolicyCall(t, "importClientProfiles", map[string]any{
			"text": "socks://127.0.0.1:1080", "policyGroupImportVersion": 1,
		}); impResp.Success || !strings.Contains(impResp.Err, "unsupported policyGroupImportVersion") {
			t.Fatalf("stage=%q allowed importClientProfiles(ver=1): %+v", policyReleaseStage, impResp)
		}
	}
}
