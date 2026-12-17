package libXray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	xnet "github.com/xtls/xray-core/common/net"
	xinternet "github.com/xtls/xray-core/transport/internet"
)

func androidPolicyTestSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func makeAndroidPolicyTestFixture(revision uint64, extraDomain string) (string, string) {
	rules := []map[string]any{
		{"type": "field", "ruleTag": "r-select", "domain": []string{"select.example"}, "balancerTag": "elarni-policy-bal-0"},
		{"type": "field", "ruleTag": "r-fallback", "domain": []string{"fallback.example"}, "balancerTag": "elarni-policy-bal-1"},
		{"type": "field", "ruleTag": "r-urltest", "domain": []string{"urltest.example"}, "balancerTag": "elarni-policy-bal-2"},
	}
	manifestRules := []map[string]any{
		{"slot": 0, "tags": []string{"r-select"}, "group": 0},
		{"slot": 1, "tags": []string{"r-fallback"}, "group": 1},
		{"slot": 2, "tags": []string{"r-urltest"}, "group": 2},
	}
	if extraDomain != "" {
		rules = append(rules, map[string]any{
			"type": "field", "ruleTag": "r-select-extra", "domain": []string{extraDomain}, "balancerTag": "elarni-policy-bal-0",
		})
		manifestRules[0]["tags"] = []string{"r-select", "r-select-extra"}
	}
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": revision, "blockTag": "elarni-policy-block"},
		"outbounds": []map[string]any{
			{"tag": "proxy", "protocol": "socks", "settings": map[string]any{"servers": []map[string]any{{"address": "127.0.0.1", "port": 1080}}}},
			{"tag": "elarni-policy-block", "protocol": "blackhole"},
			{"tag": "elarni-policy-m-0", "protocol": "socks", "settings": map[string]any{"servers": []map[string]any{{"address": "127.0.0.1", "port": 1081}}}},
			{"tag": "elarni-policy-m-1", "protocol": "socks", "settings": map[string]any{"servers": []map[string]any{{"address": "127.0.0.1", "port": 1082}}}},
			{"tag": "direct", "protocol": "freedom"},
		},
		"routing": map[string]any{
			"balancers": []map[string]any{
				{"tag": "elarni-policy-bal-0", "selector": []string{"elarni-exact:elarni-policy-block"}},
				{"tag": "elarni-policy-bal-1", "selector": []string{"elarni-exact:elarni-policy-block"}},
				{"tag": "elarni-policy-bal-2", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": rules,
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		panic(err)
	}
	manifest := map[string]any{
		"version":              1,
		"revision":             revision,
		"configDigest":         androidPolicyTestSHA256(string(cfgBytes)),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []map[string]any{
			{
				"slot": 0, "balancer": "elarni-policy-bal-0", "strategy": "select", "selected": 0,
				"members": []map[string]any{
					{"slot": 0, "tag": "elarni-policy-m-0", "prepared": true},
					{"slot": 1, "tag": "elarni-policy-m-1", "prepared": true},
				},
			},
			{
				"slot": 1, "balancer": "elarni-policy-bal-1", "strategy": "fallback",
				"members": []map[string]any{
					{"slot": 0, "tag": "elarni-policy-m-0", "prepared": true},
					{"slot": 1, "tag": "elarni-policy-m-1", "prepared": true},
				},
			},
			{
				"slot": 2, "balancer": "elarni-policy-bal-2", "strategy": "url-test",
				"members": []map[string]any{
					{"slot": 0, "tag": "elarni-policy-m-0", "prepared": true},
					{"slot": 1, "tag": "elarni-policy-m-1", "prepared": true},
				},
			},
		},
		"rules": manifestRules,
		"owners": []map[string]any{
			{"tag": "elarni-policy-m-0", "group": 0, "member": 0},
			{"tag": "elarni-policy-m-1", "group": 0, "member": 1},
			{"tag": "elarni-policy-m-0", "group": 1, "member": 0},
			{"tag": "elarni-policy-m-1", "group": 1, "member": 1},
			{"tag": "elarni-policy-m-0", "group": 2, "member": 0},
			{"tag": "elarni-policy-m-1", "group": 2, "member": 1},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		panic(err)
	}
	return string(cfgBytes), string(manifestBytes)
}

func TestAndroidPolicyLifecycleReloadCheckAndListenerIndependence(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() {
		xray.SetPolicyListener(nil)
		xray.SetCoreListener(nil)
		_ = xray.StopXray()
	})

	caps := xray.CurrentPolicyCapabilities()
	if caps.Manifest != 1 || caps.Selection != 1 || caps.Reload != 1 || caps.DNS != 1 || caps.ClashGroupImport != 0 {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	var coreEvents atomic.Int32
	policyEvents := make(chan struct{}, 8)
	xray.SetCoreListener(func() { coreEvents.Add(1) })
	xray.SetPolicyListener(func() {
		select {
		case policyEvents <- struct{}{}:
		default:
		}
	})

	cfg1, manifest1 := makeAndroidPolicyTestFixture(1, "")
	// Bad digest must fail closed before startup.
	badManifest := strings.Replace(manifest1, androidPolicyTestSHA256(cfg1), strings.Repeat("0", 64), 1)
	if err := xray.RunXrayFromJSONWithPolicy(cfg1, json.RawMessage(badManifest)); err == nil {
		t.Fatal("expected bad configDigest to fail startup")
	}
	if xray.GetXrayState() {
		t.Fatal("core must remain stopped after manifest validation failure")
	}

	if err := xray.RunXrayFromJSONWithPolicy(cfg1, json.RawMessage(manifest1)); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	session := xray.ActiveCoreSessionID()
	if session == "" {
		t.Fatal("expected non-empty ActiveCoreSessionID")
	}

	// Legacy config-only ReloadRouting must fail closed on a policy-managed session.
	if err := xray.ReloadRouting(cfg1); !errors.Is(err, xray.ErrPolicyManifestRequired) {
		t.Fatalf("legacy ReloadRouting on policy session = %v, want ErrPolicyManifestRequired", err)
	}

	// Select member 1 on group 0 and confirm independent policy notification.
	snap0, err := xray.ReadPolicyGroups()
	if err != nil {
		t.Fatalf("ReadPolicyGroups failed: %v", err)
	}
	selReq := xray.PolicySelectRequest{
		Session:                 session,
		Revision:                snap0.Revision,
		ExpectedGroupGeneration: snap0.Groups[0].Generation,
		RequestID:               "req-android-1",
		Group:                   0,
		Member:                  1,
	}
	snap1, err := xray.SelectPolicyMember(selReq)
	if err != nil {
		t.Fatalf("SelectPolicyMember failed: %v", err)
	}
	if snap1.Groups[0].Active == nil || *snap1.Groups[0].Active != 1 {
		t.Fatalf("expected active member 1, got %+v", snap1.Groups[0].Active)
	}
	select {
	case <-policyEvents:
	case <-time.After(2 * time.Second):
		t.Fatal("expected PolicyListener notification after manual selection")
	}
	if coreEvents.Load() != 0 {
		t.Fatalf("manual policy selection must not trigger CoreListener, got %d", coreEvents.Load())
	}

	// Exact replay succeeds even after group generation advanced; mismatched payload fails closed.
	replaySnap, err := xray.SelectPolicyMember(selReq)
	if err != nil {
		t.Fatalf("exact requestId replay failed: %v", err)
	}
	if replaySnap.Groups[0].Active == nil || *replaySnap.Groups[0].Active != 1 {
		t.Fatalf("unexpected replay snapshot: %+v", replaySnap.Groups[0])
	}
	mismatchReq := selReq
	mismatchReq.Member = 0
	if _, err := xray.SelectPolicyMember(mismatchReq); !errors.Is(err, xray.ErrPolicyInvalid) {
		t.Fatalf("mismatched requestId reuse = %v, want ErrPolicyInvalid", err)
	}

	// Atomic ReloadRoutingWithPolicy advances revision and preserves live manual choice (member 1).
	cfg2, manifest2 := makeAndroidPolicyTestFixture(2, "extra.example")
	snap2, err := xray.ReloadRoutingWithPolicy(cfg2, json.RawMessage(manifest2), session, 1)
	if err != nil {
		t.Fatalf("ReloadRoutingWithPolicy failed: %v", err)
	}
	if snap2.Revision != 2 || snap2.Groups[0].Active == nil || *snap2.Groups[0].Active != 1 {
		t.Fatalf("reload did not preserve live choice: %+v", snap2)
	}

	// Failed reload (wrong expectedRevision) leaves running state untouched.
	if _, err := xray.ReloadRoutingWithPolicy(cfg2, json.RawMessage(manifest2), session, 1); !errors.Is(err, xray.ErrPolicyRevisionConflict) {
		t.Fatalf("stale reload = %v, want ErrPolicyRevisionConflict", err)
	}

	// Strategy checks for CheckPolicyFallbackGroup / CheckPolicyLatencyGroup.
	if err := xray.CheckPolicyFallbackGroup(0); !errors.Is(err, xray.ErrPolicyStrategyUnsupported) {
		t.Fatalf("CheckPolicyFallbackGroup(select) = %v, want ErrPolicyStrategyUnsupported", err)
	}
	if err := xray.CheckPolicyFallbackGroup(1); err != nil {
		t.Fatalf("CheckPolicyFallbackGroup(fallback) = %v", err)
	}
	if err := xray.CheckPolicyLatencyGroup(2); err != nil {
		t.Fatalf("CheckPolicyLatencyGroup(url-test) = %v", err)
	}

	// Probe reservation uses active session + PathGeneration and releases cleanly.
	gen := xinternet.PathGeneration()
	ttlMs, waitMs := int64(5000), int64(1000)
	res, err := xray.ReserveProbeStart(context.Background(), xray.ProbeReserveRequest{
		Session:           session,
		NetworkGeneration: gen,
		Target:            &xray.ProbeReserveTarget{OutboundTag: "elarni-policy-m-0"},
		Priority:          "normal",
		TTLMs:             &ttlMs,
		MaxQueueWaitMs:    &waitMs,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart failed: %v", err)
	}
	if _, err := xray.ReleaseProbeStart(xray.ProbeReleaseRequest{Session: session, PermitID: res.PermitID}); err != nil {
		t.Fatalf("ReleaseProbeStart failed: %v", err)
	}
}

func TestAndroidRequiredSocketControllerDenialAbortsDials(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	prev := xinternet.RequiredSocketController
	t.Cleanup(func() { xinternet.RequiredSocketController = prev })

	var calls atomic.Int32
	denyErr := errors.New("Android socket protection denied")
	xinternet.RequiredSocketController = func(network, address string, socket syscall.RawConn) error {
		calls.Add(1)
		return denyErr
	}

	tcpAddr := listener.Addr().(*net.TCPAddr)
	dest := xnet.TCPDestination(xnet.IPAddress(tcpAddr.IP), xnet.Port(tcpAddr.Port))
	dialer := &xinternet.DefaultSystemDialer{}
	conn, dialErr := dialer.Dial(context.Background(), nil, dest, nil)
	if conn != nil {
		_ = conn.Close()
		t.Fatal("denied socket protection allowed a TCP dial")
	}
	if !errors.Is(dialErr, denyErr) {
		t.Fatalf("TCP dial error = %v, want %v", dialErr, denyErr)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly 1 denied socket protection attempt (zero leaked retries), got %d", calls.Load())
	}

	udpDest := xnet.UDPDestination(xnet.IPAddress(net.IPv4(127, 0, 0, 1)), xnet.Port(5353))
	uconn, udialErr := dialer.Dial(context.Background(), nil, udpDest, nil)
	if uconn != nil {
		_ = uconn.Close()
		t.Fatal("denied socket protection allowed a UDP dial")
	}
	if !errors.Is(udialErr, denyErr) {
		t.Fatalf("UDP dial error = %v, want %v", udialErr, denyErr)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly 2 total protection attempts (TCP + UDP), got %d", calls.Load())
	}
}
