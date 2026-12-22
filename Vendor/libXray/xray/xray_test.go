package xray

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/routing"
	"golang.org/x/net/proxy"
)

// A core whose tun stopped reading carried nothing while every app went on showing it connected.
// The failure is the core's that started the inbound: it is not running for the apps and takes
// no reload, but a late report of a core that was stopped leaves the one that replaced it alone.
func TestInboundFailureOnlyChangesItsOwnersHealth(t *testing.T) {
	// with a router and a tagged outbound, so that a core that runs takes it as a reload
	const config = `{"routing":{"rules":[]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	if !GetXrayState() {
		t.Fatal("a core that started is not running")
	}
	if err := ReloadRouting(config); err != nil {
		t.Fatal("a running core did not take a reload: ", err)
	}
	coreServerMu.Lock()
	first := coreServer
	coreServerMu.Unlock()
	first.ReportInboundFailure()
	if GetXrayState() {
		t.Fatal("a core with a failed inbound was reported running")
	}
	if ReloadRouting(config) == nil {
		t.Fatal("a core with a failed inbound took a reload")
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	first.ReportInboundFailure()
	if !GetXrayState() {
		t.Fatal("a late failure of a stopped core marked the replacement down")
	}
}

// The apps show the Go heap of the running core; the counters come from runtime/metrics names,
// which read as empty when misspelled.
func TestRuntimeMetricsReportTheHeap(t *testing.T) {
	if err := RunXrayFromJSON(`{"outbounds":[{"protocol":"freedom"}]}`); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	metrics, err := GetRuntimeMetrics()
	if err != nil || metrics.HeapAllocBytes == 0 || metrics.HeapSysBytes < metrics.HeapAllocBytes {
		t.Fatalf("metrics %+v, %v", metrics, err)
	}
}

type policyHTTPExit struct {
	name     string
	port     int
	hits     atomic.Int64
	listener net.Listener
}

func newPolicyHTTPExit(t *testing.T, name string) *policyHTTPExit {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	exit := &policyHTTPExit{name: name, port: ln.Addr().(*net.TCPAddr).Port, listener: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				exit.hits.Add(1)
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				body := exit.name
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return exit
}

func policyDialThroughSOCKS(socksPort int, host string, timeout time.Duration) (string, error) {
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, &net.Dialer{Timeout: timeout})
	if err != nil {
		return "", err
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, "80"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		return "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return string(raw), err
}

func policySHA256(configJSON string) string {
	sum := sha256.Sum256([]byte(configJSON))
	return hex.EncodeToString(sum[:])
}

func makePolicyFixture(socksPort, portA, portB int, freedomAddr string) (map[string]any, map[string]any) {
	selectedZero := 0
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 42, "blockTag": "elarni-policy-block"},
		"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "first-freedom", "protocol": "freedom", "settings": map[string]any{"redirect": freedomAddr}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portA}},
			map[string]any{"tag": "elarni-policy-client-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": portB}},
			map[string]any{"tag": "elarni-policy-unprepared", "protocol": "blackhole", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-select-ready", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-select-none", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-fallback", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-urltest", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-empty", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-select-ready", "domain": []string{"full:selected.test"}, "balancerTag": "elarni-policy-select-ready"},
				map[string]any{"type": "field", "ruleTag": "r-select-none", "domain": []string{"full:unselected.test"}, "balancerTag": "elarni-policy-select-none"},
				map[string]any{"type": "field", "ruleTag": "r-fallback", "domain": []string{"full:fallback.test"}, "balancerTag": "elarni-policy-fallback"},
				map[string]any{"type": "field", "ruleTag": "r-urltest", "domain": []string{"full:urltest.test"}, "balancerTag": "elarni-policy-urltest"},
				map[string]any{"type": "field", "ruleTag": "r-empty", "domain": []string{"full:empty.test"}, "balancerTag": "elarni-policy-empty"},
			},
		},
	}
	manifest := map[string]any{
		"version":              1,
		"revision":             42,
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-select-ready", "strategy": "select", "selected": selectedZero,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-client-b", "prepared": true},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-select-none", "strategy": "select",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
				},
			},
			map[string]any{
				"slot": 2, "balancer": "elarni-policy-fallback", "strategy": "fallback",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-unprepared", "prepared": false},
					map[string]any{"slot": 2, "tag": "elarni-policy-absent", "prepared": false},
				},
			},
			map[string]any{
				"slot": 3, "balancer": "elarni-policy-urltest", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-b", "prepared": true},
				},
			},
			map[string]any{
				"slot": 4, "balancer": "elarni-policy-empty", "strategy": "select", "members": []any{},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-select-ready"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-select-none"}, "group": 1},
			map[string]any{"slot": 2, "tags": []string{"r-fallback"}, "group": 2},
			map[string]any{"slot": 3, "tags": []string{"r-urltest"}, "group": 3},
			map[string]any{"slot": 4, "tags": []string{"r-empty"}, "group": 4},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-client-a", "group": 1, "member": 0},
			map[string]any{"tag": "elarni-policy-client-a", "group": 2, "member": 0},
			map[string]any{"tag": "elarni-policy-client-b", "group": 3, "member": 0},
		},
	}
	return cfg, manifest
}

func TestPolicyManifestInstalledBeforeListenersRoutesFirstPacket(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	manifest["configDigest"] = policySHA256(string(cfgBytes))
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}

	if err := RunXrayFromJSONWithPolicy(string(cfgBytes), manifestBytes); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}

	// Verify router published immutable policy snapshot before listeners accepted any traffic.
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	coreServerMu.Unlock()
	snap := routes.Snapshot()
	if snap == nil || !snap.HasPolicies() || snap.ManifestRevision() != 42 || snap.RecoverySequence() != 0 || snap.PolicySequence() != 1 {
		t.Fatalf("unexpected router snapshot: %#v", snap)
	}
	if _, err := routes.SelectPolicyGroup("elarni-policy-fallback", "elarni-policy-unprepared"); err == nil {
		t.Fatal("unprepared blackhole placeholder was unexpectedly selectable in router")
	}

	// Very first packet through listener must route prepared select to exit-A, and block all others.
	got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second)
	if err != nil || got != "exit-A" {
		t.Fatalf("selected.test = (%q, %v), want exit-A", got, err)
	}
	for _, blockedHost := range []string{"unselected.test", "fallback.test", "urltest.test", "empty.test"} {
		if body, err := policyDialThroughSOCKS(socksPort, blockedHost, 2*time.Second); err == nil {
			t.Fatalf("%s unexpectedly reached %q instead of blocking", blockedHost, body)
		}
	}
	if freedomTrap.accepted.Load() != 0 {
		t.Fatalf("first-outbound freedom trap received %d connections, want 0", freedomTrap.accepted.Load())
	}
	if exitA.hits.Load() != 1 || exitB.hits.Load() != 0 {
		t.Fatalf("unexpected exit hits: exitA=%d exitB=%d, want 1/0", exitA.hits.Load(), exitB.hits.Load())
	}

	// Verify the installed ActivePolicySession.
	sess := ActivePolicySession()
	if sess == nil || sess.SessionID() == "" || sess.manifest.Revision != 42 || sess.manifest.BlockTag != "elarni-policy-block" || !sess.manifest.RequiresDefaultProxy {
		t.Fatalf("unexpected ActivePolicySession: %+v", sess)
	}
	if slot, ok := sess.groupsByBalancer["elarni-policy-urltest"]; !ok || slot != 3 {
		t.Fatalf("groupsByBalancer lookup failed: %d %v", slot, ok)
	}
	if slot, ok := sess.ruleSlotByTag["r-fallback"]; !ok || slot != 2 {
		t.Fatalf("ruleSlotByTag[r-fallback] = (%d, %v), want (2, true)", slot, ok)
	}

	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	if ActivePolicySession() != nil {
		t.Fatal("ActivePolicySession was not cleared after StopXray")
	}
}

func TestPolicyManifestRejectionsAndValidation(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	base := func() (map[string]any, map[string]any) {
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": true,
			"outbounds": []any{
				map[string]any{"tag": "primary", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18080}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18081}},
				map[string]any{"tag": "elarni-policy-client-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18082}},
				map[string]any{"tag": "backup-1", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18083}},
				map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers": []any{
					map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
					map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
				},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": "elarni-rule-0", "domain": []string{"full:media.test"}, "balancerTag": "elarni-policy-media"},
					map[string]any{"type": "field", "ruleTag": "other-rule", "domain": []string{"full:other.test"}, "outboundTag": "direct"},
				},
			},
		}
		manifest := map[string]any{
			"version":              1,
			"revision":             7,
			"configDigest":         "__AUTO__",
			"blockTag":             "elarni-policy-block",
			"requiresDefaultProxy": true,
			"groups": []any{
				map[string]any{
					"slot": 0, "balancer": "elarni-policy-media", "strategy": "select", "selected": 0,
					"members": []any{
						map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
						map[string]any{"slot": 1, "tag": "elarni-policy-client-b", "prepared": true},
					},
				},
			},
			"rules": []any{map[string]any{"slot": 0, "tags": []string{"elarni-rule-0"}, "group": 0}},
			"owners": []any{
				map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0},
				map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 1},
			},
		}
		return cfg, manifest
	}
	marshal := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// Raw manifest decode failures.
	validDigest := strings.Repeat("a", 64)
	oversized := append([]byte(`{"version":1,"blockTag":"`), bytesRepeat('a', MaxPolicyManifestBytes)...)
	oversized = append(oversized, []byte(`"}`)...)
	rawBadManifests := map[string]struct {
		raw  []byte
		want error
	}{
		"oversized":                 {oversized, ErrPolicyManifestOversized},
		"unknown version 2":         {[]byte(`{"version":2,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyManifestVersion},
		"unknown version 0":         {[]byte(`{"version":0,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyManifestVersion},
		"missing version":           {[]byte(`{"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"null version":              {[]byte(`{"version":null,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"negative version":          {[]byte(`{"version":-1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"two versions":              {[]byte(`{"version":1,"version":2}`), ErrPolicyInvalid},
		"other-case version":        {[]byte(`{"Version":2}`), ErrPolicyInvalid},
		"null manifest":             {[]byte(`null`), ErrPolicyInvalid},
		"missing configDigest":      {[]byte(`{"version":1,"revision":1,"blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"null configDigest":         {[]byte(`{"version":1,"revision":1,"configDigest":null,"blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"unknown top field":         {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[],"extra":1}`), ErrPolicyInvalid},
		"wrong case key":            {[]byte(`{"Version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"duplicate key":             {[]byte(`{"version":1,"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"case folded dup key":       {[]byte(`{"version":1,"Version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"trailing token":            {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}{}`), ErrPolicyInvalid},
		"float revision":            {[]byte(`{"version":1,"revision":1.5,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"negative slot":             {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":-1,"balancer":"elarni-policy-g","strategy":"select","members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"non-contiguous group":      {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":1,"balancer":"elarni-policy-g","strategy":"select","members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"malformed digest":          {[]byte(`{"version":1,"revision":1,"configDigest":"ABCDEF","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"null requiredRuleSets":     {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","requiredRuleSets":null,"blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"unknown group field":       {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"elarni-policy-g","strategy":"select","members":[],"extra":true}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"selected null on select":   {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"elarni-policy-g","strategy":"select","selected":null,"members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"selected null on fallback": {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"elarni-policy-g","strategy":"fallback","selected":null,"members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"selected null on url-test": {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"elarni-policy-g","strategy":"url-test","selected":null,"members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"non-namespace blockTag":    {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"block-out","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"prefix-only blockTag":      {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-","requiresDefaultProxy":false,"groups":[],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"non-namespace balancer":    {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"media-group","strategy":"select","members":[]}],"rules":[],"owners":[]}`), ErrPolicyInvalid},
		"non-namespace member tag":  {[]byte(`{"version":1,"revision":1,"configDigest":"` + validDigest + `","blockTag":"elarni-policy-block","requiresDefaultProxy":false,"groups":[{"slot":0,"balancer":"elarni-policy-g","strategy":"select","members":[{"slot":0,"tag":"foreign-proxy","prepared":true}]}],"rules":[],"owners":[{"tag":"foreign-proxy","group":0,"member":0}]}`), ErrPolicyInvalid},
	}
	cfg0, _ := base()
	cfg0Raw := string(marshal(cfg0))
	for name, tc := range rawBadManifests {
		t.Run("raw_"+name, func(t *testing.T) {
			// Not only for the digest, which fits none of them.
			if _, err := DecodePolicyManifest(tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("DecodePolicyManifest = %v, want %v", err, tc.want)
			}
			err := RunXrayFromJSONWithPolicy(cfg0Raw, tc.raw)
			if err == nil || !errors.Is(err, tc.want) {
				t.Fatalf("got err=%v, want errors.Is(..., %v)", err, tc.want)
			}
			// The apps read it as a core too old for this app.
			if errors.Is(err, ErrPolicyManifestVersion) != (tc.want == ErrPolicyManifestVersion) {
				t.Fatalf("got err=%v, only another version is unsupported", err)
			}
			if GetXrayState() || ActivePolicySession() != nil {
				t.Fatal("failed start left active core or policy state")
			}
		})
	}

	// Graph and pairing rejections.
	graphCases := map[string]func(cfg, m map[string]any){
		"missing configDigest": func(_, m map[string]any) {
			delete(m, "configDigest")
		},
		"mismatched configDigest": func(_, m map[string]any) {
			m["configDigest"] = strings.Repeat("0", 64)
		},
		"unmarked legacy graph with manifest": func(cfg, _ map[string]any) {
			delete(cfg, "elarniPolicy")
		},
		"empty object elarniPolicy marker": func(cfg, _ map[string]any) {
			cfg["elarniPolicy"] = map[string]any{}
		},
		"mismatched elarniPolicy marker revision": func(cfg, _ map[string]any) {
			cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": 999}
		},
		"false elarniPolicy marker": func(cfg, _ map[string]any) {
			cfg["elarniPolicy"] = false
		},
		"foreign secondary proxy outside policy namespace": func(cfg, m map[string]any) {
			cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{
				"tag": "foreign-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18089},
			})
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "foreign-proxy"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "foreign-proxy"
		},
		"non-policy balancer empty array selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = []string{""}
		},
		"non-policy balancer bare empty string selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = ""
		},
		"non-policy balancer comma string selector matching policy member": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = "elarni-exact:primary,elarni-policy-client-a"
		},
		"non-policy balancer prefix selector matching policy namespace": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = []string{"elarni-policy"}
		},
		"non-policy balancer prefix selector matching blockTag": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["selector"] = []string{"elarni-policy-b"}
		},
		"collision-renamed recovery balancer matching policy member": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0] = map[string]any{
				"tag":      "elarni-failover-2",
				"selector": []string{"elarni-exact:primary", "elarni-exact:elarni-policy-client-a"},
			}
		},
		"collision-renamed recovery balancer string selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0] = map[string]any{
				"tag":      "custom-recovery",
				"selector": "primary,elarni-policy-",
			}
		},
		"non-policy balancer fallbackTag targeting policy member": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[0].(map[string]any)["fallbackTag"] = "elarni-policy-client-a"
		},
		"non-policy balancer empty selector inside rule set": func(cfg, _ map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "alt-set",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-failover-alt", "selector": []string{""}},
						},
						"rules": []any{},
					},
				}},
			}
		},
		"missing blockTag outbound": func(cfg, _ map[string]any) {
			obs := cfg["outbounds"].([]any)
			cfg["outbounds"] = append(obs[:1], obs[2:]...)
		},
		"non-blackhole blockTag": func(cfg, _ map[string]any) {
			cfg["outbounds"].([]any)[1] = map[string]any{"tag": "elarni-policy-block", "protocol": "freedom"}
		},
		"non-client freedom member": func(cfg, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "direct"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "direct"
		},
		"non-client dns member": func(cfg, m map[string]any) {
			cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{"tag": "dns-out", "protocol": "dns"})
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "dns-out"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "dns-out"
		},
		"non-client loopback member": func(cfg, m map[string]any) {
			cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{"tag": "loop-out", "protocol": "loopback", "settings": map[string]any{"inboundTag": "in"}})
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "loop-out"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "loop-out"
		},
		"non-client blackhole prepared member": func(cfg, m map[string]any) {
			cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{"tag": "elarni-policy-bh", "protocol": "blackhole"})
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "elarni-policy-bh"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "elarni-policy-bh"
		},
		"unprepared member is non-blackhole": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[1].(map[string]any)["prepared"] = false
		},
		"first outbound tag reuse F1": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "primary"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "primary"
		},
		"recovery failover target reuse F1": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "backup-1"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "backup-1"
		},
		"recovery rule set member reuse F1": func(cfg, m map[string]any) {
			cfg["outbounds"] = append(cfg["outbounds"].([]any), map[string]any{"tag": "backup-2", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": 18084}})
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{"name": "s2", "members": []string{"backup-2"}, "routing": map[string]any{"domainStrategy": "AsIs", "rules": []any{}}}},
			}
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["tag"] = "backup-2"
			m["owners"].([]any)[0].(map[string]any)["tag"] = "backup-2"
		},
		"recovery start balancer collision F1": func(cfg, m map[string]any) {
			cfg["elarniRuleSets"] = map[string]any{
				"sets":  []any{},
				"start": map[string]any{"balancer": "elarni-policy-media", "member": "backup-1"},
			}
		},
		"recovery balancer collision F1": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["balancer"] = "elarni-failover"
		},
		"blockTag reuse as member": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[1].(map[string]any)["tag"] = "elarni-policy-block"
			m["owners"].([]any)[1].(map[string]any)["tag"] = "elarni-policy-block"
		},
		"foreign owner tag": func(_, m map[string]any) {
			m["owners"].([]any)[0].(map[string]any)["tag"] = "foreign-tag"
		},
		"missing owner for prepared member": func(_, m map[string]any) {
			m["owners"] = m["owners"].([]any)[:1]
		},
		"non-exact prefix selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["selector"] = []string{"elarni-policy-block"}
		},
		"wildcard selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["selector"] = []string{""}
		},
		"empty selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["selector"] = []string{}
		},
		"wrong outbound selector": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["selector"] = []string{"elarni-exact:elarni-policy-client-a"}
		},
		"explicit random strategy": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["strategy"] = map[string]any{"type": "random"}
		},
		"balancer fallbackTag set": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"].([]any)[1].(map[string]any)["fallbackTag"] = "direct"
		},
		"undeclared policy balancer": func(cfg, _ map[string]any) {
			cfg["routing"].(map[string]any)["balancers"] = append(cfg["routing"].(map[string]any)["balancers"].([]any),
				map[string]any{"tag": "elarni-policy-rogue", "selector": []string{"elarni-exact:elarni-policy-block"}})
		},
		"selected on fallback": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["strategy"] = "fallback"
		},
		"selected on url-test": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["strategy"] = "url-test"
		},
		"selected points to unprepared": func(cfg, m map[string]any) {
			cfg["outbounds"].([]any)[2] = map[string]any{"tag": "elarni-policy-client-a", "protocol": "blackhole"}
			m["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["prepared"] = false
		},
		"selected out of bounds": func(_, m map[string]any) {
			m["groups"].([]any)[0].(map[string]any)["selected"] = 5
		},
		"rule tag missing in config": func(_, m map[string]any) {
			m["rules"].([]any)[0].(map[string]any)["tags"] = []string{"missing-rule-tag"}
		},
		"rule tag targets outboundTag": func(_, m map[string]any) {
			m["rules"].([]any)[0].(map[string]any)["tags"] = []string{"other-rule"}
		},
		"missing requiredRuleSets in config": func(_, m map[string]any) {
			m["requiredRuleSets"] = []string{"missing-set"}
		},
		"requiredRuleSets fails installRuleSets": func(cfg, m map[string]any) {
			// Broken DNS outbound reference causes installRuleSets to omit "req-set" after core.New.
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-set",
					"members": []string{"backup-1"},
					"routing": map[string]any{"domainStrategy": "AsIs", "rules": []any{}},
					"dnsOutbounds": map[string]any{
						"missing-dns-out": map[string]any{},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-set"}
		},
		"requiredRuleSets omits policy balancer": func(cfg, m map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-omit-bal",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
						},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-omit-bal"}
		},
		"requiredRuleSets omits protected rule": func(cfg, m map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-omit-rule",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
							map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
						},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-omit-rule"}
		},
		"installed optional rule set omits protected rule": func(cfg, _ map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "opt-omit-rule",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
						},
					},
				}},
			}
		},
		"requiredRuleSets rule targets direct": func(cfg, m map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-rule-direct",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "ruleTag": "elarni-rule-0", "domain": []string{"full:media.test"}, "outboundTag": "direct"},
						},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-rule-direct"}
		},
		"primary omits protected rule even when requiredRuleSets has it": func(cfg, m map[string]any) {
			cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
			cfg["routing"].(map[string]any)["rules"] = []any{
				map[string]any{"type": "field", "ruleTag": "other-rule", "domain": []string{"full:other.test"}, "outboundTag": "direct"},
			}
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-has-rule",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "ruleTag": "elarni-rule-0", "domain": []string{"full:media.test"}, "balancerTag": "elarni-policy-media"},
						},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-has-rule"}
		},
		"requiredRuleSets non-exact policy balancer": func(cfg, m map[string]any) {
			cfg["elarniRuleSets"] = map[string]any{
				"sets": []any{map[string]any{
					"name":    "req-set",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-client-a"}},
						},
						"rules": []any{},
					},
				}},
			}
			m["requiredRuleSets"] = []string{"req-set"}
		},
	}

	for name, mutate := range graphCases {
		t.Run("graph_"+name, func(t *testing.T) {
			cfg, m := base()
			mutate(cfg, m)
			cfgRaw := string(marshal(cfg))
			if m["configDigest"] == "__AUTO__" {
				m["configDigest"] = policySHA256(cfgRaw)
			}
			err := RunXrayFromJSONWithPolicy(cfgRaw, marshal(m))
			if err == nil {
				t.Fatalf("expected rejection for %s, but start succeeded", name)
			}
			if !errors.Is(err, ErrPolicyInvalid) {
				t.Fatalf("got err=%v, want errors.Is(..., ErrPolicyInvalid)", err)
			}
			if GetXrayState() || ActivePolicySession() != nil {
				t.Fatalf("%s left partial running state behind", name)
			}
		})
	}

	// Policy marker without policyManifest must be rejected by both RunXrayFromJSON and StartXrayFromJSON.
	for name, mutate := range map[string]func(map[string]any){
		"elarniPolicy key": func(c map[string]any) { c["elarniPolicy"] = true },
		"policy tags only": func(c map[string]any) { delete(c, "elarniPolicy") },
	} {
		t.Run("marker_without_manifest_"+name, func(t *testing.T) {
			cfg, _ := base()
			mutate(cfg)
			raw := string(marshal(cfg))
			if err := RunXrayFromJSON(raw); !errors.Is(err, ErrPolicyManifestRequired) {
				t.Fatalf("RunXrayFromJSON got %v, want ErrPolicyManifestRequired", err)
			}
			if inst, err := StartXrayFromJSON(raw); inst != nil || !errors.Is(err, ErrPolicyManifestRequired) {
				if inst != nil {
					_ = inst.Close()
				}
				t.Fatalf("StartXrayFromJSON got (%v, %v), want ErrPolicyManifestRequired", inst, err)
			}
		})
	}

	// Valid requiredRuleSets succeeds when installed with exact blackhole policy balancers,
	// while an omitted optional Recovery rule set does not fail policy startup.
	cfgOpt, mOpt := base()
	cfgOpt["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
	cfgOpt["elarniRuleSets"] = map[string]any{
		"sets": []any{
			map[string]any{
				"name":    "req-valid",
				"members": []string{"backup-1"},
				"routing": map[string]any{
					"domainStrategy": "AsIs",
					"balancers": []any{
						map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
					},
					"rules": []any{
						map[string]any{"type": "field", "ruleTag": "elarni-rule-0", "domain": []string{"full:media.test"}, "balancerTag": "elarni-policy-media"},
					},
				},
			},
			map[string]any{
				"name":         "optional-broken",
				"members":      []string{"backup-1"},
				"routing":      map[string]any{"domainStrategy": "AsIs", "rules": []any{}},
				"dnsOutbounds": map[string]any{"missing-dns-out": map[string]any{}},
			},
		},
	}
	mOpt["requiredRuleSets"] = []string{"req-valid"}
	cfgOptRaw := string(marshal(cfgOpt))
	mOpt["configDigest"] = policySHA256(cfgOptRaw)
	if err := RunXrayFromJSONWithPolicy(cfgOptRaw, marshal(mOpt)); err != nil {
		t.Fatalf("valid requiredRuleSets + omitted optional rule set failed policy startup: %v", err)
	}
	if status, ok := ReadRuleSets(); !ok || len(status.Installed) != 1 || status.Installed[0] != "req-valid" || len(status.Omitted) != 1 || status.Omitted[0].Name != "optional-broken" {
		t.Fatalf("unexpected rule set status: %+v (%v)", status, ok)
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyPartialInstallCleanupAndRepeatedStartStopRace(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")

	// Occupy a port to force server.Start() to fail AFTER installPolicyManifest succeeds.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	occupiedPort := occupied.Addr().(*net.TCPAddr).Port

	cfgFail, manifestFail := makePolicyFixture(occupiedPort, exitA.port, exitB.port, freedomTrap.address)
	cfgFailRaw, _ := json.Marshal(cfgFail)
	manifestFail["configDigest"] = policySHA256(string(cfgFailRaw))
	manifestFailRaw, _ := json.Marshal(manifestFail)
	if err := RunXrayFromJSONWithPolicy(string(cfgFailRaw), manifestFailRaw); err == nil || !strings.HasPrefix(err.Error(), "xray_start_failed:") {
		t.Fatalf("expected xray_start_failed on occupied port, got %v", err)
	}
	if GetXrayState() || ActivePolicySession() != nil {
		t.Fatal("failed server.Start() leaked core or policy session")
	}

	// Repeated start/stop cycles (policy + legacy) with concurrent state readers under -race.
	stopReaders := make(chan struct{})
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for {
				select {
				case <-stopReaders:
					return
				default:
					_ = GetXrayState()
					if sess := ActivePolicySession(); sess != nil {
						_ = sess.SessionID()
						_ = sess.OwnsBalancer("elarni-policy-urltest")
					}
					_, _ = ReadRuleSets()
					_, _ = ReadFailover()
				}
			}
		}()
	}
	defer func() {
		close(stopReaders)
		readers.Wait()
	}()

	const legacyConfig = `{"log":{"loglevel":"none"},"routing":{"rules":[]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	for i := range 3 {
		socksPort := freePort(t)
		cfg, m := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
		m["revision"] = uint64(100 + i)
		cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": uint64(100 + i), "blockTag": "elarni-policy-block"}
		cfgRaw, _ := json.Marshal(cfg)
		m["configDigest"] = policySHA256(string(cfgRaw))
		mRaw, _ := json.Marshal(m)
		if err := RunXrayFromJSONWithPolicy(string(cfgRaw), mRaw); err != nil {
			t.Fatalf("cycle %d policy start failed: %v", i, err)
		}
		if sess := ActivePolicySession(); sess == nil || sess.manifest.Revision != uint64(100+i) {
			t.Fatalf("cycle %d ActivePolicySession = %+v", i, sess)
		}
		if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-A" {
			t.Fatalf("cycle %d first packet = (%q, %v), want exit-A", i, got, err)
		}
		if err := StopXray(); err != nil {
			t.Fatalf("cycle %d StopXray: %v", i, err)
		}
		if ActivePolicySession() != nil || GetXrayState() {
			t.Fatalf("cycle %d state remained after StopXray", i)
		}

		// Legacy start/stop without policies remains completely unchanged.
		if err := RunXrayFromJSON(legacyConfig); err != nil {
			t.Fatalf("cycle %d legacy start failed: %v", i, err)
		}
		if !GetXrayState() || ActivePolicySession() != nil {
			t.Fatalf("cycle %d legacy state unexpected: running=%v policy=%v", i, GetXrayState(), ActivePolicySession())
		}
		if err := StopXray(); err != nil {
			t.Fatalf("cycle %d legacy StopXray: %v", i, err)
		}
	}
}

func TestPolicyRequiredRuleSetOmittingProtectedRouteAbortsFailClosed(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newPolicyHTTPExit(t, "exit-A")
	socksPort := freePort(t)

	// First prove the backup rule set installs cleanly on its own (valid DNS, valid elarni-failover,
	// default rule) when policies are absent.
	standaloneCfg := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"dns": map[string]any{"servers": []string{"192.0.2.53"}},
		"outbounds": []any{
			map[string]any{"tag": "primary", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "backup-1", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
		"elarniRuleSets": map[string]any{
			"sets": []any{
				map[string]any{
					"name":    "req-backup",
					"members": []string{"backup-1"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers": []any{
							map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
						},
						"rules": []any{
							map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "direct"},
						},
					},
				},
			},
		},
	}
	standaloneRaw, _ := json.Marshal(standaloneCfg)
	if err := RunXrayFromJSON(string(standaloneRaw)); err != nil {
		t.Fatalf("standalone backup rule set fixture failed: %v", err)
	}
	if status, ok := ReadRuleSets(); !ok || len(status.Installed) != 1 || status.Installed[0] != "req-backup" || len(status.Omitted) != 0 {
		t.Fatalf("expected req-backup installed cleanly on its own, got %+v (%v)", status, ok)
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}

	// Now attach policy routing + manifest requiring "req-backup", while "req-backup" omits
	// the protected policy balancer and route. Startup must abort fail-closed before opening
	// the SOCKS listener.
	policyCfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 5, "blockTag": "elarni-policy-block"},
		"dns":          map[string]any{"servers": []string{"192.0.2.53"}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "primary", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "backup-1", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup-1"}},
				map[string]any{"tag": "elarni-policy-media", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "elarni-rule-0", "domain": []string{"full:media.test"}, "balancerTag": "elarni-policy-media"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
		"elarniRuleSets": standaloneCfg["elarniRuleSets"],
	}
	policyCfgRaw, _ := json.Marshal(policyCfg)
	manifest := map[string]any{
		"version":              1,
		"revision":             5,
		"configDigest":         policySHA256(string(policyCfgRaw)),
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"requiredRuleSets":     []string{"req-backup"},
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-media", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
			},
		},
		"rules":  []any{map[string]any{"slot": 0, "tags": []string{"elarni-rule-0"}, "group": 0}},
		"owners": []any{map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0}},
	}
	manifestRaw, _ := json.Marshal(manifest)
	err := RunXrayFromJSONWithPolicy(string(policyCfgRaw), manifestRaw)
	if err == nil || !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("expected ErrPolicyInvalid when required rule set omits protected route, got %v", err)
	}
	if GetXrayState() || ActivePolicySession() != nil {
		t.Fatal("aborted startup left active core or policy session")
	}
	if conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 250*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatal("SOCKS listener opened despite required rule set missing protected route")
	}
}

func TestPolicyStartFailoverRejectsPolicyCollisionsAndPreservesSession(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)

	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
	cfg["outbounds"] = append(cfg["outbounds"].([]any),
		map[string]any{"tag": "primary", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
		map[string]any{"tag": "backup", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
	)
	rt := cfg["routing"].(map[string]any)
	rt["balancers"] = append(rt["balancers"].([]any),
		map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary", "elarni-exact:backup"}},
	)
	cfgRaw, _ := json.Marshal(cfg)
	manifest["configDigest"] = policySHA256(string(cfgRaw))
	manifestRaw, _ := json.Marshal(manifest)
	if err := RunXrayFromJSONWithPolicy(string(cfgRaw), manifestRaw); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	initialSess := ActivePolicySession()
	if initialSess == nil {
		t.Fatal("expected active policy session")
	}

	target := []FailoverTarget{{URL: "http://probe.test/"}}
	collisions := map[string]FailoverSpec{
		"policy member first position":    {Balancer: "elarni-failover", Members: []string{"elarni-policy-client-a", "backup"}, Targets: target},
		"policy member standby position":  {Balancer: "elarni-failover", Members: []string{"primary", "elarni-policy-client-a"}, Targets: target},
		"unprepared policy member":        {Balancer: "elarni-failover", Members: []string{"primary", "elarni-policy-unprepared"}, Targets: target},
		"policy blockTag standby":         {Balancer: "elarni-failover", Members: []string{"primary", "elarni-policy-block"}, Targets: target},
		"policy balancer collision":       {Balancer: "elarni-policy-select-ready", Members: []string{"primary", "backup"}, Targets: target},
		"policy balancer in members list": {Balancer: "elarni-failover", Members: []string{"primary", "elarni-policy-select-ready"}, Targets: target},
	}
	for name, spec := range collisions {
		t.Run(name, func(t *testing.T) {
			if err := StartFailover(spec); err == nil {
				t.Fatalf("StartFailover unexpectedly accepted %s", name)
			}
			if _, running := ReadFailover(); running {
				t.Fatalf("failover reported running after refusing %s", name)
			}
			if !GetXrayState() {
				t.Fatalf("core stopped after refusing %s", name)
			}
			if sess := ActivePolicySession(); sess == nil || sess.SessionID() != initialSess.SessionID() || sess.manifest.Revision != initialSess.manifest.Revision {
				t.Fatalf("policy session changed after refusing %s: got %+v", name, sess)
			}
			// Running policy routes must stay completely intact after refused Recovery startup.
			if got, err := policyDialThroughSOCKS(socksPort, "selected.test", 3*time.Second); err != nil || got != "exit-A" {
				t.Fatalf("selected.test broken after refusing %s: (%q, %v)", name, got, err)
			}
			if body, err := policyDialThroughSOCKS(socksPort, "unselected.test", 2*time.Second); err == nil {
				t.Fatalf("unselected.test leaked to %q after refusing %s", body, name)
			}
		})
	}

	// Disjoint Recovery spec still starts cleanly alongside the intact policy session.
	if err := StartFailover(FailoverSpec{Balancer: "elarni-failover", Members: []string{"primary", "backup"}, Targets: target}); err != nil {
		t.Fatalf("disjoint StartFailover failed: %v", err)
	}
	if status, running := ReadFailover(); !running || status.Active != "primary" {
		t.Fatalf("unexpected failover status after disjoint start: (%+v, %v)", status, running)
	}
}

func bytesRepeat(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}
