package libXray

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	"golang.org/x/net/proxy"
)

func freeTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// The connections view names the app that per-app routing found and the outbound that took the
// connection, also when a per-app rule sends it through normal routing again.
func TestReadConnectionsNamesTheAppAndTheRoute(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			connection, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer connection.Close(); _, _ = io.Copy(connection, connection) }()
		}
	}()
	target := echo.Addr().(*net.TCPAddr).Port
	inbound := freeTCPPort(t)
	// The lookup matches the socket to the routed target, as a TUN flow's is: the inbound routes
	// to its own address, and the direct outbound dials the echo server instead.
	config := map[string]any{
		"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": inbound, "protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp"}}},
		"outbounds": []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom",
				"settings": map[string]any{"redirect": net.JoinHostPort("127.0.0.1", strconv.Itoa(target))}},
			map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
			map[string]any{"tag": "elarni-block", "protocol": "blackhole"},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{executable},
				"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-listed-0"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-block", "ruleTag": "elarni-per-app-other"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-apps-0"}, "outboundTag": "elarni-direct"},
		}},
	}
	raw, _ := json.Marshal(config)
	if err := xray.RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	defer xray.StopXray()

	read := func(epoch int64, after uint64) xray.ConnectionsResult {
		t.Helper()
		var reply struct {
			Success bool                   `json:"success"`
			Data    xray.ConnectionsResult `json:"data"`
		}
		answer := Invoke(`{"apiVersion":1,"method":"readConnections","payload":{"epoch":` + strconv.FormatInt(epoch, 10) +
			`,"after":` + strconv.FormatUint(after, 10) + `}}`)
		if err := json.Unmarshal([]byte(answer), &reply); err != nil || !reply.Success {
			t.Fatalf("readConnections: %s", answer)
		}
		return reply.Data
	}
	empty := read(0, 0)
	if empty.Epoch == 0 || len(empty.Connections) != 0 {
		t.Fatalf("before any connection: %+v", empty)
	}

	client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(inbound)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if reply := make([]byte, 4); func() error { _, err := io.ReadFull(client, reply); return err }() != nil || string(reply) != "ping" {
		t.Fatalf("the connection was not routed direct: %q", reply)
	}

	result := read(empty.Epoch, empty.Seq)
	if len(result.Connections) != 1 {
		t.Fatalf("connections %+v", result)
	}
	entry := result.Connections[0]
	if entry.Network != "tcp" || entry.Host != "127.0.0.1" || int(entry.Port) != inbound || entry.Inbound != "elarni-tun" ||
		entry.Outbound != "elarni-direct" || entry.Kind != "direct" || len(entry.Rules) != 1 || entry.Rules[0] != "elarni-per-app-listed-0" {
		t.Fatalf("entry %+v", entry)
	}
	path := entry.Path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	if entry.Owner != "found" || entry.PID != os.Getpid() || !samePath(path, executable) {
		t.Fatalf("owner %+v, want pid %d %s", entry, os.Getpid(), executable)
	}
	if later := read(result.Epoch, result.Seq); len(later.Connections) != 0 || later.Epoch != result.Epoch {
		t.Fatalf("unchanged list: %+v", later)
	}
	// A reader of an older core's list gets this core's list from the start.
	if again := read(result.Epoch-1, result.Seq); len(again.Connections) != 1 || again.Epoch != result.Epoch {
		t.Fatalf("another epoch: %+v", again)
	}
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(filepath.FromSlash(a)), filepath.Clean(b))
	}
	return a == b
}

func TestReadConnectionsNeedsARunningCore(t *testing.T) {
	answer := Invoke(`{"apiVersion":1,"method":"readConnections","payload":{"epoch":0,"after":0}}`)
	if !json.Valid([]byte(answer)) || !containsFalse(answer) {
		t.Fatalf("readConnections without a core: %s", answer)
	}
}

func containsFalse(answer string) bool {
	var reply struct {
		Success bool `json:"success"`
	}
	return json.Unmarshal([]byte(answer), &reply) == nil && !reply.Success
}

func startTestHTTPConnectExit(t *testing.T, name string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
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
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(name), name)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func dialSOCKSHTTP(socksPort int, host string, timeout time.Duration) (string, error) {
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

func TestReadConnectionsImmutablePolicyHistoryReloadProbesAndRingWrap(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	exitA := startTestHTTPConnectExit(t, "exit-a")
	exitB := startTestHTTPConnectExit(t, "exit-b")
	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directLn.Close() })
	go func() {
		for {
			c, err := directLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect")
			}(c)
		}
	}()
	socksPort := freeTCPPort(t)

	build := func(rev uint64, swapRuleSlots bool) (string, map[string]any) {
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
			"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": []any{
				map[string]any{"tag": "rec-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA}},
				map[string]any{"tag": "rec-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB}},
				map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directLn.Addr().String()}},
				map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA}},
				map[string]any{"tag": "elarni-policy-client-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers": []any{
					map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:rec-a"}},
					map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}},
					map[string]any{"tag": "elarni-policy-g2", "selector": []string{"elarni-exact:elarni-policy-block"}},
				},
				"rules": []any{
					map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:looped-g1.test"}, "outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-listed-0"},
					map[string]any{"type": "field", "inboundTag": []string{"in", "elarni-apps-0"}, "domain": []string{"full:g1.test", "full:looped-g1.test"}, "balancerTag": "elarni-policy-g1", "ruleTag": "r-g1"},
					map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:g2.test"}, "balancerTag": "elarni-policy-g2", "ruleTag": "r-g2"},
					map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
					map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
				},
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cfgBytes)
		rules := []any{
			map[string]any{"slot": 0, "tags": []string{"r-g1"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-g2"}, "group": 1},
		}
		if swapRuleSlots {
			rules = []any{
				map[string]any{"slot": 0, "tags": []string{"r-g2"}, "group": 1},
				map[string]any{"slot": 1, "tags": []string{"r-g1"}, "group": 0},
			}
		}
		manifest := map[string]any{
			"version": 1, "revision": rev, "configDigest": hex.EncodeToString(sum[:]),
			"blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
			"groups": []any{
				map[string]any{
					"slot": 0, "balancer": "elarni-policy-g1", "strategy": "select", "selected": 0,
					"members": []any{
						map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true},
						map[string]any{"slot": 1, "tag": "elarni-policy-client-b", "prepared": true},
					},
				},
				map[string]any{
					"slot": 1, "balancer": "elarni-policy-g2", "strategy": "select",
					"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
				},
			},
			"rules": rules,
			"owners": []any{
				map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0},
				map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 1},
				map[string]any{"tag": "elarni-policy-client-a", "group": 1, "member": 0},
			},
		}
		return string(cfgBytes), manifest
	}

	readConns := func(epoch int64, after uint64) (xray.ConnectionsResult, string) {
		t.Helper()
		resp, raw := invokePolicyCall(t, "readConnections", map[string]any{"epoch": epoch, "after": after})
		if !resp.Success {
			t.Fatalf("readConnections failed: %+v", resp)
		}
		var out xray.ConnectionsResult
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out, string(raw)
	}

	cfg42, manifest42 := build(42, false)
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
		"configJSON":     cfg42,
		"policyManifest": manifest42,
		"failover": map[string]any{
			"balancer": "elarni-failover",
			"members":  []string{"rec-a", "rec-b"},
			"targets":  []map[string]string{{"url": "http://probe-excluded.test/"}},
		},
	}); !resp.Success {
		t.Fatalf("runXrayFromJson failed: %+v", resp)
	}
	_, groupsRaw := invokePolicyCall(t, "readPolicyGroups", map[string]any{})
	var snap xray.PolicyGroupsSnapshot
	if err := json.Unmarshal(groupsRaw, &snap); err != nil {
		t.Fatal(err)
	}

	// Trigger a real live probe through the running core's dispatcher and wait for it to finish.
	xray.FailoverNetworkChanged()
	probeDeadline := time.Now().Add(5 * time.Second)
	for {
		if st, ok := xray.ReadFailover(); ok && st.Checks >= 1 {
			break
		}
		if time.Now().After(probeDeadline) {
			t.Fatal("timed out waiting for failover probe check")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Route gen 1 (member 0), loopback re-entry on G1, blocked G2, and Direct.
	if body, err := dialSOCKSHTTP(socksPort, "g1.test", 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("g1 gen 1 = (%q, %v), want exit-a", body, err)
	}
	if body, err := dialSOCKSHTTP(socksPort, "looped-g1.test", 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("looped-g1 gen 1 = (%q, %v), want exit-a", body, err)
	}
	if _, err := dialSOCKSHTTP(socksPort, "g2.test", 2*time.Second); err == nil {
		t.Fatal("unselected g2.test unexpectedly succeeded")
	}
	if body, err := dialSOCKSHTTP(socksPort, "direct.test", 3*time.Second); err != nil || body != "direct" {
		t.Fatalf("direct.test = (%q, %v), want direct", body, err)
	}

	// Switch G1 to member 1 (gen 2), route, then switch back to member 0 (gen 3) and route again.
	if resp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 42, "expectedGroupGeneration": 1,
		"requestId": "hist-sw-1", "group": 0, "member": 1,
	}); !resp.Success {
		t.Fatalf("select member 1 failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, "g1.test", 3*time.Second); err != nil || body != "exit-b" {
		t.Fatalf("g1 gen 2 = (%q, %v), want exit-b", body, err)
	}
	if resp, _ := invokePolicyCall(t, "selectPolicyMember", map[string]any{
		"session": snap.Session, "revision": 42, "expectedGroupGeneration": 2,
		"requestId": "hist-sw-2", "group": 0, "member": 0,
	}); !resp.Success {
		t.Fatalf("select member 0 failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, "g1.test", 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("g1 gen 3 = (%q, %v), want exit-a", body, err)
	}

	// Compatible reload to revision 43 swapping rule slots (r-g2 -> 0, r-g1 -> 1), then route G1 again.
	cfg43, manifest43 := build(43, true)
	if resp, _ := invokePolicyCall(t, "reloadRoutingWithPolicy", map[string]any{
		"session": snap.Session, "expectedRevision": 42,
		"configJSON": cfg43, "policyManifest": manifest43,
	}); !resp.Success {
		t.Fatalf("reloadRoutingWithPolicy(43) failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, "g1.test", 3*time.Second); err != nil || body != "exit-a" {
		t.Fatalf("g1 rev 43 = (%q, %v), want exit-a", body, err)
	}

	// Read full history and verify immutable dispatch-time attribution, ZERO raw internal
	// policy/rule/client/balancer tags in JSON, probe exclusion, loopback merge, and rev 42 vs
	// rev 43 rule-slot preservation!
	hist, rawJSON := readConns(0, 0)
	for _, forbidden := range []string{
		"elarni-policy-g1", "elarni-policy-g2", "elarni-policy-client-a", "elarni-policy-client-b",
		"elarni-policy-block", `"r-g1"`, `"r-g2"`, "probe-excluded.test",
	} {
		if strings.Contains(rawJSON, forbidden) {
			t.Fatalf("readConnections JSON leaked %q:\n%s", forbidden, rawJSON)
		}
	}
	if len(hist.Connections) != 7 {
		t.Fatalf("expected 7 non-probe connections, got %d: %+v", len(hist.Connections), hist.Connections)
	}
	checkSlot := func(name string, got *int, want int) {
		t.Helper()
		if got == nil || *got != want {
			t.Fatalf("%s = %v, want %d", name, got, want)
		}
	}
	// Row 0: g1.test at rev 42 gen 1 -> group 0, member 0, rule 0 (immutable despite switches & reload!).
	// Raw policy outbound & rule tags are sanitized from user-visible fields.
	r0 := hist.Connections[0]
	if r0.Host != "g1.test" || r0.Outbound != "" || len(r0.Rules) != 0 || r0.Kind != "proxy" || r0.PolicyRevision != 42 || r0.PolicyGroupGeneration != 1 {
		t.Fatalf("row 0 unexpected: %+v", r0)
	}
	checkSlot("row0.group", r0.PolicyGroupSlot, 0)
	checkSlot("row0.member", r0.PolicyMemberSlot, 0)
	checkSlot("row0.rule", r0.PolicyRuleSlot, 0)

	// Row 1: looped-g1.test merged into one entry preserving public per-app rule tag while
	// stripping internal policy rule/outbound tags and resolving final G1 slots.
	r1 := hist.Connections[1]
	if r1.Host != "looped-g1.test" || r1.Outbound != "" || len(r1.Rules) != 1 || r1.Rules[0] != "elarni-per-app-listed-0" {
		t.Fatalf("row 1 loopback merge unexpected: %+v", r1)
	}
	checkSlot("row1.group", r1.PolicyGroupSlot, 0)
	checkSlot("row1.member", r1.PolicyMemberSlot, 0)
	checkSlot("row1.rule", r1.PolicyRuleSlot, 0)

	// Row 2: blocked G2 -> group 1, rule 1, member nil, kind block, raw tags stripped.
	r2 := hist.Connections[2]
	if r2.Host != "g2.test" || r2.Outbound != "" || len(r2.Rules) != 0 || r2.Kind != "block" || r2.PolicyRevision != 42 || r2.PolicyMemberSlot != nil {
		t.Fatalf("row 2 blocked G2 unexpected: %+v", r2)
	}
	checkSlot("row2.group", r2.PolicyGroupSlot, 1)
	checkSlot("row2.rule", r2.PolicyRuleSlot, 1)

	// Row 3: direct.test -> records active session revision, keeps non-policy outbound "direct",
	// and has no policy group/member/rule slots.
	r3 := hist.Connections[3]
	if r3.Host != "direct.test" || r3.Outbound != "direct" || r3.Kind != "direct" || r3.PolicyRevision != 42 || r3.PolicyGroupSlot != nil || r3.PolicyMemberSlot != nil || r3.PolicyRuleSlot != nil || r3.PolicyGroupGeneration != 0 {
		t.Fatalf("row 3 direct unexpected: %+v", r3)
	}

	// Row 4: g1.test at rev 42 gen 2 -> member 1, rule 0.
	r4 := hist.Connections[4]
	if r4.PolicyRevision != 42 || r4.PolicyGroupGeneration != 2 || r4.Outbound != "" || len(r4.Rules) != 0 {
		t.Fatalf("row 4 gen 2 unexpected: %+v", r4)
	}
	checkSlot("row4.member", r4.PolicyMemberSlot, 1)
	checkSlot("row4.rule", r4.PolicyRuleSlot, 0)

	// Row 5: g1.test at rev 42 gen 3 -> member 0, rule 0.
	r5 := hist.Connections[5]
	if r5.PolicyRevision != 42 || r5.PolicyGroupGeneration != 3 || r5.Outbound != "" || len(r5.Rules) != 0 {
		t.Fatalf("row 5 gen 3 unexpected: %+v", r5)
	}
	checkSlot("row5.member", r5.PolicyMemberSlot, 0)
	checkSlot("row5.rule", r5.PolicyRuleSlot, 0)

	// Row 6: g1.test after rev 43 reload -> policyRevision 43 and swapped policyRuleSlot == 1!
	r6 := hist.Connections[6]
	if r6.PolicyRevision != 43 || r6.Outbound != "" || len(r6.Rules) != 0 {
		t.Fatalf("row 6 rev 43 unexpected: %+v", r6)
	}
	checkSlot("row6.group", r6.PolicyGroupSlot, 0)
	checkSlot("row6.member", r6.PolicyMemberSlot, 0)
	checkSlot("row6.rule", r6.PolicyRuleSlot, 1)

	// Push >500 fast blocked G2 connections concurrently to wrap the 500-entry ring buffer and
	// verify the 500-entry cap, strictly monotonic seq, incremental paging, and epoch resync.
	const burst = 520
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for range burst {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			_, _ = dialSOCKSHTTP(socksPort, "g2.test", 2*time.Second)
		}()
	}
	wg.Wait()

	wrapped, _ := readConns(0, 0)
	if len(wrapped.Connections) != 500 {
		t.Fatalf("ring capacity = %d, want 500", len(wrapped.Connections))
	}
	if wrapped.Seq < uint64(7+burst) {
		t.Fatalf("wrapped.Seq = %d, want >= %d", wrapped.Seq, 7+burst)
	}
	for i, c := range wrapped.Connections {
		wantSeq := wrapped.Seq - 500 + uint64(i) + 1
		if c.Seq != wantSeq {
			t.Fatalf("ring entry[%d].Seq = %d, want %d", i, c.Seq, wantSeq)
		}
	}
	if inc, _ := readConns(wrapped.Epoch, wrapped.Seq-5); len(inc.Connections) != 5 || inc.Connections[0].Seq != wrapped.Seq-4 || inc.Connections[4].Seq != wrapped.Seq {
		t.Fatalf("incremental paging after wrap = %d entries (seq=%d)", len(inc.Connections), inc.Seq)
	}
	if none, _ := readConns(wrapped.Epoch, wrapped.Seq); len(none.Connections) != 0 {
		t.Fatalf("caught-up paging returned %d entries, want 0", len(none.Connections))
	}
	if resync, _ := readConns(wrapped.Epoch-1, wrapped.Seq); len(resync.Connections) != 500 || resync.Epoch != wrapped.Epoch {
		t.Fatalf("epoch-mismatch resync returned %d entries (epoch=%d)", len(resync.Connections), resync.Epoch)
	}
}

// Legacy non-policy sessions (including multi-rule-set Recovery sessions with elarniRuleSets) must
// preserve the exact v1 readConnections wire shape without emitting ruleSet or policy fields.
func TestReadConnectionsLegacyMultiRuleSetPreservesWireShape(t *testing.T) {
	t.Cleanup(func() { _ = xray.StopXray() })

	exitA := startTestHTTPConnectExit(t, "legacy-a")
	exitB := startTestHTTPConnectExit(t, "legacy-b")
	socksPort := freeTCPPort(t)

	cfg := map[string]any{
		"log":    map[string]any{"loglevel": "none"},
		"dns":    map[string]any{},
		"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA}},
			map[string]any{"tag": "b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:a"}}},
			"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
		},
		"elarniRuleSets": map[string]any{
			"sets": []any{
				map[string]any{
					"name":    "other",
					"members": []string{"b"},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers":      []any{map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:b"}}},
						"rules":          []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"}},
					},
				},
			},
			"start": map[string]any{"balancer": "elarni-failover", "member": "b", "set": "other"},
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{"configJSON": string(cfgBytes)}); !resp.Success {
		t.Fatalf("legacy multi-rule-set runXrayFromJson failed: %+v", resp)
	}
	if body, err := dialSOCKSHTTP(socksPort, "legacy.test", 3*time.Second); err != nil || body != "legacy-b" {
		t.Fatalf("legacy multi-rule-set dial = (%q, %v), want legacy-b", body, err)
	}

	resp, raw := invokePolicyCall(t, "readConnections", map[string]any{"epoch": 0, "after": 0})
	if !resp.Success {
		t.Fatalf("readConnections failed: %+v", resp)
	}
	rawJSON := string(raw)
	for _, forbidden := range []string{
		`"ruleSet"`, `"policyRevision"`, `"policyGroupSlot"`, `"policyMemberSlot"`,
		`"policyRuleSlot"`, `"policyGroupGeneration"`, `"policyRouteGeneration"`,
	} {
		if strings.Contains(rawJSON, forbidden) {
			t.Fatalf("legacy non-policy readConnections unexpectedly emitted %s:\n%s", forbidden, rawJSON)
		}
	}
	var out xray.ConnectionsResult
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Connections) != 1 || out.Connections[0].Outbound != "b" || out.Connections[0].RuleSet != "" {
		t.Fatalf("unexpected legacy connection entry: %+v", out.Connections)
	}
}

// ReadConnections must strip embedded mixed-case internal rule prefixes and manifest rule-tag
// collisions from Outbound as well as Rules, while preserving ordinary public outbound names
// and legacy non-policy field omission.
func TestReadConnectionsSanitizesInternalRuleTagsInOutbound(t *testing.T) {
	withPolicyReleaseStage(t, "groups")
	t.Cleanup(func() { _ = xray.StopXray() })

	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directLn.Close() })
	go func() {
		for {
			c, err := directLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, err := http.ReadRequest(bufio.NewReader(conn)); err != nil {
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(c)
		}
	}()

	t.Run("policy_session", func(t *testing.T) {
		exitA := startTestHTTPConnectExit(t, "exit-a")
		socksPort := freeTCPPort(t)
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": 5, "blockTag": "elarni-policy-block"},
			"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": []any{
				map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directLn.Addr().String()}},
				map[string]any{"tag": "outer_ElArNi-RuLe-privateLabel", "protocol": "freedom", "settings": map[string]any{"redirect": directLn.Addr().String()}},
				map[string]any{"tag": "r-g1", "protocol": "freedom", "settings": map[string]any{"redirect": directLn.Addr().String()}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-client-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers":      []any{map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}}},
				"rules": []any{
					map[string]any{"type": "field", "domain": []string{"full:embedded.test"}, "outboundTag": "outer_ElArNi-RuLe-privateLabel"},
					map[string]any{"type": "field", "domain": []string{"full:collision.test"}, "outboundTag": "r-g1"},
					map[string]any{"type": "field", "domain": []string{"full:public.test"}, "outboundTag": "direct"},
					map[string]any{"type": "field", "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-g1", "ruleTag": "r-g1"},
				},
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(cfgBytes)
		manifest := map[string]any{
			"version": 1, "revision": 5, "configDigest": hex.EncodeToString(sum[:]),
			"blockTag": "elarni-policy-block", "requiresDefaultProxy": false,
			"groups": []any{map[string]any{
				"slot": 0, "balancer": "elarni-policy-g1", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-a", "prepared": true}},
			}},
			"rules":  []any{map[string]any{"slot": 0, "tags": []string{"r-g1"}, "group": 0}},
			"owners": []any{map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 0}},
		}
		if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{
			"configJSON": string(cfgBytes), "policyManifest": manifest,
		}); !resp.Success {
			t.Fatalf("runXrayFromJson failed: %+v", resp)
		}
		defer xray.StopXray()

		for _, host := range []string{"embedded.test", "collision.test", "public.test"} {
			if body, err := dialSOCKSHTTP(socksPort, host, 3*time.Second); err != nil || body != "ok" {
				t.Fatalf("dial %s = (%q, %v), want ok", host, body, err)
			}
		}
		if body, err := dialSOCKSHTTP(socksPort, "g1.test", 3*time.Second); err != nil || body != "exit-a" {
			t.Fatalf("dial g1.test = (%q, %v), want exit-a", body, err)
		}

		resp, raw := invokePolicyCall(t, "readConnections", map[string]any{"epoch": 0, "after": 0})
		if !resp.Success {
			t.Fatalf("readConnections failed: %+v", resp)
		}
		rawJSON := string(raw)
		for _, forbidden := range []string{
			"outer_ElArNi", "RuLe-privateLabel", "privateLabel", `"r-g1"`, "elarni-policy-",
		} {
			if strings.Contains(rawJSON, forbidden) {
				t.Fatalf("policy readConnections leaked %q:\n%s", forbidden, rawJSON)
			}
		}
		var out xray.ConnectionsResult
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Connections) != 4 {
			t.Fatalf("expected 4 connections, got %d: %+v", len(out.Connections), out.Connections)
		}
		if out.Connections[0].Outbound != "" || out.Connections[1].Outbound != "" || out.Connections[2].Outbound != "direct" || out.Connections[3].Outbound != "" {
			t.Fatalf("unexpected sanitized outbounds: %+v", out.Connections)
		}
	})

	t.Run("legacy_session_sanitizes_embedded_rule_outbound_and_keeps_v1_shape", func(t *testing.T) {
		socksPort := freeTCPPort(t)
		cfg := map[string]any{
			"log":    map[string]any{"loglevel": "none"},
			"policy": map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": []any{
				map[string]any{"tag": "outer_ElArNi-RuLe-privateLabel", "protocol": "freedom", "settings": map[string]any{"redirect": directLn.Addr().String()}},
			},
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if resp, _ := invokePolicyCall(t, "runXrayFromJson", map[string]any{"configJSON": string(cfgBytes)}); !resp.Success {
			t.Fatalf("legacy runXrayFromJson failed: %+v", resp)
		}
		defer xray.StopXray()

		if body, err := dialSOCKSHTTP(socksPort, "legacy-rule.test", 3*time.Second); err != nil || body != "ok" {
			t.Fatalf("legacy dial = (%q, %v), want ok", body, err)
		}
		resp, raw := invokePolicyCall(t, "readConnections", map[string]any{"epoch": 0, "after": 0})
		if !resp.Success {
			t.Fatalf("readConnections failed: %+v", resp)
		}
		rawJSON := string(raw)
		for _, forbidden := range []string{"outer_ElArNi", "privateLabel", `"ruleSet"`, `"policyRevision"`} {
			if strings.Contains(rawJSON, forbidden) {
				t.Fatalf("legacy readConnections leaked %q:\n%s", forbidden, rawJSON)
			}
		}
		var out xray.ConnectionsResult
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		if len(out.Connections) != 1 || out.Connections[0].Outbound != "" {
			t.Fatalf("unexpected legacy connection entry: %+v", out.Connections)
		}
	})
}
