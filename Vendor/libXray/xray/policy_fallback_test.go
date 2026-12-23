package xray

import (
	"bufio"
	"context"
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

	"github.com/xtls/libxray/nodep"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/routing"
	"golang.org/x/net/proxy"
)

// fallbackTestExit is a controllable loopback HTTP CONNECT proxy and responder for deterministic
// ordered-fallback tests. Each distinct exit replies with its own name so tests verify actual
// traffic routing, packet counts, 96,000-byte transfer stalls, and owner-scoped flow reaping.
type fallbackTestExit struct {
	name                 string
	port                 int
	address              string
	down                 atomic.Bool
	silent               atomic.Bool
	hangTraffic          atomic.Bool
	stallTransfer        atomic.Bool
	transferInconclusive atomic.Bool
	transferBytes        atomic.Int64
	stallBytes           atomic.Int64
	probeDelayMs         atomic.Int64

	totalHits    atomic.Int64
	probe204Hits atomic.Int64
	transferHits atomic.Int64
	trafficHits  atomic.Int64

	mu       sync.Mutex
	listener net.Listener
	open     []net.Conn
	gate     chan struct{}
	onProbe  func(path string)
}

func newFallbackTestExit(t *testing.T, name string) *fallbackTestExit {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &fallbackTestExit{
		name:     name,
		port:     ln.Addr().(*net.TCPAddr).Port,
		address:  ln.Addr().String(),
		listener: ln,
	}
	e.transferBytes.Store(100_000)
	e.stallBytes.Store(16_384)
	go e.serve(ln)
	t.Cleanup(e.close)
	return e
}

func (e *fallbackTestExit) setProbeGate(ch chan struct{}, onProbe func(path string)) {
	e.mu.Lock()
	e.gate = ch
	e.onProbe = onProbe
	e.mu.Unlock()
}

func (e *fallbackTestExit) refuse() {
	e.down.Store(true)
	e.mu.Lock()
	ln := e.listener
	e.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (e *fallbackTestExit) accept(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", e.address)
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.listener = ln
	e.mu.Unlock()
	e.down.Store(false)
	go e.serve(ln)
}

func (e *fallbackTestExit) close() {
	e.mu.Lock()
	_ = e.listener.Close()
	for _, c := range e.open {
		_ = c.Close()
	}
	e.open = nil
	e.mu.Unlock()
}

func (e *fallbackTestExit) serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		e.mu.Lock()
		e.open = append(e.open, conn)
		e.mu.Unlock()
		go e.handle(conn)
	}
}

func (e *fallbackTestExit) handle(conn net.Conn) {
	defer conn.Close()
	e.totalHits.Add(1)
	if e.down.Load() {
		return
	}
	br := bufio.NewReader(conn)
	firstLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	// Support both HTTP CONNECT proxy mode (for policy http outbounds) and direct HTTP/HOLD mode
	// (for freedom redirect observers).
	if strings.HasPrefix(firstLine, "CONNECT ") {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		if e.down.Load() {
			return
		}
		if e.silent.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		e.serveTunnel(conn, br)
		return
	}
	// Direct freedom redirect connection: prepend firstLine back into a buffered reader.
	combined := bufio.NewReader(io.MultiReader(strings.NewReader(firstLine), br))
	e.serveTunnel(conn, combined)
}

func (e *fallbackTestExit) serveTunnel(conn net.Conn, br *bufio.Reader) {
	if e.silent.Load() {
		_, _ = io.Copy(io.Discard, br)
		return
	}
	peek, err := br.Peek(4)
	if err != nil {
		return
	}
	if string(peek) == "HOLD" {
		_, _ = br.ReadString('\n')
		e.trafficHits.Add(1)
		if e.hangTraffic.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if _, err := io.WriteString(conn, "ready "+e.name+"\n"); err != nil {
			return
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if e.hangTraffic.Load() || e.silent.Load() {
				_, _ = io.Copy(io.Discard, br)
				return
			}
			if _, err := io.WriteString(conn, line); err != nil {
				return
			}
		}
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	path := req.URL.Path
	switch path {
	case "/generate_204":
		e.probe204Hits.Add(1)
		e.mu.Lock()
		gate, cb := e.gate, e.onProbe
		e.mu.Unlock()
		if cb != nil {
			cb(path)
		}
		if gate != nil {
			<-gate
		}
		if delay := e.probeDelayMs.Load(); delay > 0 {
			time.Sleep(time.Duration(delay) * time.Millisecond)
		}
		if e.down.Load() {
			return
		}
		if e.silent.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
	case "/big":
		e.transferHits.Add(1)
		e.mu.Lock()
		gate, cb := e.gate, e.onProbe
		e.mu.Unlock()
		if cb != nil {
			cb(path)
		}
		if gate != nil {
			<-gate
		}
		if e.down.Load() {
			return
		}
		if e.silent.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		if e.transferInconclusive.Load() {
			_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		total := e.transferBytes.Load()
		if e.stallTransfer.Load() {
			prefix := e.stallBytes.Load()
			if prefix > total {
				prefix = total
			}
			_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", total)
			if prefix > 0 {
				_, _ = conn.Write(bytesRepeat('x', int(prefix)))
			}
			// Hold connection open silently past TransferLimits.Idle to trigger TransferStalled.
			_, _ = io.Copy(io.Discard, br)
			return
		}
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", total)
		_, _ = conn.Write(bytesRepeat('x', int(total)))
	default:
		e.trafficHits.Add(1)
		if e.hangTraffic.Load() || e.silent.Load() {
			_, _ = io.Copy(io.Discard, br)
			return
		}
		body := e.name
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}
}

func makeOrderedFallbackFixture(
	socksPort int,
	exitA, exitB, exitC, defaultObs, directObs *fallbackTestExit,
	rev uint64,
) (map[string]any, map[string]any) {
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
		"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directObs.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "elarni-policy-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
			map[string]any{"tag": "elarni-policy-c", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}},
			map[string]any{"tag": "elarni-policy-unprep", "protocol": "blackhole", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-fb", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-empty", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-unprep-fb", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-fb", "domain": []string{"full:fallback.test"}, "balancerTag": "elarni-policy-fb"},
				map[string]any{"type": "field", "ruleTag": "r-empty", "domain": []string{"full:empty-fb.test"}, "balancerTag": "elarni-policy-empty"},
				map[string]any{"type": "field", "ruleTag": "r-unprep", "domain": []string{"full:unprep-fb.test"}, "balancerTag": "elarni-policy-unprep-fb"},
				map[string]any{"type": "field", "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
			},
		},
	}
	manifest := map[string]any{
		"version":              1,
		"revision":             rev,
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-fb", "strategy": "fallback",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": true},
					map[string]any{"slot": 2, "tag": "elarni-policy-c", "prepared": true},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-empty", "strategy": "fallback",
				"members": []any{},
			},
			map[string]any{
				"slot": 2, "balancer": "elarni-policy-unprep-fb", "strategy": "fallback",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-unprep", "prepared": false},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-fb"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-empty"}, "group": 1},
			map[string]any{"slot": 2, "tags": []string{"r-unprep"}, "group": 2},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-b", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-c", "group": 0, "member": 2},
		},
	}
	return cfg, manifest
}

func newFakeFallbackScheduler(t *testing.T, clock *fakeProbeClock, sessionID string) *ProbeScheduler {
	t.Helper()
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            sessionID,
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 4,
		MinKeySpacing:        0,
		AllowZeroSpacing:     true,
		DefaultMaxQueueWait:  10 * time.Second,
		Clock:                clock,
	})
	t.Cleanup(sched.Stop)
	return sched
}

func testFallbackTimings(clock *fakeProbeClock, sched *ProbeScheduler) policyFallbackTimings {
	return policyFallbackTimings{
		tick:                  250 * time.Millisecond,
		stall:                 120 * time.Millisecond,
		probe:                 2 * time.Second,
		retryDelay:            DefaultPolicyFallbackRetryDelay,
		recoveryInterval:      DefaultPolicyFallbackRecoveryInterval,
		failbackConfirmations: DefaultPolicyFallbackConfirmations,
		gap:                   250 * time.Millisecond,
		suspect:               5 * time.Second,
		maxSuspectWait:        time.Minute,
		transfer:              nodep.TransferLimits{Total: time.Second, Idle: 120 * time.Millisecond, Pass: 96_000},
		maxQueueWait:          10 * time.Second,
		scheduler:             sched,
		clock:                 clock,
	}
}

func openHoldThroughSOCKS(t *testing.T, socksPort int, host string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), nil, &net.Dialer{Timeout: 3 * time.Second})
	if err != nil {
		t.Fatalf("socks dialer: %v", err)
	}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(host, "80"))
	if err != nil {
		t.Fatalf("socks dial %s: %v", host, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, "HOLD\n"); err != nil {
		t.Fatalf("write HOLD to %s: %v", host, err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read HOLD greeting from %s: %v", host, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, strings.TrimSpace(line)
}

func echoHoldLine(conn net.Conn, br *bufio.Reader, msg string, timeout time.Duration) (string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer conn.SetDeadline(time.Time{})
	if _, err := io.WriteString(conn, msg+"\n"); err != nil {
		return "", err
	}
	line, err := br.ReadString('\n')
	return strings.TrimSpace(line), err
}

func waitPolicyGroupState(t *testing.T, timeout time.Duration, groupSlot int, desc string, pred func(PolicyGroupStatus) bool) PolicyGroupsSnapshot {
	t.Helper()
	var last PolicyGroupsSnapshot
	waitCondition(t, timeout, desc, func() bool {
		snap, err := ReadPolicyGroups()
		if err != nil || groupSlot >= len(snap.Groups) {
			return false
		}
		last = snap
		return pred(snap.Groups[groupSlot])
	})
	return last
}

func waitFallbackGroupParked(t *testing.T, clock *fakeProbeClock, sched *ProbeScheduler, desc string, cond func() bool) {
	t.Helper()
	waitCondition(t, 3*time.Second, desc, func() bool {
		if cond != nil && !cond() {
			return false
		}
		st := sched.Stats()
		if st.InFlight != 0 || st.Queued != 0 {
			return false
		}
		_, armed := clock.NextDeadline()
		return armed
	})
}

// 1. Initial blocked -> checking -> ready on A (user order); empty/unprepared groups consume
// zero probes; zero unintended packets at Default Proxy and Direct observers.
func TestPolicyFallbackInitialSelectionUserOrderAndZeroLeaks(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	socksPort := freePort(t)

	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 10)
	_, initial := startPolicyFixture(t, cfg, manifest)
	if initial.PolicySequence != 1 || initial.Groups[0].State != PolicyGroupStateBlocked || initial.Groups[0].Active != nil {
		t.Fatalf("unexpected pre-controller snapshot: %+v", initial)
	}

	// Gate A's initial probe so we observe checking state while router stays blocked on blackhole.
	probeStarted := make(chan struct{}, 1)
	releaseA := make(chan struct{})
	exitA.setProbeGate(releaseA, func(path string) {
		if path == "/generate_204" {
			select {
			case probeStarted <- struct{}{}:
			default:
			}
		}
	})

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatalf("startPolicyFallback failed: %v", err)
	}

	select {
	case <-probeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial probe on A")
	}

	checkingSnap, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if checkingSnap.Groups[0].State != PolicyGroupStateChecking || checkingSnap.Groups[0].Active != nil {
		t.Fatalf("expected group 0 checking while initial sweep runs, got %+v", checkingSnap.Groups[0])
	}
	if checkingSnap.Groups[0].Generation != initial.Groups[0].Generation {
		t.Fatalf("checking status must NOT bump groupGeneration: %d -> %d", initial.Groups[0].Generation, checkingSnap.Groups[0].Generation)
	}
	if checkingSnap.PolicySequence <= initial.PolicySequence {
		t.Fatalf("checking status must advance policySequence: %d -> %d", initial.PolicySequence, checkingSnap.PolicySequence)
	}
	// Traffic to fallback.test while checking MUST block (exact blackhole) and NEVER reach Default/Direct.
	if body, dialErr := policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second); dialErr == nil {
		t.Fatalf("fallback.test leaked to %q during checking state", body)
	}

	close(releaseA)
	exitA.setProbeGate(nil, nil)

	readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "group 0 ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if readySnap.Groups[0].Generation != initial.Groups[0].Generation+1 {
		t.Fatalf("selecting A should advance groupGeneration once: got %d", readySnap.Groups[0].Generation)
	}
	if readySnap.Groups[1].State != PolicyGroupStateBlocked || readySnap.Groups[1].Reason != "empty_group" {
		t.Fatalf("empty group status unexpected: %+v", readySnap.Groups[1])
	}
	if readySnap.Groups[2].State != PolicyGroupStateBlocked || readySnap.Groups[2].Reason != "no_available_members" {
		t.Fatalf("unprepared-only group status unexpected: %+v", readySnap.Groups[2])
	}
	if exitB.totalHits.Load() != 0 || exitC.totalHits.Load() != 0 {
		t.Fatalf("user order violated: B=%d C=%d hits when A succeeded", exitB.totalHits.Load(), exitC.totalHits.Load())
	}
	if exitA.transferHits.Load() != 0 {
		t.Fatalf("healthy initial selection unexpectedly ran %d transfer downloads", exitA.transferHits.Load())
	}

	// Verify real SOCKS traffic routes to exit-A and empty/unprepared groups block.
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("fallback.test = (%q, %v), want exit-A", got, err)
	}
	for _, host := range []string{"empty-fb.test", "unprep-fb.test"} {
		if body, err := policyDialThroughSOCKS(socksPort, host, 2*time.Second); err == nil {
			t.Fatalf("%s leaked to %q", host, body)
		}
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unintended observer traffic: default=%d direct=%d, want 0/0", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}

	// Verify status JSON never leaks internal tags, probe URLs, or addresses.
	raw, err := json.Marshal(readySnap)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"elarni-policy-", "probe.test", "generate_204", "127.0.0.1", "default-proxy"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("status JSON leaked %q: %s", forbidden, raw)
		}
	}
}

// 2. Partial outage (A down, B slower than C -> picks B in strict user order) AND ordered
// failover A -> B -> C on consecutive failures with zero packets at Default/Direct observers.
func TestPolicyFallbackPartialOutageAndOrderedFailoverABC(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	// Part 1: Partial outage where A is down, B is slower (40 ms) than C (0 ms) -> B wins by user order.
	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	exitA.down.Store(true)
	exitB.probeDelayMs.Store(40)

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 20)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}

	degradedSnap := waitPolicyGroupState(t, 3*time.Second, 0, "group 0 degraded on B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
	if degradedSnap.Groups[0].Members[0].State != PolicyMemberStateUnavailable ||
		degradedSnap.Groups[0].Members[1].State != PolicyMemberStateActive ||
		degradedSnap.Groups[0].Members[2].State != PolicyMemberStateAvailable {
		t.Fatalf("unexpected member states on partial outage: %+v", degradedSnap.Groups[0].Members)
	}
	if exitC.totalHits.Load() != 0 {
		t.Fatalf("C was probed (%d hits) despite higher-priority B succeeding", exitC.totalHits.Load())
	}
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("fallback.test on partial outage = (%q, %v), want exit-B", got, err)
	}
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}

	// Part 2: Full ordered chain A -> B -> C on live traffic failures.
	exitA2 := newFallbackTestExit(t, "exit-A2")
	exitB2 := newFallbackTestExit(t, "exit-B2")
	exitC2 := newFallbackTestExit(t, "exit-C2")
	socksPort2 := freePort(t)
	cfg2, manifest2 := makeOrderedFallbackFixture(socksPort2, exitA2, exitB2, exitC2, defaultObs, directObs, 21)
	_, init2 := startPolicyFixture(t, cfg2, manifest2)

	clock2 := newFakeProbeClock(time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC))
	sched2 := newFakeFallbackScheduler(t, clock2, init2.Session)
	if err := startPolicyFallback(spec, testFallbackTimings(clock2, sched2)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A2", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if got, err := policyDialThroughSOCKS(socksPort2, "fallback.test", 3*time.Second); err != nil || got != "exit-A2" {
		t.Fatalf("initial traffic = (%q, %v), want exit-A2", got, err)
	}

	// Fail A2 (close listener -> real ECONNREFUSED dial failure) -> trigger passive failure via SOCKS -> failover A2 -> B2.
	exitA2.refuse()
	_, _ = policyDialThroughSOCKS(socksPort2, "fallback.test", 2*time.Second)
	clock2.Advance(500 * time.Millisecond)

	waitPolicyGroupState(t, 3*time.Second, 0, "failover A2 -> B2", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
	if got, err := policyDialThroughSOCKS(socksPort2, "fallback.test", 3*time.Second); err != nil || got != "exit-B2" {
		t.Fatalf("traffic after A2 failure = (%q, %v), want exit-B2", got, err)
	}

	// Fail B2 (close listener -> real ECONNREFUSED dial failure) -> trigger passive failure via SOCKS -> failover B2 -> C2.
	exitB2.refuse()
	_, _ = policyDialThroughSOCKS(socksPort2, "fallback.test", 2*time.Second)
	clock2.Advance(500 * time.Millisecond)

	waitPolicyGroupState(t, 3*time.Second, 0, "failover B2 -> C2", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 2
	})
	if got, err := policyDialThroughSOCKS(socksPort2, "fallback.test", 3*time.Second); err != nil || got != "exit-C2" {
		t.Fatalf("traffic after B2 failure = (%q, %v), want exit-C2", got, err)
	}

	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unintended observer traffic during A->B->C: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 3. Restored higher-priority A requires TWO consecutive 60 s confirmations to fail back B -> A,
// resets confirmation count on failure, and keeps existing healthy B flows alive across failback.
func TestPolicyFallbackConfirmedFailbackTwoConsecutiveChecks(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	exitA.down.Store(true)

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 30)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}

	onB := waitPolicyGroupState(t, 3*time.Second, 0, "initial degraded on B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})

	// Open a long-lived healthy HOLD flow on B before failback; graceful failback must NOT reap it.
	holdB, brB, greetB := openHoldThroughSOCKS(t, socksPort, "fallback.test")
	if greetB != "ready exit-B" {
		t.Fatalf("expected HOLD on exit-B, got %q", greetB)
	}

	// Restore A. Advancing 30 s (< 60 s recoveryInterval) must NOT trigger a recovery check yet.
	exitA.down.Store(false)
	hitsBefore := exitA.probe204Hits.Load()
	clock.Advance(30 * time.Second)
	time.Sleep(25 * time.Millisecond)
	if exitA.probe204Hits.Load() != hitsBefore {
		t.Fatalf("recovery check ran prematurely at 30 s: hits %d -> %d", hitsBefore, exitA.probe204Hits.Load())
	}

	// Advance remaining 30 s (total 60 s): 1st confirmation passes, MUST stay degraded on B!
	clock.Advance(30 * time.Second)
	waitFallbackGroupParked(t, clock, sched, "1st confirmation on A", func() bool {
		return exitA.probe204Hits.Load() >= hitsBefore+1
	})
	afterFirst, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if afterFirst.Groups[0].State != PolicyGroupStateDegraded || afterFirst.Groups[0].Active == nil || *afterFirst.Groups[0].Active != 1 {
		t.Fatalf("1st confirmation prematurely failed back: %+v", afterFirst.Groups[0])
	}
	if afterFirst.Groups[0].Generation != onB.Groups[0].Generation {
		t.Fatalf("1st confirmation unexpectedly bumped groupGeneration: %d -> %d", onB.Groups[0].Generation, afterFirst.Groups[0].Generation)
	}

	// Flaky failure between confirmation 1 and 2 must reset confirmation count to 0!
	exitA.down.Store(true)
	hitsBeforeFlake := exitA.totalHits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitFallbackGroupParked(t, clock, sched, "flaky failure on A", func() bool {
		return exitA.totalHits.Load() > hitsBeforeFlake
	})

	// Restore A again: next 60 s is confirmation #1 (MUST stay degraded on B!).
	exitA.down.Store(false)
	hitsBeforeC1 := exitA.probe204Hits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitFallbackGroupParked(t, clock, sched, "fresh 1st confirmation after reset", func() bool {
		return exitA.probe204Hits.Load() >= hitsBeforeC1+1
	})
	stillB, _ := ReadPolicyGroups()
	if stillB.Groups[0].State != PolicyGroupStateDegraded || stillB.Groups[0].Active == nil || *stillB.Groups[0].Active != 1 {
		t.Fatalf("confirmation count did not reset after failure: %+v", stillB.Groups[0])
	}

	// Advance another 60 s: 2nd consecutive confirmation -> fails back B -> A (ready)!
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "2nd confirmation failback to A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if readySnap.Groups[0].Generation != onB.Groups[0].Generation+1 {
		t.Fatalf("failback groupGeneration = %d, want %d", readySnap.Groups[0].Generation, onB.Groups[0].Generation+1)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("new traffic after failback = (%q, %v), want exit-A", got, err)
	}
	// Existing healthy connection on B MUST survive graceful failback.
	if echoed, err := echoHoldLine(holdB, brB, "still-healthy", 2*time.Second); err != nil || echoed != "still-healthy" {
		t.Fatalf("existing healthy flow on B broke during graceful failback: (%q, %v)", echoed, err)
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unintended observer traffic: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 4. Exhausted group (A, B, C all fail) switches router back to blocked (blackhole), emits zero
// packets to Default/Direct, retries on 30 s backoff, and recovers live without core restart.
func TestPolicyFallbackExhaustedGroupBlockedAndRecoversWithoutRestart(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 40)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Hold an open SOCKS listener socket to prove recovery requires zero core restart.
	held, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Take ALL members down (refuse TCP dials) and trigger passive dial failure on A.
	exitA.refuse()
	exitB.refuse()
	exitC.refuse()
	_, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second)
	clock.Advance(500 * time.Millisecond)

	blockedSnap := waitPolicyGroupState(t, 3*time.Second, 0, "exhausted -> blocked", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil && g.Reason == "all_members_failed"
	})
	// Traffic while exhausted MUST fail closed to blackhole, NEVER reaching Default or Direct.
	if body, dialErr := policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second); dialErr == nil {
		t.Fatalf("exhausted fallback.test leaked to %q", body)
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("exhausted group leaked to observers: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}

	// Bring B back; before 30 s retry backoff elapses, group stays blocked.
	exitB.accept(t)
	bHitsBefore := exitB.totalHits.Load()
	clock.Advance(20 * time.Second)
	time.Sleep(25 * time.Millisecond)
	if exitB.totalHits.Load() != bHitsBefore {
		t.Fatalf("retry ran before 30 s backoff: B hits %d -> %d", bHitsBefore, exitB.totalHits.Load())
	}

	// Advance remaining 10 s (total 30 s backoff): B recovers live without core restart!
	clock.Advance(10 * time.Second)
	recSnap := waitPolicyGroupState(t, 3*time.Second, 0, "blocked recovers live to B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
	if recSnap.Session != blockedSnap.Session {
		t.Fatalf("session changed across recovery: %q -> %q", blockedSnap.Session, recSnap.Session)
	}
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-B" {
		t.Fatalf("traffic after blocked recovery = (%q, %v), want exit-B", got, err)
	}
	// Held listener socket survived without core restart.
	if _, err := held.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("held listener closed: %v", err)
	}
	reply := make([]byte, 2)
	_ = held.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(held, reply); err != nil || reply[0] != 5 {
		t.Fatalf("held listener broken: %v %v", reply, err)
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unintended observer traffic: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 5. Misleading small 204 success + stalled 96,000-byte transfer: A returns 204 quickly while
// stalling traffic and 96,000-byte transfer -> detected as stalled, fails over to B (with transfer
// confirmation); subsequent 204 successes on A do NOT clear stall or fail back until A passes two
// full 96,000-byte transfer confirmations.
func TestPolicyFallbackStalled96KBTransferAndMisleading204Confirmation(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 50)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if exitA.transferHits.Load() != 0 || exitB.transferHits.Load() != 0 {
		t.Fatalf("healthy start must avoid unnecessary transfer downloads: A=%d B=%d", exitA.transferHits.Load(), exitB.transferHits.Load())
	}

	// Make A return 204 quickly while stalling 96,000-byte transfer at 16 KB and hanging user traffic.
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)

	// Open a real SOCKS request through A that hangs past timings.stall (120 ms).
	hangDone := make(chan error, 1)
	go func() {
		_, err := policyDialThroughSOCKS(socksPort, "fallback.test", 5*time.Second)
		hangDone <- err
	}()

	// Wait past timings.stall (real HealthView time) and tick fakeClock so controller inspects passive health.
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)

	degradedSnap := waitPolicyGroupState(t, 4*time.Second, 0, "stalled A -> failover to B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
	if degradedSnap.Groups[0].Members[0].State != PolicyMemberStateUnavailable || degradedSnap.Groups[0].Members[0].Reason != "stalled" {
		t.Fatalf("expected member 0 unavailable/stalled, got %+v", degradedSnap.Groups[0].Members[0])
	}
	if exitA.transferHits.Load() < 1 || exitB.transferHits.Load() < 1 {
		t.Fatalf("expected 96,000-byte transfer checks on both stalled A and replacement B: A=%d B=%d",
			exitA.transferHits.Load(), exitB.transferHits.Load())
	}
	// Hanging flow on stalled A must be reaped cleanly!
	select {
	case err := <-hangDone:
		if err == nil {
			t.Fatal("hanging flow on stalled A unexpectedly succeeded")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("hanging flow on stalled A was not reaped after stall failover")
	}

	// Recovery check while A STILL returns 204 quickly and stalls transfer -> MUST NOT clear stall!
	trBefore := exitA.transferHits.Load()
	p204Before := exitA.probe204Hits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitFallbackGroupParked(t, clock, sched, "stall recovery attempt 1 finished", func() bool {
		return exitA.probe204Hits.Load() > p204Before && exitA.transferHits.Load() > trBefore
	})
	snapStillStalled, _ := ReadPolicyGroups()
	if snapStillStalled.Groups[0].State != PolicyGroupStateDegraded || *snapStillStalled.Groups[0].Active != 1 ||
		snapStillStalled.Groups[0].Members[0].Reason != "stalled" {
		t.Fatalf("misleading 204 cleared stall while transfer stalled: %+v", snapStillStalled.Groups[0])
	}

	// Even when transfer returns inconclusive 503 while 204 succeeds twice in a row, stall MUST NOT clear!
	exitA.stallTransfer.Store(false)
	exitA.transferInconclusive.Store(true)
	for i := range 2 {
		trBefore = exitA.transferHits.Load()
		clock.Advance(DefaultPolicyFallbackRecoveryInterval)
		waitFallbackGroupParked(t, clock, sched, fmt.Sprintf("inconclusive transfer check %d finished", i+1), func() bool {
			return exitA.transferHits.Load() > trBefore
		})
		snapInc, _ := ReadPolicyGroups()
		if snapInc.Groups[0].State != PolicyGroupStateDegraded || *snapInc.Groups[0].Active != 1 {
			t.Fatalf("inconclusive transfer + 204 cleared stall on round %d: %+v", i+1, snapInc.Groups[0])
		}
	}

	// Restore full 100,000-byte (>= 96,000) transfer on A:
	// 1st full transfer confirmation -> still degraded on B!
	exitA.transferInconclusive.Store(false)
	exitA.hangTraffic.Store(false)
	trBefore = exitA.transferHits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitFallbackGroupParked(t, clock, sched, "1st full 96KB transfer confirmation finished", func() bool {
		return exitA.transferHits.Load() > trBefore
	})
	snapAfter1, _ := ReadPolicyGroups()
	if snapAfter1.Groups[0].State != PolicyGroupStateDegraded || *snapAfter1.Groups[0].Active != 1 {
		t.Fatalf("1st transfer confirmation prematurely failed back: %+v", snapAfter1.Groups[0])
	}

	// 2nd consecutive full 96,000-byte transfer confirmation -> clears stall and fails back to A!
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitPolicyGroupState(t, 3*time.Second, 0, "2nd full 96KB confirmation failback to A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("traffic after post-stall failback = (%q, %v), want exit-A", got, err)
	}
}

// 6. Queue timeout, rate-limited, cancelled, and inconclusive scheduler results NEVER mark a
// member down, evict a healthy active member, or count as failure evidence.
func TestPolicyFallbackNonFailureProbeOutcomesSupplyNoFailureEvidence(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 60)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Part A: Real ProbeScheduler contention producing genuine ProbeOutcomeQueueTimeout on active check.
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC))
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            initial.Session,
		MaxGlobalConcurrency: 1,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        0,
		AllowZeroSpacing:     true,
		DefaultMaxQueueWait:  100 * time.Millisecond,
		Clock:                clock,
	})
	t.Cleanup(sched.Stop)

	timings := testFallbackTimings(clock, sched)
	timings.maxQueueWait = 100 * time.Millisecond
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Saturate the single global concurrency slot with an external reservation so the fallback
	// controller's check hits real ProbeOutcomeQueueTimeout!
	g0, m0 := 0, 0
	ttlMs := int64(30_000)
	desc, ok := sched.OutboundDescriptor("elarni-policy-a")
	if !ok {
		t.Fatal("missing descriptor for elarni-policy-a")
	}
	permit, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: initial.Session,
		Target:  &ProbeReserveTarget{OutboundTag: desc.Tag}, TTLMs: &ttlMs,
	})
	if err != nil {
		t.Fatalf("ReserveExternal failed: %v", err)
	}
	_ = g0
	_ = m0

	if err := checkPolicyGroup(0); err != nil {
		t.Fatal(err)
	}
	waitCondition(t, 3*time.Second, "fallback probe queued behind permit", func() bool {
		return sched.Stats().Queued >= 1
	})
	// Expire queue wait (100 ms) so fallback probe returns genuine ProbeOutcomeQueueTimeout!
	clock.Advance(150 * time.Millisecond)
	waitCondition(t, 3*time.Second, "queued fallback probe timed out", func() bool {
		return sched.Stats().Queued == 0
	})
	sched.release(permit.PermitID)

	afterQT, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if afterQT.Groups[0].State != PolicyGroupStateReady || afterQT.Groups[0].Active == nil || *afterQT.Groups[0].Active != 0 ||
		afterQT.Groups[0].Generation != readySnap.Groups[0].Generation {
		t.Fatalf("queue timeout evicted healthy active member A: %+v", afterQT.Groups[0])
	}

	coreServerMu.Lock()
	controller := corePolicyFallback
	corePolicyFallback = nil
	coreServerMu.Unlock()
	controller.stop()

	// Part B: Direct exercise of QueueTimeout, RateLimited, Cancelled, and Inconclusive outcomes
	// via timings.probeFunc across active verification and higher-priority failback checks.
	var (
		outcomeMu   sync.Mutex
		nextOutcome = map[int]ProbeOutcome{0: ProbeOutcomeSuccess, 1: ProbeOutcomeSuccess, 2: ProbeOutcomeSuccess}
		probeCalls  atomic.Int64
	)
	setOutcome := func(member int, o ProbeOutcome) {
		outcomeMu.Lock()
		nextOutcome[member] = o
		outcomeMu.Unlock()
	}
	t2 := testFallbackTimings(clock, sched)
	t2.probeFunc = func(_ context.Context, _, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		probeCalls.Add(1)
		outcomeMu.Lock()
		o := nextOutcome[memberSlot]
		outcomeMu.Unlock()
		return ProbeResult{Outcome: o, CompletedAt: clock.Now()}, nil
	}
	if err := startPolicyFallback(spec, t2); err != nil {
		t.Fatal(err)
	}
	beforeNonFail, _ := ReadPolicyGroups()
	for _, nonFail := range []ProbeOutcome{
		ProbeOutcomeQueueTimeout,
		ProbeOutcomeRateLimited,
		ProbeOutcomeCancelled,
		ProbeOutcomeInconclusive,
	} {
		setOutcome(0, nonFail)
		beforeCalls := probeCalls.Load()
		if err := checkPolicyGroup(0); err != nil {
			t.Fatal(err)
		}
		waitCondition(t, 3*time.Second, "non-failure probe "+string(nonFail), func() bool {
			return probeCalls.Load() > beforeCalls
		})
		time.Sleep(15 * time.Millisecond)
		snap, _ := ReadPolicyGroups()
		if snap.Groups[0].State != PolicyGroupStateReady || snap.Groups[0].Active == nil || *snap.Groups[0].Active != 0 ||
			snap.Groups[0].Generation != beforeNonFail.Groups[0].Generation {
			t.Fatalf("non-failure outcome %q evicted healthy active member: %+v", nonFail, snap.Groups[0])
		}
	}
}

// 7. Strict isolation: policy fallback switches and owner-scoped flow reaping leave unrelated
// policy group G1 (sharing outbound tag A!), url-test group G2, Direct, and global Recovery
// (recoverySequence, failover status, coreListener) completely untouched.
func TestPolicyFallbackIsolationReapingAndF5Counters(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	coreTold := listenCore(t)
	policyTold := &atomic.Int32{}
	SetPolicyListener(func() { policyTold.Add(1) })
	t.Cleanup(func() { SetPolicyListener(nil) })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitPrimary := newFallbackTestExit(t, "exit-primary")
	exitBackup := newFallbackTestExit(t, "exit-backup")
	directExit := newFallbackTestExit(t, "exit-direct")

	socksPort := freePort(t)
	selectedZero := 0
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 70, "blockTag": "elarni-policy-block"},
		"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "primary-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitPrimary.port}},
			map[string]any{"tag": "backup-fo", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitBackup.port}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directExit.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-shared-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
			map[string]any{"tag": "elarni-policy-shared-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:primary-fo", "elarni-exact:backup-fo"}},
				map[string]any{"tag": "elarni-policy-fb", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-sel", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-fb", "domain": []string{"full:g0.test"}, "balancerTag": "elarni-policy-fb"},
				map[string]any{"type": "field", "ruleTag": "r-sel", "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-sel"},
				map[string]any{"type": "field", "ruleTag": "r-ut", "domain": []string{"full:g2.test"}, "balancerTag": "elarni-policy-ut"},
				map[string]any{"type": "field", "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
				map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
			},
		},
	}
	manifest := map[string]any{
		"version":              1,
		"revision":             70,
		"blockTag":             "elarni-policy-block",
		"requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-fb", "strategy": "fallback",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-shared-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-shared-b", "prepared": true},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-sel", "strategy": "select", "selected": selectedZero,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-shared-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-shared-b", "prepared": true},
				},
			},
			map[string]any{
				"slot": 2, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-shared-b", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-fb"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-sel"}, "group": 1},
			map[string]any{"slot": 2, "tags": []string{"r-ut"}, "group": 2},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-shared-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-shared-b", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-shared-a", "group": 1, "member": 0},
			map[string]any{"tag": "elarni-policy-shared-b", "group": 1, "member": 1},
			map[string]any{"tag": "elarni-policy-shared-b", "group": 2, "member": 0},
		},
	}
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Start independent global Recovery controller.
	if err := StartFailover(FailoverSpec{
		Balancer: "elarni-failover",
		Members:  []string{"primary-fo", "backup-fo"},
		Targets:  []FailoverTarget{{URL: "http://probe.test/generate_204"}},
	}); err != nil {
		t.Fatalf("StartFailover failed: %v", err)
	}
	foBefore, foRunning := ReadFailover()
	if !foRunning || foBefore.Active != "primary-fo" {
		t.Fatalf("unexpected initial failover status: %+v (%v)", foBefore, foRunning)
	}
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	recSeqBefore := routes.RecoverySequence()
	coreServerMu.Unlock()

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "G0 ready on shared-a", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Open long-lived HOLD TCP connections across all four owners: G0, G1 (same outbound tag!), Direct, Recovery.
	holdG0, brG0, g0Greet := openHoldThroughSOCKS(t, socksPort, "g0.test")
	holdG1, brG1, g1Greet := openHoldThroughSOCKS(t, socksPort, "g1.test")
	holdDir, brDir, dirGreet := openHoldThroughSOCKS(t, socksPort, "direct.test")
	holdRec, brRec, recGreet := openHoldThroughSOCKS(t, socksPort, "default.test")
	if g0Greet != "ready exit-A" || g1Greet != "ready exit-A" || dirGreet != "ready exit-direct" || recGreet != "ready exit-primary" {
		t.Fatalf("unexpected HOLD greetings: g0=%q g1=%q dir=%q rec=%q", g0Greet, g1Greet, dirGreet, recGreet)
	}

	// Make A go silent so G0's flow hangs and fails over G0: A -> B, triggering owner-scoped reaping!
	exitA.silent.Store(true)
	_, _ = io.WriteString(holdG0, "ping-will-hang\n")
	time.Sleep(180 * time.Millisecond)
	hitsBeforeConfirm := exitA.totalHits.Load()
	clock.Advance(300 * time.Millisecond)
	// Wait for the confirmation probe to reach silent exitA, then advance fakeClock past the
	// 2 s ProbeScheduler network timeout so it fails cleanly without any real sleep!
	waitCondition(t, 3*time.Second, "confirmation probe reached silent A", func() bool {
		return exitA.totalHits.Load() > hitsBeforeConfirm
	})
	clock.Advance(2500 * time.Millisecond)

	afterSwitch := waitPolicyGroupState(t, 4*time.Second, 0, "G0 failed over to shared-b", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})

	// Verify G0's silent connection on shared-a was reaped!
	_ = holdG0.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := brG0.ReadString('\n'); err == nil {
		t.Fatal("G0's silent flow on shared-a was not reaped")
	}

	// Restore exitA responsiveness so we can prove G1's open TCP connection through the EXACT SAME
	// physical outbound tag (elarni-policy-shared-a) survived G0's owner-scoped reaping!
	exitA.silent.Store(false)
	if echoed, err := echoHoldLine(holdG1, brG1, "g1-alive", 2*time.Second); err != nil || echoed != "g1-alive" {
		t.Fatalf("unrelated G1 flow sharing outbound tag A was reaped: (%q, %v)", echoed, err)
	}
	if echoed, err := echoHoldLine(holdDir, brDir, "dir-alive", 2*time.Second); err != nil || echoed != "dir-alive" {
		t.Fatalf("Direct flow was affected by G0 failover: (%q, %v)", echoed, err)
	}
	if echoed, err := echoHoldLine(holdRec, brRec, "rec-alive", 2*time.Second); err != nil || echoed != "rec-alive" {
		t.Fatalf("Global Recovery flow was affected by G0 failover: (%q, %v)", echoed, err)
	}

	// Verify F5 counter isolation: G1 (select) and G2 (url-test) generations untouched,
	// Recovery sequence and FailoverStatus untouched, coreListener untouched, policyListener notified!
	if afterSwitch.Groups[1].Generation != readySnap.Groups[1].Generation || *afterSwitch.Groups[1].Active != 0 {
		t.Fatalf("G0 failover mutated unrelated select group G1: %+v", afterSwitch.Groups[1])
	}
	if afterSwitch.Groups[2].Generation != readySnap.Groups[2].Generation || afterSwitch.Groups[2].State != PolicyGroupStateBlocked || afterSwitch.Groups[2].Active != nil {
		t.Fatalf("G0 failover mutated unrelated url-test group G2: %+v", afterSwitch.Groups[2])
	}
	if routes.RecoverySequence() != recSeqBefore {
		t.Fatalf("G0 failover bumped global recoverySequence: %d -> %d", recSeqBefore, routes.RecoverySequence())
	}
	foAfter, _ := ReadFailover()
	if foAfter.Active != "primary-fo" || foAfter.Switches != 0 || foAfter.Exhausted {
		t.Fatalf("G0 failover mutated global Recovery state: %+v", foAfter)
	}
	if coreTold.Load() != 0 {
		t.Fatalf("G0 failover spuriously fired coreListener %d times", coreTold.Load())
	}
	if policyTold.Load() == 0 {
		t.Fatal("policyListener was never notified for G0 fallback transitions")
	}
}

// 8. Network change (FailoverNetworkChanged), live ReloadRoutingWithPolicy (unprepared -> prepared
// and active -> unprepared), and StopXray cleanly cancel in-flight probes with zero deadlocks and
// zero goroutine leaks under -race.
func TestPolicyFallbackNetworkChangeReloadAndStopZeroDeadlocksZeroLeaks(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	beforeGoroutines := baselineGoroutines()

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	socksPort := freePort(t)

	// Helper building rev config/manifest where A's preparedness can flip live across reload.
	buildFixture := func(rev uint64, aPrepared bool) (string, []byte) {
		cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, rev)
		if !aPrepared {
			// Replace elarni-policy-a outbound with absent/unprepared and strip its owner.
			obs := cfg["outbounds"].([]any)
			kept := make([]any, 0, len(obs))
			for _, item := range obs {
				if item.(map[string]any)["tag"] == "elarni-policy-a" {
					continue
				}
				kept = append(kept, item)
			}
			cfg["outbounds"] = kept
			manifest["groups"].([]any)[0].(map[string]any)["members"].([]any)[0].(map[string]any)["prepared"] = false
			owners := manifest["owners"].([]any)
			keptOwners := make([]any, 0, len(owners))
			for _, item := range owners {
				if item.(map[string]any)["tag"] == "elarni-policy-a" {
					continue
				}
				keptOwners = append(keptOwners, item)
			}
			manifest["owners"] = keptOwners
		}
		cfgBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		manifest["configDigest"] = policySHA256(string(cfgBytes))
		mBytes, err := json.Marshal(manifest)
		if err != nil {
			t.Fatal(err)
		}
		return string(cfgBytes), mBytes
	}

	// Start with A unprepared, B & C prepared -> picks B as highest-priority eligible member (ready).
	cfg1, m1 := buildFixture(80, false)
	if err := RunXrayFromJSONWithPolicy(cfg1, m1); err != nil {
		t.Fatalf("RunXrayFromJSONWithPolicy failed: %v", err)
	}
	initSnap, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 17, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initSnap.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "ready on B while A unprepared", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 1
	})

	// 1. Live ReloadRoutingWithPolicy marks higher-priority A prepared (F3 recovery):
	// group transitions to degraded on B, probes A, and fails back after 2 confirmations!
	cfg2, m2 := buildFixture(81, true)
	reloaded, err := ReloadRoutingWithPolicy(cfg2, m2, initSnap.Session, 80)
	if err != nil {
		t.Fatalf("ReloadRoutingWithPolicy (A prepared) failed: %v", err)
	}
	if reloaded.Groups[0].State != PolicyGroupStateDegraded || reloaded.Groups[0].Active == nil || *reloaded.Groups[0].Active != 1 {
		t.Fatalf("expected degraded on B right after A became prepared, got %+v", reloaded.Groups[0])
	}
	// First check runs immediately on reload (confirmation #1), still on B.
	waitFallbackGroupParked(t, clock, sched, "1st check on newly prepared A", func() bool {
		return exitA.probe204Hits.Load() >= 1
	})

	// 2. Fire FailoverNetworkChanged while A has 1 confirmation: must cancel any in-flight probes
	// and reset A's confirmation count to 0 so A needs TWO fresh confirmations on the new network!
	inFlight := make(chan struct{}, 1)
	releaseGate := make(chan struct{})
	exitA.setProbeGate(releaseGate, func(path string) {
		if path == "/generate_204" {
			select {
			case inFlight <- struct{}{}:
			default:
			}
		}
	})
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	select {
	case <-inFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight recovery probe on A")
	}
	// Trigger network change while A's 2nd confirmation probe is blocked mid-flight!
	bHitsBeforeNet := exitB.probe204Hits.Load()
	FailoverNetworkChanged()
	close(releaseGate)
	exitA.setProbeGate(nil, nil)

	// After network change: confirmation count was reset, active B is verified on new path,
	// and A must NOT have failed back yet!
	waitFallbackGroupParked(t, clock, sched, "active B re-verified after network change", func() bool {
		return exitB.probe204Hits.Load() > bHitsBeforeNet
	})
	afterNet, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if afterNet.Groups[0].State != PolicyGroupStateDegraded || afterNet.Groups[0].Active == nil || *afterNet.Groups[0].Active != 1 {
		t.Fatalf("network change should have cancelled stale confirmation and kept B: %+v", afterNet.Groups[0])
	}

	// Now A earns 2 fresh consecutive confirmations on the new network:
	hitsA := exitA.probe204Hits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitFallbackGroupParked(t, clock, sched, "post-net-change confirmation #1", func() bool {
		return exitA.probe204Hits.Load() > hitsA
	})
	stillB, _ := ReadPolicyGroups()
	if stillB.Groups[0].State != PolicyGroupStateDegraded || *stillB.Groups[0].Active != 1 {
		t.Fatalf("confirmation count did not reset on network change: %+v", stillB.Groups[0])
	}

	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitPolicyGroupState(t, 3*time.Second, 0, "post-net-change confirmation #2 failback to A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// 3. ReloadRoutingWithPolicy marking active member A unprepared again -> seamlessly switches to B!
	cfg3, m3 := buildFixture(82, false)
	if _, err := ReloadRoutingWithPolicy(cfg3, m3, initSnap.Session, 81); err != nil {
		t.Fatalf("ReloadRoutingWithPolicy (A unprepared) failed: %v", err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "re-selected B after A became unprepared", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 1
	})

	// 4. StopXray while a probe is blocked mid-flight + concurrent readers -> zero deadlock!
	stopInFlight := make(chan struct{}, 1)
	stopGate := make(chan struct{})
	exitB.setProbeGate(stopGate, func(path string) {
		if path == "/generate_204" {
			select {
			case stopInFlight <- struct{}{}:
			default:
			}
		}
	})
	if err := checkPolicyGroup(0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopInFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight probe before StopXray")
	}

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- StopXray()
	}()
	// Concurrently read status and signal network change during shutdown to stress lock order.
	_, _ = ReadPolicyGroups()
	FailoverNetworkChanged()

	select {
	case serr := <-stopDone:
		if serr != nil {
			t.Fatalf("StopXray failed: %v", serr)
		}
	case <-time.After(3 * time.Second):
		close(stopGate)
		t.Fatal("StopXray deadlocked while ordered fallback probe was in flight")
	}
	close(stopGate)
	exitB.setProbeGate(nil, nil)

	sched.Stop()
	exitA.close()
	exitB.close()
	exitC.close()
	defaultObs.close()
	directObs.close()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines+4)
}

func TestStartPolicyFallbackValidationAndErrors(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	// Stopped core -> ErrPolicySessionChanged.
	if err := StartPolicyFallback(PolicyFallbackSpec{
		Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}},
	}); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("StartPolicyFallback while stopped = %v, want ErrPolicySessionChanged", err)
	}
	if err := checkPolicyGroup(0); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("CheckPolicyGroup while stopped = %v, want ErrPolicySessionChanged", err)
	}

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	cfg, manifest := makeOrderedFallbackFixture(freePort(t), exitA, exitB, exitC, defaultObs, directObs, 90)
	startPolicyFixture(t, cfg, manifest)

	// Invalid specs rejected with ErrPolicyInvalid.
	badSpecs := map[string]PolicyFallbackSpec{
		"empty targets":    {},
		"invalid scheme":   {Targets: []FailoverTarget{{URL: "ftp://probe.test/"}}},
		"missing host":     {Targets: []FailoverTarget{{URL: "http:///generate_204"}}},
		"bad transfer url": {Targets: []FailoverTarget{{URL: "http://probe.test/"}}, Transfers: []FailoverTarget{{URL: "not-a-url"}}},
	}
	for name, spec := range badSpecs {
		if err := StartPolicyFallback(spec); !errors.Is(err, ErrPolicyInvalid) {
			t.Errorf("%s: got %v, want ErrPolicyInvalid", name, err)
		}
	}

	// Valid start succeeds; duplicate start returns ErrPolicyFallbackRunning.
	validSpec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := StartPolicyFallback(validSpec); err != nil {
		t.Fatalf("StartPolicyFallback valid spec failed: %v", err)
	}
	if err := StartPolicyFallback(validSpec); !errors.Is(err, ErrPolicyFallbackRunning) {
		t.Fatalf("duplicate StartPolicyFallback = %v, want ErrPolicyFallbackRunning", err)
	}
	if err := checkPolicyGroup(99); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("CheckPolicyGroup oob = %v, want ErrPolicyInvalid", err)
	}
}

// 9. Exhausted/blocked recovery after stall: when A stalls and B & C fail so the group enters
// blocked, misleading 204 successes on A MUST NOT recover A out of blocked until A passes a full
// 96,000-byte transfer check.
func TestPolicyFallbackBlockedRecoveryAfterStallRequires96KBTransfer(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 91)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 19, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Stall A (returns 204 quickly, hangs traffic & stalls transfer at 16 KB) and bring B & C down.
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)
	exitB.refuse()
	exitC.refuse()

	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 4*time.Second) }()
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)

	waitPolicyGroupState(t, 4*time.Second, 0, "all stalled/failed -> blocked", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil && g.Reason == "all_members_failed"
	})

	// After 30 s retry backoff, A STILL returns 204 quickly while stalling transfer -> MUST stay blocked!
	trBefore := exitA.transferHits.Load()
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitCondition(t, 3*time.Second, "blocked retry checked A transfer and re-armed retry timer", func() bool {
		if exitA.transferHits.Load() <= trBefore || sched.Stats().InFlight != 0 {
			return false
		}
		due, ok := clock.NextDeadline()
		return ok && !due.Before(clock.Now().Add(DefaultPolicyFallbackRetryDelay))
	})
	stillBlocked, _ := ReadPolicyGroups()
	if stillBlocked.Groups[0].State != PolicyGroupStateBlocked || stillBlocked.Groups[0].Active != nil {
		t.Fatalf("misleading 204 recovered stalled A out of blocked state: %+v", stillBlocked.Groups[0])
	}
	if body, dialErr := policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second); dialErr == nil {
		t.Fatalf("blocked fallback.test leaked to %q", body)
	}

	// Unfreeze A so full 100,000-byte (>= 96,000) transfer passes -> recovers live without restart!
	exitA.stallTransfer.Store(false)
	exitA.hangTraffic.Store(false)
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitPolicyGroupState(t, 4*time.Second, 0, "stalled A recovers out of blocked after 96KB transfer", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if got, err := policyDialThroughSOCKS(socksPort, "fallback.test", 3*time.Second); err != nil || got != "exit-A" {
		t.Fatalf("traffic after blocked stall recovery = (%q, %v), want exit-A", got, err)
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unintended observer traffic: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 10. Ordered fallback strictly obeys ProbeScheduler's 500 ms intersecting-key spacing across
// consecutive members sharing an IP key on a deterministic fake clock.
func TestPolicyFallbackRespectsProbeScheduler500msSpacing(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")
	exitA.refuse()

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 92)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 20, 0, 0, 0, time.UTC))
	// Use production DefaultProbeKeySpacing (500 ms) on the fake clock!
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            initial.Session,
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		DefaultMaxQueueWait:  10 * time.Second,
		Clock:                clock,
	})
	t.Cleanup(sched.Stop)

	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}

	// A fails immediately at t=0; B shares key 127.0.0.1 and MUST queue for 500 ms!
	waitCondition(t, 3*time.Second, "B queued for 500 ms spacing", func() bool {
		return sched.Stats().Queued >= 1
	})
	clock.Advance(400 * time.Millisecond)
	time.Sleep(25 * time.Millisecond)
	if exitB.probe204Hits.Load() != 0 {
		t.Fatalf("B probed before 500 ms spacing elapsed: hits=%d", exitB.probe204Hits.Load())
	}

	// Crossing 500 ms admits B and selects it cleanly.
	clock.Advance(100 * time.Millisecond)
	waitPolicyGroupState(t, 3*time.Second, 0, "B admitted and selected at 500 ms", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
}

// 11. Multi-target ordinary/transfer probes with mixed failure + scheduler non-failure NEVER return failure evidence.
func TestPolicyFallbackMultiTargetMixedNonFailureNotFailureEvidence(t *testing.T) {
	ctrl := &policyFallbackController{
		spec: PolicyFallbackSpec{
			Targets: []FailoverTarget{
				{URL: "http://t1.test/generate_204"},
				{URL: "http://t2.test/generate_204"},
			},
			Transfers: []FailoverTarget{
				{URL: "http://u1.test/big"},
				{URL: "http://u2.test/big"},
			},
		},
		timings: policyFallbackTimings{
			probeFunc: func(_ context.Context, _, _ int, targetURL string, probeType ProbeType, _ ProbePriority) (ProbeResult, error) {
				switch targetURL {
				case "http://t1.test/generate_204":
					return ProbeResult{Outcome: ProbeOutcomeFailed}, nil
				case "http://t2.test/generate_204":
					return ProbeResult{Outcome: ProbeOutcomeQueueTimeout}, nil
				case "http://u1.test/big":
					return ProbeResult{Outcome: ProbeOutcomeStalled, TransferVerdict: nodep.TransferStalled}, nil
				case "http://u2.test/big":
					return ProbeResult{Outcome: ProbeOutcomeRateLimited}, nil
				default:
					return ProbeResult{Outcome: ProbeOutcomeInconclusive}, nil
				}
			},
		},
	}

	res := ctrl.probeTargets(context.Background(), 0, 0, ProbePriorityOutage, true, true)
	if res.Outcome != ProbeOutcomeQueueTimeout || res.Outcome.IsFailureEvidence() {
		t.Fatalf("mixed target outcome = %q (failure=%v), want queue_timeout non-failure", res.Outcome, res.Outcome.IsFailureEvidence())
	}
	tr := ctrl.probeTransfer(context.Background(), 0, 0, ProbePriorityOutage)
	if tr.Outcome != ProbeOutcomeRateLimited || tr.Outcome.IsFailureEvidence() {
		t.Fatalf("mixed transfer outcome = %q (failure=%v), want rate_limited non-failure", tr.Outcome, tr.Outcome.IsFailureEvidence())
	}
}

// 12. Network changes preserve confirmed stalls: neither higher-priority failback nor blocked
// recovery may accept a misleading small 204 until a 96,000-byte transfer passes.
func TestPolicyFallbackNetworkChangePreservesConfirmedStall(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	// Part A: higher-priority failback across FailoverNetworkChanged().
	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 101)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 21, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Stall A so it fails over to B (degraded).
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second) }()
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)
	waitPolicyGroupState(t, 4*time.Second, 0, "A stalled -> degraded on B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1 &&
			g.Members[0].State == PolicyMemberStateUnavailable && g.Members[0].Reason == "stalled"
	})

	// Trigger network change while A still answers 204 quickly and stalls /big!
	bBeforeNet := exitB.probe204Hits.Load()
	FailoverNetworkChanged()
	waitCondition(t, 3*time.Second, "B re-verified on new network path", func() bool {
		return exitB.probe204Hits.Load() > bBeforeNet
	})
	waitFallbackGroupParked(t, clock, sched, "parked after network change on B", nil)

	// Two 60 s recovery intervals while A still stalls /big must keep group on B and preserve stalled!
	for round := 1; round <= 2; round++ {
		trBefore := exitA.transferHits.Load()
		clock.Advance(DefaultPolicyFallbackRecoveryInterval)
		waitCondition(t, 3*time.Second, fmt.Sprintf("post-net-change stall transfer check #%d", round), func() bool {
			return exitA.transferHits.Load() > trBefore
		})
		waitFallbackGroupParked(t, clock, sched, fmt.Sprintf("parked after post-net-change stall check #%d", round), nil)
		snap, _ := ReadPolicyGroups()
		if snap.Groups[0].State != PolicyGroupStateDegraded || snap.Groups[0].Active == nil || *snap.Groups[0].Active != 1 {
			t.Fatalf("misleading 204 cleared stall after network change (round %d): %+v", round, snap.Groups[0])
		}
		if snap.Groups[0].Members[0].State != PolicyMemberStateUnavailable || snap.Groups[0].Members[0].Reason != "stalled" {
			t.Fatalf("member A lost stalled status after network change (round %d): %+v", round, snap.Groups[0].Members[0])
		}
	}

	// Unfreeze A's 96 KB transfer -> 2 consecutive confirmations fail back to A cleanly.
	exitA.stallTransfer.Store(false)
	exitA.hangTraffic.Store(false)
	tr1 := exitA.transferHits.Load()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitCondition(t, 3*time.Second, "1st full transfer confirmation after net change", func() bool {
		return exitA.transferHits.Load() > tr1
	})
	waitFallbackGroupParked(t, clock, sched, "parked after 1st post-net-change confirmation", nil)
	if snap, _ := ReadPolicyGroups(); snap.Groups[0].Active == nil || *snap.Groups[0].Active != 1 {
		t.Fatalf("failed back on single confirmation after net change: %+v", snap.Groups[0])
	}
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitPolicyGroupState(t, 4*time.Second, 0, "failed back to A after 2nd 96KB confirmation", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Part B: blocked recovery across FailoverNetworkChanged() preserves A's confirmed stall.
	exitB.refuse()
	exitC.refuse()
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second) }()
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)
	waitPolicyGroupState(t, 4*time.Second, 0, "exhausted to blocked after A stall", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil && g.Reason == "all_members_failed"
	})
	waitFallbackGroupParked(t, clock, sched, "parked in blocked state", nil)

	// Network change triggers immediate sweep; A still returns 204 quickly and stalls /big -> MUST stay blocked!
	trBeforeBlockedNet := exitA.transferHits.Load()
	FailoverNetworkChanged()
	waitCondition(t, 3*time.Second, "blocked post-net-change sweep ran transfer on stalled A", func() bool {
		return exitA.transferHits.Load() > trBeforeBlockedNet
	})
	waitFallbackGroupParked(t, clock, sched, "parked still blocked after post-net-change stall", nil)
	if snap, _ := ReadPolicyGroups(); snap.Groups[0].State != PolicyGroupStateBlocked || snap.Groups[0].Active != nil {
		t.Fatalf("blocked stalled A reactivated on 204 after network change: %+v", snap.Groups[0])
	}

	// Unfreeze A -> passes 96 KB transfer after retry delay -> recovers live.
	exitA.stallTransfer.Store(false)
	exitA.hangTraffic.Store(false)
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitPolicyGroupState(t, 4*time.Second, 0, "A recovers from blocked after 96KB transfer", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
}

// 13. Post-stall exhaustion preserves transfer confirmation on blocked recovery and across network changes
// even for candidates (B) that previously returned 204 + inconclusive transfer rather than a stall verdict.
func TestPolicyFallbackBlockedRecoveryPreservesPostStallTransferRequirement(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 102)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// A stalls, B answers 204 quickly with an INCONCLUSIVE transfer (HTTP 500 -> not marked stalled),
	// and C refuses connections -> group exhausts to blocked with requireTransferOnRecovery = true!
	exitB.transferInconclusive.Store(true)
	exitC.refuse()
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second) }()
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)
	waitPolicyGroupState(t, 4*time.Second, 0, "exhausted to blocked after A stall + B inconclusive + C refused", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil && g.Reason == "all_members_failed"
	})
	waitFallbackGroupParked(t, clock, sched, "parked blocked after stall exhaustion", nil)

	// Next blocked recovery pass MUST still require transfer on B and NOT activate B on 204 alone!
	bTrBefore := exitB.transferHits.Load()
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitCondition(t, 3*time.Second, "blocked recovery ran transfer check on B", func() bool {
		return exitB.transferHits.Load() > bTrBefore
	})
	waitFallbackGroupParked(t, clock, sched, "parked after inconclusive B transfer on recovery", nil)
	if snap, _ := ReadPolicyGroups(); snap.Groups[0].State != PolicyGroupStateBlocked || snap.Groups[0].Active != nil {
		t.Fatalf("B activated on 204 alone during post-stall blocked recovery: %+v", snap.Groups[0])
	}

	// Network change MUST preserve requireTransferOnRecovery so B still cannot activate on 204 alone!
	bTrBeforeNet := exitB.transferHits.Load()
	FailoverNetworkChanged()
	waitCondition(t, 3*time.Second, "post-net-change recovery ran transfer check on B", func() bool {
		return exitB.transferHits.Load() > bTrBeforeNet
	})
	waitFallbackGroupParked(t, clock, sched, "parked after post-net-change inconclusive B transfer", nil)
	if snap, _ := ReadPolicyGroups(); snap.Groups[0].State != PolicyGroupStateBlocked || snap.Groups[0].Active != nil {
		t.Fatalf("B activated on 204 alone after network change following stall exhaustion: %+v", snap.Groups[0])
	}

	// Once B passes the 96,000-byte transfer check, B activates cleanly and clears requireTransferOnRecovery!
	exitB.transferInconclusive.Store(false)
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitPolicyGroupState(t, 4*time.Second, 0, "B activates once 96KB transfer passes", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
}

// 14. Stale-epoch commits cannot publish selections or clobber new-path flags once notifyNetworkChanged
// advances netEpoch, verified both deterministically and under concurrent -race contention.
func TestPolicyFallbackStaleEpochCommitRejectedAcrossNetworkChange(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 103)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}

	// Gate probes after initial selection so network change leaves g.unchecked = true predictably.
	var gateOn atomic.Bool
	gateCh := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-gateCh:
		default:
			close(gateCh)
		}
	})
	timings := testFallbackTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if gateOn.Load() {
			select {
			case <-gateCh:
			case <-ctx.Done():
				return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ctx.Err()}, nil
			}
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 5 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	coreServerMu.Lock()
	ctrl := corePolicyFallback
	coreServerMu.Unlock()
	if ctrl == nil {
		t.Fatal("expected active fallback controller")
	}
	ctrl.mu.Lock()
	g := ctrl.groups[0]
	ctrl.mu.Unlock()

	// Capture old epoch, pause probes, then advance network epoch.
	oldEpoch, ok := ctrl.snapshotEpoch()
	if !ok {
		t.Fatal("snapshotEpoch failed")
	}
	gateOn.Store(true)
	FailoverNetworkChanged()

	// Stale-epoch commitSelection to member B MUST return false and leave A active + g.unchecked intact!
	beforeSnap, _ := ReadPolicyGroups()
	mutated := false
	if ctrl.commitSelection(g, oldEpoch, 1, func(g *fallbackGroupState, now time.Time) {
		mutated = true
		ctrl.activateMemberLocked(g, 1, ProbeResult{Outcome: ProbeOutcomeSuccess}, time.Now(), now)
	}) {
		t.Fatal("stale-epoch commitSelection unexpectedly succeeded after network change")
	}
	if mutated {
		t.Fatal("stale-epoch commitSelection ran mutate callback")
	}
	afterSnap, _ := ReadPolicyGroups()
	if afterSnap.Groups[0].Active == nil || *afterSnap.Groups[0].Active != 0 ||
		afterSnap.Groups[0].Generation != beforeSnap.Groups[0].Generation ||
		afterSnap.PolicySequence != beforeSnap.PolicySequence {
		t.Fatalf("stale-epoch commitSelection mutated router/sequence: before=%+v after=%+v", beforeSnap, afterSnap)
	}
	ctrl.mu.Lock()
	stillUnchecked := g.unchecked
	ctrl.mu.Unlock()
	if !stillUnchecked {
		t.Fatal("stale-epoch commitSelection cleared new-path g.unchecked flag")
	}

	// Stale-epoch commitStatusUpdate MUST also be ignored.
	statusMutated := false
	ctrl.commitStatusUpdate(g, oldEpoch, func(_ *fallbackGroupState, _ time.Time) bool {
		statusMutated = true
		return true
	})
	if statusMutated {
		t.Fatal("stale-epoch commitStatusUpdate ran mutate callback")
	}

	// Concurrent -race stress: interleave notifyNetworkChanged with commitSelection / commitStatusUpdate.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			ctrl.notifyNetworkChanged(nil)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			ep, ok := ctrl.snapshotEpoch()
			if !ok {
				return
			}
			ctrl.commitStatusUpdate(g, ep, func(_ *fallbackGroupState, _ time.Time) bool { return false })
			_ = ctrl.commitSelection(g, ep, 0, nil)
		}
	}()
	wg.Wait()
	gateOn.Store(false)
}

// 15. A compatible ReloadRoutingWithPolicy that interrupts an in-flight failover probe while the
// confirmed failed member is still selected in the router resumes failover immediately instead of
// stranding the failed member active.
func TestPolicyFallbackCompatibleReloadResumesFailedActiveFailover(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg1, manifest1 := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 104)
	_, initial := startPolicyFixture(t, cfg1, manifest1)
	sessionID := initial.Session

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var aFails atomic.Bool
	var blockB atomic.Bool
	bInFlight := make(chan struct{}, 1)
	timings := testFallbackTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		switch memberSlot {
		case 0:
			if aFails.Load() {
				return ProbeResult{Outcome: ProbeOutcomeFailed}, nil
			}
		case 1:
			if blockB.Load() {
				select {
				case bInFlight <- struct{}{}:
				default:
				}
				<-ctx.Done()
				return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ctx.Err()}, nil
			}
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 5 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active before failure", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Fail A while blocking B's failover candidate probe in flight (so router still selects A!).
	aFails.Store(true)
	blockB.Store(true)
	if err := checkPolicyGroup(0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bInFlight:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for B candidate failover probe to start")
	}

	// Execute a compatible ReloadRoutingWithPolicy (revision 104 -> 105) while B's failover probe is in flight!
	blockB.Store(false)
	cfg2, manifest2 := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 105)
	cfg2Bytes, _ := json.Marshal(cfg2)
	manifest2["configDigest"] = policySHA256(string(cfg2Bytes))
	manifest2Bytes, _ := json.Marshal(manifest2)
	if _, err := ReloadRoutingWithPolicy(string(cfg2Bytes), manifest2Bytes, sessionID, 104); err != nil {
		t.Fatalf("compatible ReloadRoutingWithPolicy failed: %v", err)
	}

	// Controller MUST resume failover automatically and switch off failed A onto B without any new passive traffic!
	waitPolicyGroupState(t, 4*time.Second, 0, "controller resumed failover to B after compatible reload", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
}

// 16. Stall failover reaping closes genuinely stalled flows (waiting > stall) for the affected owner
// while leaving healthy idle keep-alive connections open and usable (Plan §2.3).
func TestPolicyFallbackStallReapingPreservesHealthyIdleConnections(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 106)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 45, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, testFallbackTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	// Open TWO connections on the SAME policy group & member (G0, A):
	// 1. healthyIdle: stays completely idle (no pending request, waiting == 0).
	// 2. stalledFlow: sends a request that hangs on A (waiting != 0).
	healthyIdle, brIdle, idleGreet := openHoldThroughSOCKS(t, socksPort, "fallback.test")
	stalledFlow, brStalled, stalledGreet := openHoldThroughSOCKS(t, socksPort, "fallback.test")
	if idleGreet != "ready exit-A" || stalledGreet != "ready exit-A" {
		t.Fatalf("unexpected HOLD greetings: idle=%q stalled=%q", idleGreet, stalledGreet)
	}

	// Make A hang traffic and stall /big while still answering /generate_204 quickly.
	exitA.hangTraffic.Store(true)
	exitA.stallTransfer.Store(true)
	if _, err := io.WriteString(stalledFlow, "stalled-request\n"); err != nil {
		t.Fatal(err)
	}
	// Let both healthyIdle.heard and stalledFlow.waiting age past timings.stall (120 ms).
	time.Sleep(180 * time.Millisecond)
	clock.Advance(300 * time.Millisecond)

	waitPolicyGroupState(t, 4*time.Second, 0, "stall failover A -> B", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1 &&
			g.Members[0].State == PolicyMemberStateUnavailable && g.Members[0].Reason == "stalled"
	})

	// Genuinely stalled flow MUST be reaped.
	_ = stalledFlow.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := brStalled.ReadString('\n'); err == nil {
		t.Fatal("genuinely stalled connection on (G0, A) was not reaped")
	}

	// Healthy idle keep-alive connection MUST remain open and usable!
	exitA.hangTraffic.Store(false)
	if echoed, err := echoHoldLine(healthyIdle, brIdle, "idle-survived", 2*time.Second); err != nil || echoed != "idle-survived" {
		t.Fatalf("healthy idle keep-alive connection on (G0, A) was wrongly closed during stall reaping: (%q, %v)", echoed, err)
	}
}

// 17. Every observable ReadPolicyGroups() status mutation (candidate failure reason, active check
// sample update, and 1st higher-priority recovery confirmation) strictly advances PolicySequence and
// notifies policyListener while keeping group Generation unchanged unless effective choice changes.
func TestPolicyFallbackObservableStatusChangesAdvancePolicySequence(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	// The listener reads the state when it is told, as a host does. It is told on a goroutine of its own,
	// so a status can be read here before the listener has heard of it.
	var heard atomic.Uint64
	SetPolicyListener(func() {
		snapshot, err := ReadPolicyGroups()
		if err != nil {
			return
		}
		for last := heard.Load(); snapshot.PolicySequence > last && !heard.CompareAndSwap(last, snapshot.PolicySequence); last = heard.Load() {
		}
	})
	t.Cleanup(func() { SetPolicyListener(nil) })
	waitHeard := func(desc string, sequence uint64) {
		t.Helper()
		waitCondition(t, 3*time.Second, "policyListener to hear of the "+desc, func() bool { return heard.Load() >= sequence })
	}

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 107)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 50, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var mu sync.Mutex
	outcomes := map[int]ProbeOutcome{0: ProbeOutcomeFailed, 1: ProbeOutcomeSuccess, 2: ProbeOutcomeSuccess}
	latencies := map[int]time.Duration{0: 12 * time.Millisecond, 1: 15 * time.Millisecond, 2: 20 * time.Millisecond}
	bStarted := make(chan struct{}, 1)
	bRelease := make(chan struct{})
	var gateB atomic.Bool
	gateB.Store(true)

	timings := testFallbackTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if memberSlot == 1 && gateB.Load() {
			select {
			case bStarted <- struct{}{}:
			default:
			}
			select {
			case <-bRelease:
			case <-ctx.Done():
				return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ctx.Err()}, nil
			}
		}
		mu.Lock()
		o, lat := outcomes[memberSlot], latencies[memberSlot]
		mu.Unlock()
		return ProbeResult{Outcome: o, Latency: lat, CompletedAt: clock.Now()}, nil
	}
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}

	// 1. Initial candidate failure reason (member 0 failed while member 1 is still in flight) MUST advance PolicySequence with unchanged Generation!
	select {
	case <-bStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for candidate B probe during initial sweep")
	}
	candFailSnap, _ := ReadPolicyGroups()
	if candFailSnap.Groups[0].Members[0].State != PolicyMemberStateUnavailable || candFailSnap.Groups[0].Members[0].Reason != "probe" {
		t.Fatalf("expected member 0 unavailable/probe during initial sweep: %+v", candFailSnap.Groups[0].Members[0])
	}
	// Initial sweep bumped sequence once for checking (1 -> 2), and member 0 failure MUST bump it further (>= 3) while Generation stays 1.
	if candFailSnap.PolicySequence < initial.PolicySequence+2 || candFailSnap.Groups[0].Generation != initial.Groups[0].Generation {
		t.Fatalf("candidate failure did not advance PolicySequence independently of Generation: initial=(seq=%d gen=%d) now=(seq=%d gen=%d)",
			initial.PolicySequence, initial.Groups[0].Generation, candFailSnap.PolicySequence, candFailSnap.Groups[0].Generation)
	}

	// Release B so B activates (degraded).
	gateB.Store(false)
	close(bRelease)
	degradedSnap := waitPolicyGroupState(t, 3*time.Second, 0, "B active degraded", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
	waitFallbackGroupParked(t, clock, sched, "parked degraded on B", nil)

	// 2. Active check sample update MUST strictly advance PolicySequence and fire policyListener while keeping Generation unchanged!
	clock.Advance(5 * time.Second)
	mu.Lock()
	latencies[1] = 27 * time.Millisecond
	mu.Unlock()
	if err := checkPolicyGroup(0); err != nil {
		t.Fatal(err)
	}
	waitCondition(t, 3*time.Second, "active B sample latency updated to 27 ms", func() bool {
		s, err := ReadPolicyGroups()
		return err == nil && s.Groups[0].Members[1].LatencyMs != nil && *s.Groups[0].Members[1].LatencyMs == 27
	})
	afterActiveCheck, _ := ReadPolicyGroups()
	if afterActiveCheck.PolicySequence <= degradedSnap.PolicySequence {
		t.Fatalf("active check sample update bypassed PolicySequence: %d -> %d", degradedSnap.PolicySequence, afterActiveCheck.PolicySequence)
	}
	if afterActiveCheck.Groups[0].Generation != degradedSnap.Groups[0].Generation {
		t.Fatalf("active check sample update wrongly bumped Generation: %d -> %d", degradedSnap.Groups[0].Generation, afterActiveCheck.Groups[0].Generation)
	}
	waitHeard("active check sample", afterActiveCheck.PolicySequence)

	// 3. 1st higher-priority recovery confirmation MUST strictly advance PolicySequence and fire policyListener while keeping Generation unchanged!
	waitFallbackGroupParked(t, clock, sched, "parked before 1st recovery confirmation", nil)
	mu.Lock()
	outcomes[0] = ProbeOutcomeSuccess
	latencies[0] = 9 * time.Millisecond
	mu.Unlock()
	clock.Advance(DefaultPolicyFallbackRecoveryInterval)
	waitCondition(t, 3*time.Second, "member A 1st confirmation sample updated to 9 ms", func() bool {
		s, err := ReadPolicyGroups()
		return err == nil && s.Groups[0].Members[0].LatencyMs != nil && *s.Groups[0].Members[0].LatencyMs == 9
	})
	afterConf1, _ := ReadPolicyGroups()
	if afterConf1.Groups[0].State != PolicyGroupStateDegraded || afterConf1.Groups[0].Active == nil || *afterConf1.Groups[0].Active != 1 {
		t.Fatalf("expected group to remain degraded on B after 1st confirmation: %+v", afterConf1.Groups[0])
	}
	if afterConf1.PolicySequence <= afterActiveCheck.PolicySequence {
		t.Fatalf("1st recovery confirmation bypassed PolicySequence: %d -> %d", afterActiveCheck.PolicySequence, afterConf1.PolicySequence)
	}
	if afterConf1.Groups[0].Generation != afterActiveCheck.Groups[0].Generation {
		t.Fatalf("1st recovery confirmation wrongly bumped Generation: %d -> %d", afterActiveCheck.Groups[0].Generation, afterConf1.Groups[0].Generation)
	}
	waitHeard("1st recovery confirmation", afterConf1.PolicySequence)
}

// 18. Deferred transfer checks and passive-evidence probes that return non-failure / inconclusive
// outcomes apply clean backoff instead of spinning in a tight retry loop.
func TestPolicyFallbackDeferredTransferAndPassiveNonFailureBackoff(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 108)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 55, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var (
		mu              sync.Mutex
		ordinaryOutcome = ProbeOutcomeSuccess
		transferOutcome = ProbeOutcomeRateLimited
		ordinaryCalls   atomic.Int64
		transferCalls   atomic.Int64
	)
	timings := testFallbackTimings(clock, sched)
	timings.gap = time.Second
	timings.probeFunc = func(_ context.Context, _, _ int, _ string, probeType ProbeType, _ ProbePriority) (ProbeResult, error) {
		mu.Lock()
		o, tr := ordinaryOutcome, transferOutcome
		mu.Unlock()
		if probeType == ProbeTypeTransfer {
			transferCalls.Add(1)
			return ProbeResult{Outcome: tr, CompletedAt: clock.Now()}, nil
		}
		ordinaryCalls.Add(1)
		return ProbeResult{Outcome: o, Latency: 5 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})

	coreServerMu.Lock()
	ctrl := corePolicyFallback
	coreServerMu.Unlock()
	ctrl.mu.Lock()
	g := ctrl.groups[0]
	// Schedule a deferred suspected transfer check due in 1 s.
	g.suspected = true
	g.nextTransferAt = clock.Now().Add(time.Second)
	g.wake()
	ctrl.mu.Unlock()
	waitFallbackGroupParked(t, clock, sched, "parked awaiting deferred transfer", nil)

	// Fire deferred transfer -> returns ProbeOutcomeRateLimited; MUST NOT tight-loop!
	clock.Advance(time.Second)
	waitCondition(t, 3*time.Second, "1st deferred transfer ran", func() bool {
		return transferCalls.Load() == 1
	})
	waitFallbackGroupParked(t, clock, sched, "parked after rate-limited deferred transfer", nil)
	time.Sleep(40 * time.Millisecond)
	clock.Advance(500 * time.Millisecond) // < 1 s backoff
	time.Sleep(25 * time.Millisecond)
	if got := transferCalls.Load(); got != 1 {
		t.Fatalf("deferred transfer tight-looped before backoff elapsed: calls=%d, want 1", got)
	}

	// Switch to ProbeOutcomeInconclusive and advance past 1 s backoff -> runs exactly once more, then backs off again!
	mu.Lock()
	transferOutcome = ProbeOutcomeInconclusive
	mu.Unlock()
	clock.Advance(600 * time.Millisecond)
	waitCondition(t, 3*time.Second, "2nd deferred transfer ran after backoff", func() bool {
		return transferCalls.Load() == 2
	})
	waitFallbackGroupParked(t, clock, sched, "parked after inconclusive deferred transfer", nil)
	time.Sleep(40 * time.Millisecond)
	if got := transferCalls.Load(); got != 2 {
		t.Fatalf("inconclusive deferred transfer spun: calls=%d, want 2", got)
	}

	// Clear suspected transfer and verify passive-evidence non-failure respects gap (1 s) without tight retry!
	ctrl.mu.Lock()
	g.suspected, g.nextTransferAt = false, time.Time{}
	ctrl.mu.Unlock()
	mu.Lock()
	ordinaryOutcome = ProbeOutcomeRateLimited
	mu.Unlock()
	exitA.refuse()
	_, _ = policyDialThroughSOCKS(socksPort, "fallback.test", time.Second)
	ordBefore := ordinaryCalls.Load()
	clock.Advance(timings.tick)
	waitCondition(t, 3*time.Second, "passive-evidence probe ran once", func() bool {
		return ordinaryCalls.Load() > ordBefore
	})
	waitFallbackGroupParked(t, clock, sched, "parked after passive-evidence non-failure", nil)
	afterFirst := ordinaryCalls.Load()
	// Advancing less than gap (2 * 250 ms = 500 ms < 1 s) must NOT re-probe passive evidence!
	clock.Advance(timings.tick)
	waitFallbackGroupParked(t, clock, sched, "parked after 1st sub-gap tick", nil)
	clock.Advance(timings.tick)
	waitFallbackGroupParked(t, clock, sched, "parked after 2nd sub-gap tick", nil)
	time.Sleep(25 * time.Millisecond)
	if got := ordinaryCalls.Load(); got != afterFirst {
		t.Fatalf("passive-evidence non-failure retried before gap elapsed: calls=%d, want %d", got, afterFirst)
	}
	// Crossing the 1 s gap permits the next passive-evidence probe cleanly.
	clock.Advance(500 * time.Millisecond)
	waitCondition(t, 3*time.Second, "passive-evidence probe ran again once gap elapsed", func() bool {
		return ordinaryCalls.Load() == afterFirst+1
	})
}

// 19. Regression for R2 Item #2: a network change interrupting an in-flight stall failover
// retains A.stalled=true; if A's new-path ordinary probe then fails with reason "probe",
// failoverRound MUST still require 96,000-byte transfer confirmation on candidate B rather
// than activating B on a 204 alone.
func TestPolicyFallbackNetworkChangeDuringStallFailoverKeepsTransferRequirement(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 108)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 30, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}

	var (
		mu              sync.Mutex
		phase           = "init"
		bFailoverPaused = make(chan struct{})
		bFailoverOnce   sync.Once
		bTransferCalls  atomic.Int32
	)
	timings := testFallbackTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _ int, memberSlot int, _ string, probeType ProbeType, _ ProbePriority) (ProbeResult, error) {
		mu.Lock()
		p := phase
		mu.Unlock()
		switch p {
		case "init":
			if memberSlot == 0 {
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 5 * time.Millisecond, CompletedAt: clock.Now()}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("not needed")}, nil
		case "stall_inflight":
			if memberSlot == 0 && probeType == ProbeTypeOrdinary {
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 5 * time.Millisecond, CompletedAt: clock.Now()}, nil
			}
			if memberSlot == 0 && probeType == ProbeTypeTransfer {
				return ProbeResult{Outcome: ProbeOutcomeStalled, Err: errors.New("stalled")}, nil
			}
			if memberSlot == 1 {
				bFailoverOnce.Do(func() { close(bFailoverPaused) })
				<-ctx.Done()
				return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeCancelled}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("c down")}, nil
		case "after_net_change":
			if memberSlot == 0 {
				// New-path ordinary probe on A fails with reason "probe" (NOT "stalled").
				return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("a failed")}, nil
			}
			if memberSlot == 1 {
				if probeType == ProbeTypeOrdinary {
					return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 4 * time.Millisecond, CompletedAt: clock.Now()}, nil
				}
				bTransferCalls.Add(1)
				return ProbeResult{Outcome: ProbeOutcomeInconclusive, Err: errors.New("b transfer inconclusive")}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("c down")}, nil
		default: // "b_healthy"
			if memberSlot == 1 {
				if probeType == ProbeTypeTransfer {
					bTransferCalls.Add(1)
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 4 * time.Millisecond, CompletedAt: clock.Now()}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("down")}, nil
		}
	}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitFallbackGroupParked(t, clock, sched, "parked on A", nil)

	// Trigger stall on A -> marks A.stalled=true, enters failoverRound and pauses on B's probe.
	mu.Lock()
	phase = "stall_inflight"
	mu.Unlock()
	exitA.hangTraffic.Store(true)
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second) }()
	coreServerMu.Lock()
	ctrl := corePolicyFallback
	coreServerMu.Unlock()
	waitCondition(t, 3*time.Second, "passive silent flow exceeded stall threshold on A", func() bool {
		ctrl.mu.Lock()
		h := ctrl.groups[0].members[0].health
		cleared := ctrl.groups[0].members[0].clearedReal
		bal := ctrl.groups[0].balancer
		ctrl.mu.Unlock()
		if h == nil {
			return false
		}
		view := h.ViewOwner(proxyman.PolicyGroupHealthOwner(bal), cleared)
		reason, _, _ := evaluatePolicyHealthEvidence(view, cleared, ctrl.healthNow(), timings.stall)
		return reason == "silent"
	})
	clock.Advance(timings.tick)
	select {
	case <-bFailoverPaused:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for in-flight B failover probe after A stall")
	}

	// Switch phase BEFORE network change cancels B's probe: on the new path, A fails ordinary probe
	// with reason "probe", B passes 204 but returns inconclusive transfer, and C fails.
	mu.Lock()
	phase = "after_net_change"
	mu.Unlock()
	FailoverNetworkChanged()

	// Group MUST require transfer on B (bTransferCalls > 0) and fail closed to blocked rather than
	// activating B on 204 alone!
	waitPolicyGroupState(t, 4*time.Second, 0, "blocked after B inconclusive transfer", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Active == nil && g.Reason == "all_members_failed"
	})
	if got := bTransferCalls.Load(); got == 0 {
		t.Fatalf("failover after network change bypassed post-stall transfer check on B: transferCalls=%d", got)
	}

	// Once B passes transfer on the next recovery pass, B activates cleanly.
	mu.Lock()
	phase = "b_healthy"
	mu.Unlock()
	clock.Advance(DefaultPolicyFallbackRetryDelay)
	waitPolicyGroupState(t, 4*time.Second, 0, "B activates after passing transfer", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateDegraded && g.Active != nil && *g.Active == 1
	})
}

// 20. Regression for R2 Item #7: when a stalled member previously failed an ordinary probe
// (stalled=true, reason="probe", hasSample=false) during an already-running checking sweep,
// resetForNetworkChange restores reason="stalled" and MUST advance PolicySequence and notify.
func TestPolicyFallbackNetworkResetReasonChangeAdvancesPolicySequenceDuringChecking(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 109)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 40, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}

	inChecking := make(chan struct{})
	var inCheckingOnce sync.Once
	timings := testFallbackTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _ int, _ int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		inCheckingOnce.Do(func() { close(inChecking) })
		<-ctx.Done()
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeCancelled}, nil
	}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	select {
	case <-inChecking:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for initial checking sweep")
	}

	// Place member 0 into the exact state: stalled=true, reason="probe", hasSample=false,
	// failedAt=zero (no backoff left), while group 0 is already checking (exhausted=false).
	coreServerMu.Lock()
	ctrl := corePolicyFallback
	coreServerMu.Unlock()
	ctrl.mu.Lock()
	g := ctrl.groups[0]
	m0 := g.members[0]
	m0.stalled = true
	m0.reason = "probe"
	m0.failedAt = time.Time{}
	m0.hasSample = false
	g.checking = true
	g.exhausted = false
	ctrl.mu.Unlock()

	beforeSnap, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if beforeSnap.Groups[0].State != PolicyGroupStateChecking || beforeSnap.Groups[0].Members[0].Reason != "probe" {
		t.Fatalf("unexpected pre-reset snapshot: %+v", beforeSnap.Groups[0])
	}

	FailoverNetworkChanged()

	afterSnap, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if afterSnap.Groups[0].Members[0].Reason != "stalled" {
		t.Fatalf("post-reset member 0 reason = %q, want \"stalled\"", afterSnap.Groups[0].Members[0].Reason)
	}
	if afterSnap.PolicySequence <= beforeSnap.PolicySequence {
		t.Fatalf("PolicySequence did not advance on network-reset reason change: before=%d after=%d",
			beforeSnap.PolicySequence, afterSnap.PolicySequence)
	}
	if afterSnap.Groups[0].Generation != beforeSnap.Groups[0].Generation {
		t.Fatalf("group Generation changed on reason-only update: before=%d after=%d",
			beforeSnap.Groups[0].Generation, afterSnap.Groups[0].Generation)
	}
}

// 21. Regression for R2 Item #8: when passive silent-flow detection coincides with an already-due
// deferred transfer in the same stepActiveGroup invocation and the immediate transfer returns
// inconclusive (scheduling backoff), the deferred transfer branch MUST re-read live state and
// MUST NOT launch a second transfer in the same step.
func TestPolicyFallbackOverlappingPassiveAndDeferredTransferHonorsBackoff(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-proxy")
	directObs := newFallbackTestExit(t, "direct-observer")

	socksPort := freePort(t)
	cfg, manifest := makeOrderedFallbackFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 110)
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 23, 50, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	spec := PolicyFallbackSpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}

	var (
		ordinaryCalls atomic.Int32
		transferCalls atomic.Int32
	)
	timings := testFallbackTimings(clock, sched)
	timings.gap = time.Second
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, probeType ProbeType, _ ProbePriority) (ProbeResult, error) {
		if memberSlot != 0 {
			return ProbeResult{Outcome: ProbeOutcomeFailed, Err: errors.New("unused")}, nil
		}
		if probeType == ProbeTypeTransfer {
			transferCalls.Add(1)
			return ProbeResult{Outcome: ProbeOutcomeInconclusive, Err: errors.New("inconclusive")}, nil
		}
		ordinaryCalls.Add(1)
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 3 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}
	if err := startPolicyFallback(spec, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A active", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitFallbackGroupParked(t, clock, sched, "parked on A", nil)

	// Create passive silent-flow evidence on A while ALSO marking a deferred transfer already due
	// (with transferredAt zero so the passive branch invokes runSuspectedTransferCheck immediately).
	exitA.hangTraffic.Store(true)
	go func() { _, _ = policyDialThroughSOCKS(socksPort, "fallback.test", 2*time.Second) }()
	coreServerMu.Lock()
	ctrl := corePolicyFallback
	coreServerMu.Unlock()
	waitCondition(t, 3*time.Second, "passive silent flow exceeded stall threshold", func() bool {
		ctrl.mu.Lock()
		h := ctrl.groups[0].members[0].health
		cleared := ctrl.groups[0].members[0].clearedReal
		bal := ctrl.groups[0].balancer
		ctrl.mu.Unlock()
		if h == nil {
			return false
		}
		view := h.ViewOwner(proxyman.PolicyGroupHealthOwner(bal), cleared)
		reason, _, _ := evaluatePolicyHealthEvidence(view, cleared, ctrl.healthNow(), timings.stall)
		return reason == "silent"
	})

	ordBefore := ordinaryCalls.Load()
	ctrl.mu.Lock()
	g := ctrl.groups[0]
	g.members[0].askedAt = time.Time{}
	g.members[0].transferredAt = time.Time{}
	g.suspected = true
	g.nextTransferAt = clock.Now()
	g.wake()
	ctrl.mu.Unlock()

	waitCondition(t, 3*time.Second, "passive ordinary probe and immediate transfer ran", func() bool {
		return ordinaryCalls.Load() > ordBefore && transferCalls.Load() >= 1
	})
	waitFallbackGroupParked(t, clock, sched, "parked after overlapping transfer check", nil)

	if got := transferCalls.Load(); got != 1 {
		t.Fatalf("overlapping passive + deferred transfer ran %d times in one step, want 1", got)
	}

	// Advancing past the 1 s backoff allows the next transfer attempt cleanly.
	clock.Advance(time.Second)
	waitCondition(t, 3*time.Second, "deferred transfer retried after backoff", func() bool {
		return transferCalls.Load() == 2
	})
}
