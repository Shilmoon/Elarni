package xray

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/nodep"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/routing"
)

func makeLatencyTestFixture(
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
				map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-empty", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-unprep-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-ut", "domain": []string{"full:latency.test"}, "balancerTag": "elarni-policy-ut"},
				map[string]any{"type": "field", "ruleTag": "r-empty", "domain": []string{"full:empty-ut.test"}, "balancerTag": "elarni-policy-empty"},
				map[string]any{"type": "field", "ruleTag": "r-unprep", "domain": []string{"full:unprep-ut.test"}, "balancerTag": "elarni-policy-unprep-ut"},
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
				"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": true},
					map[string]any{"slot": 2, "tag": "elarni-policy-c", "prepared": true},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-empty", "strategy": "url-test",
				"members": []any{},
			},
			map[string]any{
				"slot": 2, "balancer": "elarni-policy-unprep-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-unprep", "prepared": false},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-ut"}, "group": 0},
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

func testLatencyTimings(clock *fakeProbeClock, sched *ProbeScheduler) policyLatencyTimings {
	return policyLatencyTimings{
		tick:           250 * time.Millisecond,
		stall:          120 * time.Millisecond,
		probe:          2 * time.Second,
		sweepInterval:  DefaultPolicyLatencySweepInterval,
		retryDelay:     DefaultPolicyLatencyRetryDelay,
		hold:           DefaultPolicyLatencyHold,
		minAbsGain:     DefaultPolicyLatencyMinAbsGain,
		minRelPercent:  DefaultPolicyLatencyMinRelPercent,
		gap:            250 * time.Millisecond,
		suspect:        5 * time.Second,
		maxSuspectWait: time.Minute,
		transfer:       nodep.TransferLimits{Total: time.Second, Idle: 120 * time.Millisecond, Pass: 96_000},
		maxQueueWait:   10 * time.Second,
		scheduler:      sched,
		clock:          clock,
	}
}

func startLatencyFixture(t *testing.T) (
	socksPort int,
	exitA, exitB, exitC, defaultObs, directObs *fallbackTestExit,
	initial PolicyGroupsSnapshot,
) {
	t.Helper()
	t.Cleanup(func() { _ = StopXray() })
	exitA = newFallbackTestExit(t, "exit-A")
	exitB = newFallbackTestExit(t, "exit-B")
	exitC = newFallbackTestExit(t, "exit-C")
	defaultObs = newFallbackTestExit(t, "default-obs")
	directObs = newFallbackTestExit(t, "direct-obs")
	socksPort = freePort(t)
	cfg, manifest := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 1)
	_, initial = startPolicyFixture(t, cfg, manifest)
	return
}

func latencyHTTPRequest(t *testing.T, socksPort int, host string) string {
	t.Helper()
	body, err := policyDialThroughSOCKS(socksPort, host, 3*time.Second)
	if err != nil {
		t.Fatalf("policyDialThroughSOCKS(%s): %v", host, err)
	}
	return body
}

func encodeLatencyFixture(t *testing.T, cfg, manifest map[string]any) (string, json.RawMessage) {
	t.Helper()
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	manifest["configDigest"] = policySHA256(string(cfgBytes))
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	return string(cfgBytes), manifestBytes
}

func waitActiveHealthReason(t *testing.T, ctrl *policyLatencyController, groupSlot, memberSlot int, wantReason string) {
	t.Helper()
	waitCondition(t, 3*time.Second, "passive health reason "+wantReason, func() bool {
		ctrl.mu.Lock()
		g := ctrl.groups[groupSlot]
		if g == nil || memberSlot < 0 || memberSlot >= len(g.members) {
			ctrl.mu.Unlock()
			return false
		}
		m := g.members[memberSlot]
		health, cleared, balancer, stall := m.health, m.clearedReal, g.balancer, ctrl.timings.stall
		ctrl.mu.Unlock()
		if health == nil {
			return false
		}
		view := health.ViewOwner(proxyman.PolicyGroupHealthOwner(balancer), cleared)
		reason, _, _ := evaluatePolicyHealthEvidence(view, cleared, ctrl.healthNow(), stall)
		return reason == wantReason
	})
}

func waitLatencyGroupParked(t *testing.T, clock *fakeProbeClock, sched *ProbeScheduler, desc string, cond func() bool) {
	t.Helper()
	waitFallbackGroupParked(t, clock, sched, desc, cond)
}

// 1. Exact integer hysteresis math boundaries (19/20/21 ms at 100 ms; 20% at 200 ms; abs floor at 50 ms; overflow safety).
func TestPolicyLatencyHysteresisExactIntegerBoundaries(t *testing.T) {
	minAbs := DefaultPolicyLatencyMinAbsGain
	minRel := DefaultPolicyLatencyMinRelPercent
	cases := []struct {
		name           string
		active, cand   time.Duration
		wantShouldMove bool
	}{
		{"100ms_vs_81ms_19ms_stays", 100 * time.Millisecond, 81 * time.Millisecond, false},
		{"100ms_vs_80ms_20ms_switches", 100 * time.Millisecond, 80 * time.Millisecond, true},
		{"100ms_vs_79ms_21ms_switches", 100 * time.Millisecond, 79 * time.Millisecond, true},
		{"200ms_vs_161ms_39ms_19.5pct_stays", 200 * time.Millisecond, 161 * time.Millisecond, false},
		{"200ms_vs_160ms_40ms_20pct_switches", 200 * time.Millisecond, 160 * time.Millisecond, true},
		{"200ms_vs_159ms_41ms_switches", 200 * time.Millisecond, 159 * time.Millisecond, true},
		{"50ms_vs_35ms_15ms_30pct_stays", 50 * time.Millisecond, 35 * time.Millisecond, false},
		{"50ms_vs_31ms_19ms_38pct_stays", 50 * time.Millisecond, 31 * time.Millisecond, false},
		{"50ms_vs_30ms_20ms_40pct_switches", 50 * time.Millisecond, 30 * time.Millisecond, true},
		{"15ms_vs_0ms_15ms_100pct_stays", 15 * time.Millisecond, 0, false},
		{"equal_latency_stays", 100 * time.Millisecond, 100 * time.Millisecond, false},
		{"slower_cand_stays", 100 * time.Millisecond, 150 * time.Millisecond, false},
		{"negative_inputs_rejected", -10 * time.Millisecond, 0, false},
		{"large_duration_no_overflow_switches", time.Duration(math.MaxInt64 / 2), time.Duration(math.MaxInt64 / 4), true},
		{"large_duration_no_overflow_stays", time.Duration(math.MaxInt64 / 2), time.Duration(math.MaxInt64/2 - math.MaxInt64/20), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := latencyImprovesOverActive(tc.active, tc.cand, minAbs, minRel); got != tc.wantShouldMove {
				t.Fatalf("latencyImprovesOverActive(%v, %v) = %v, want %v", tc.active, tc.cand, got, tc.wantShouldMove)
			}
		})
	}
}

// 2. End-to-end controlled 19/20/21 ms gains against 100 ms active + relative 20% boundaries
// (200 ms -> 161/160 ms; 50 ms -> 35/30 ms), verifying F5 policySequence vs groupGeneration and live traffic.
func TestPolicyLatencyControlledThresholdsAndRelativeBoundaries(t *testing.T) {
	socksPort, _, _, _, defaultObs, directObs, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var mu sync.Mutex
	latencies := map[int]time.Duration{
		0: 100 * time.Millisecond,
		1: 120 * time.Millisecond,
		2: 140 * time.Millisecond,
	}
	var sweepCount atomic.Int64

	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		mu.Lock()
		lat := latencies[memberSlot]
		mu.Unlock()
		if memberSlot == 0 {
			sweepCount.Add(1)
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lat, CompletedAt: clock.Now()}, nil
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatalf("startPolicyLatency failed: %v", err)
	}

	// Initial sweep selects slot 0 (100 ms); empty/unprepared groups stay blocked with zero probes.
	snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on slot 0", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if snap.Groups[1].State != PolicyGroupStateBlocked || snap.Groups[1].Reason != "empty_group" {
		t.Fatalf("empty group 1 state = %+v", snap.Groups[1])
	}
	if snap.Groups[2].State != PolicyGroupStateBlocked || snap.Groups[2].Reason != "no_available_members" {
		t.Fatalf("unprepared group 2 state = %+v", snap.Groups[2])
	}
	if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-A" {
		t.Fatalf("initial traffic = %q, want exit-A", got)
	}
	waitLatencyGroupParked(t, clock, sched, "parked after initial sweep", nil)

	runNextSweep := func(m0, m1, m2 time.Duration) PolicyGroupsSnapshot {
		mu.Lock()
		latencies[0], latencies[1], latencies[2] = m0, m1, m2
		mu.Unlock()
		before := sweepCount.Load()
		clock.Advance(DefaultPolicyLatencySweepInterval)
		waitCondition(t, 3*time.Second, "sweep completed", func() bool {
			return sweepCount.Load() > before
		})
		waitLatencyGroupParked(t, clock, sched, "parked after sweep", nil)
		s, err := ReadPolicyGroups()
		if err != nil {
			t.Fatalf("ReadPolicyGroups: %v", err)
		}
		return s
	}

	// 19 ms gain against 100 ms active (81 ms vs 100 ms) -> STAYS on slot 0, groupGeneration UNCHANGED, policySequence advances!
	genBefore := snap.Groups[0].Generation
	seqBefore := snap.PolicySequence
	s := runNextSweep(100*time.Millisecond, 81*time.Millisecond, 130*time.Millisecond)
	if *s.Groups[0].Active != 0 || s.Groups[0].Generation != genBefore {
		t.Fatalf("19 ms gain switched unexpectedly: active=%d gen=%d (want 0, %d)", *s.Groups[0].Active, s.Groups[0].Generation, genBefore)
	}
	if s.PolicySequence <= seqBefore {
		t.Fatalf("policySequence did not advance on updated samples: before=%d after=%d", seqBefore, s.PolicySequence)
	}
	if s.Groups[0].Members[1].LatencyMs == nil || *s.Groups[0].Members[1].LatencyMs != 81 {
		t.Fatalf("member 1 latencyMs = %v, want 81", s.Groups[0].Members[1].LatencyMs)
	}

	// Exact 20 ms gain against 100 ms active (80 ms vs 100 ms, 20%) -> SWITCHES to slot 1!
	s = runNextSweep(100*time.Millisecond, 80*time.Millisecond, 130*time.Millisecond)
	if *s.Groups[0].Active != 1 || s.Groups[0].Generation <= genBefore {
		t.Fatalf("20 ms gain did not switch to slot 1: %+v", s.Groups[0])
	}
	if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-B" {
		t.Fatalf("traffic after 20 ms switch = %q, want exit-B", got)
	}

	// 21 ms gain against 100 ms active (79 ms vs 100 ms) -> SWITCHES from slot 1 to slot 2!
	genBefore = s.Groups[0].Generation
	s = runNextSweep(110*time.Millisecond, 100*time.Millisecond, 79*time.Millisecond)
	if *s.Groups[0].Active != 2 || s.Groups[0].Generation <= genBefore {
		t.Fatalf("21 ms gain did not switch to slot 2: %+v", s.Groups[0])
	}

	// Relative 20% boundary at 200 ms active: 161 ms (39 ms = 19.5%) STAYS; 160 ms (40 ms = 20%) SWITCHES!
	genBefore = s.Groups[0].Generation
	s = runNextSweep(161*time.Millisecond, 210*time.Millisecond, 200*time.Millisecond)
	if *s.Groups[0].Active != 2 || s.Groups[0].Generation != genBefore {
		t.Fatalf("200 ms vs 161 ms (39 ms, 19.5%%) switched unexpectedly: %+v", s.Groups[0])
	}
	s = runNextSweep(160*time.Millisecond, 210*time.Millisecond, 200*time.Millisecond)
	if *s.Groups[0].Active != 0 || s.Groups[0].Generation <= genBefore {
		t.Fatalf("200 ms vs 160 ms (40 ms, 20%%) did not switch to slot 0: %+v", s.Groups[0])
	}

	// Absolute 20 ms floor at 50 ms active: 35 ms (15 ms = 30%) STAYS; 30 ms (20 ms = 40%) SWITCHES!
	genBefore = s.Groups[0].Generation
	s = runNextSweep(50*time.Millisecond, 35*time.Millisecond, 80*time.Millisecond)
	if *s.Groups[0].Active != 0 || s.Groups[0].Generation != genBefore {
		t.Fatalf("50 ms vs 35 ms (15 ms < 20 ms) switched unexpectedly: %+v", s.Groups[0])
	}
	s = runNextSweep(50*time.Millisecond, 30*time.Millisecond, 80*time.Millisecond)
	if *s.Groups[0].Active != 1 || s.Groups[0].Generation <= genBefore {
		t.Fatalf("50 ms vs 30 ms (20 ms, 40%%) did not switch to slot 1: %+v", s.Groups[0])
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unexpected leaks: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 3. Equal latency ties preserve user order (lower slot wins even when higher slot finishes first).
func TestPolicyLatencyTieBreakPreservesUserOrderEvenWhenHigherSlotFinishesFirst(t *testing.T) {
	_, _, _, _, _, _, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 10, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	slot1Done := make(chan struct{})
	var phase atomic.Int32 // 0 = initial tie (slot 0 == slot 1 == 80ms), 1 = periodic sweep tie (slot 1 == slot 2 == 40ms vs active 100ms)
	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(ctx context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if phase.Load() == 0 {
			switch memberSlot {
			case 1:
				// Slot 1 completes FIRST with 80 ms.
				select {
				case <-slot1Done:
				default:
					close(slot1Done)
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 80 * time.Millisecond, CompletedAt: clock.Now()}, nil
			case 0:
				// Slot 0 finishes AFTER slot 1, yet has the exact same 80 ms measured latency.
				select {
				case <-slot1Done:
				case <-ctx.Done():
					return ProbeResult{Outcome: ProbeOutcomeCancelled}, ctx.Err()
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 80 * time.Millisecond, CompletedAt: clock.Now()}, nil
			default:
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 120 * time.Millisecond, CompletedAt: clock.Now()}, nil
			}
		}
		// Periodic sweep: active slot 0 = 100 ms; challengers slot 1 and slot 2 BOTH tie at 40 ms,
		// with slot 2 returning before slot 1 -> slot 1 MUST win over slot 2!
		switch memberSlot {
		case 0:
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 100 * time.Millisecond, CompletedAt: clock.Now()}, nil
		case 2:
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 40 * time.Millisecond, CompletedAt: clock.Now()}, nil
		default:
			time.Sleep(10 * time.Millisecond)
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 40 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatalf("startPolicyLatency failed: %v", err)
	}

	snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial tie selects slot 0", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil
	})
	if *snap.Groups[0].Active != 0 {
		t.Fatalf("initial tie selected slot %d, want slot 0 (user order)", *snap.Groups[0].Active)
	}
	waitLatencyGroupParked(t, clock, sched, "parked after initial tie", nil)

	phase.Store(1)
	clock.Advance(DefaultPolicyLatencySweepInterval)
	snap = waitPolicyGroupState(t, 3*time.Second, 0, "challenger tie selects slot 1 over slot 2", func(g PolicyGroupStatus) bool {
		return g.Active != nil && *g.Active != 0
	})
	if *snap.Groups[0].Active != 1 {
		t.Fatalf("challenger tie selected slot %d, want slot 1 (user order)", *snap.Groups[0].Active)
	}
}

// 4. Oscillation resistance during the 60 s hold period: even a 50 ms / 50% faster challenger
// cannot switch until the full 60 s hold elapses, and switching resets the 60 s hold timer.
func TestPolicyLatencyHoldPeriodPreventsOscillation(t *testing.T) {
	socksPort, _, _, _, _, _, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 20, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var mu sync.Mutex
	latencies := map[int]time.Duration{
		0: 100 * time.Millisecond,
		1: 150 * time.Millisecond,
		2: 180 * time.Millisecond,
	}
	var sweeps atomic.Int64

	timings := testLatencyTimings(clock, sched)
	// Frequent 10 s sweeps with full 60 s hold explicitly stress hold enforcement.
	timings.sweepInterval = 10 * time.Second
	timings.hold = DefaultPolicyLatencyHold
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		mu.Lock()
		lat := latencies[memberSlot]
		mu.Unlock()
		if memberSlot == 0 {
			sweeps.Add(1)
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lat, CompletedAt: clock.Now()}, nil
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatalf("startPolicyLatency failed: %v", err)
	}

	snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on slot 0", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	gen0 := snap.Groups[0].Generation
	waitLatencyGroupParked(t, clock, sched, "parked after initial", nil)

	// Make slot 1 dramatically faster (50 ms vs 100 ms = 50 ms & 50% faster!) inside the 60 s hold.
	mu.Lock()
	latencies[0], latencies[1] = 100*time.Millisecond, 50*time.Millisecond
	mu.Unlock()

	for step := 1; step <= 5; step++ { // t = 10s, 20s, 30s, 40s, 50s (< 60s hold)
		before := sweeps.Load()
		clock.Advance(10 * time.Second)
		waitCondition(t, 3*time.Second, fmt.Sprintf("hold sweep %d", step), func() bool {
			return sweeps.Load() > before
		})
		waitLatencyGroupParked(t, clock, sched, "parked in hold", nil)
		cur, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
			t.Fatalf("switched prematurely during 60 s hold at t=%ds: %+v", step*10, cur.Groups[0])
		}
	}
	if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-A" {
		t.Fatalf("traffic during hold = %q, want exit-A", got)
	}

	// At t = 60 s (hold elapsed), sweep switches to slot 1 and resets selectedAt = 60 s!
	clock.Advance(10 * time.Second)
	snap = waitPolicyGroupState(t, 3*time.Second, 0, "switches to slot 1 once 60 s hold elapses", func(g PolicyGroupStatus) bool {
		return g.Active != nil && *g.Active == 1
	})
	gen1 := snap.Groups[0].Generation
	if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-B" {
		t.Fatalf("traffic after hold switch = %q, want exit-B", got)
	}
	waitLatencyGroupParked(t, clock, sched, "parked after switch to slot 1", nil)

	// Immediately invert latencies: slot 0 is now 10 ms vs slot 1's 50 ms (40 ms & 80% faster!).
	// Because switching reset selectedAt, slot 1 MUST hold for a fresh 60 s (no oscillation!).
	mu.Lock()
	latencies[0], latencies[1] = 10*time.Millisecond, 50*time.Millisecond
	mu.Unlock()
	for step := 1; step <= 5; step++ { // t = 70s..110s (10s..50s after switch)
		before := sweeps.Load()
		clock.Advance(10 * time.Second)
		waitCondition(t, 3*time.Second, fmt.Sprintf("post-switch hold sweep %d", step), func() bool {
			return sweeps.Load() > before
		})
		waitLatencyGroupParked(t, clock, sched, "parked in second hold", nil)
		cur, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if *cur.Groups[0].Active != 1 || cur.Groups[0].Generation != gen1 {
			t.Fatalf("oscillated back to slot %d during fresh 60 s hold at +%ds", *cur.Groups[0].Active, step*10)
		}
	}

	// At t = 120 s (+60 s since switching to slot 1), slot 0 wins cleanly.
	clock.Advance(10 * time.Second)
	waitPolicyGroupState(t, 3*time.Second, 0, "switches to slot 0 after fresh 60 s hold", func(g PolicyGroupStatus) bool {
		return g.Active != nil && *g.Active == 0
	})
}

// 5. Hold bypass on confirmed active failure AND confirmed 96,000-byte stall inside the 60 s hold,
// preserving healthy idle connections on stall reaping and choosing the lowest-latency working candidate.
func TestPolicyLatencyHoldBypassOnActiveFailureAndStallPreservesIdleConnections(t *testing.T) {
	// Part A: Confirmed active failure inside the 60 s hold bypasses hold immediately and picks lowest-latency candidate (C over B).
	t.Run("active_failure_bypasses_hold", func(t *testing.T) {
		socksPort, _, _, _, defaultObs, directObs, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 30, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		var aDown atomic.Bool
		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			if memberSlot == 0 && aDown.Load() {
				return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
			}
			lats := []time.Duration{40 * time.Millisecond, 90 * time.Millisecond, 55 * time.Millisecond}
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
		}
		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

		// Only 5 s into the 60 s hold, A fails and an explicit check detects it -> MUST bypass hold immediately and choose C (55 ms < B's 90 ms)!
		clock.Advance(5 * time.Second)
		aDown.Store(true)
		if err := CheckPolicyLatencyGroup(0); err != nil {
			t.Fatalf("CheckPolicyLatencyGroup: %v", err)
		}
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "hold bypassed to fastest C", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
		})
		if snap.Groups[0].Members[0].State != PolicyMemberStateUnavailable {
			t.Fatalf("failed member 0 status = %+v, want unavailable", snap.Groups[0].Members[0])
		}
		if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-C" {
			t.Fatalf("traffic after hold bypass = %q, want exit-C", got)
		}
		if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
			t.Fatalf("unexpected leaks: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
		}
	})

	// Part B: Confirmed 96,000-byte stall inside the 60 s hold bypasses hold, skips stalled B even if B's 204 is faster,
	// selects transfer-confirmed C, and reaps stalled flow on A while preserving healthy idle flow on A!
	t.Run("confirmed_stall_bypasses_hold_and_preserves_idle", func(t *testing.T) {
		socksPort, exitA, exitB, exitC, defaultObs, directObs, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 35, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		// Make exitA initially fastest (via slightly delayed B/C), while B will stall on 96 KB transfers.
		exitB.probeDelayMs.Store(15)
		exitC.probeDelayMs.Store(35)
		exitB.stallTransfer.Store(true)

		spec := PolicyLatencySpec{
			Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
			Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
		}
		if err := startPolicyLatency(spec, testLatencyTimings(clock, sched)); err != nil {
			t.Fatal(err)
		}
		waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})

		// Open two long-lived HOLD connections on A: one stays healthy idle, the other will hang silently.
		idleConn, idleBr, greeting := openHoldThroughSOCKS(t, socksPort, "latency.test")
		if greeting != "ready exit-A" {
			t.Fatalf("idle HOLD greeting = %q, want ready exit-A", greeting)
		}
		stalledConn, stalledBr, greeting2 := openHoldThroughSOCKS(t, socksPort, "latency.test")
		if greeting2 != "ready exit-A" {
			t.Fatalf("stalled HOLD greeting = %q, want ready exit-A", greeting2)
		}

		// Still well inside the 60 s hold (t = 2 s): A starts stalling 96 KB transfers and hanging new/written traffic
		// while small 204 probes still succeed on A!
		exitA.stallTransfer.Store(true)
		exitA.hangTraffic.Store(true)
		if _, err := io.WriteString(stalledConn, "trigger-stall\n"); err != nil {
			t.Fatalf("write stalledConn: %v", err)
		}

		// Wait deterministically until passive health observes silence (> 120 ms stall threshold).
		ctrl := corePolicyLatency
		if ctrl == nil {
			t.Fatal("corePolicyLatency is nil")
		}
		waitActiveHealthReason(t, ctrl, 0, 0, "silent")
		exitA.hangTraffic.Store(false) // Let idleConn remain echoable once reaping completes!
		clock.Advance(2 * time.Second)

		// Controller detects A's silent stall via 96 KB transfer, bypasses 60 s hold, tries B (faster 204 but stalls on 96 KB!),
		// skips B as stalled, confirms C via 96 KB transfer, and activates C!
		snap := waitPolicyGroupState(t, 5*time.Second, 0, "stall bypass selects transfer-confirmed C", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
		})
		if snap.Groups[0].Members[0].State != PolicyMemberStateUnavailable || snap.Groups[0].Members[0].Reason != "stalled" {
			t.Fatalf("stalled member 0 status = %+v, want unavailable/stalled", snap.Groups[0].Members[0])
		}
		if snap.Groups[0].Members[1].State != PolicyMemberStateUnavailable || snap.Groups[0].Members[1].Reason != "stalled" {
			t.Fatalf("stalled member 1 status = %+v, want unavailable/stalled", snap.Groups[0].Members[1])
		}
		if exitA.transferHits.Load() == 0 || exitB.transferHits.Load() == 0 || exitC.transferHits.Load() == 0 {
			t.Fatalf("expected 96 KB transfer checks on A/B/C, got A=%d B=%d C=%d",
				exitA.transferHits.Load(), exitB.transferHits.Load(), exitC.transferHits.Load())
		}

		// Stalled flow on A MUST have been reaped while the healthy idle flow on A MUST survive!
		_ = stalledConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := stalledBr.ReadString('\n'); err == nil {
			t.Fatal("expected stalled connection on A to be reaped, but read succeeded")
		}
		if reply, err := echoHoldLine(idleConn, idleBr, "still-alive", 2*time.Second); err != nil || reply != "still-alive" {
			t.Fatalf("healthy idle connection on A did not survive stall reaping: reply=%q err=%v", reply, err)
		}
		if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-C" {
			t.Fatalf("new traffic after stall failover = %q, want exit-C", got)
		}
		if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
			t.Fatalf("unexpected leaks: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
		}
	})
}

// 6. Delayed failure and stale results after network change or compatible reload are strictly discarded.
func TestPolicyLatencyStaleResultsDiscardedOnNetworkChangeAndReload(t *testing.T) {
	t.Run("network_change_discards_in_flight_faster_winner", func(t *testing.T) {
		_, _, _, _, _, _, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 40, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		sweepEntered := make(chan struct{})
		releaseStale := make(chan struct{})
		var sweepPhase atomic.Int32 // 0 = initial, 1 = gated sweep on netEpoch 0, 2 = post-network-change netEpoch 1
		var enterOnce sync.Once

		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			switch sweepPhase.Load() {
			case 0:
				lats := []time.Duration{100 * time.Millisecond, 140 * time.Millisecond, 160 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			case 1:
				if memberSlot == 1 {
					enterOnce.Do(func() { close(sweepEntered) })
					<-releaseStale
					// Deliberately return a super-fast 10 ms result from the OLD epoch even though ctx was cancelled!
					return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 10 * time.Millisecond, CompletedAt: clock.Now()}, nil
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 100 * time.Millisecond, CompletedAt: clock.Now()}, nil
			default:
				// Post network change: A is fast (60 ms), B is slow (200 ms).
				lats := []time.Duration{60 * time.Millisecond, 200 * time.Millisecond, 220 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			}
		}

		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		gen0 := snap.Groups[0].Generation
		waitLatencyGroupParked(t, clock, sched, "parked after initial", nil)

		// Trigger periodic sweep on netEpoch=0 where B will try to return a stale 10 ms winner.
		sweepPhase.Store(1)
		clock.Advance(DefaultPolicyLatencySweepInterval)
		<-sweepEntered

		// Network changes while old sweep is in flight -> bumps netEpoch=1!
		sweepPhase.Store(2)
		FailoverNetworkChanged()
		close(releaseStale)

		// Wait for post-network-change verification of A to complete and confirm stale B (10 ms) NEVER committed!
		waitCondition(t, 3*time.Second, "post-network-change A verified", func() bool {
			cur, err := ReadPolicyGroups()
			return err == nil && cur.Groups[0].Members[0].LatencyMs != nil && *cur.Groups[0].Members[0].LatencyMs == 60
		})
		cur, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
			t.Fatalf("stale pre-network-change winner committed: %+v (want active=0 gen=%d)", cur.Groups[0], gen0)
		}
		if cur.Groups[0].Members[1].LatencyMs != nil {
			t.Fatalf("stale pre-network-change sample for member 1 leaked after network change: %v", *cur.Groups[0].Members[1].LatencyMs)
		}
	})

	t.Run("compatible_reload_discards_stale_winner_and_resumes_failed_active_failover", func(t *testing.T) {
		t.Cleanup(func() { _ = StopXray() })
		exitA := newFallbackTestExit(t, "exit-A")
		exitB := newFallbackTestExit(t, "exit-B")
		exitC := newFallbackTestExit(t, "exit-C")
		defaultObs := newFallbackTestExit(t, "default-obs")
		directObs := newFallbackTestExit(t, "direct-obs")
		socksPort := freePort(t)
		cfg1, manifest1 := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 1)
		_, initial := startPolicyFixture(t, cfg1, manifest1)

		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 45, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		sweepEntered := make(chan struct{})
		releaseStale := make(chan struct{})
		var phase atomic.Int32
		var enterOnce sync.Once

		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			switch phase.Load() {
			case 0:
				lats := []time.Duration{100 * time.Millisecond, 140 * time.Millisecond, 160 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			case 1:
				if memberSlot == 1 {
					enterOnce.Do(func() { close(sweepEntered) })
					<-releaseStale
					return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 15 * time.Millisecond, CompletedAt: clock.Now()}, nil
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 100 * time.Millisecond, CompletedAt: clock.Now()}, nil
			default:
				// After reload: A fails, C (50 ms) beats B (90 ms).
				if memberSlot == 0 {
					return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
				}
				lats := []time.Duration{0, 90 * time.Millisecond, 50 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			}
		}

		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		gen0 := snap.Groups[0].Generation
		waitLatencyGroupParked(t, clock, sched, "parked after initial", nil)

		// Start sweep on revision 1 that would switch to B (15 ms), then commit compatible reload to revision 2!
		phase.Store(1)
		clock.Advance(DefaultPolicyLatencySweepInterval)
		<-sweepEntered

		cfg2, manifest2 := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 2)
		cfgJSON2, manifestRaw2 := encodeLatencyFixture(t, cfg2, manifest2)
		if _, err := ReloadRoutingWithPolicy(cfgJSON2, manifestRaw2, initial.Session, 1); err != nil {
			t.Fatalf("ReloadRoutingWithPolicy(rev 2): %v", err)
		}
		close(releaseStale)
		waitLatencyGroupParked(t, clock, sched, "parked after stale rev 1 sweep aborted", nil)

		cur, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if cur.Revision != 2 || *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
			t.Fatalf("stale pre-reload winner mutated rev 2: %+v (want active=0 gen=%d)", cur.Groups[0], gen0)
		}

		// Now mark retained active A as already failed before reload to rev 3 -> reload MUST resume failover immediately!
		ctrl := corePolicyLatency
		ctrl.mu.Lock()
		ctrl.groups[0].members[0].recordFailure("probe", false, time.Time{}, 0, clock.Now())
		ctrl.mu.Unlock()
		phase.Store(2)

		cfg3, manifest3 := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 3)
		cfgJSON3, manifestRaw3 := encodeLatencyFixture(t, cfg3, manifest3)
		if _, err := ReloadRoutingWithPolicy(cfgJSON3, manifestRaw3, initial.Session, 2); err != nil {
			t.Fatalf("ReloadRoutingWithPolicy(rev 3): %v", err)
		}
		waitPolicyGroupState(t, 3*time.Second, 0, "reload resumed failover to fastest C", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
		})
	})
}

// 7. Queue timeout / rate-limited / cancelled probes supply NO failure evidence AND
// queue wait time is strictly excluded from measured latency!
func TestPolicyLatencyNonFailureEvidenceAndQueueDelayExcluded(t *testing.T) {
	t.Run("non_failure_outcomes_never_evict_or_mark_failed", func(t *testing.T) {
		_, _, _, _, _, _, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 50, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		var mode atomic.Int32 // 0=initial, 1=queue_timeout, 2=rate_limited, 3=cancelled, 4=inconclusive
		var calls atomic.Int64
		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			calls.Add(1)
			switch mode.Load() {
			case 0:
				lats := []time.Duration{80 * time.Millisecond, 100 * time.Millisecond, 120 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			case 1:
				return ProbeResult{Outcome: ProbeOutcomeQueueTimeout, Err: ErrProbeQueueTimeout}, nil
			case 2:
				return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}, nil
			case 3:
				return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeCancelled}, nil
			default:
				return ProbeResult{Outcome: ProbeOutcomeInconclusive}, nil
			}
		}

		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		gen0 := snap.Groups[0].Generation
		waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

		for m := int32(1); m <= 4; m++ {
			mode.Store(m)
			before := calls.Load()
			clock.Advance(DefaultPolicyLatencySweepInterval)
			waitCondition(t, 3*time.Second, fmt.Sprintf("non-failure sweep mode %d", m), func() bool {
				return calls.Load() >= before+3
			})
			waitLatencyGroupParked(t, clock, sched, "parked after non-failure sweep", nil)
			cur, err := ReadPolicyGroups()
			if err != nil {
				t.Fatal(err)
			}
			if cur.Groups[0].State != PolicyGroupStateReady || *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
				t.Fatalf("non-failure mode %d evicted healthy active: %+v", m, cur.Groups[0])
			}
			for j, mem := range cur.Groups[0].Members {
				if mem.State == PolicyMemberStateUnavailable {
					t.Fatalf("non-failure mode %d marked member %d unavailable: %+v", m, j, mem)
				}
			}
		}
	})

	// Real ProbeScheduler queue wait (500 ms spacing on shared host key!) is strictly excluded from Latency!
	t.Run("queue_wait_strictly_excluded_from_latency", func(t *testing.T) {
		t.Cleanup(func() { _ = StopXray() })
		exitA := newFallbackTestExit(t, "exit-A")
		exitB := newFallbackTestExit(t, "exit-B")
		exitC := newFallbackTestExit(t, "exit-C")
		defaultObs := newFallbackTestExit(t, "default-obs")
		directObs := newFallbackTestExit(t, "direct-obs")
		socksPort := freePort(t)
		cfg, manifest := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 1)
		// Group 0 uses only A and B, both on 127.0.0.1 (sharing the resolved IP key for 500 ms spacing).
		manifest["groups"] = []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": true},
				},
			},
			map[string]any{"slot": 1, "balancer": "elarni-policy-empty", "strategy": "url-test", "members": []any{}},
			map[string]any{"slot": 2, "balancer": "elarni-policy-unprep-ut", "strategy": "url-test", "members": []any{
				map[string]any{"slot": 0, "tag": "elarni-policy-unprep", "prepared": false},
			}},
		}
		manifest["owners"] = []any{
			map[string]any{"tag": "elarni-policy-a", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-b", "group": 0, "member": 1},
		}
		_, initial := startPolicyFixture(t, cfg, manifest)

		clock := newFakeProbeClock(time.Date(2026, 12, 16, 12, 55, 0, 0, time.UTC))
		// Real ProbeScheduler with 500 ms spacing & per-key concurrency 1 so the second member MUST queue >= 500 ms!
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            initial.Session,
			MaxGlobalConcurrency: 2,
			MaxPerKeyConcurrency: 1,
			MinKeySpacing:        DefaultProbeKeySpacing,
			DefaultMaxQueueWait:  10 * time.Second,
			Clock:                clock,
		})
		t.Cleanup(sched.Stop)

		// Advance fake clock inside ProbeScheduler's callback via a deterministic probeFunc backed by sched.Run!
		var sawQueueWait atomic.Int64
		bAdmitted := make(chan struct{})
		bDone := make(chan struct{})
		bothSubmitted := make(chan struct{})
		var subCount atomic.Int32
		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(ctx context.Context, _ int, memberSlot int, targetURL string, probeType ProbeType, prio ProbePriority) (ProbeResult, error) {
			// Ensure member 1 (slower 90 ms) admits FIRST so member 0 (faster 50 ms) queues 500 ms behind it!
			if memberSlot == 0 {
				select {
				case <-bAdmitted:
				case <-ctx.Done():
					return ProbeResult{Outcome: ProbeOutcomeCancelled}, ctx.Err()
				}
			}
			req := ProbeRequest{
				Keys:           []string{"127.0.0.1"},
				Priority:       prio,
				NetworkTimeout: 3 * time.Second,
				MaxQueueWait:   10 * time.Second,
				Compat: ProbeCompatibility{
					EffectiveServerIdentity: fmt.Sprintf("member-%d", memberSlot),
					ProbeTarget:             targetURL,
					ProbeType:               probeType,
				},
			}
			res := sched.Run(ctx, req, func(runCtx context.Context, adm ProbeAdmission) ProbeRunResult {
				if memberSlot == 1 {
					close(bAdmitted)
					// Wait until member 0 is queued behind B, then advance fake clock by B's 90 ms network latency.
					deadline := time.Now().Add(2 * time.Second)
					for sched.Stats().Queued < 1 && time.Now().Before(deadline) && runCtx.Err() == nil {
						time.Sleep(2 * time.Millisecond)
					}
					clock.Advance(90 * time.Millisecond)
					close(bDone)
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				}
				sawQueueWait.Store(int64(adm.QueueWait))
				// Member 0's admitted network latency is only 50 ms (strictly faster than B's 90 ms!),
				// even though member 0 waited 500 ms in the queue!
				clock.Advance(50 * time.Millisecond)
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
			if subCount.Add(1) == 2 {
				close(bothSubmitted)
			}
			return res, nil
		}

		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		select {
		case <-bDone:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for member 1 probe to complete")
		}
		waitCondition(t, 3*time.Second, "member 0 queued awaiting 500 ms spacing", func() bool {
			st := sched.Stats()
			return st.InFlight == 0 && st.Queued >= 1
		})
		clock.Advance(DefaultProbeKeySpacing)
		select {
		case <-bothSubmitted:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for both probes to finish")
		}
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "A wins despite 500 ms queue wait", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil
		})
		if sawQueueWait.Load() < int64(DefaultProbeKeySpacing) {
			t.Fatalf("expected member 0 queueWait >= 500ms, got %v", time.Duration(sawQueueWait.Load()))
		}
		if *snap.Groups[0].Active != 0 {
			t.Fatalf("active = %d, want 0 (50 ms admitted latency must beat 90 ms despite 500 ms queue delay)", *snap.Groups[0].Active)
		}
		if snap.Groups[0].Members[0].LatencyMs == nil || *snap.Groups[0].Members[0].LatencyMs != 50 {
			t.Fatalf("member 0 reported latencyMs = %v, want 50 (queue delay leaked into latency!)", snap.Groups[0].Members[0].LatencyMs)
		}
		if snap.Groups[0].Members[1].LatencyMs == nil || *snap.Groups[0].Members[1].LatencyMs != 90 {
			t.Fatalf("member 1 reported latencyMs = %v, want 90", snap.Groups[0].Members[1].LatencyMs)
		}
	})
}

// 8. Shared samples across two url-test groups referencing the same physical server (even under
// separate F1 outbound tags): ProbeScheduler coalesces/reuses so physical probe count == 1!
func TestPolicyLatencySharedSamplesAcrossGroups(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	sharedExit := newFallbackTestExit(t, "shared-exit")
	altExit1 := newFallbackTestExit(t, "alt-1")
	altExit2 := newFallbackTestExit(t, "alt-2")
	defaultObs := newFallbackTestExit(t, "default-obs")
	directObs := newFallbackTestExit(t, "direct-obs")
	socksPort := freePort(t)

	// Hold sharedExit briefly so both groups overlap in flight and coalesce cleanly onto 1 physical probe.
	gate := make(chan struct{})
	firstHit := make(chan struct{})
	var hitOnce sync.Once
	sharedExit.setProbeGate(gate, func(string) {
		hitOnce.Do(func() { close(firstHit) })
	})
	altExit1.probeDelayMs.Store(40)
	altExit2.probeDelayMs.Store(40)

	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directObs.address}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			// Two distinct F1 outbound tags pointing to the EXACT SAME effective physical server!
			map[string]any{"tag": "elarni-policy-g0-shared", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": sharedExit.port}},
			map[string]any{"tag": "elarni-policy-g0-alt", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": altExit1.port}},
			map[string]any{"tag": "elarni-policy-g1-shared", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": sharedExit.port}},
			map[string]any{"tag": "elarni-policy-g1-alt", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": altExit2.port}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-g0", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-g0", "domain": []string{"full:g0.test"}, "balancerTag": "elarni-policy-g0"},
				map[string]any{"type": "field", "ruleTag": "r-g1", "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-g1"},
				map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
			},
		},
	}
	manifest := map[string]any{
		"version": 1, "revision": 1, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{
				"slot": 0, "balancer": "elarni-policy-g0", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-g0-shared", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-g0-alt", "prepared": true},
				},
			},
			map[string]any{
				"slot": 1, "balancer": "elarni-policy-g1", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-g1-shared", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-g1-alt", "prepared": true},
				},
			},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-g0"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-g1"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-g0-shared", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-g0-alt", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-g1-shared", "group": 1, "member": 0},
			map[string]any{"tag": "elarni-policy-g1-alt", "group": 1, "member": 1},
		},
	}
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	if err := startPolicyLatency(
		PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}},
		testLatencyTimings(clock, sched),
	); err != nil {
		t.Fatal(err)
	}

	<-firstHit
	// Wait briefly so the second group either coalesces in-flight or hits the 5 s fresh cache on release.
	time.Sleep(30 * time.Millisecond)
	close(gate)

	waitPolicyGroupState(t, 3*time.Second, 0, "group 0 ready", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil
	})
	waitPolicyGroupState(t, 3*time.Second, 1, "group 1 ready", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil
	})

	if hits := sharedExit.probe204Hits.Load(); hits != 1 {
		t.Fatalf("sharedExit physical probe count = %d, want 1 (cross-group ProbeScheduler sample sharing failed)", hits)
	}
}

// 9. All-members-failed exhaustion -> blocked (zero leaks to Default/Direct) -> live recovery
// without core restart, including post-stall 96,000-byte confirmation picking lowest-latency recovered member.
func TestPolicyLatencyExhaustionBlockedAndLiveRecovery(t *testing.T) {
	socksPort, exitA, exitB, exitC, defaultObs, directObs, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 10, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	// Start with all three exits down -> group MUST exhaust to blocked (all_members_failed).
	exitA.down.Store(true)
	exitB.down.Store(true)
	exitC.down.Store(true)

	spec := PolicyLatencySpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyLatency(spec, testLatencyTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	snap := waitPolicyGroupState(t, 3*time.Second, 0, "exhausted to blocked", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed" && g.Active == nil
	})
	if snap.Groups[0].Active != nil {
		t.Fatalf("exhausted group unexpectedly has active member: %+v", snap.Groups[0])
	}
	waitLatencyGroupParked(t, clock, sched, "parked in exhausted backoff", nil)

	// Traffic matching the group MUST fail closed to blackhole with ZERO leaks to Default or Direct!
	if body, dialErr := policyDialThroughSOCKS(socksPort, "latency.test", 2*time.Second); dialErr == nil {
		t.Fatalf("blocked group leaked reply %q", body)
	}
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("blocked group leaked traffic: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}

	// Bring B (slower 45 ms on fake clock) and C (0 ms on fake clock) back up, then advance 30 s retry delay
	// -> live recovery picks C without restart!
	bHit := make(chan struct{})
	bRelease := make(chan struct{})
	var bOnce sync.Once
	exitB.setProbeGate(bRelease, func(path string) {
		if path == "/generate_204" {
			bOnce.Do(func() { close(bHit) })
		}
	})
	exitB.down.Store(false)
	exitC.down.Store(false)

	// Advancing only 20 s (< 30 s retry delay) MUST NOT retry early.
	clock.Advance(20 * time.Second)
	waitLatencyGroupParked(t, clock, sched, "still in 30 s retry backoff", nil)
	if exitB.probe204Hits.Load() != 0 || exitC.probe204Hits.Load() != 0 {
		t.Fatalf("re-probed before 30 s retry delay: B=%d C=%d", exitB.probe204Hits.Load(), exitC.probe204Hits.Load())
	}

	// Complete the 30 s retry backoff; hold B until A/C complete, then advance fake clock by 45 ms so B's
	// measured latency is 45 ms vs C's 0 ms -> recovers live to fastest C!
	clock.Advance(10 * time.Second)
	select {
	case <-bHit:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for blocked recovery probe on B")
	}
	waitCondition(t, 3*time.Second, "C finished while B still in flight", func() bool {
		return exitC.probe204Hits.Load() >= 1 && sched.Stats().InFlight == 1
	})
	clock.Advance(45 * time.Millisecond)
	close(bRelease)
	exitB.setProbeGate(nil, nil)

	snap = waitPolicyGroupState(t, 3*time.Second, 0, "live recovery selects fastest C", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
	})
	if snap.Groups[0].Members[1].LatencyMs == nil || *snap.Groups[0].Members[1].LatencyMs < 45 {
		t.Fatalf("expected B latencyMs >= 45, got %v", snap.Groups[0].Members[1].LatencyMs)
	}
	if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-C" {
		t.Fatalf("traffic after live recovery = %q, want exit-C", got)
	}

	// Now simulate post-stall exhaustion on C (all remaining exits stalled/down), then verify
	// a small 204 alone CANNOT clear the stall during blocked recovery until 96,000-byte transfer passes!
	exitB.down.Store(true)
	stalledConn, _, greeting := openHoldThroughSOCKS(t, socksPort, "latency.test")
	if greeting != "ready exit-C" {
		t.Fatalf("HOLD greeting = %q, want ready exit-C", greeting)
	}
	exitC.stallTransfer.Store(true)
	exitC.hangTraffic.Store(true)
	_, _ = io.WriteString(stalledConn, "stall-c\n")
	waitActiveHealthReason(t, corePolicyLatency, 0, 2, "silent")
	clock.Advance(2 * time.Second)
	waitPolicyGroupState(t, 5*time.Second, 0, "exhausted after C stall", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed"
	})
	waitLatencyGroupParked(t, clock, sched, "parked after post-stall exhaustion", nil)

	// Keep C stalling 96 KB transfers while its 204 succeeds -> MUST remain blocked after 30 s retry!
	exitC.hangTraffic.Store(false)
	transfersBefore := exitC.transferHits.Load()
	clock.Advance(DefaultPolicyLatencyRetryDelay)
	waitCondition(t, 3*time.Second, "post-stall blocked recovery ran transfer check", func() bool {
		return exitC.transferHits.Load() > transfersBefore
	})
	waitLatencyGroupParked(t, clock, sched, "still blocked while transfer stalls", nil)
	if cur, err := ReadPolicyGroups(); err != nil || cur.Groups[0].State != PolicyGroupStateBlocked {
		t.Fatalf("small 204 alone cleared post-stall blocked state: %+v err=%v", cur.Groups[0], err)
	}

	// Fix C's 96 KB transfer and advance 30 s -> recovers live!
	exitC.stallTransfer.Store(false)
	clock.Advance(DefaultPolicyLatencyRetryDelay)
	waitPolicyGroupState(t, 3*time.Second, 0, "recovers live once 96 KB transfer passes", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
	})
	if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
		t.Fatalf("unexpected leaks across full recovery cycle: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
	}
}

// 10. Multi-target comparability: a challenger succeeding only on target 0 NEVER beats an active member
// measured on target 1, and is not falsely marked failed when it succeeded on target 0.
func TestPolicyLatencyMultiTargetRequiresComparableTarget(t *testing.T) {
	_, _, _, _, _, _, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 20, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var sweep atomic.Int32
	var t1ActiveCalls atomic.Int64
	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, targetURL string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if sweep.Load() == 0 {
			// Initial sweep: slot 0 wins on T0 (100 ms vs 150 ms / 180 ms).
			lats := []time.Duration{100 * time.Millisecond, 150 * time.Millisecond, 180 * time.Millisecond}
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
		}
		// Periodic sweep:
		// - On T0: active (slot 0) fails, challenger slot 1 succeeds in 10 ms (fast, but on T0!), slot 2 fails.
		// - On T1: active (slot 0) succeeds in 100 ms, challenger slot 1 fails T1, challenger slot 2 succeeds in 90 ms (only 10 ms gain).
		if targetURL == "http://t0.test/204" {
			if memberSlot == 1 {
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 10 * time.Millisecond, CompletedAt: clock.Now()}, nil
			}
			return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
		}
		if memberSlot == 0 {
			t1ActiveCalls.Add(1)
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 100 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
		if memberSlot == 2 {
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 90 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
		return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
	}

	spec := PolicyLatencySpec{
		Targets: []FailoverTarget{{URL: "http://t0.test/204"}, {URL: "http://t1.test/204"}},
	}
	if err := startPolicyLatency(spec, timings); err != nil {
		t.Fatal(err)
	}
	snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on slot 0", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	gen0 := snap.Groups[0].Generation
	waitLatencyGroupParked(t, clock, sched, "parked after initial", nil)

	sweep.Store(1)
	clock.Advance(DefaultPolicyLatencySweepInterval)
	waitCondition(t, 3*time.Second, "T1 sweep ran", func() bool { return t1ActiveCalls.Load() > 0 })
	waitLatencyGroupParked(t, clock, sched, "parked after multi-target sweep", nil)

	cur, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
		t.Fatalf("non-comparable T0 measurement switched active away from T1: %+v", cur.Groups[0])
	}
	if cur.Groups[0].Members[1].State == PolicyMemberStateUnavailable {
		t.Fatalf("member 1 succeeded on T0 yet was wrongly marked unavailable: %+v", cur.Groups[0].Members[1])
	}
}

// 11. Teardown & goroutine leak discipline + F5 independence from global Recovery & concurrent stop.
func TestPolicyLatencyStopNoGoroutineLeaksAndRecoveryIsolation(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-obs")
	directObs := newFallbackTestExit(t, "direct-obs")
	socksPort := freePort(t)
	cfg, manifest := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 1)
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Record initial global recoverySequence on the router.
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	recBefore := routes.RecoverySequence()
	coreServerMu.Unlock()

	baseGoroutines := runtime.NumGoroutine()
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 30, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var aSlow atomic.Bool
	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if aSlow.Load() && memberSlot == 0 {
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 200 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
		lats := []time.Duration{50 * time.Millisecond, 90 * time.Millisecond, 120 * time.Millisecond}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatal(err)
	}
	// Duplicate start rejected cleanly.
	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); !errors.Is(err, ErrPolicyLatencyRunning) {
		t.Fatalf("duplicate startPolicyLatency = %v, want ErrPolicyLatencyRunning", err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

	// Switch A -> B via periodic sweep and verify recoverySequence NEVER changed (F5)!
	aSlow.Store(true)
	clock.Advance(DefaultPolicyLatencySweepInterval)
	waitPolicyGroupState(t, 3*time.Second, 0, "switched to B", func(g PolicyGroupStatus) bool {
		return g.Active != nil && *g.Active == 1
	})
	if recAfter := routes.RecoverySequence(); recAfter != recBefore {
		t.Fatalf("url-test switch mutated global recoverySequence: before=%d after=%d", recBefore, recAfter)
	}

	// Stop latency controller directly (idempotent) and verify goroutine count returns to baseline.
	StopPolicyLatency()
	StopPolicyLatency()
	waitCondition(t, 2*time.Second, "latency goroutines exited", func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	})
	if err := StopXray(); err != nil {
		t.Fatalf("StopXray: %v", err)
	}
}

// 12. Delayed passive dial failure bypasses hold + periodic sweep honors 96 KB stall confirmation
// on challengers (never clearing a stall from a small 204 alone; skipping a still-stalled faster
// challenger to select the next beating healthy challenger).
func TestPolicyLatencyDelayedPassiveDialFailureAndStalledChallengerSweep(t *testing.T) {
	t.Run("delayed_passive_dial_failure_bypasses_hold", func(t *testing.T) {
		socksPort, exitA, exitB, exitC, defaultObs, directObs, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 40, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		if err := startPolicyLatency(
			PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}},
			testLatencyTimings(clock, sched),
		); err != nil {
			t.Fatal(err)
		}
		waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-A" {
			t.Fatalf("initial traffic = %q, want exit-A", got)
		}
		waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

		// Delayed failure inside the 60 s hold: A suddenly closes its listener, B is down, C is healthy.
		clock.Advance(5 * time.Second)
		exitA.refuse()
		exitB.down.Store(true)
		if _, err := policyDialThroughSOCKS(socksPort, "latency.test", 2*time.Second); err == nil {
			t.Fatal("expected dial failure on refused exit A")
		}
		waitActiveHealthReason(t, corePolicyLatency, 0, 0, "dial")
		clock.Advance(time.Second)

		waitPolicyGroupState(t, 3*time.Second, 0, "delayed dial failure bypassed hold to C", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 2
		})
		if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "exit-C" {
			t.Fatalf("traffic after delayed dial failure = %q, want exit-C", got)
		}
		if defaultObs.totalHits.Load() != 0 || directObs.totalHits.Load() != 0 {
			t.Fatalf("unexpected leaks: default=%d direct=%d", defaultObs.totalHits.Load(), directObs.totalHits.Load())
		}
		_ = exitC
	})

	t.Run("stalled_challenger_requires_transfer_on_periodic_sweep", func(t *testing.T) {
		_, _, _, _, _, _, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 13, 45, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		var phase atomic.Int32 // 0=initial(A=100ms), 1=sweep(A=100ms, B=95ms stalled -> stay, B stays stalled), 2=sweep(A=200ms, B=40ms still stalls transfer, C=80ms healthy -> C wins!)
		var bTransferCount atomic.Int64
		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, probeType ProbeType, _ ProbePriority) (ProbeResult, error) {
			if probeType == ProbeTypeTransfer {
				if memberSlot == 1 {
					bTransferCount.Add(1)
					return ProbeResult{Outcome: ProbeOutcomeStalled, TransferVerdict: nodep.TransferStalled, CompletedAt: clock.Now()}, nil
				}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, TransferVerdict: nodep.TransferOK, CompletedAt: clock.Now()}, nil
			}
			switch phase.Load() {
			case 0:
				lats := []time.Duration{100 * time.Millisecond, 140 * time.Millisecond, 160 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			case 1:
				// B's 204 returns 95 ms (does not beat A's 100 ms) -> MUST NOT clear B's stall or run a background transfer download!
				lats := []time.Duration{100 * time.Millisecond, 95 * time.Millisecond, 150 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			default:
				// Both B (40 ms, previously stalled) and C (80 ms, healthy) beat A (200 ms).
				// B's transfer still stalls -> controller MUST keep B stalled and switch to C!
				lats := []time.Duration{200 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond}
				return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
			}
		}

		spec := PolicyLatencySpec{
			Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
			Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
		}
		if err := startPolicyLatency(spec, timings); err != nil {
			t.Fatal(err)
		}
		waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
		})
		waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

		// Mark B as previously stalled (beyond retry backoff when sweep runs).
		ctrl := corePolicyLatency
		ctrl.mu.Lock()
		ctrl.groups[0].members[1].recordFailure("stalled", true, time.Time{}, 0, clock.Now())
		ctrl.mu.Unlock()

		// Sweep 1: B returns 95 ms (not beating A's 100 ms) -> zero wasted transfer download AND B remains stalled!
		phase.Store(1)
		clock.Advance(DefaultPolicyLatencySweepInterval)
		waitCondition(t, 3*time.Second, "sweep 1 updated B sample", func() bool {
			s, err := ReadPolicyGroups()
			return err == nil && s.Groups[0].Members[1].LatencyMs != nil && *s.Groups[0].Members[1].LatencyMs == 95
		})
		waitLatencyGroupParked(t, clock, sched, "parked after sweep 1", nil)
		cur, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if bTransferCount.Load() != 0 {
			t.Fatalf("unexpected background transfer downloads on non-beating stalled challenger: %d", bTransferCount.Load())
		}
		if cur.Groups[0].Members[1].State != PolicyMemberStateUnavailable || cur.Groups[0].Members[1].Reason != "stalled" {
			t.Fatalf("small 204 cleared B's confirmed stall: %+v", cur.Groups[0].Members[1])
		}

		// Sweep 2: B (40 ms) beats A (200 ms) on 204, triggers 96 KB transfer which stalls -> skips B, selects C (80 ms)!
		phase.Store(2)
		clock.Advance(DefaultPolicyLatencySweepInterval)
		snap := waitPolicyGroupState(t, 3*time.Second, 0, "skips stalled B and switches to healthy C", func(g PolicyGroupStatus) bool {
			return g.Active != nil && *g.Active == 2
		})
		if bTransferCount.Load() != 1 {
			t.Fatalf("expected exactly 1 transfer confirmation on beating stalled B, got %d", bTransferCount.Load())
		}
		if snap.Groups[0].Members[1].State != PolicyMemberStateUnavailable || snap.Groups[0].Members[1].Reason != "stalled" {
			t.Fatalf("B should remain stalled after failed transfer confirmation: %+v", snap.Groups[0].Members[1])
		}
	})
}

// latencyRawCONNECTExit is a loopback HTTP CONNECT proxy that replies with arbitrary raw bytes
// inside the tunnel (used to pin malformed HTTP, TLS failure after raw bytes, and 5xx rejections).
type latencyRawCONNECTExit struct {
	port     int
	rawReply string
	hits     atomic.Int64
	ln       net.Listener
}

func newLatencyRawCONNECTExit(t *testing.T, rawReply string) *latencyRawCONNECTExit {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e := &latencyRawCONNECTExit{port: ln.Addr().(*net.TCPAddr).Port, rawReply: rawReply, ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				first, err := br.ReadString('\n')
				if err != nil || !strings.HasPrefix(first, "CONNECT ") {
					return
				}
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
					return
				}
				buf := make([]byte, 1024)
				if _, err := br.Read(buf); err != nil {
					return
				}
				e.hits.Add(1)
				_, _ = io.WriteString(c, e.rawReply)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return e
}

// Round 1 Finding 1 (P1): Invalid responses (malformed HTTP, TLS error after raw bytes, HTTP 500)
// MUST NEVER win latency selection, and loose ProbeTypeOrdinary cached samples MUST NOT leak into url-test.
func TestPolicyLatencyRejectsInvalidResponsesAndIsolatesOrdinarySamples(t *testing.T) {
	t.Run("malformed_http_and_500_lose_to_valid_204_and_ordinary_cache_isolated", func(t *testing.T) {
		t.Cleanup(func() { _ = StopXray() })
		malformedA := newLatencyRawCONNECTExit(t, "NOT_HTTP_GARBAGE\r\n\r\n")
		status500B := newLatencyRawCONNECTExit(t, "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		validC := newFallbackTestExit(t, "valid-C")
		defaultObs := newFallbackTestExit(t, "default-obs")
		directObs := newFallbackTestExit(t, "direct-obs")
		socksPort := freePort(t)

		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
			"inbounds": []any{
				map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
			},
			"outbounds": []any{
				map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
				map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directObs.address}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": malformedA.port}},
				map[string]any{"tag": "elarni-policy-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": status500B.port}},
				map[string]any{"tag": "elarni-policy-c", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": validC.port}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers": []any{
					map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}},
				},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": "r-ut", "domain": []string{"full:latency.test"}, "balancerTag": "elarni-policy-ut"},
					map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
				},
			},
		}
		manifest := map[string]any{
			"version": 1, "revision": 1, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
			"groups": []any{
				map[string]any{
					"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
					"members": []any{
						map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": true},
						map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": true},
						map[string]any{"slot": 2, "tag": "elarni-policy-c", "prepared": true},
					},
				},
			},
			"rules": []any{map[string]any{"slot": 0, "tags": []string{"r-ut"}, "group": 0}},
			"owners": []any{
				map[string]any{"tag": "elarni-policy-a", "group": 0, "member": 0},
				map[string]any{"tag": "elarni-policy-b", "group": 0, "member": 1},
				map[string]any{"tag": "elarni-policy-c", "group": 0, "member": 2},
			},
		}
		_, initial := startPolicyFixture(t, cfg, manifest)

		clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		// Pre-populate ProbeScheduler's fresh cache with a loose ProbeTypeOrdinary success on malformedA
		// (which succeeds via heard.Load()). url-test MUST NOT reuse this ProbeTypeOrdinary sample!
		ordRes, err := probePolicyMember(context.Background(), sched, PolicyMemberProbeRequest{
			GroupSlot: 0, MemberSlot: 0, TargetURL: "http://probe.test/generate_204", ProbeType: ProbeTypeOrdinary,
		})
		if err != nil || ordRes.Outcome != ProbeOutcomeSuccess {
			t.Fatalf("expected loose ProbeTypeOrdinary to pass on raw bytes via heard.Load(), got (%+v, %v)", ordRes, err)
		}
		hitsBefore := malformedA.hits.Load()

		// Even with validC slightly delayed, fast malformedA and fast 500 status500B MUST fail and validC MUST win!
		validC.probeDelayMs.Store(20)
		if err := startPolicyLatency(
			PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}},
			testLatencyTimings(clock, sched),
		); err != nil {
			t.Fatal(err)
		}

		snap := waitPolicyGroupState(t, 3*time.Second, 0, "valid C wins over malformed A and 500 B", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil
		})
		if *snap.Groups[0].Active != 2 {
			t.Fatalf("active = %d, want 2 (valid-C); malformed/500 member won: %+v", *snap.Groups[0].Active, snap.Groups[0])
		}
		if malformedA.hits.Load() <= hitsBefore {
			t.Fatalf("url-test reused ProbeTypeOrdinary cached sample for malformedA (hits before=%d after=%d)", hitsBefore, malformedA.hits.Load())
		}
		if snap.Groups[0].Members[0].State != PolicyMemberStateUnavailable || snap.Groups[0].Members[1].State != PolicyMemberStateUnavailable {
			t.Fatalf("expected malformed A and 500 B unavailable, got A=%+v B=%+v", snap.Groups[0].Members[0], snap.Groups[0].Members[1])
		}
		if got := latencyHTTPRequest(t, socksPort, "latency.test"); got != "valid-C" {
			t.Fatalf("traffic = %q, want valid-C", got)
		}
	})

	t.Run("tls_error_after_raw_bytes_fails_latency_probe", func(t *testing.T) {
		t.Cleanup(func() { _ = StopXray() })
		// Responds with plaintext bytes on an HTTPS probe -> TLS record header error after reading bytes!
		badTLS := newLatencyRawCONNECTExit(t, "HTTP/1.1 200 OK\r\n\r\nnot-tls")
		defaultObs := newFallbackTestExit(t, "default-obs")
		socksPort := freePort(t)
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
			"inbounds":     []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
			"outbounds": []any{
				map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
				map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
				map[string]any{"tag": "elarni-policy-tls", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": badTLS.port}},
			},
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers":      []any{map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}}},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": "r-ut", "domain": []string{"full:latency.test"}, "balancerTag": "elarni-policy-ut"},
					map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
				},
			},
		}
		manifest := map[string]any{
			"version": 1, "revision": 1, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
			"groups": []any{map[string]any{
				"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-tls", "prepared": true}},
			}},
			"rules":  []any{map[string]any{"slot": 0, "tags": []string{"r-ut"}, "group": 0}},
			"owners": []any{map[string]any{"tag": "elarni-policy-tls", "group": 0, "member": 0}},
		}
		_, initial := startPolicyFixture(t, cfg, manifest)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 5, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		latRes, err := probePolicyMember(context.Background(), sched, PolicyMemberProbeRequest{
			GroupSlot: 0, MemberSlot: 0, TargetURL: "https://probe.test/generate_204", ProbeType: ProbeTypeLatency,
		})
		if err != nil || latRes.Outcome != ProbeOutcomeFailed {
			t.Fatalf("ProbeTypeLatency on TLS error = (%+v, %v), want ProbeOutcomeFailed", latRes, err)
		}
	})
}

// Round 1 Finding 2 (P1): Advancing scheduler NetworkGeneration BEFORE controller notifyNetworkChanged
// MUST immediately reject stale-epoch commits for both url-test and fallback.
func TestPolicyLatencyStaleWinnerRejectedAfterSchedulerNetworkChange(t *testing.T) {
	_, _, _, _, _, _, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 10, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		lats := []time.Duration{100 * time.Millisecond, 140 * time.Millisecond, 160 * time.Millisecond}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
	}
	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatal(err)
	}
	snap := waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	gen0 := snap.Groups[0].Generation
	waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

	ctrl := corePolicyLatency
	oldEp, ok := ctrl.snapshotEpoch()
	if !ok {
		t.Fatal("snapshotEpoch failed")
	}

	// Simulate the exact window in FailoverNetworkChanged() where sched.NotifyNetworkChanged()
	// advances netGen BEFORE ctrl.notifyNetworkChanged(sched) runs!
	sched.NotifyNetworkChanged()

	if committed := ctrl.commitSelectionGuarded(ctrl.groups[0], oldEp, 1, nil, nil); committed {
		t.Fatal("stale-epoch commitSelectionGuarded succeeded after sched.NotifyNetworkChanged() before controller notifyNetworkChanged")
	}
	if committed := ctrl.commitSelection(ctrl.groups[0], oldEp, 1, nil); committed {
		t.Fatal("stale-epoch commitSelection succeeded after sched.NotifyNetworkChanged() before controller notifyNetworkChanged")
	}
	cur, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	if *cur.Groups[0].Active != 0 || cur.Groups[0].Generation != gen0 {
		t.Fatalf("stale commit mutated active selection: %+v (want active=0 gen=%d)", cur.Groups[0], gen0)
	}
}

// Round 1 Finding 3 (P1): Compatible reload marking a stalled active member unprepared mid-failover
// MUST preserve mandatory 96,000-byte transfer confirmation before activating remaining candidates.
func TestPolicyLatencyMidFailoverReloadPreservesPostStallTransferRequirement(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	exitC := newFallbackTestExit(t, "exit-C")
	defaultObs := newFallbackTestExit(t, "default-obs")
	directObs := newFallbackTestExit(t, "direct-obs")
	socksPort := freePort(t)

	cfg1, manifest1 := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 1)
	_, initial := startPolicyFixture(t, cfg1, manifest1)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 20, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	exitB.stallTransfer.Store(true)
	exitC.down.Store(true)

	spec := PolicyLatencySpec{
		Targets:   []FailoverTarget{{URL: "http://probe.test/generate_204"}},
		Transfers: []FailoverTarget{{URL: "http://probe.test/big"}},
	}
	if err := startPolicyLatency(spec, testLatencyTimings(clock, sched)); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "initial ready on A", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

	// Expire B's initial-sweep latency cache entry (30 s TTL) while staying inside the 60 s hold,
	// so failoverRound performs a live /generate_204 probe on B that we can gate mid-failover.
	clock.Advance(35 * time.Second)
	waitLatencyGroupParked(t, clock, sched, "parked on A after cache TTL", nil)

	// Gate B's failover 204 probe so we catch failover mid-flight BEFORE exhaustion commits.
	bEntered := make(chan struct{})
	bRelease := make(chan struct{})
	var bOnce sync.Once
	exitB.setProbeGate(bRelease, func(path string) {
		if path == "/generate_204" {
			bOnce.Do(func() { close(bEntered) })
		}
	})

	stalledConn, _, greeting := openHoldThroughSOCKS(t, socksPort, "latency.test")
	if greeting != "ready exit-A" {
		t.Fatalf("HOLD greeting = %q, want ready exit-A", greeting)
	}
	exitA.stallTransfer.Store(true)
	exitA.hangTraffic.Store(true)
	_, _ = io.WriteString(stalledConn, "trigger-stall\n")
	waitActiveHealthReason(t, corePolicyLatency, 0, 0, "silent")
	clock.Advance(2 * time.Second)

	select {
	case <-bEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for mid-failover probe on B")
	}
	if hits := exitB.transferHits.Load(); hits != 0 {
		t.Fatalf("expected 0 transfer hits on B before reload, got %d", hits)
	}

	// Compatible reload rev 2 marks stalled A unprepared while failover is still probing B!
	cfg2, manifest2 := makeLatencyTestFixture(socksPort, exitA, exitB, exitC, defaultObs, directObs, 2)
	cfg2["outbounds"] = []any{
		map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
		map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directObs.address}},
		map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
		map[string]any{"tag": "elarni-policy-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}},
		map[string]any{"tag": "elarni-policy-c", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitC.port}},
		map[string]any{"tag": "elarni-policy-unprep", "protocol": "blackhole", "settings": map[string]any{}},
	}
	manifest2["groups"] = []any{
		map[string]any{
			"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
			"members": []any{
				map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": false},
				map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": true},
				map[string]any{"slot": 2, "tag": "elarni-policy-c", "prepared": true},
			},
		},
		map[string]any{"slot": 1, "balancer": "elarni-policy-empty", "strategy": "url-test", "members": []any{}},
		map[string]any{"slot": 2, "balancer": "elarni-policy-unprep-ut", "strategy": "url-test", "members": []any{
			map[string]any{"slot": 0, "tag": "elarni-policy-unprep", "prepared": false},
		}},
	}
	manifest2["owners"] = []any{
		map[string]any{"tag": "elarni-policy-b", "group": 0, "member": 1},
		map[string]any{"tag": "elarni-policy-c", "group": 0, "member": 2},
	}
	cfgJSON2, manifestRaw2 := encodeLatencyFixture(t, cfg2, manifest2)
	if _, err := ReloadRoutingWithPolicy(cfgJSON2, manifestRaw2, initial.Session, 1); err != nil {
		t.Fatalf("ReloadRoutingWithPolicy(rev 2): %v", err)
	}
	exitB.setProbeGate(nil, nil)
	close(bRelease)

	// B's 204 passes, but B's 96 KB transfer stalls -> post-stall transfer requirement MUST block B!
	snap := waitPolicyGroupState(t, 5*time.Second, 0, "reload initial sweep rejects stalled B on 96 KB transfer", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed"
	})
	if exitB.transferHits.Load() == 0 {
		t.Fatal("expected 96 KB transfer check on B after mid-failover reload, got 0 transfer hits")
	}
	if snap.Groups[0].Members[1].Reason != "stalled" {
		t.Fatalf("expected member B marked stalled, got %+v", snap.Groups[0].Members[1])
	}
	waitLatencyGroupParked(t, clock, sched, "parked blocked with B stalled", nil)

	// Once B's 96 KB transfer recovers, B activates cleanly on the next 30 s retry!
	exitB.stallTransfer.Store(false)
	clock.Advance(DefaultPolicyLatencyRetryDelay)
	waitPolicyGroupState(t, 3*time.Second, 0, "B activates once 96 KB transfer passes", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 1
	})
}

// Round 1 Finding 4 (P2): Two exhausted url-test groups retrying the same effective server MUST
// coalesce onto ONE fresh in-flight physical probe instead of duplicating recovery probes.
func TestPolicyLatencyExhaustedRecoveryCoalescesSharedServerAcrossGroups(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	sharedExit := newFallbackTestExit(t, "shared-exit")
	defaultObs := newFallbackTestExit(t, "default-obs")
	socksPort := freePort(t)
	sharedExit.down.Store(true)

	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
		"inbounds":     []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{
			map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-g0-s", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": sharedExit.port}},
			map[string]any{"tag": "elarni-policy-g1-s", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": sharedExit.port}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-g0", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "ruleTag": "r-g0", "domain": []string{"full:g0.test"}, "balancerTag": "elarni-policy-g0"},
				map[string]any{"type": "field", "ruleTag": "r-g1", "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-g1"},
				map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
			},
		},
	}
	manifest := map[string]any{
		"version": 1, "revision": 1, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
		"groups": []any{
			map[string]any{"slot": 0, "balancer": "elarni-policy-g0", "strategy": "url-test", "members": []any{
				map[string]any{"slot": 0, "tag": "elarni-policy-g0-s", "prepared": true},
			}},
			map[string]any{"slot": 1, "balancer": "elarni-policy-g1", "strategy": "url-test", "members": []any{
				map[string]any{"slot": 0, "tag": "elarni-policy-g1-s", "prepared": true},
			}},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-g0"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-g1"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-g0-s", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-g1-s", "group": 1, "member": 0},
		},
	}
	_, initial := startPolicyFixture(t, cfg, manifest)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 30, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)
	if err := startPolicyLatency(
		PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}},
		testLatencyTimings(clock, sched),
	); err != nil {
		t.Fatal(err)
	}

	waitPolicyGroupState(t, 3*time.Second, 0, "group 0 exhausted", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed"
	})
	waitPolicyGroupState(t, 3*time.Second, 1, "group 1 exhausted", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed"
	})
	waitLatencyGroupParked(t, clock, sched, "both groups parked in 30 s backoff", nil)

	// Bring sharedExit up with a probe gate so both groups' concurrent recovery probes overlap in flight!
	sharedExit.probe204Hits.Store(0)
	firstRecoveryHit := make(chan struct{})
	releaseRecovery := make(chan struct{})
	var hitOnce sync.Once
	sharedExit.setProbeGate(releaseRecovery, func(path string) {
		if path == "/generate_204" {
			hitOnce.Do(func() { close(firstRecoveryHit) })
		}
	})
	sharedExit.down.Store(false)

	clock.Advance(DefaultPolicyLatencyRetryDelay)
	select {
	case <-firstRecoveryHit:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for recovery probe on sharedExit")
	}
	// Wait until the second group has coalesced as a subscriber on the in-flight probe before releasing!
	waitCondition(t, 3*time.Second, "second exhausted group coalesced in-flight", func() bool {
		sched.mu.Lock()
		defer sched.mu.Unlock()
		return sched.activeSubscribers >= 1
	})
	close(releaseRecovery)
	sharedExit.setProbeGate(nil, nil)

	waitPolicyGroupState(t, 3*time.Second, 0, "group 0 recovered", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	waitPolicyGroupState(t, 3*time.Second, 1, "group 1 recovered", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0
	})
	if hits := sharedExit.probe204Hits.Load(); hits != 1 {
		t.Fatalf("concurrent recovery physical probe count = %d, want 1 (recovery probes failed to coalesce)", hits)
	}
}

// Round 1 Finding 5 (P2): An initial sweep with only inconclusive outcomes enters checking, and
// when the next blocked recovery pass conclusively fails every member it MUST clear checking and
// transition to blocked / all_members_failed with a strictly advanced PolicySequence.
func TestPolicyLatencyInconclusiveInitialSweepTransitionsCheckingToBlockedOnRecoveryFailure(t *testing.T) {
	_, _, _, _, _, _, initial := startLatencyFixture(t)
	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 40, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var conclusiveFail atomic.Bool
	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, _ int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if conclusiveFail.Load() {
			return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
		}
		return ProbeResult{Outcome: ProbeOutcomeInconclusive, CompletedAt: clock.Now()}, nil
	}
	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatal(err)
	}

	checkingSnap := waitPolicyGroupState(t, 3*time.Second, 0, "initial inconclusive sweep stays checking", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateChecking && g.Active == nil
	})
	waitLatencyGroupParked(t, clock, sched, "parked after inconclusive initial sweep", func() bool {
		ctrl := corePolicyLatency
		ctrl.mu.Lock()
		defer ctrl.mu.Unlock()
		return ctrl.groups[0].exhausted && ctrl.groups[0].checking
	})
	seqChecking := checkingSnap.PolicySequence

	// Next blocked recovery pass fails every member conclusively -> MUST clear checking -> blocked / all_members_failed!
	conclusiveFail.Store(true)
	clock.Advance(DefaultPolicyLatencyRetryDelay)

	blockedSnap := waitPolicyGroupState(t, 3*time.Second, 0, "transitions from checking to blocked/all_members_failed", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed" && g.Active == nil
	})
	if blockedSnap.PolicySequence <= seqChecking {
		t.Fatalf("PolicySequence did not advance on checking->blocked transition: before=%d after=%d", seqChecking, blockedSnap.PolicySequence)
	}
}

// Round 1 Finding 6 (P2): Compatible reload marking a new member prepared while another member is
// in its 30 s retry backoff MUST probe only the newly prepared member and NOT re-probe the failed
// member before its 30 s backoff expires.
func TestPolicyLatencyCompatibleReloadRespectsFailedMemberRetryBackoff(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })
	exitA := newFallbackTestExit(t, "exit-A")
	exitB := newFallbackTestExit(t, "exit-B")
	defaultObs := newFallbackTestExit(t, "default-obs")
	socksPort := freePort(t)

	makeRev := func(rev uint64, bPrepared bool) (map[string]any, map[string]any) {
		outbounds := []any{
			map[string]any{"tag": "default-proxy", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": defaultObs.port}},
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
			map[string]any{"tag": "elarni-policy-a", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitA.port}},
		}
		owners := []any{map[string]any{"tag": "elarni-policy-a", "group": 0, "member": 0}}
		if bPrepared {
			outbounds = append(outbounds, map[string]any{"tag": "elarni-policy-b", "protocol": "http", "settings": map[string]any{"address": "127.0.0.1", "port": exitB.port}})
			owners = append(owners, map[string]any{"tag": "elarni-policy-b", "group": 0, "member": 1})
		}
		cfg := map[string]any{
			"log":          map[string]any{"loglevel": "none"},
			"elarniPolicy": map[string]any{"version": 1, "revision": rev, "blockTag": "elarni-policy-block"},
			"inbounds":     []any{map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
			"outbounds":    outbounds,
			"routing": map[string]any{
				"domainStrategy": "AsIs",
				"balancers":      []any{map[string]any{"tag": "elarni-policy-ut", "selector": []string{"elarni-exact:elarni-policy-block"}}},
				"rules": []any{
					map[string]any{"type": "field", "ruleTag": "r-ut", "domain": []string{"full:latency.test"}, "balancerTag": "elarni-policy-ut"},
					map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "default-proxy"},
				},
			},
		}
		manifest := map[string]any{
			"version": 1, "revision": rev, "blockTag": "elarni-policy-block", "requiresDefaultProxy": true,
			"groups": []any{map[string]any{
				"slot": 0, "balancer": "elarni-policy-ut", "strategy": "url-test",
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-a", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-b", "prepared": bPrepared},
				},
			}},
			"rules":  []any{map[string]any{"slot": 0, "tags": []string{"r-ut"}, "group": 0}},
			"owners": owners,
		}
		return cfg, manifest
	}

	cfg1, manifest1 := makeRev(1, false)
	_, initial := startPolicyFixture(t, cfg1, manifest1)

	clock := newFakeProbeClock(time.Date(2026, 12, 16, 14, 50, 0, 0, time.UTC))
	sched := newFakeFallbackScheduler(t, clock, initial.Session)

	var aProbes, bProbes atomic.Int64
	var bFails atomic.Bool
	bFails.Store(true)
	timings := testLatencyTimings(clock, sched)
	timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
		if memberSlot == 0 {
			aProbes.Add(1)
			return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
		}
		bProbes.Add(1)
		if bFails.Load() {
			return ProbeResult{Outcome: ProbeOutcomeFailed, CompletedAt: clock.Now()}, nil
		}
		return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 50 * time.Millisecond, CompletedAt: clock.Now()}, nil
	}

	if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
		t.Fatal(err)
	}
	waitPolicyGroupState(t, 3*time.Second, 0, "A failed and group blocked", func(g PolicyGroupStatus) bool {
		return g.State == PolicyGroupStateBlocked && g.Reason == "all_members_failed"
	})
	waitLatencyGroupParked(t, clock, sched, "parked after A failed", nil)
	if got := aProbes.Load(); got != 1 {
		t.Fatalf("expected 1 initial probe on A, got %d", got)
	}

	// Only 5 s later (< 30 s retry backoff), compatible reload marks B prepared!
	clock.Advance(5 * time.Second)
	cfg2, manifest2 := makeRev(2, true)
	cfgJSON2, manifestRaw2 := encodeLatencyFixture(t, cfg2, manifest2)
	if _, err := ReloadRoutingWithPolicy(cfgJSON2, manifestRaw2, initial.Session, 1); err != nil {
		t.Fatalf("ReloadRoutingWithPolicy(rev 2): %v", err)
	}

	// B MUST be probed immediately, while failed A MUST NOT be re-probed before its 30 s backoff expires!
	waitCondition(t, 3*time.Second, "newly prepared B probed immediately", func() bool {
		return bProbes.Load() >= 1
	})
	waitLatencyGroupParked(t, clock, sched, "parked after reload initial sweep", nil)
	if got := aProbes.Load(); got != 1 {
		t.Fatalf("compatible reload bypassed A's 30 s retry backoff after 5 s: aProbes = %d, want 1", got)
	}

	// Advance another 24 s (total 29 s since A failed): STILL before 30 s -> A still not re-probed!
	clock.Advance(24 * time.Second)
	waitLatencyGroupParked(t, clock, sched, "parked at t=29s", nil)
	if got := aProbes.Load(); got != 1 {
		t.Fatalf("A re-probed early at t=29s: aProbes = %d, want 1", got)
	}

	// Advance 1 s (total 30 s since A failed): A's backoff elapses -> A IS re-probed!
	clock.Advance(1 * time.Second)
	waitCondition(t, 3*time.Second, "A re-probed at 30 s backoff expiry", func() bool {
		return aProbes.Load() >= 2
	})
}

// Round 1 Finding 7 (P2): StopPolicyLatency (and sibling StopPolicyFallback) MUST advance
// PolicySequence and notify listeners while leaving group Generation unchanged.
func TestPolicyLatencyStopAdvancesPolicySequenceWithoutChangingGeneration(t *testing.T) {
	t.Run("StopPolicyLatency", func(t *testing.T) {
		_, _, _, _, _, _, initial := startLatencyFixture(t)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		var armed atomic.Bool
		notified := make(chan struct{}, 4)
		SetPolicyListener(func() {
			if armed.Load() {
				select {
				case notified <- struct{}{}:
				default:
				}
			}
		})
		t.Cleanup(func() { SetPolicyListener(nil) })

		timings := testLatencyTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, memberSlot int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			lats := []time.Duration{50 * time.Millisecond, 90 * time.Millisecond, 120 * time.Millisecond}
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: lats[memberSlot], CompletedAt: clock.Now()}, nil
		}
		if err := startPolicyLatency(PolicyLatencySpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "ready on A with latency sample", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0 && g.Members[0].LatencyMs != nil
		})
		waitLatencyGroupParked(t, clock, sched, "parked on A", nil)

		seqBefore := readySnap.PolicySequence
		genBefore := readySnap.Groups[0].Generation
		armed.Store(true)

		// Stopping the controller removes the overlay while the session remains running:
		// PolicySequence MUST advance and listener MUST fire, while group Generation stays unchanged!
		StopPolicyLatency()

		afterSnap, err := ReadPolicyGroups()
		if err != nil {
			t.Fatalf("ReadPolicyGroups after StopPolicyLatency: %v", err)
		}
		if afterSnap.PolicySequence <= seqBefore {
			t.Fatalf("StopPolicyLatency did not advance PolicySequence: before=%d after=%d", seqBefore, afterSnap.PolicySequence)
		}
		if afterSnap.Groups[0].Generation != genBefore {
			t.Fatalf("StopPolicyLatency mutated group Generation: before=%d after=%d", genBefore, afterSnap.Groups[0].Generation)
		}
		if afterSnap.Groups[0].Members[0].LatencyMs != nil {
			t.Fatalf("expected LatencyMs overlay cleared after StopPolicyLatency, got %v", *afterSnap.Groups[0].Members[0].LatencyMs)
		}
		select {
		case <-notified:
		case <-time.After(3 * time.Second):
			t.Fatal("StopPolicyLatency did not notify policy listener")
		}

		// Second idempotent StopPolicyLatency MUST NOT spuriously advance PolicySequence.
		seqAfterFirstStop := afterSnap.PolicySequence
		StopPolicyLatency()
		afterSecond, err := ReadPolicyGroups()
		if err != nil {
			t.Fatal(err)
		}
		if afterSecond.PolicySequence != seqAfterFirstStop {
			t.Fatalf("idempotent StopPolicyLatency advanced PolicySequence: %d -> %d", seqAfterFirstStop, afterSecond.PolicySequence)
		}
	})

	t.Run("StopPolicyFallback", func(t *testing.T) {
		t.Cleanup(func() { _ = StopXray() })
		exitA := newFallbackTestExit(t, "fb-exit-A")
		exitB := newFallbackTestExit(t, "fb-exit-B")
		exitC := newFallbackTestExit(t, "fb-exit-C")
		defaultObs := newFallbackTestExit(t, "fb-default-obs")
		directObs := newFallbackTestExit(t, "fb-direct-obs")
		cfg, manifest := makeOrderedFallbackFixture(freePort(t), exitA, exitB, exitC, defaultObs, directObs, 1)
		_, initial := startPolicyFixture(t, cfg, manifest)
		clock := newFakeProbeClock(time.Date(2026, 12, 16, 15, 5, 0, 0, time.UTC))
		sched := newFakeFallbackScheduler(t, clock, initial.Session)

		var armed atomic.Bool
		notified := make(chan struct{}, 4)
		SetPolicyListener(func() {
			if armed.Load() {
				select {
				case notified <- struct{}{}:
				default:
				}
			}
		})
		t.Cleanup(func() { SetPolicyListener(nil) })

		timings := testFallbackTimings(clock, sched)
		timings.probeFunc = func(_ context.Context, _ int, _ int, _ string, _ ProbeType, _ ProbePriority) (ProbeResult, error) {
			return ProbeResult{Outcome: ProbeOutcomeSuccess, Latency: 25 * time.Millisecond, CompletedAt: clock.Now()}, nil
		}
		if err := startPolicyFallback(PolicyFallbackSpec{Targets: []FailoverTarget{{URL: "http://probe.test/generate_204"}}}, timings); err != nil {
			t.Fatal(err)
		}
		readySnap := waitPolicyGroupState(t, 3*time.Second, 0, "fallback ready on A", func(g PolicyGroupStatus) bool {
			return g.State == PolicyGroupStateReady && g.Active != nil && *g.Active == 0 && g.Members[0].LatencyMs != nil
		})
		waitFallbackGroupParked(t, clock, sched, "fallback parked on A", nil)

		seqBefore := readySnap.PolicySequence
		genBefore := readySnap.Groups[0].Generation
		armed.Store(true)

		StopPolicyFallback()

		afterSnap, err := ReadPolicyGroups()
		if err != nil {
			t.Fatalf("ReadPolicyGroups after StopPolicyFallback: %v", err)
		}
		if afterSnap.PolicySequence <= seqBefore {
			t.Fatalf("StopPolicyFallback did not advance PolicySequence: before=%d after=%d", seqBefore, afterSnap.PolicySequence)
		}
		if afterSnap.Groups[0].Generation != genBefore {
			t.Fatalf("StopPolicyFallback mutated group Generation: before=%d after=%d", genBefore, afterSnap.Groups[0].Generation)
		}
		select {
		case <-notified:
		case <-time.After(3 * time.Second):
			t.Fatal("StopPolicyFallback did not notify policy listener")
		}
	})
}
