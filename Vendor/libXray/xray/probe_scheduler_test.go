package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/transport/internet"
)

// fakeProbeClock is a thread-safe deterministic ProbeClock for race-free scheduler tests.
type fakeProbeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeProbeTimer
}

func newFakeProbeClock(start time.Time) *fakeProbeClock {
	return &fakeProbeClock{now: start}
}

func (c *fakeProbeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeProbeClock) NewTimer(d time.Duration) ProbeTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeProbeTimer{
		clock:    c,
		ch:       make(chan time.Time, 1),
		active:   true,
		deadline: c.now.Add(d),
	}
	if d <= 0 {
		t.active = false
		t.ch <- c.now
	}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeProbeClock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	for _, t := range c.timers {
		if t.active && !t.deadline.After(now) {
			t.active = false
			select {
			case t.ch <- now:
			default:
			}
		}
	}
	c.mu.Unlock()
	return now
}

func (c *fakeProbeClock) NextDeadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var earliest time.Time
	found := false
	for _, t := range c.timers {
		if t.active {
			if !found || t.deadline.Before(earliest) {
				earliest = t.deadline
				found = true
			}
		}
	}
	return earliest, found
}

func (c *fakeProbeClock) StepToNext() (time.Time, bool) {
	next, ok := c.NextDeadline()
	if !ok {
		return c.Now(), false
	}
	now := c.Now()
	if next.After(now) {
		return c.Advance(next.Sub(now)), true
	}
	return c.Advance(0), true
}

type fakeProbeTimer struct {
	clock    *fakeProbeClock
	ch       chan time.Time
	active   bool
	deadline time.Time
}

func (t *fakeProbeTimer) C() <-chan time.Time { return t.ch }

func (t *fakeProbeTimer) Reset(d time.Duration) bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := t.active
	// Drain any unread tick before re-arming.
	select {
	case <-t.ch:
	default:
	}
	if d <= 0 {
		t.active = false
		t.ch <- t.clock.now
		return wasActive
	}
	t.active = true
	t.deadline = t.clock.now.Add(d)
	return wasActive
}

func (t *fakeProbeTimer) Stop() bool {
	t.clock.mu.Lock()
	defer t.clock.mu.Unlock()
	wasActive := t.active
	t.active = false
	select {
	case <-t.ch:
	default:
	}
	return wasActive
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
}

func assertNoSchedulerGoroutineLeak(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		after := runtime.NumGoroutine()
		if after <= before+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak detected: before=%d after=%d", before, after)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProbeSchedulerKeyNormalizationAndDeviceClasses(t *testing.T) {
	cases := map[string]struct {
		want string
		ok   bool
	}{
		"Example.COM.":                {"example.com", true},
		"  Sub.Example.COM.  ":        {"sub.example.com", true},
		"192.0.2.10":                  {"192.0.2.10", true},
		"::ffff:192.0.2.10":           {"192.0.2.10", true},
		"[::ffff:192.0.2.10]":         {"192.0.2.10", true},
		"2001:0db8:0000:0000::0001":   {"2001:db8::1", true},
		"[2001:0db8::1]":              {"2001:db8::1", true},
		"":                            {"", false},
		"   ":                         {"", false},
		".":                           {"", false},
		".example.com":                {"", false},
		"example..com":                {"", false},
		"example.com..":               {"", false},
		"https://example.com/probe":   {"", false},
		"http://127.0.0.1:8080":       {"", false},
		"example.com/path":            {"", false},
		"example.com:443":             {"", false},
		"user@example.com":            {"", false},
		"fe80::1%eth0":                {"", false},
		"[fe80::1%eth0]":              {"", false},
		"bad key.example":             {"", false},
		"bad\nkey.example":            {"", false},
		string(bytesRepeat('a', 254)): {"", false},
	}
	for input, tc := range cases {
		got, ok := NormalizeProbeKey(input)
		if ok != tc.ok || got != tc.want {
			t.Errorf("NormalizeProbeKey(%q) = (%q, %v), want (%q, %v)", input, got, ok, tc.want, tc.ok)
		}
	}

	for class, want := range map[ProbeDeviceClass]int{
		ProbeDeviceClassIOS:     2,
		ProbeDeviceClassAndroid: 4,
		ProbeDeviceClassDesktop: 8,
		ProbeDeviceClassCLI:     8,
	} {
		got, err := ProbeGlobalConcurrencyForDeviceClass(class)
		if err != nil || got != want {
			t.Fatalf("ProbeGlobalConcurrencyForDeviceClass(%q) = (%d, %v), want (%d, nil)", class, got, err, want)
		}
	}
	if _, err := ProbeGlobalConcurrencyForDeviceClass("unknown"); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("unknown device class err = %v, want ErrPolicyInvalid", err)
	}
}

func TestProbeSchedulerFakeClockThousandQueuedRequestsZeroLeaks(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-1000",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		DefaultMaxQueueWait:  10 * time.Minute,
		MaxQueueDepth:        2048,
		MaxCachedSamples:     64,
		Clock:                clock,
	})

	const total = 1000
	const keyCount = 10
	var (
		mu         sync.Mutex
		startsByK  = make(map[string][]time.Time)
		completed  atomic.Int64
		maxGlobal  atomic.Int64
		curGlobal  atomic.Int64
		wg         sync.WaitGroup
		failedErrs atomic.Int64
	)

	for i := range total {
		wg.Add(1)
		key := fmt.Sprintf("sni-%d.example", i%keyCount)
		go func(idx int, k string) {
			defer wg.Done()
			res := sched.Run(context.Background(), ProbeRequest{
				Keys:           []string{k},
				Priority:       ProbePriority(idx % 3),
				NetworkTimeout: DefaultProbeNetworkTimeout,
				MaxQueueWait:   10 * time.Minute,
				Compat: ProbeCompatibility{
					EffectiveServerIdentity: fmt.Sprintf("id-%d", idx),
					DNSView:                 "default",
					Transport:               "vless|tcp|reality",
					ProbeTarget:             "http://probe.test/",
					ProbeType:               ProbeTypeOrdinary,
				},
				BypassCoalesce: true,
			}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
				n := curGlobal.Add(1)
				for {
					prev := maxGlobal.Load()
					if n <= prev || maxGlobal.CompareAndSwap(prev, n) {
						break
					}
				}
				mu.Lock()
				startsByK[k] = append(startsByK[k], adm.AdmittedAt)
				mu.Unlock()
				curGlobal.Add(-1)
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
			if res.Outcome != ProbeOutcomeSuccess {
				failedErrs.Add(1)
			}
			completed.Add(1)
		}(i, key)
	}

	// Wait until all 1,000 goroutines have either completed immediately or entered the queue and settled.
	waitCondition(t, 5*time.Second, "all 1000 requests submitted and initial batch idle", func() bool {
		st := sched.Stats()
		return int(completed.Load())+st.Queued == total && st.InFlight == 0
	})

	// Deterministically advance the fake clock one spacing step at a time until all 1,000 finish.
	for steps := 0; completed.Load() < total; steps++ {
		if steps > 5000 {
			t.Fatalf("too many clock steps; completed=%d stats=%+v", completed.Load(), sched.Stats())
		}
		prev := completed.Load()
		if _, ok := clock.StepToNext(); !ok {
			runtime.Gosched()
			time.Sleep(time.Millisecond)
			continue
		}
		waitCondition(t, 2*time.Second, "batch completion and idle after step", func() bool {
			st := sched.Stats()
			return (completed.Load() > prev && st.InFlight == 0) || (completed.Load() == total && st.InFlight == 0)
		})
	}
	wg.Wait()

	if failedErrs.Load() != 0 {
		t.Fatalf("expected all 1000 requests to succeed, got %d failures", failedErrs.Load())
	}
	if maxGlobal.Load() > 8 {
		t.Fatalf("max global concurrency = %d, exceeded cap 8", maxGlobal.Load())
	}
	// Verify every key strictly honored 500 ms minimum spacing across all 100 starts per key.
	for k, starts := range startsByK {
		if len(starts) != total/keyCount {
			t.Fatalf("key %s had %d starts, want %d", k, len(starts), total/keyCount)
		}
		slices.SortFunc(starts, func(a, b time.Time) int { return a.Compare(b) })
		for i := 1; i < len(starts); i++ {
			if gap := starts[i].Sub(starts[i-1]); gap < DefaultProbeKeySpacing {
				t.Fatalf("key %s violated 500ms spacing between %d and %d: gap=%v", k, i-1, i, gap)
			}
		}
	}
	st := sched.Stats()
	if st.Queued != 0 || st.InFlight != 0 || st.ActivePermits != 0 {
		t.Fatalf("non-empty stats after completion: %+v", st)
	}
	if st.CachedSamples > 64 {
		t.Fatalf("sample cache exceeded bounded cap 64: %d", st.CachedSamples)
	}

	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

func TestProbeSchedulerEightSameSNIClientsExactThreePointFiveSeconds(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-8sni",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	defer sched.Stop()

	// Sequential Recovery candidate scan across 8 clients behind one SNI (varied case / trailing dot).
	sniVariants := []string{
		"Shared.SNI.Example.",
		"shared.sni.example",
		"SHARED.SNI.EXAMPLE.",
		"Shared.Sni.Example",
		"shared.sni.example.",
		"SHARED.sni.example",
		"shared.SNI.example.",
		"shared.sni.EXAMPLE",
	}

	var (
		mu         sync.Mutex
		dialStarts []time.Duration
		winner     = -1
		done       = make(chan struct{})
	)
	go func() {
		defer close(done)
		for i, sni := range sniVariants {
			res := sched.Run(context.Background(), ProbeRequest{
				Keys:           []string{fmt.Sprintf("host-%d.example", i), sni},
				Priority:       ProbePriorityOutage,
				NetworkTimeout: DefaultProbeNetworkTimeout,
				BypassCoalesce: true,
			}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
				mu.Lock()
				dialStarts = append(dialStarts, adm.AdmittedAt.Sub(baseTime))
				mu.Unlock()
				if i == 7 {
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeFailed}
			})
			if res.Outcome == ProbeOutcomeSuccess {
				winner = i
				return
			}
		}
	}()

	for i := 1; i <= 7; i++ {
		wantStarted := i
		waitCondition(t, 2*time.Second, fmt.Sprintf("candidate %d queued", i+1), func() bool {
			mu.Lock()
			n := len(dialStarts)
			mu.Unlock()
			return n == wantStarted && sched.Stats().Queued == 1
		})
		clock.Advance(DefaultProbeKeySpacing)
	}
	<-done

	if winner != 7 {
		t.Fatalf("winner = %d, want 7 (8th candidate)", winner)
	}
	if len(dialStarts) != 8 {
		t.Fatalf("dialStarts len = %d, want 8", len(dialStarts))
	}
	for i, got := range dialStarts {
		want := time.Duration(i) * DefaultProbeKeySpacing
		if got != want {
			t.Fatalf("candidate %d dial start = %v, want %v (all=%v)", i+1, got, want, dialStarts)
		}
	}
	if dialStarts[7] != 3500*time.Millisecond {
		t.Fatalf("8th dial start = %v, want exactly 3.5s", dialStarts[7])
	}
}

func TestProbeSchedulerSharedResolvedIPAcrossDistinctHostnamesAndSNIs(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-ip",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	defer sched.Stop()

	// Verify config descriptor extraction picks up shared static resolved IP from dns.hosts
	// even when hostnames and SNIs are completely different.
	cfg := `{
		"dns": {"hosts": {"alpha.example": "203.0.113.10", "full:beta.example": "::ffff:203.0.113.10"}},
		"outbounds": [
			{"tag": "c1", "protocol": "vless", "settings": {"address": "alpha.example", "port": 443, "id": "u1"}, "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "sni-alpha.example"}}},
			{"tag": "c2", "protocol": "vless", "settings": {"address": "beta.example", "port": 443, "id": "u2"}, "streamSettings": {"security": "tls", "tlsSettings": {"serverName": "sni-beta.example"}}}
		]
	}`
	sched.UpdateConfigDescriptors(cfg)
	d1, ok1 := sched.OutboundDescriptor("c1")
	d2, ok2 := sched.OutboundDescriptor("c2")
	if !ok1 || !ok2 {
		t.Fatalf("missing descriptors: ok1=%v ok2=%v", ok1, ok2)
	}
	if !slices.Contains(d1.Keys, "203.0.113.10") || !slices.Contains(d2.Keys, "203.0.113.10") {
		t.Fatalf("descriptors did not share canonical resolved IP: d1=%v d2=%v", d1.Keys, d2.Keys)
	}
	if d1.EffectiveServerIdentity == "" || d2.EffectiveServerIdentity == "" || d1.EffectiveServerIdentity == d2.EffectiveServerIdentity {
		t.Fatalf("distinct clients must have distinct non-empty identities: %q vs %q", d1.EffectiveServerIdentity, d2.EffectiveServerIdentity)
	}

	// Run 3 slow probes across c1 and c2: they share only 203.0.113.10, so spacing (500ms)
	// AND per-key concurrency (2) must both be enforced across them!
	release := make(chan struct{})
	var starts [3]time.Duration
	var admitted [3]atomic.Bool
	var wg sync.WaitGroup
	keySets := [][]string{d1.Keys, d2.Keys, d1.Keys}

	for i := range 3 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sched.Run(context.Background(), ProbeRequest{
				Keys:           keySets[idx],
				NetworkTimeout: 10 * time.Second,
				BypassCoalesce: true,
			}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
				starts[idx] = adm.AdmittedAt.Sub(baseTime)
				admitted[idx].Store(true)
				<-release
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}(i)
		switch i {
		case 0:
			waitCondition(t, 2*time.Second, "probe 0 admitted", func() bool { return admitted[0].Load() })
		case 1:
			waitCondition(t, 2*time.Second, "probe 1 queued before probe 2", func() bool { return sched.Stats().Queued == 1 })
		}
	}
	waitCondition(t, 2*time.Second, "probes 1 and 2 queued", func() bool { return sched.Stats().Queued == 2 })

	// At t=499ms, probe 1 must NOT be admitted yet (500ms spacing on 203.0.113.10).
	clock.Advance(499 * time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	if admitted[1].Load() {
		t.Fatal("probe 1 admitted before 500ms shared-IP spacing elapsed")
	}

	// At t=500ms, probe 1 IS admitted (concurrency reaches per-key cap 2).
	clock.Advance(1 * time.Millisecond)
	waitCondition(t, 2*time.Second, "probe 1 admitted at 500ms", func() bool { return admitted[1].Load() })

	// At t=1000ms, spacing is satisfied, BUT per-key concurrency cap (2) must STILL hold probe 2!
	clock.Advance(500 * time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	if admitted[2].Load() || sched.Stats().InFlight != 2 {
		t.Fatalf("probe 2 violated per-key concurrency cap 2: admitted=%v stats=%+v", admitted[2].Load(), sched.Stats())
	}

	// Releasing probes 0 and 1 immediately admits probe 2 at t=1000ms.
	close(release)
	wg.Wait()

	if starts[0] != 0 || starts[1] != 500*time.Millisecond || starts[2] != 1000*time.Millisecond {
		t.Fatalf("unexpected shared-IP start times: %v", starts)
	}
}

func TestProbeSchedulerQueueWaitExceedsNetworkTimeoutAndSlowLastResponder(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-qwait",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		DefaultMaxQueueWait:  15 * time.Second,
		Clock:                clock,
	})
	defer sched.Stop()

	// Hold key busy for 3.5 s (> 3.0 s network timeout) using an external permit.
	ttl := int64(3500)
	permit, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session:           "sess-qwait",
		NetworkGeneration: 0,
		Keys:              []string{"slow.example"},
		TTLMs:             &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveExternal failed: %v", err)
	}
	if permit.TTLMs != 3500 {
		t.Fatalf("permit TTL = %d, want 3500", permit.TTLMs)
	}

	// Case A: Slow last responder waits 3.5 s in queue (> 3 s network timeout!), then takes
	// 2.5 s after admission -> MUST SUCCEED because network timeout starts at admission!
	slowDone := make(chan ProbeResult, 1)
	slowStarted := make(chan struct{})
	slowFinish := make(chan struct{})
	go func() {
		slowDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"slow.example"},
			NetworkTimeout: 3 * time.Second,
			MaxQueueWait:   10 * time.Second,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, _ ProbeAdmission) ProbeRunResult {
			close(slowStarted)
			select {
			case <-slowFinish:
				if dialCtx.Err() != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: dialCtx.Err()}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			case <-dialCtx.Done():
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: dialCtx.Err()}
			}
		})
	}()

	waitCondition(t, 2*time.Second, "slow probe queued", func() bool { return sched.Stats().Queued == 1 })
	// Advance to 3.5s -> permit expires, slow probe admitted with QueueWait == 3.5s!
	clock.Advance(3500 * time.Millisecond)
	<-slowStarted

	// Advance 2.5s (total 6.0s since enqueue, 2.5s since admission) -> MUST still be alive!
	clock.Advance(2500 * time.Millisecond)
	close(slowFinish)
	resA := <-slowDone
	if resA.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("slow last responder after 3.5s queue wait failed: %+v", resA)
	}
	if resA.QueueWait != 3500*time.Millisecond || resA.Latency != 2500*time.Millisecond {
		t.Fatalf("unexpected timing separation: queueWait=%v latency=%v", resA.QueueWait, resA.Latency)
	}

	// Case B: True network timeout after long queue wait expires at EXACTLY admittedAt + 3.0s.
	ttl2 := int64(4000)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session:           "sess-qwait",
		NetworkGeneration: 0,
		Keys:              []string{"dead.example"},
		TTLMs:             &ttl2,
	}); err != nil {
		t.Fatalf("ReserveExternal(dead) failed: %v", err)
	}
	deadDone := make(chan ProbeResult, 1)
	deadStarted := make(chan struct{})
	go func() {
		deadDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"dead.example"},
			NetworkTimeout: 3 * time.Second,
			MaxQueueWait:   10 * time.Second,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, _ ProbeAdmission) ProbeRunResult {
			close(deadStarted)
			<-dialCtx.Done()
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: dialCtx.Err()}
		})
	}()

	waitCondition(t, 2*time.Second, "dead probe queued", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(4 * time.Second)
	<-deadStarted

	// Still alive at admittedAt + 2.9s.
	clock.Advance(2900 * time.Millisecond)
	select {
	case r := <-deadDone:
		t.Fatalf("probe timed out prematurely before 3s post-admission: %+v", r)
	default:
	}

	// Expires at admittedAt + 3.0s -> genuine server failure evidence.
	clock.Advance(100 * time.Millisecond)
	resB := <-deadDone
	if resB.Outcome != ProbeOutcomeFailed || !resB.Outcome.IsFailureEvidence() {
		t.Fatalf("expected ProbeOutcomeFailed after full 3s network timeout, got %+v", resB)
	}
	if resB.QueueWait != 4*time.Second || resB.Latency != 3*time.Second {
		t.Fatalf("unexpected timeout timing: queueWait=%v latency=%v", resB.QueueWait, resB.Latency)
	}
}

func TestProbeSchedulerNonFailureClassificationsAndCancellation(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-class",
		MaxGlobalConcurrency: 2,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		MaxQueueDepth:        2,
		Clock:                clock,
	})

	// Hold key busy with an active probe.
	releaseBlocker := make(chan struct{})
	blockerAdmitted := make(chan struct{})
	blockerDone := make(chan ProbeResult, 1)
	go func() {
		blockerDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"busy.example"},
			NetworkTimeout: 10 * time.Second,
			BypassCoalesce: true,
		}, func(ctx context.Context, _ ProbeAdmission) ProbeRunResult {
			close(blockerAdmitted)
			select {
			case <-releaseBlocker:
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			case <-ctx.Done():
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: ctx.Err()}
			}
		})
	}()
	<-blockerAdmitted

	// 1. Queue timeout -> ProbeOutcomeQueueTimeout (NOT failure evidence).
	qtDone := make(chan ProbeResult, 1)
	go func() {
		qtDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"busy.example"},
			MaxQueueWait:   200 * time.Millisecond,
			BypassCoalesce: true,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			t.Error("queue-timed-out probe should never execute")
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()

	// 2. Cancellation BEFORE admission -> ProbeOutcomeCancelled (NOT failure evidence).
	cancelPreCtx, cancelPre := context.WithCancel(context.Background())
	preDone := make(chan ProbeResult, 1)
	go func() {
		preDone <- sched.Run(cancelPreCtx, ProbeRequest{
			Keys:           []string{"busy.example"},
			MaxQueueWait:   5 * time.Second,
			BypassCoalesce: true,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			t.Error("pre-cancelled probe should never execute")
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()

	waitCondition(t, 2*time.Second, "2 waiters filling MaxQueueDepth", func() bool { return sched.Stats().Queued == 2 })

	// 3. Queue full -> ProbeOutcomeRateLimited (NOT failure evidence).
	rlRes := sched.Run(context.Background(), ProbeRequest{
		Keys:           []string{"busy.example"},
		MaxQueueWait:   5 * time.Second,
		BypassCoalesce: true,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		t.Error("rate-limited probe should never execute")
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if rlRes.Outcome != ProbeOutcomeRateLimited || rlRes.Outcome.IsFailureEvidence() || !errors.Is(rlRes.Err, ErrProbeRateLimited) {
		t.Fatalf("rate-limit result = %+v, want non-failure ProbeOutcomeRateLimited", rlRes)
	}

	// Cancel pre-admission waiter.
	cancelPre()
	preRes := <-preDone
	if preRes.Outcome != ProbeOutcomeCancelled || preRes.Outcome.IsFailureEvidence() || !errors.Is(preRes.Err, ErrProbeCancelled) {
		t.Fatalf("pre-cancel result = %+v, want non-failure ProbeOutcomeCancelled", preRes)
	}

	// Advance clock 200ms -> queue timeout fires.
	clock.Advance(200 * time.Millisecond)
	qtRes := <-qtDone
	if qtRes.Outcome != ProbeOutcomeQueueTimeout || qtRes.Outcome.IsFailureEvidence() || !errors.Is(qtRes.Err, ErrProbeQueueTimeout) {
		t.Fatalf("queue timeout result = %+v, want non-failure ProbeOutcomeQueueTimeout", qtRes)
	}

	// 4. Cancellation DURING dial -> ProbeOutcomeCancelled (NOT failure evidence) and slot released.
	dialCtx, cancelDial := context.WithCancel(context.Background())
	duringStarted := make(chan struct{})
	duringDone := make(chan ProbeResult, 1)
	go func() {
		duringDone <- sched.Run(dialCtx, ProbeRequest{
			Keys:           []string{"other.example"},
			NetworkTimeout: 5 * time.Second,
			BypassCoalesce: true,
		}, func(ctx context.Context, _ ProbeAdmission) ProbeRunResult {
			close(duringStarted)
			<-ctx.Done()
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: ctx.Err()}
		})
	}()
	<-duringStarted
	cancelDial()
	duringRes := <-duringDone
	if duringRes.Outcome != ProbeOutcomeCancelled || duringRes.Outcome.IsFailureEvidence() {
		t.Fatalf("during-dial cancel result = %+v, want non-failure ProbeOutcomeCancelled", duringRes)
	}

	close(releaseBlocker)
	<-blockerDone
	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

func TestProbeSchedulerPriorityWithoutBackgroundStarvation(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-prio",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		UrgentBurstLimit:     3,
		Clock:                clock,
	})
	defer sched.Stop()

	// Occupy the key initially so all subsequent requests queue cleanly before we inspect ordering.
	ttl := int64(500)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-prio", NetworkGeneration: 0, Keys: []string{"contended.example"}, TTLMs: &ttl,
	}); err != nil {
		t.Fatal(err)
	}

	var (
		mu    sync.Mutex
		order []string
		wg    sync.WaitGroup
	)
	enqueue := func(label string, prio ProbePriority) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := sched.Run(context.Background(), ProbeRequest{
				Keys:           []string{"contended.example"},
				Priority:       prio,
				MaxQueueWait:   30 * time.Second,
				BypassCoalesce: true,
			}, func(context.Context, ProbeAdmission) ProbeRunResult {
				mu.Lock()
				order = append(order, label)
				mu.Unlock()
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
			if res.Outcome != ProbeOutcomeSuccess {
				t.Errorf("%s failed: %+v", label, res)
			}
		}()
	}

	// Enqueue background probes FIRST, then sustained outage probes.
	for i := range 2 {
		enqueue(fmt.Sprintf("bg-%d", i), ProbePriorityBackground)
	}
	waitCondition(t, 2*time.Second, "2 bg queued", func() bool { return sched.Stats().Queued == 2 })
	for i := range 7 {
		enqueue(fmt.Sprintf("outage-%d", i), ProbePriorityOutage)
	}
	waitCondition(t, 2*time.Second, "9 total queued", func() bool { return sched.Stats().Queued == 9 })

	// Step 500ms per admission until all 9 finish.
	for i := 1; i <= 9; i++ {
		clock.Advance(DefaultProbeKeySpacing)
		wantLen := i
		waitCondition(t, 2*time.Second, fmt.Sprintf("admission %d", i), func() bool {
			mu.Lock()
			n := len(order)
			mu.Unlock()
			return n >= wantLen && sched.Stats().InFlight == 0
		})
	}
	wg.Wait()

	// With UrgentBurstLimit=3:
	// First 3 admissions must be outage (outage beats background!),
	// 4th admission MUST be bg (anti-starvation!),
	// 5th-7th outage, 8th bg, 9th outage!
	wantKind := []string{"outage", "outage", "outage", "bg", "outage", "outage", "outage", "bg", "outage"}
	if len(order) != len(wantKind) {
		t.Fatalf("order = %v, want len %d", order, len(wantKind))
	}
	for i, want := range wantKind {
		got := order[i]
		if (want == "outage" && got[:6] != "outage") || (want == "bg" && got[:2] != "bg") {
			t.Fatalf("slot %d = %q, want %s (full order: %v)", i, got, want, order)
		}
	}
}

func TestProbeSchedulerCoalescingAndFreshSampleCompatibility(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-coal",
		MaxGlobalConcurrency: 8,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		FreshSampleTTL:       5 * time.Second,
		Clock:                clock,
	})

	baseCompat := ProbeCompatibility{
		EffectiveServerIdentity: "secret-effective-id-1",
		DNSView:                 "default",
		Transport:               "vless|tcp|reality",
		ProbeTarget:             "http://probe.test/",
		ProbeType:               ProbeTypeOrdinary,
	}

	// 1. In-flight coalescing + leader cancellation does not abort joiner!
	var dials atomic.Int32
	flightStarted := make(chan struct{})
	releaseFlight := make(chan struct{})
	leaderCtx, cancelLeader := context.WithCancel(context.Background())

	leaderDone := make(chan ProbeResult, 1)
	go func() {
		leaderDone <- sched.Run(leaderCtx, ProbeRequest{
			Keys:     []string{"coal.example"},
			Priority: ProbePriorityBackground,
			Compat:   baseCompat,
		}, func(ctx context.Context, _ ProbeAdmission) ProbeRunResult {
			dials.Add(1)
			close(flightStarted)
			select {
			case <-releaseFlight:
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			case <-ctx.Done():
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: ctx.Err()}
			}
		})
	}()
	<-flightStarted

	joinerDone := make(chan ProbeResult, 1)
	go func() {
		joinerDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:     []string{"coal.example"},
			Priority: ProbePriorityOutage,
			Compat:   baseCompat,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			dials.Add(1)
			t.Error("coalesced joiner must not dial separately")
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	// Wait deterministically until the joiner has attached to the in-flight probe.
	waitCondition(t, 2*time.Second, "joiner attached to in-flight probe", func() bool {
		sched.mu.Lock()
		defer sched.mu.Unlock()
		f := sched.inFlight[baseCompat]
		return f != nil && len(f.subscribers) == 2
	})
	cancelLeader()
	leaderRes := <-leaderDone
	if leaderRes.Outcome != ProbeOutcomeCancelled || leaderRes.Outcome.IsFailureEvidence() {
		t.Fatalf("cancelled leader result = %+v, want non-failure cancelled", leaderRes)
	}

	clock.Advance(42 * time.Millisecond)
	close(releaseFlight)
	joinerRes := <-joinerDone
	if joinerRes.Outcome != ProbeOutcomeSuccess || !joinerRes.Coalesced || joinerRes.ReusedSample || joinerRes.Latency != 42*time.Millisecond {
		t.Fatalf("coalesced joiner result = %+v, want Success Coalesced=true Latency=42ms", joinerRes)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials = %d, want 1", dials.Load())
	}

	// 2. Fresh sample reuse on exact 6-field match within TTL.
	reusedRes := sched.Run(context.Background(), ProbeRequest{
		Keys:   []string{"coal.example"},
		Compat: baseCompat,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		dials.Add(1)
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if reusedRes.Outcome != ProbeOutcomeSuccess || !reusedRes.ReusedSample || dials.Load() != 1 {
		t.Fatalf("expected fresh sample reuse: res=%+v dials=%d", reusedRes, dials.Load())
	}

	// 3. Refuses reuse whenever ANY ONE of the 6 compatibility fields differs!
	mismatches := map[string]ProbeCompatibility{
		"identity":  {EffectiveServerIdentity: "secret-effective-id-2", DNSView: baseCompat.DNSView, Transport: baseCompat.Transport, ProbeTarget: baseCompat.ProbeTarget, ProbeType: baseCompat.ProbeType},
		"dnsView":   {EffectiveServerIdentity: baseCompat.EffectiveServerIdentity, DNSView: "backup-set", Transport: baseCompat.Transport, ProbeTarget: baseCompat.ProbeTarget, ProbeType: baseCompat.ProbeType},
		"transport": {EffectiveServerIdentity: baseCompat.EffectiveServerIdentity, DNSView: baseCompat.DNSView, Transport: "trojan|grpc|tls", ProbeTarget: baseCompat.ProbeTarget, ProbeType: baseCompat.ProbeType},
		"target":    {EffectiveServerIdentity: baseCompat.EffectiveServerIdentity, DNSView: baseCompat.DNSView, Transport: baseCompat.Transport, ProbeTarget: "http://other.test/", ProbeType: baseCompat.ProbeType},
		"probeType": {EffectiveServerIdentity: baseCompat.EffectiveServerIdentity, DNSView: baseCompat.DNSView, Transport: baseCompat.Transport, ProbeTarget: baseCompat.ProbeTarget, ProbeType: ProbeTypeTransfer},
	}
	for name, mismatch := range mismatches {
		clock.Advance(DefaultProbeKeySpacing)
		before := dials.Load()
		res := sched.Run(context.Background(), ProbeRequest{
			Keys:   []string{"coal.example"},
			Compat: mismatch,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			dials.Add(1)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
		if res.ReusedSample || dials.Load() != before+1 {
			t.Fatalf("mismatch %s unexpectedly reused sample: res=%+v dials=%d->%d", name, res, before, dials.Load())
		}
	}

	// 4. Fresh sample expires after FreshSampleTTL.
	clock.Advance(6 * time.Second)
	beforeExp := dials.Load()
	expRes := sched.Run(context.Background(), ProbeRequest{
		Keys:   []string{"coal.example"},
		Compat: baseCompat,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		dials.Add(1)
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if expRes.ReusedSample || dials.Load() != beforeExp+1 {
		t.Fatalf("expired sample was unexpectedly reused: res=%+v", expRes)
	}

	// 5. Network generation change invalidates fresh samples AND rejects stale expected generation.
	oldGen := sched.NetworkGeneration()
	newGen := sched.NotifyNetworkChanged()
	if newGen != oldGen+1 {
		t.Fatalf("NotifyNetworkChanged = %d, want %d", newGen, oldGen+1)
	}
	staleRes := sched.Run(context.Background(), ProbeRequest{
		Keys:                    []string{"coal.example"},
		Compat:                  baseCompat,
		ExpectNetworkGeneration: &oldGen,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		dials.Add(1)
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if staleRes.Outcome != ProbeOutcomeCancelled || !errors.Is(staleRes.Err, ErrProbeNetworkChanged) {
		t.Fatalf("stale generation expected ErrProbeNetworkChanged, got %+v", staleRes)
	}
	clock.Advance(DefaultProbeKeySpacing)
	beforeNewGen := dials.Load()
	freshGenRes := sched.Run(context.Background(), ProbeRequest{
		Keys:   []string{"coal.example"},
		Compat: baseCompat,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		dials.Add(1)
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if freshGenRes.ReusedSample || dials.Load() != beforeNewGen+1 {
		t.Fatalf("sample survived network generation change: res=%+v", freshGenRes)
	}

	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

func TestProbeSchedulerExternalReservationsLifecycleAndSharedSpacing(t *testing.T) {
	beforeGoroutines := runtime.NumGoroutine()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-ext",
		MaxGlobalConcurrency: 2,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})

	// 1. Session & network generation rejections.
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "wrong-session", NetworkGeneration: 0, Keys: []string{"ext.example"},
	}); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("wrong session err = %v, want ErrPolicySessionChanged", err)
	}
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", NetworkGeneration: 99, Keys: []string{"ext.example"},
	}); !errors.Is(err, ErrProbeNetworkChanged) {
		t.Fatalf("wrong netGen err = %v, want ErrProbeNetworkChanged", err)
	}

	// 2. Oversized requested TTL is capped to MaxExternalReservationTTL (30s).
	bigTTL := int64(90_000)
	p1, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", NetworkGeneration: 0, Keys: []string{"Ext.Example.", "203.0.113.5"}, TTLMs: &bigTTL,
	})
	if err != nil {
		t.Fatalf("ReserveExternal p1 failed: %v", err)
	}
	if p1.TTLMs != MaxExternalReservationTTL.Milliseconds() || sched.Stats().ActivePermits != 1 || sched.Stats().InFlight != 1 {
		t.Fatalf("unexpected p1: %+v stats=%+v", p1, sched.Stats())
	}

	// 3. Immediate zero-wait reservation on overlapping key fails with ErrProbeQueueTimeout.
	zeroWait := int64(0)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", NetworkGeneration: 0, Keys: []string{"other.example", "::ffff:203.0.113.5"}, MaxQueueWaitMs: &zeroWait,
	}); !errors.Is(err, ErrProbeQueueTimeout) {
		t.Fatalf("zero-wait overlapping reserve err = %v, want ErrProbeQueueTimeout", err)
	}

	// 4. Core-owned probe on overlapping key waits for permit release AND 500ms spacing.
	coreAdmitted := make(chan time.Duration, 1)
	coreDone := make(chan ProbeResult, 1)
	go func() {
		coreDone <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"203.0.113.5"},
			BypassCoalesce: true,
		}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
			coreAdmitted <- adm.AdmittedAt.Sub(baseTime)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "core probe queued behind permit", func() bool { return sched.Stats().Queued == 1 })

	// Release p1 at t=100ms (duplicate release must be idempotent and not corrupt counts!).
	clock.Advance(100 * time.Millisecond)
	rel1, err := sched.ReleaseExternal(ProbeReleaseRequest{Session: "sess-ext", PermitID: p1.PermitID})
	if err != nil || !rel1.Released {
		t.Fatalf("first ReleaseExternal = (%+v, %v), want Released=true", rel1, err)
	}
	rel2, err := sched.ReleaseExternal(ProbeReleaseRequest{Session: "sess-ext", PermitID: p1.PermitID})
	if err != nil || rel2.Released {
		t.Fatalf("duplicate ReleaseExternal = (%+v, %v), want Released=false", rel2, err)
	}

	// Still must wait until t=500ms (500ms spacing from p1's start at t=0)!
	clock.Advance(399 * time.Millisecond)
	select {
	case at := <-coreAdmitted:
		t.Fatalf("core probe admitted early at %v despite p1 start at 0", at)
	default:
	}
	clock.Advance(1 * time.Millisecond)
	if got := <-coreAdmitted; got != 500*time.Millisecond {
		t.Fatalf("core probe admitted at %v, want 500ms", got)
	}
	<-coreDone

	// 5. Permit auto-expiry frees concurrency slot and admits queued waiter.
	shortTTL := int64(600)
	p2, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", NetworkGeneration: 0, Keys: []string{"expire.example"}, TTLMs: &shortTTL,
	})
	if err != nil {
		t.Fatalf("ReserveExternal p2 failed: %v", err)
	}
	waiterDone := make(chan ProbeReserveResponse, 1)
	go func() {
		r, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
			Session: "sess-ext", NetworkGeneration: 0, Keys: []string{"expire.example"},
		})
		if err != nil {
			t.Errorf("queued ReserveExternal failed: %v", err)
		}
		waiterDone <- r
	}()
	waitCondition(t, 2*time.Second, "p3 queued behind expiring p2", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(600 * time.Millisecond)
	p3 := <-waiterDone
	if p3.PermitID == "" || p3.PermitID == p2.PermitID || p3.QueueWaitMs != 600 {
		t.Fatalf("unexpected p3 after p2 auto-expiry: %+v", p3)
	}
	// Releasing already-expired p2 is idempotent and leaves p3 intact!
	if relExp, err := sched.ReleaseExternal(ProbeReleaseRequest{Session: "sess-ext", PermitID: p2.PermitID}); err != nil || relExp.Released {
		t.Fatalf("expired ReleaseExternal = (%+v, %v), want Released=false", relExp, err)
	}
	if st := sched.Stats(); st.ActivePermits != 1 || st.InFlight != 1 {
		t.Fatalf("expired release corrupted counts: %+v", st)
	}

	// 6. Network change invalidates active permit AND cancels queued reservation.
	queuedNetErr := make(chan error, 1)
	go func() {
		_, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
			Session: "sess-ext", NetworkGeneration: 0, Keys: []string{"expire.example"},
		})
		queuedNetErr <- err
	}()
	waitCondition(t, 2*time.Second, "reservation queued before net change", func() bool { return sched.Stats().Queued == 1 })
	sched.NotifyNetworkChanged()
	if err := <-queuedNetErr; !errors.Is(err, ErrProbeNetworkChanged) {
		t.Fatalf("queued reservation after net change = %v, want ErrProbeNetworkChanged", err)
	}
	if st := sched.Stats(); st.ActivePermits != 0 || st.InFlight != 0 {
		t.Fatalf("network change did not clear active permits: %+v", st)
	}

	// 7. Stop() cancels queued reservations cleanly and leaks zero goroutines.
	newGen := sched.NetworkGeneration()
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", NetworkGeneration: newGen, Keys: []string{"stop.example"},
	}); err != nil {
		t.Fatal(err)
	}
	stopErr := make(chan error, 1)
	go func() {
		_, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
			Session: "sess-ext", NetworkGeneration: newGen, Keys: []string{"stop.example"},
		})
		stopErr <- err
	}()
	waitCondition(t, 2*time.Second, "reservation queued before Stop", func() bool { return sched.Stats().Queued == 1 })
	sched.Stop()
	if err := <-stopErr; !errors.Is(err, ErrProbeSchedulerClosed) {
		t.Fatalf("queued reservation after Stop = %v, want ErrProbeSchedulerClosed", err)
	}
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

func TestPolicyProbeMemberHookUsesSharedSchedulerAndStallTransfer(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	// Start a controlled loopback backend that answers "/" and freezes "/big" when frozen.
	backend := newFailoverServer(t, "policy-backend")
	exitA := newPolicyHTTPExit(t, "exit-A")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")
	socksPort := freePort(t)
	cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)

	// Point policy client A at an HTTP proxy forwarding to backend so both ordinary and transfer probes work.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	proxyPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// Minimal HTTP CONNECT proxy to backend.address.
				buf := make([]byte, 4096)
				if _, err := conn.Read(buf); err != nil {
					return
				}
				up, err := net.Dial("tcp", backend.address)
				if err != nil {
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = up.Write(nil)
					b := make([]byte, 4096)
					for {
						n, rerr := conn.Read(b)
						if n > 0 {
							if _, werr := up.Write(b[:n]); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}()
				b2 := make([]byte, 32*1024)
				for {
					n, rerr := up.Read(b2)
					if n > 0 {
						if _, werr := conn.Write(b2[:n]); werr != nil {
							break
						}
					}
					if rerr != nil {
						break
					}
				}
				_ = conn.Close()
				<-done
			}(c)
		}
	}()

	// Replace elarni-policy-client-a with proxyPort.
	for _, item := range cfg["outbounds"].([]any) {
		ob := item.(map[string]any)
		if ob["tag"] == "elarni-policy-client-a" {
			ob["settings"] = map[string]any{"address": "127.0.0.1", "port": proxyPort}
		}
	}
	_, snapBefore := startPolicyFixture(t, cfg, manifest)

	if ActivePolicySession().ProbeScheduler() == nil || ActivePolicySession().ProbeScheduler() != ActiveProbeScheduler() {
		t.Fatal("PolicySession must expose the core's shared ProbeScheduler")
	}

	// 1. Ordinary probe succeeds and caches a fresh sample.
	res1, err := ProbePolicyMember(context.Background(), PolicyMemberProbeRequest{
		GroupSlot:      0,
		MemberSlot:     0,
		TargetURL:      "http://probe.test/",
		ProbeType:      ProbeTypeOrdinary,
		Priority:       ProbePriorityNormal,
		NetworkTimeout: 2 * time.Second,
	})
	if err != nil || res1.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("ordinary ProbePolicyMember = (%+v, %v), want Success", res1, err)
	}

	// 2. Second identical probe reuses fresh sample without hitting backend again.
	beforeHits := backend.accepted.Load()
	res2, err := ProbePolicyMember(context.Background(), PolicyMemberProbeRequest{
		GroupSlot:      0,
		MemberSlot:     0,
		TargetURL:      "http://probe.test/",
		ProbeType:      ProbeTypeOrdinary,
		Priority:       ProbePriorityNormal,
		NetworkTimeout: 2 * time.Second,
	})
	if err != nil || res2.Outcome != ProbeOutcomeSuccess || !res2.ReusedSample || backend.accepted.Load() != beforeHits {
		t.Fatalf("expected fresh sample reuse: res2=%+v err=%v hits=%d->%d", res2, err, beforeHits, backend.accepted.Load())
	}

	// 3. Transfer check (ProbeTypeTransfer) MUST NOT reuse ordinary probe sample and detects stall!
	backend.frozen.Store(200)
	trRes, err := ProbePolicyMember(context.Background(), PolicyMemberProbeRequest{
		GroupSlot:      0,
		MemberSlot:     0,
		TargetURL:      "http://probe.test/big",
		ProbeType:      ProbeTypeTransfer,
		Priority:       ProbePriorityOutage,
		NetworkTimeout: 2 * time.Second,
		TransferLimits: nodep.TransferLimits{Total: time.Second, Idle: 150 * time.Millisecond, Pass: failoverBody / 2},
	})
	if err != nil || trRes.ReusedSample || trRes.Outcome != ProbeOutcomeStalled || trRes.TransferVerdict != nodep.TransferStalled {
		t.Fatalf("stall transfer check = (%+v, %v), want Stalled without sample reuse", trRes, err)
	}

	// 4. Verify ProbePolicyMember did NOT mutate group selections (no strategy ranking in PR 17!).
	snapAfter, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	bBefore, _ := json.Marshal(snapBefore)
	bAfter, _ := json.Marshal(snapAfter)
	if string(bBefore) != string(bAfter) {
		t.Fatalf("ProbePolicyMember unexpectedly mutated policy group state:\nbefore=%s\nafter=%s", bBefore, bAfter)
	}

	// Verify socket path change advances the active core scheduler's generation.
	genBefore := ActiveProbeScheduler().NetworkGeneration()
	internet.SocketPathChanged()
	if genAfter := ActiveProbeScheduler().NetworkGeneration(); genAfter <= genBefore {
		t.Fatalf("SocketPathChanged did not advance active scheduler generation: %d -> %d", genBefore, genAfter)
	}
}
