package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/features/routing"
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

// ProbeSchedulerStats holds the scheduler counters the tests assert on.
type ProbeSchedulerStats struct {
	Queued, InFlight, DynamicWaiting, ActivePermits, CachedSamples int
	NetworkGeneration                                              uint64
}

func (s *ProbeScheduler) Stats() ProbeSchedulerStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ProbeSchedulerStats{s.totalQueued, s.globalInFlight, len(s.dynamicWaiters), len(s.permits), len(s.samples), s.netGen}
}

// ReserveExternal is ReserveProbeStart on a standalone scheduler, without a running core.
func (s *ProbeScheduler) ReserveExternal(ctx context.Context, req ProbeReserveRequest) (ProbeReserveResponse, error) {
	extraKeys, priority, ttl, maxQueueWait, err := validateProbeReserveRequest(req)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	desc, _ := s.OutboundDescriptor(req.Target.OutboundTag)
	return s.reserveExternalResolved(ctx, req, req.Target.OutboundTag, desc.Keys, extraKeys, priority, ttl, maxQueueWait)
}

// RegisterTargetDescriptor installs one outbound descriptor without a core configuration.
func (s *ProbeScheduler) RegisterTargetDescriptor(desc OutboundProbeDescriptor) {
	desc.Keys, _ = normalizeInternalProbeKeys(desc.Keys)
	s.descMu.Lock()
	defer s.descMu.Unlock()
	if s.descriptors == nil {
		s.descriptors = make(map[string]OutboundProbeDescriptor)
	}
	s.descriptors[desc.Tag] = desc
	if s.primaryTag == "" && !s.hasDefaultDesc {
		s.primaryTag = desc.Tag
	}
}

// MarkDialStart reports a dial to resolvedAddr as Xray-core's system dialer does.
func (a ProbeAdmission) MarkDialStart(ctx context.Context, resolvedAddr string) error {
	return a.DialObserver()(ctx, "", resolvedAddr)
}

func ActiveProbeScheduler() *ProbeScheduler {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return coreProbeScheduler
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

func baselineGoroutines() int {
	runtime.GC()
	runtime.Gosched()
	return runtime.NumGoroutine()
}

func assertNoSchedulerGoroutineLeak(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		after := runtime.NumGoroutine()
		if after <= before {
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
	beforeGoroutines := baselineGoroutines()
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
			c := completed.Load()
			return int(c)+st.Queued == total && st.InFlight == 0 && (c > prev || c == total)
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
	sched.UpdateConfigDescriptorsVersioned(cfg, 0)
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
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "slow-ob", Keys: []string{"slow.example"}})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "dead-ob", Keys: []string{"dead.example"}})
	ttl := int64(3500)
	permit, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-qwait",
		Target:  &ProbeReserveTarget{OutboundTag: "slow-ob"},
		TTLMs:   &ttl,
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
		Session: "sess-qwait",
		Target:  &ProbeReserveTarget{OutboundTag: "dead-ob"},
		TTLMs:   &ttl2,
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
	beforeGoroutines := baselineGoroutines()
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
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "contended-ob", Keys: []string{"contended.example"}})
	ttl := int64(500)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-prio", Target: &ProbeReserveTarget{OutboundTag: "contended-ob"}, TTLMs: &ttl,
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
	beforeGoroutines := baselineGoroutines()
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
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-ext",
		MaxGlobalConcurrency: 2,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "ext-ob", Keys: []string{"Ext.Example.", "203.0.113.5"}})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "other-ob", Keys: []string{"other.example", "::ffff:203.0.113.5"}})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "expire-ob", Keys: []string{"expire.example"}})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "stop-ob", Keys: []string{"stop.example"}})

	// 1. Session rejection.
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "wrong-session", Target: &ProbeReserveTarget{OutboundTag: "ext-ob"},
	}); !errors.Is(err, ErrPolicySessionChanged) {
		t.Fatalf("wrong session err = %v, want ErrPolicySessionChanged", err)
	}

	// 2. Oversized requested TTL is capped to MaxExternalReservationTTL (30s).
	bigTTL := int64(90_000)
	p1, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "ext-ob"}, TTLMs: &bigTTL,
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
		Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "other-ob"}, MaxQueueWaitMs: &zeroWait,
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
		Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "expire-ob"}, TTLMs: &shortTTL,
	})
	if err != nil {
		t.Fatalf("ReserveExternal p2 failed: %v", err)
	}
	waiterDone := make(chan ProbeReserveResponse, 1)
	go func() {
		r, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
			Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "expire-ob"},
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
			Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "expire-ob"},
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
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "stop-ob"},
	}); err != nil {
		t.Fatal(err)
	}
	stopErr := make(chan error, 1)
	go func() {
		_, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
			Session: "sess-ext", Target: &ProbeReserveTarget{OutboundTag: "stop-ob"},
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

	// 1. Ordinary probe succeeds and caches a fresh sample.
	res1, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
		GroupSlot:      0,
		MemberSlot:     0,
		TargetURL:      "http://probe.test/",
		ProbeType:      ProbeTypeOrdinary,
		Priority:       ProbePriorityNormal,
		NetworkTimeout: 2 * time.Second,
	})
	if err != nil || res1.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("ordinary probePolicyMember = (%+v, %v), want Success", res1, err)
	}

	// 2. Second identical probe reuses fresh sample without hitting backend again.
	beforeHits := backend.accepted.Load()
	res2, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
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
	trRes, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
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

	// 4. Verify probePolicyMember did NOT mutate group selections (no strategy ranking in PR 17!).
	snapAfter, err := ReadPolicyGroups()
	if err != nil {
		t.Fatal(err)
	}
	bBefore, _ := json.Marshal(snapBefore)
	bAfter, _ := json.Marshal(snapAfter)
	if string(bBefore) != string(bAfter) {
		t.Fatalf("probePolicyMember unexpectedly mutated policy group state:\nbefore=%s\nafter=%s", bBefore, bAfter)
	}

	// Verify socket path change advances the active core scheduler's generation.
	genBefore := ActiveProbeScheduler().NetworkGeneration()
	internet.SocketPathChanged()
	if genAfter := ActiveProbeScheduler().NetworkGeneration(); genAfter <= genBefore {
		t.Fatalf("SocketPathChanged did not advance active scheduler generation: %d -> %d", genBefore, genAfter)
	}
}

// Regression for P1 Finding #2: PingRunningCore and TransferRunningCore MUST route through
// coreProbeScheduler, sharing 500 ms spacing and concurrency caps with external permits and
// starting per-request timeouts / transfer limits strictly AFTER admission.
func TestRunningCorePingAndTransferShareSchedulerSpacingAndCaps(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	bigBody := bytesRepeat('a', 110_000)
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(bigBody)))
		_, _ = w.Write(bigBody)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })

	cfgRaw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"outbounds": []any{
			map[string]any{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]any{
					"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}}},
				},
			},
		},
	})
	if err := RunXrayFromJSON(string(cfgRaw)); err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + ln.Addr().String()
	sessID := ActiveCoreSessionID()

	// 1. PingRunningCore followed immediately by TransferRunningCore enforces >= 500 ms spacing.
	t0 := time.Now()
	if _, _, err := PingRunningCore(context.Background(), 2, baseURL+"/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204}); err != nil {
		t.Fatalf("PingRunningCore failed: %v", err)
	}
	trRes, err := TransferRunningCore(context.Background(), baseURL+"/big", nodep.TransferLimits{Total: 2 * time.Second, Idle: 500 * time.Millisecond, Pass: 96_000})
	elapsed := time.Since(t0)
	if err != nil || trRes.Verdict != nodep.TransferOK || trRes.Bytes < 96_000 {
		t.Fatalf("TransferRunningCore = (%+v, %v), want ok >= 96000 bytes", trRes, err)
	}
	if elapsed < 450*time.Millisecond {
		t.Fatalf("TransferRunningCore bypassed 500ms spacing after PingRunningCore: elapsed=%v", elapsed)
	}

	// Arbitrary/uninstalled target rejected.
	if _, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "unknown-ob"},
	}); !errors.Is(err, ErrPolicyInvalid) {
		t.Fatalf("uninstalled target err = %v, want ErrPolicyInvalid", err)
	}

	// Immediately after TransferRunningCore, a zero-wait external reservation on 127.0.0.1 MUST hit queue timeout.
	zeroWait := int64(0)
	if _, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session:        sessID,
		Target:         &ProbeReserveTarget{OutboundTag: "direct"},
		Keys:           []string{"127.0.0.1"},
		MaxQueueWaitMs: &zeroWait,
	}); !errors.Is(err, ErrProbeQueueTimeout) {
		t.Fatalf("zero-wait ReserveProbeStart right after TransferRunningCore = %v, want ErrProbeQueueTimeout", err)
	}

	// 2. Fill MaxPerKeyConcurrency (2) on 127.0.0.1 via external permits -> PingRunningCore MUST queue
	// (not bypass) and cancel cleanly without hitting the HTTP server!
	ttl := int64(5000)
	p1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID,
		Target:  &ProbeReserveTarget{OutboundTag: "direct"}, Keys: []string{"127.0.0.1"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p1 failed: %v", err)
	}
	p2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID,
		Target:  &ProbeReserveTarget{OutboundTag: "direct"}, Keys: []string{"127.0.0.1"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p2 failed: %v", err)
	}

	hitsBefore := hits.Load()
	pingCtx, pingCancel := context.WithCancel(context.Background())
	pingErrCh := make(chan error, 1)
	go func() {
		_, _, err := PingRunningCore(pingCtx, 1, baseURL+"/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204})
		pingErrCh <- err
	}()
	waitCondition(t, 2*time.Second, "PingRunningCore queued behind permits", func() bool {
		return ActiveProbeScheduler().Stats().Queued == 1
	})
	pingCancel()
	if err := <-pingErrCh; !errors.Is(err, ErrProbeCancelled) {
		t.Fatalf("cancelled queued PingRunningCore err = %v, want ErrProbeCancelled", err)
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("cancelled PingRunningCore bypassed scheduler and hit server")
	}

	// 3. Queue wait > transfer limit still gets its full post-admission transfer budget once released.
	trDone := make(chan struct {
		res nodep.TransferResult
		err error
	}, 1)
	go func() {
		r, e := TransferRunningCore(context.Background(), baseURL+"/big", nodep.TransferLimits{
			Total: 800 * time.Millisecond, Idle: 400 * time.Millisecond, Pass: 96_000,
		})
		trDone <- struct {
			res nodep.TransferResult
			err error
		}{r, e}
	}()
	waitCondition(t, 2*time.Second, "TransferRunningCore queued behind permits", func() bool {
		return ActiveProbeScheduler().Stats().Queued == 1
	})
	// Hold permits for 900ms (> 800ms transfer Total limit!), then release.
	time.Sleep(900 * time.Millisecond)
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p2.PermitID})
	got := <-trDone
	if got.err != nil || got.res.Verdict != nodep.TransferOK || got.res.Bytes < 96_000 {
		t.Fatalf("TransferRunningCore after queue wait > Total limit = (%+v, %v), want ok", got.res, got.err)
	}
}

// Regression for P1 Finding #3: if an admitted goroutine is delayed before starting its physical
// dial, the next intersecting probe MUST still wait >= 500 ms after the ACTUAL dial start.
func TestProbeSchedulerDelayedGoroutineEnforcesActualDialSpacing(t *testing.T) {
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-delay",
		MaxGlobalConcurrency: 4,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})

	p1Admitted := make(chan struct{})
	allowP1Dial := make(chan struct{})
	p1Dialed := make(chan time.Duration, 1)
	releaseP1 := make(chan struct{})
	p1Done := make(chan ProbeResult, 1)

	go func() {
		p1Done <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"delayed-sni.example"},
			TrackDialStart: true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			close(p1Admitted)
			<-allowP1Dial
			if err := adm.MarkDialStart(dialCtx, "198.51.100.10:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			p1Dialed <- clock.Now().Sub(baseTime)
			<-releaseP1
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	<-p1Admitted

	// Queue Probe 2 on the exact same SNI at t=0.
	p2Dialed := make(chan time.Duration, 1)
	p2Done := make(chan ProbeResult, 1)
	go func() {
		p2Done <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"delayed-sni.example"},
			TrackDialStart: true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			if err := adm.MarkDialStart(dialCtx, "198.51.100.10:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			p2Dialed <- clock.Now().Sub(baseTime)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "probe 2 queued", func() bool { return sched.Stats().Queued == 1 })

	// Probe 1 goroutine is delayed 250ms between admission and actual physical dial start!
	clock.Advance(250 * time.Millisecond)
	close(allowP1Dial)
	if got := <-p1Dialed; got != 250*time.Millisecond {
		t.Fatalf("probe 1 actual dial start = %v, want 250ms", got)
	}

	// At t=500ms (500ms since admission, only 250ms since actual dial), probe 2 MUST still wait!
	clock.Advance(250 * time.Millisecond)
	select {
	case at := <-p2Dialed:
		t.Fatalf("probe 2 dialed prematurely at %v (only %v after probe 1 actual dial)", at, at-250*time.Millisecond)
	default:
	}

	// At t=749ms (499ms after actual dial), probe 2 MUST still wait!
	clock.Advance(249 * time.Millisecond)
	select {
	case at := <-p2Dialed:
		t.Fatalf("probe 2 dialed prematurely at %v", at)
	default:
	}

	// At t=750ms (exactly 500ms after probe 1 actual dial at 250ms), probe 2 dials while probe 1 is still in flight!
	clock.Advance(1 * time.Millisecond)
	if got := <-p2Dialed; got != 750*time.Millisecond {
		t.Fatalf("probe 2 actual dial start = %v, want 750ms", got)
	}
	close(releaseP1)
	if r1, r2 := <-p1Done, <-p2Done; r1.Outcome != ProbeOutcomeSuccess || r2.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("probes failed: r1=%+v r2=%+v", r1, r2)
	}
	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

// Regression for P1 Finding #4: complete resolved-address overlap across (a) dynamic resolution
// of distinct hostnames to the same IP, (b) elarniFailoverHosts and elarniRuleSets.sets[*].dns.hosts,
// and (c) compiled outbounds with > 16 keys preserving shared SNI and resolved IPs.
func TestProbeSchedulerResolvedAddressOverlapComplete(t *testing.T) {
	t.Run("dynamic_ip_overlap_spacing_and_per_key_cap", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-dyn-ip",
			MaxGlobalConcurrency: 6,
			MaxPerKeyConcurrency: 2,
			MinKeySpacing:        DefaultProbeKeySpacing,
			Clock:                clock,
		})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "ob-alpha", Keys: []string{"alpha-only.example"}})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "ob-beta", Keys: []string{"beta-only.example"}})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "ob-gamma", Keys: []string{"gamma-only.example"}})

		releaseA := make(chan struct{})
		releaseB := make(chan struct{})
		dialedA := make(chan time.Duration, 1)
		dialedB := make(chan time.Duration, 1)
		dialedC := make(chan time.Duration, 1)
		doneA := make(chan ProbeResult, 1)
		doneB := make(chan ProbeResult, 1)
		doneC := make(chan ProbeResult, 1)

		// Probe A (alpha-only.example) dynamically resolves to 198.51.100.42 at t=0.
		go func() {
			doneA <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"alpha-only.example"}, OutboundTag: "ob-alpha", TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.42:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				dialedA <- clock.Now().Sub(baseTime)
				<-releaseA
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		if got := <-dialedA; got != 0 {
			t.Fatalf("probe A dialed at %v, want 0", got)
		}

		// Probe B (beta-only.example, disjoint hostname!) dynamically resolves to the SAME IP 198.51.100.42.
		// Must wait 500ms before connect!
		go func() {
			doneB <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"beta-only.example"}, OutboundTag: "ob-beta", TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.42:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				dialedB <- clock.Now().Sub(baseTime)
				<-releaseB
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "probe B waiting on dynamic IP spacing", func() bool {
			return sched.Stats().DynamicWaiting == 1
		})
		clock.Advance(499 * time.Millisecond)
		select {
		case at := <-dialedB:
			t.Fatalf("probe B dialed early at %v despite shared dynamic IP", at)
		default:
		}
		clock.Advance(1 * time.Millisecond)
		if got := <-dialedB; got != 500*time.Millisecond {
			t.Fatalf("probe B dialed at %v, want 500ms", got)
		}

		// Probe C (gamma-only.example) ALSO resolves to 198.51.100.42 while A and B are both in flight
		// (MaxPerKeyConcurrency=2): MUST stay blocked even after 500ms until A finishes!
		go func() {
			doneC <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"gamma-only.example"}, OutboundTag: "ob-gamma", TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.42:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				dialedC <- clock.Now().Sub(baseTime)
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "probe C waiting on dynamic IP concurrency cap", func() bool {
			return sched.Stats().DynamicWaiting == 1
		})
		clock.Advance(600 * time.Millisecond) // t=1100ms (> 500ms since B), still blocked by MaxPerKeyConcurrency=2!
		select {
		case at := <-dialedC:
			t.Fatalf("probe C violated MaxPerKeyConcurrency=2 on dynamic IP at %v", at)
		default:
		}
		close(releaseA)
		<-doneA
		if got := <-dialedC; got != 1100*time.Millisecond {
			t.Fatalf("probe C dialed at %v after A released, want 1100ms", got)
		}
		close(releaseB)
		<-doneB
		<-doneC

		// Learned dynamic IP is attached to ob-alpha's descriptor until network change clears it.
		desc, ok := sched.OutboundDescriptor("ob-alpha")
		if !ok || !slices.Contains(desc.Keys, "198.51.100.42") {
			t.Fatalf("ob-alpha descriptor missing learned dynamic IP: %+v", desc)
		}
		sched.NotifyNetworkChanged()
		descAfter, _ := sched.OutboundDescriptor("ob-alpha")
		if slices.Contains(descAfter.Keys, "198.51.100.42") {
			t.Fatalf("NotifyNetworkChanged failed to clear learned dynamic IP: %+v", descAfter)
		}
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})

	t.Run("failover_hosts_and_rule_sets_dns_hosts_overlap", func(t *testing.T) {
		cfgRaw, _ := json.Marshal(map[string]any{
			"outbounds": []any{
				map[string]any{"tag": "ob-fh", "protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "fh-host.example", "port": 443}}}},
				map[string]any{"tag": "ob-rs", "protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "rs-host.example", "port": 443}}}},
				map[string]any{"tag": "ob-other", "protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": "rs-host.example", "port": 443}}}},
			},
			"elarniFailoverHosts": map[string]any{
				"ob-fh": map[string]any{"fh-host.example": "198.51.100.77"},
			},
			"elarniRuleSets": map[string]any{
				"sets": []any{
					map[string]any{
						"name":    "backup-set",
						"members": []string{"ob-rs"},
						"dns": map[string]any{
							"hosts": map[string]any{"full:rs-host.example": []string{"198.51.100.77"}},
						},
					},
				},
			},
		})
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID: "sess-static-hosts", MaxGlobalConcurrency: 4, MaxPerKeyConcurrency: 2, MinKeySpacing: DefaultProbeKeySpacing, Clock: clock,
		})
		defer sched.Stop()
		sched.UpdateConfigDescriptorsVersioned(string(cfgRaw), 0)

		descFH, ok := sched.OutboundDescriptor("ob-fh")
		if !ok || !slices.Contains(descFH.Keys, "198.51.100.77") {
			t.Fatalf("ob-fh descriptor missing elarniFailoverHosts IP: %+v", descFH)
		}
		descRS, ok := sched.OutboundDescriptor("ob-rs")
		if !ok || !slices.Contains(descRS.Keys, "198.51.100.77") {
			t.Fatalf("ob-rs descriptor missing elarniRuleSets dns.hosts IP: %+v", descRS)
		}
		// ob-other is NOT in backup-set.members, so it must NOT inherit backup-set's private DNS mapping.
		descOther, ok := sched.OutboundDescriptor("ob-other")
		if !ok || slices.Contains(descOther.Keys, "198.51.100.77") {
			t.Fatalf("ob-other unexpectedly inherited another rule set's dns.hosts: %+v", descOther)
		}

		// Verify ob-fh and ob-rs actually share 500 ms spacing via 198.51.100.77.
		sched.Run(context.Background(), ProbeRequest{Keys: descFH.Keys, BypassCoalesce: true}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
		admittedRS := make(chan time.Duration, 1)
		go func() {
			sched.Run(context.Background(), ProbeRequest{Keys: descRS.Keys, BypassCoalesce: true}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
				admittedRS <- adm.AdmittedAt.Sub(baseTime)
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "ob-rs queued behind ob-fh via shared static IP", func() bool { return sched.Stats().Queued == 1 })
		clock.Advance(DefaultProbeKeySpacing)
		if got := <-admittedRS; got != DefaultProbeKeySpacing {
			t.Fatalf("ob-rs admitted at %v, want 500ms", got)
		}
	})

	t.Run("over_16_keys_preserves_shared_sni_and_resolved_ips", func(t *testing.T) {
		ips := make([]string, 20)
		for i := range ips {
			ips[i] = fmt.Sprintf("10.0.0.%d", i+1)
		}
		cfgRaw, _ := json.Marshal(map[string]any{
			"dns": map[string]any{
				"hosts": map[string]any{"many-ips.example": ips},
			},
			"outbounds": []any{
				map[string]any{
					"tag":      "ob-many",
					"protocol": "vless",
					"settings": map[string]any{"vnext": []any{map[string]any{"address": "many-ips.example", "port": 443}}},
					"streamSettings": map[string]any{
						"network":     "tcp",
						"security":    "tls",
						"tlsSettings": map[string]any{"serverName": "zzz-shared-sni.example"},
					},
				},
			},
		})
		sched := NewProbeScheduler(ProbeSchedulerOptions{SessionID: "sess-many"})
		defer sched.Stop()
		sched.UpdateConfigDescriptorsVersioned(string(cfgRaw), 0)

		desc, ok := sched.OutboundDescriptor("ob-many")
		if !ok {
			t.Fatal("missing ob-many descriptor")
		}
		if !slices.Contains(desc.Keys, "zzz-shared-sni.example") || !slices.Contains(desc.Keys, "many-ips.example") {
			t.Fatalf("descriptor truncated shared SNI or primary host: %+v", desc.Keys)
		}
		for _, ip := range ips {
			if !slices.Contains(desc.Keys, ip) {
				t.Fatalf("descriptor dropped resolved IP %s: %+v", ip, desc.Keys)
			}
		}
	})
}

// Regression for P1 Finding #5: (a) queued policy probe aborts cleanly without dialing or caching
// when ReloadRoutingWithPolicy changes membership, (b) Recovery rule-set switch changes authoritative
// DNSView so incompatible cached evidence is never reused, and (c) explicit short header NetworkTimeout
// on ProbeTypeTransfer still detects an idle stall longer than NetworkTimeout.
func TestPolicyProbeStaleMembershipDNSViewAndTransferStallTimeout(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	backend := newFailoverServer(t, "policy-p5-backend")
	exitB := newPolicyHTTPExit(t, "exit-B")
	freedomTrap := newFailoverServer(t, "freedom-trap")

	// Local HTTP CONNECT proxy forwarding to backend.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxyLn.Close() })
	proxyPort := proxyLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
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

	socksPort := freePort(t)
	buildFixture := func(rev uint64, aPrepared bool) (map[string]any, map[string]any) {
		cfg, manifest := makePolicyFixture(socksPort, proxyPort, exitB.port, freedomTrap.address)
		cfg["elarniPolicy"].(map[string]any)["revision"] = rev
		manifest["revision"] = rev
		cfg["dns"] = map[string]any{"servers": []string{"192.0.2.53"}}
		// Add a Recovery balancer + backup rule set carrying identical policy balancers/rules so
		// routes.Select can switch Recovery DNS view live without restarting the core.
		routingObj := cfg["routing"].(map[string]any)
		balancers := append(routingObj["balancers"].([]any),
			map[string]any{"tag": "elarni-failover", "selector": []string{"elarni-exact:first-freedom", "elarni-exact:backup-freedom"}},
		)
		routingObj["balancers"] = balancers
		rules := append(routingObj["rules"].([]any),
			map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "elarni-failover"},
		)
		routingObj["rules"] = rules
		rawObs := append(cfg["outbounds"].([]any),
			map[string]any{"tag": "backup-freedom", "protocol": "freedom", "settings": map[string]any{"redirect": freedomTrap.address}},
		)
		if !aPrepared {
			filteredObs := make([]any, 0, len(rawObs))
			for _, rawOb := range rawObs {
				if rawOb.(map[string]any)["tag"] == "elarni-policy-client-a" {
					continue
				}
				filteredObs = append(filteredObs, rawOb)
			}
			rawObs = filteredObs
			for _, rawG := range manifest["groups"].([]any) {
				g := rawG.(map[string]any)
				if sel, ok := g["selected"]; ok && sel == 0 {
					g["selected"] = 1
				}
				for _, rawM := range g["members"].([]any) {
					m := rawM.(map[string]any)
					if m["tag"] == "elarni-policy-client-a" {
						m["prepared"] = false
					}
				}
			}
			rawOwners := manifest["owners"].([]any)
			filteredOwners := make([]any, 0, len(rawOwners))
			for _, rawO := range rawOwners {
				if rawO.(map[string]any)["tag"] == "elarni-policy-client-a" {
					continue
				}
				filteredOwners = append(filteredOwners, rawO)
			}
			manifest["owners"] = filteredOwners
		}
		cfg["outbounds"] = rawObs
		cfg["elarniRuleSets"] = map[string]any{
			"sets": []any{
				map[string]any{
					"name":    "alt-dns-set",
					"members": []string{"backup-freedom"},
					"dns":     map[string]any{"servers": []string{"192.0.2.54"}},
					"routing": map[string]any{
						"domainStrategy": "AsIs",
						"balancers":      balancers,
						"rules":          rules,
					},
				},
			},
		}
		return cfg, manifest
	}

	cfg1, manifest1 := buildFixture(42, true)
	_, snap1 := startPolicyFixture(t, cfg1, manifest1)

	// (b) Authoritative DNSView invalidates cached sample reuse across Recovery rule-set switch.
	res1, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
		GroupSlot: 0, MemberSlot: 0, TargetURL: "http://probe.test/", ProbeType: ProbeTypeOrdinary,
		DNSView: "caller-static-tag", NetworkTimeout: 2 * time.Second,
	})
	if err != nil || res1.Outcome != ProbeOutcomeSuccess || res1.ReusedSample {
		t.Fatalf("first probePolicyMember = (%+v, %v), want fresh Success", res1, err)
	}
	hitsAfterFirst := backend.accepted.Load()
	resCached, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
		GroupSlot: 0, MemberSlot: 0, TargetURL: "http://probe.test/", ProbeType: ProbeTypeOrdinary,
		DNSView: "caller-static-tag", NetworkTimeout: 2 * time.Second,
	})
	if err != nil || !resCached.ReusedSample || backend.accepted.Load() != hitsAfterFirst {
		t.Fatalf("same DNS view should reuse fresh sample: res=%+v err=%v", resCached, err)
	}
	// Switch Recovery rule set -> authoritative DNSView changes immediately even though caller passes same DNSView!
	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	coreServerMu.Unlock()
	if _, err := routes.Select("elarni-failover", "backup-freedom", "alt-dns-set"); err != nil {
		t.Fatalf("routes.Select(alt-dns-set) failed: %v", err)
	}
	resAfterSwitch, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
		GroupSlot: 0, MemberSlot: 0, TargetURL: "http://probe.test/", ProbeType: ProbeTypeOrdinary,
		DNSView: "caller-static-tag", NetworkTimeout: 2 * time.Second,
	})
	if err != nil || resAfterSwitch.Outcome != ProbeOutcomeSuccess || resAfterSwitch.ReusedSample || backend.accepted.Load() <= hitsAfterFirst {
		t.Fatalf("probe after Recovery rule-set switch reused stale DNS evidence: res=%+v err=%v hits=%d->%d",
			resAfterSwitch, err, hitsAfterFirst, backend.accepted.Load())
	}

	// (c) Explicit short NetworkTimeout on ProbeTypeTransfer MUST NOT cut off a longer TransferLimits.Idle stall watchdog!
	backend.frozen.Store(200)
	trRes, err := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
		GroupSlot:      0,
		MemberSlot:     0,
		TargetURL:      "http://probe.test/big",
		ProbeType:      ProbeTypeTransfer,
		Priority:       ProbePriorityOutage,
		NetworkTimeout: 400 * time.Millisecond, // intentionally shorter than 700ms Idle watchdog!
		TransferLimits: nodep.TransferLimits{Total: 2 * time.Second, Idle: 700 * time.Millisecond, Pass: failoverBody / 2},
		BypassCache:    true,
		BypassCoalesce: true,
	})
	if err != nil || trRes.Outcome != ProbeOutcomeStalled || trRes.TransferVerdict != nodep.TransferStalled {
		t.Fatalf("transfer check with explicit 400ms header timeout vs 700ms idle = (%+v, %v), want Stalled", trRes, err)
	}
	backend.frozen.Store(0)

	// (a) Queued policy probe whose membership is replaced by ReloadRoutingWithPolicy before admission
	// MUST abort cleanly with non-failure ProbeOutcomeCancelled, never dial, and never cache.
	sessID := snap1.Session
	ttl := int64(5000)
	g0, m0 := 0, 0
	p1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{Group: &g0, Member: &m0}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p1 failed: %v", err)
	}
	p2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{Group: &g0, Member: &m0}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p2 failed: %v", err)
	}

	hitsBeforeStale := backend.accepted.Load()
	staleDone := make(chan ProbeResult, 1)
	go func() {
		r, rerr := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
			GroupSlot:      0,
			MemberSlot:     0,
			TargetURL:      "http://probe.test/stale",
			ProbeType:      ProbeTypeOrdinary,
			NetworkTimeout: 2 * time.Second,
			BypassCache:    true,
			BypassCoalesce: true,
		})
		if rerr != nil {
			t.Errorf("unexpected immediate error from queued ProbePolicyMember: %v", rerr)
		}
		staleDone <- r
	}()
	waitCondition(t, 2*time.Second, "policy probe queued before reload", func() bool {
		return ActiveProbeScheduler().Stats().Queued == 1
	})

	// Reload policy removing member 0's outbound handler (prepared=false) while the probe is still queued!
	cfg2, manifest2 := buildFixture(43, false)
	cfg2Raw, _ := json.Marshal(cfg2)
	manifest2["configDigest"] = policySHA256(string(cfg2Raw))
	manifest2Raw, _ := json.Marshal(manifest2)
	if _, err := ReloadRoutingWithPolicy(string(cfg2Raw), manifest2Raw, sessID, 42); err != nil {
		t.Fatalf("ReloadRoutingWithPolicy failed: %v", err)
	}

	// Release permits so the stale queued probe is admitted -> must abort cleanly before dialing!
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p2.PermitID})
	staleRes := <-staleDone
	if staleRes.Outcome != ProbeOutcomeCancelled || staleRes.Outcome.IsFailureEvidence() || !errors.Is(staleRes.Err, ErrPolicySessionChanged) {
		t.Fatalf("stale policy probe after reload = %+v, want non-failure ProbeOutcomeCancelled(ErrPolicySessionChanged)", staleRes)
	}
	if backend.accepted.Load() != hitsBeforeStale {
		t.Fatalf("stale policy probe dialed backend after membership reload")
	}
}

// Regression for P1 Finding #6: external permits reject uninstalled/arbitrary targets, enforce
// the installed target's real keys even when caller omits keys, and never echo sensitive values.
func TestProbeSchedulerExternalPermitTargetBindingAndSecretFreeErrors(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID: "sess-target", MaxGlobalConcurrency: 4, MaxPerKeyConcurrency: 1, MinKeySpacing: DefaultProbeKeySpacing, Clock: clock,
	})
	defer sched.Stop()
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{
		Tag:  "installed-ob",
		Keys: []string{"real-sni.example", "203.0.113.9"},
	})

	// Installed target with omitted keys MUST still enforce real-sni.example and 203.0.113.9!
	ttl := int64(5000)
	p, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-target", Target: &ProbeReserveTarget{OutboundTag: "installed-ob"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveExternal installed target failed: %v", err)
	}
	// Core probe sharing ONLY real-sni.example MUST wait behind the permit!
	coreDone := make(chan ProbeResult, 1)
	go func() {
		coreDone <- sched.Run(context.Background(), ProbeRequest{
			Keys: []string{"real-sni.example"}, MaxQueueWait: 200 * time.Millisecond, BypassCoalesce: true,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "core probe blocked by installed target permit", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(200 * time.Millisecond)
	if res := <-coreDone; res.Outcome != ProbeOutcomeQueueTimeout {
		t.Fatalf("core probe on real-sni.example bypassed installed-target permit: %+v", res)
	}
	_, _ = sched.ReleaseExternal(ProbeReleaseRequest{Session: "sess-target", PermitID: p.PermitID})

	// Secret/URL in priority or unknown field MUST NEVER be echoed in decode/validation errors.
	const secret = "ultra-secret-cred-777"
	badPayloads := []string{
		fmt.Sprintf(`{"session":"sess-target","target":{"outboundTag":"installed-ob"},"priority":"https://u:%s@evil.invalid/p"}`, secret),
		fmt.Sprintf(`{"session":"sess-target","target":{"outboundTag":"installed-ob"},"https://u:%s@evil.invalid":1}`, secret),
		fmt.Sprintf(`{"session":"sess-target","target":{"outboundTag":"installed-ob","https://u:%s@evil.invalid":1}}`, secret),
		fmt.Sprintf(`{"session":"sess-target","target":{"outboundTag":"installed-ob"},"keys":["https://u:%s@evil.invalid/x"]}`, secret),
	}
	for i, raw := range badPayloads {
		_, err := DecodeProbeReserveRequest(json.RawMessage(raw))
		if !errors.Is(err, ErrPolicyInvalid) {
			t.Fatalf("badPayloads[%d] err = %v, want ErrPolicyInvalid", i, err)
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "evil.invalid") {
			t.Fatalf("badPayloads[%d] echoed secret in error: %q", i, err.Error())
		}
	}
	if _, err := DecodeProbeReleaseRequest(json.RawMessage(fmt.Sprintf(`{"session":"sess-target","permitId":"abc","https://u:%s@evil.invalid":1}`, secret))); !errors.Is(err, ErrPolicyInvalid) || strings.Contains(err.Error(), secret) {
		t.Fatalf("DecodeProbeReleaseRequest leaked secret or wrong err: %v", err)
	}
}

// Regression for P1 Finding #7: coalesced subscribers with different queue deadlines MUST NEVER
// receive shared failure evidence after their own queue timeout, MUST be charged against
// MaxQueueDepth, and MUST detach immediately upon timeout or cancellation.
func TestProbeSchedulerCoalescedSubscriberTimeoutNeverReceivesFailureEvidenceAndRespectsCapacity(t *testing.T) {
	t.Run("expired_subscriber_never_races_into_failure_evidence", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-coal-race",
			MaxGlobalConcurrency: 2,
			MaxPerKeyConcurrency: 1,
			MinKeySpacing:        DefaultProbeKeySpacing,
			DisableSampleCache:   false,
			Clock:                clock,
		})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "coal-ob", Keys: []string{"coal-race.example"}})

		for iter := range 30 {
			// Hold coal-race.example busy for 500ms so both coalesced subscribers queue first.
			ttl := int64(500)
			if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
				Session: "sess-coal-race", Target: &ProbeReserveTarget{OutboundTag: "coal-ob"}, TTLMs: &ttl,
			}); err != nil {
				t.Fatalf("iter %d ReserveExternal: %v", iter, err)
			}
			compat := ProbeCompatibility{
				EffectiveServerIdentity: fmt.Sprintf("id-coal-%d", iter),
				DNSView:                 "dns",
				Transport:               "vless|tcp|tls",
				ProbeTarget:             "http://probe.test/",
				ProbeType:               ProbeTypeOrdinary,
			}
			res1Ch := make(chan ProbeResult, 1)
			res2Ch := make(chan ProbeResult, 1)

			// Subscriber 1 has a SHORT 200ms queue deadline.
			go func() {
				res1Ch <- sched.Run(context.Background(), ProbeRequest{
					Keys:         []string{"coal-race.example"},
					MaxQueueWait: 200 * time.Millisecond,
					Compat:       compat,
				}, func(context.Context, ProbeAdmission) ProbeRunResult {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("server dead")}
				})
			}()
			waitCondition(t, 2*time.Second, "sub 1 queued", func() bool { return sched.Stats().Queued == 1 })

			// Subscriber 2 coalesces onto the SAME queued flight with a LONG 1000ms queue deadline.
			go func() {
				res2Ch <- sched.Run(context.Background(), ProbeRequest{
					Keys:         []string{"coal-race.example"},
					MaxQueueWait: 1000 * time.Millisecond,
					Compat:       compat,
				}, func(context.Context, ProbeAdmission) ProbeRunResult {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("server dead")}
				})
			}()
			waitCondition(t, 2*time.Second, "sub 2 joined flight", func() bool {
				sched.mu.Lock()
				n := sched.activeSubscribers
				sched.mu.Unlock()
				return n == 1
			})

			// Advance to 200ms (Sub 1 expires!) and IMMEDIATELY advance to 500ms (flight admits & fails)
			// before reading res1Ch so both expiry and flight completion happen back-to-back.
			clock.Advance(200 * time.Millisecond)
			waitCondition(t, 2*time.Second, "sub 1 detached on queue timeout", func() bool {
				sched.mu.Lock()
				f := sched.inFlight[compat]
				n := 0
				if f != nil {
					n = len(f.subscribers)
				}
				sched.mu.Unlock()
				return n == 1
			})
			clock.Advance(300 * time.Millisecond)

			r1 := <-res1Ch
			r2 := <-res2Ch
			if r1.Outcome != ProbeOutcomeQueueTimeout || r1.Outcome.IsFailureEvidence() {
				t.Fatalf("iter %d expired subscriber 1 received %+v (failure=%v), want ProbeOutcomeQueueTimeout", iter, r1, r1.Outcome.IsFailureEvidence())
			}
			if r2.Outcome != ProbeOutcomeFailed {
				t.Fatalf("iter %d surviving subscriber 2 received %+v, want ProbeOutcomeFailed", iter, r2)
			}
			// Clear spacing before next iteration.
			clock.Advance(DefaultProbeKeySpacing)
		}
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})

	t.Run("coalesced_subscribers_bounded_by_max_queue_depth_and_detach_immediately", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-coal-cap",
			MaxGlobalConcurrency: 2,
			MaxPerKeyConcurrency: 1,
			MaxQueueDepth:        2, // bounds queued waiters + coalesced followers
			MinKeySpacing:        DefaultProbeKeySpacing,
			Clock:                clock,
		})

		compat := ProbeCompatibility{
			EffectiveServerIdentity: "id-cap",
			DNSView:                 "dns",
			Transport:               "vless|tcp|tls",
			ProbeTarget:             "http://probe.test/",
			ProbeType:               ProbeTypeOrdinary,
		}
		started := make(chan struct{})
		release := make(chan struct{})
		leaderDone := make(chan ProbeResult, 1)
		go func() {
			leaderDone <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"cap.example"}, Compat: compat,
			}, func(context.Context, ProbeAdmission) ProbeRunResult {
				close(started)
				<-release
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		<-started

		// Attach 2 coalesced followers (reaching MaxQueueDepth == 2).
		ctx1, cancel1 := context.WithCancel(context.Background())
		f1Done := make(chan ProbeResult, 1)
		f2Done := make(chan ProbeResult, 1)
		go func() {
			f1Done <- sched.Run(ctx1, ProbeRequest{Keys: []string{"cap.example"}, Compat: compat}, func(context.Context, ProbeAdmission) ProbeRunResult {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		go func() {
			f2Done <- sched.Run(context.Background(), ProbeRequest{Keys: []string{"cap.example"}, Compat: compat}, func(context.Context, ProbeAdmission) ProbeRunResult {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "2 coalesced followers attached", func() bool {
			sched.mu.Lock()
			n := sched.activeSubscribers
			sched.mu.Unlock()
			return n == 2
		})

		// 3rd coalesced follower MUST be rejected with ProbeOutcomeRateLimited!
		r3 := sched.Run(context.Background(), ProbeRequest{Keys: []string{"cap.example"}, Compat: compat}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
		if r3.Outcome != ProbeOutcomeRateLimited || !errors.Is(r3.Err, ErrProbeRateLimited) {
			t.Fatalf("3rd coalesced follower = %+v, want ProbeOutcomeRateLimited", r3)
		}

		// Cancel follower 1 -> MUST detach immediately from f.subscribers and free capacity!
		cancel1()
		if r1 := <-f1Done; r1.Outcome != ProbeOutcomeCancelled {
			t.Fatalf("cancelled follower 1 = %+v, want ProbeOutcomeCancelled", r1)
		}
		sched.mu.Lock()
		activeAfterCancel := sched.activeSubscribers
		subLen := len(sched.inFlight[compat].subscribers)
		sched.mu.Unlock()
		if activeAfterCancel != 1 || subLen != 2 { // leader + follower 2
			t.Fatalf("cancelled follower remained retained: activeSubscribers=%d len(subscribers)=%d", activeAfterCancel, subLen)
		}

		// A new follower can now coalesce cleanly because follower 1 freed its capacity immediately!
		f4Done := make(chan ProbeResult, 1)
		go func() {
			f4Done <- sched.Run(context.Background(), ProbeRequest{Keys: []string{"cap.example"}, Compat: compat}, func(context.Context, ProbeAdmission) ProbeRunResult {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "follower 4 attached", func() bool {
			sched.mu.Lock()
			n := sched.activeSubscribers
			sched.mu.Unlock()
			return n == 2
		})

		close(release)
		if rL, r2, r4 := <-leaderDone, <-f2Done, <-f4Done; rL.Outcome != ProbeOutcomeSuccess || r2.Outcome != ProbeOutcomeSuccess || r4.Outcome != ProbeOutcomeSuccess {
			t.Fatalf("unexpected final outcomes: leader=%+v f2=%+v f4=%+v", rL, r2, r4)
		}
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})
}

// Regression for Round 2 P0 Finding #1: StopXray MUST NOT deadlock when an in-flight coalescible
// (BypassCoalesce: false) policy probe running inside scheduler.wg is blocked on HTTP I/O and
// needs coreServerMu upon cancellation/completion.
func TestStopXrayDoesNotDeadlockWithInFlightCoalesciblePolicyProbe(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitB := newPolicyHTTPExit(t, "exit-b")
	freedomTrap := newFailoverServer(t, "freedom")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	releaseProxy := make(chan struct{})
	var connOnce sync.Once
	connected := make(chan struct{})
	var proxyWG sync.WaitGroup
	proxyWG.Add(1)
	go func() {
		defer proxyWG.Done()
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			proxyWG.Add(1)
			go func(conn net.Conn) {
				defer proxyWG.Done()
				defer conn.Close()
				buf := make([]byte, 1024)
				_, _ = conn.Read(buf)
				connOnce.Do(func() { close(connected) })
				<-releaseProxy
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-releaseProxy:
		default:
			close(releaseProxy)
		}
		proxyWG.Wait()
	})

	socksPort := freePort(t)
	proxyPort := ln.Addr().(*net.TCPAddr).Port
	cfg, manifest := makePolicyFixture(socksPort, proxyPort, exitB.port, freedomTrap.address)
	startPolicyFixture(t, cfg, manifest)

	probeDone := make(chan ProbeResult, 1)
	go func() {
		res, perr := probePolicyMember(context.Background(), nil, PolicyMemberProbeRequest{
			GroupSlot:      0,
			MemberSlot:     0,
			TargetURL:      "http://probe.test/hang",
			ProbeType:      ProbeTypeOrdinary,
			Priority:       ProbePriorityNormal,
			NetworkTimeout: 5 * time.Second,
			BypassCache:    true,
			BypassCoalesce: false, // runs inside scheduler.wg goroutine!
		})
		if perr != nil {
			t.Errorf("unexpected immediate error from ProbePolicyMember: %v", perr)
		}
		probeDone <- res
	}()

	select {
	case <-connected:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for coalescible policy probe to reach proxy")
	}

	stopDone := make(chan error, 1)
	go func() {
		stopDone <- StopXray()
	}()

	select {
	case serr := <-stopDone:
		if serr != nil {
			t.Fatalf("StopXray returned error: %v", serr)
		}
	case <-time.After(3 * time.Second):
		close(releaseProxy)
		t.Fatal("StopXray deadlocked while coalescible policy probe was in flight")
	}

	select {
	case res := <-probeDone:
		if res.Outcome.IsFailureEvidence() {
			t.Fatalf("in-flight policy probe across StopXray returned failure evidence: %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ProbePolicyMember did not return promptly after StopXray")
	}
}

// Regression for Round 2 P1 Finding #2: PingRunningCore and TransferRunningCore MUST resolve the
// actual routed outbound via the active router so non-default routed outbounds charge their own
// hostname/SNI keys for 500 ms spacing and concurrency caps rather than charging the default outbound.
func TestRunningCoreProbesChargeRoutedNonDefaultOutboundKeys(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	bigBody := bytesRepeat('r', 110_000)
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(bigBody)))
		_, _ = w.Write(bigBody)
	})
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backendSrv := &http.Server{Handler: mux}
	go backendSrv.Serve(backendLn)
	t.Cleanup(func() { _ = backendSrv.Close() })
	backendAddr := backendLn.Addr().String()

	startConnectProxy := func(hits *atomic.Int32) int {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				hits.Add(1)
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					if _, rerr := conn.Read(buf); rerr != nil {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
					if derr != nil {
						return
					}
					defer up.Close()
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					done := make(chan struct{})
					go func() {
						defer close(done)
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
		return ln.Addr().(*net.TCPAddr).Port
	}

	var defaultHits, routedHits atomic.Int32
	defaultPort := startConnectProxy(&defaultHits)
	routedPort := startConnectProxy(&routedHits)

	cfgRaw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"dns": map[string]any{
			"hosts": map[string]any{
				"default-proxy.local": "127.0.0.1",
				"routed-proxy.local":  "127.0.0.1",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"domain":      []string{"full:routed.target.test"},
					"outboundTag": "ob-routed",
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "ob-default",
				"protocol": "http",
				"settings": map[string]any{"address": "default-proxy.local", "port": defaultPort},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "default-sni.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
			map[string]any{
				"tag":      "ob-routed",
				"protocol": "http",
				"settings": map[string]any{"address": "routed-proxy.local", "port": routedPort},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "routed-sni.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
		},
	})
	if err := RunXrayFromJSON(string(cfgRaw)); err != nil {
		t.Fatal(err)
	}

	sched := ActiveProbeScheduler()
	sessID := ActiveCoreSessionID()

	// 1. PingRunningCore routes to ob-routed -> must charge ob-routed's hostname & SNI (NOT ob-default).
	if _, _, err := PingRunningCore(context.Background(), 2, "http://routed.target.test/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204}); err != nil {
		t.Fatalf("PingRunningCore failed: %v", err)
	}
	if routedHits.Load() == 0 || defaultHits.Load() != 0 {
		t.Fatalf("unexpected proxy routing: routedHits=%d defaultHits=%d", routedHits.Load(), defaultHits.Load())
	}

	// Short-wait scheduler probes on routed-sni.example and routed-proxy.local MUST hit queue timeout (500ms spacing enforced!).
	for _, key := range []string{"routed-sni.example", "routed-proxy.local"} {
		resRouted := sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{key},
			MaxQueueWait:   10 * time.Millisecond,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
		if resRouted.Outcome != ProbeOutcomeQueueTimeout {
			t.Fatalf("short-wait probe on %s = %+v, want ProbeOutcomeQueueTimeout", key, resRouted)
		}
	}

	// Short-wait scheduler probe on default-sni.example MUST NOT be falsely blocked!
	resDefault := sched.Run(context.Background(), ProbeRequest{
		Keys:           []string{"default-sni.example"},
		MaxQueueWait:   10 * time.Millisecond,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if resDefault.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("short-wait probe on default-sni.example was falsely blocked: %+v", resDefault)
	}

	// 2. TransferRunningCore immediately after PingRunningCore must wait >= 500ms on ob-routed's keys.
	t0 := time.Now()
	trRes, err := TransferRunningCore(context.Background(), "http://routed.target.test/big", nodep.TransferLimits{
		Total: 2 * time.Second, Idle: 500 * time.Millisecond, Pass: 96_000,
	})
	elapsed := time.Since(t0)
	if err != nil || trRes.Verdict != nodep.TransferOK || trRes.Bytes < 96_000 {
		t.Fatalf("TransferRunningCore = (%+v, %v), want ok", trRes, err)
	}
	if elapsed < 400*time.Millisecond {
		t.Fatalf("TransferRunningCore bypassed 500ms spacing on ob-routed: elapsed=%v", elapsed)
	}

	// 3. Fill MaxPerKeyConcurrency (2) on ob-routed via ReserveProbeStart -> PingRunningCore MUST queue!
	ttl := int64(5000)
	p1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-routed"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p1: %v", err)
	}
	p2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-routed"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p2: %v", err)
	}

	pingDone := make(chan error, 1)
	go func() {
		_, _, perr := PingRunningCore(context.Background(), 2, "http://routed.target.test/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204})
		pingDone <- perr
	}()
	waitCondition(t, 2*time.Second, "PingRunningCore queued behind ob-routed concurrency cap", func() bool {
		return sched.Stats().Queued == 1
	})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p2.PermitID})
	if perr := <-pingDone; perr != nil {
		t.Fatalf("PingRunningCore after releasing ob-routed permits failed: %v", perr)
	}
}

// Regression for Round 2 P1 Finding #3 (scheduler side): multiple physical dials within one
// admission MUST enforce full >= 500 ms spacing across ALL original hostname/SNI and IP keys.
func TestProbeSchedulerSubsequentPhysicalDialsInOneAdmissionRespect500msSpacing(t *testing.T) {
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-multi-dial",
		MaxGlobalConcurrency: 4,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})

	dialTimes := make(chan time.Duration, 3)
	done1 := make(chan ProbeResult, 1)
	go func() {
		done1 <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"origin.example", "shared-sni.example"},
			TrackDialStart: true,
			BypassCoalesce: true,
		}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
			// Dial 1 (IP1) starts immediately at t=0.
			if err := adm.MarkDialStart(ctx, "198.51.100.1:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			dialTimes <- clock.Now().Sub(baseTime)
			// Dial 2 (IP2, different IP, same admission) MUST wait full 500ms due to origin/SNI spacing!
			if err := adm.MarkDialStart(ctx, "198.51.100.2:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			dialTimes <- clock.Now().Sub(baseTime)
			// Dial 3 (IP1 again, same admission) MUST wait another full 500ms!
			if err := adm.MarkDialStart(ctx, "198.51.100.1:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			dialTimes <- clock.Now().Sub(baseTime)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()

	if got := <-dialTimes; got != 0 {
		t.Fatalf("dial 1 started at %v, want 0", got)
	}
	waitCondition(t, 2*time.Second, "dial 2 queued in dynamicWaiters", func() bool {
		sched.mu.Lock()
		n := len(sched.dynamicWaiters)
		sched.mu.Unlock()
		return n == 1
	})
	clock.Advance(499 * time.Millisecond)
	select {
	case at := <-dialTimes:
		t.Fatalf("dial 2 started prematurely at %v", at)
	default:
	}
	clock.Advance(1 * time.Millisecond)
	if got := <-dialTimes; got != 500*time.Millisecond {
		t.Fatalf("dial 2 started at %v, want 500ms", got)
	}
	waitCondition(t, 2*time.Second, "dial 3 queued in dynamicWaiters", func() bool {
		sched.mu.Lock()
		n := len(sched.dynamicWaiters)
		sched.mu.Unlock()
		return n == 1
	})
	clock.Advance(499 * time.Millisecond)
	select {
	case at := <-dialTimes:
		t.Fatalf("dial 3 started prematurely at %v", at)
	default:
	}
	clock.Advance(1 * time.Millisecond)
	if got := <-dialTimes; got != 1000*time.Millisecond {
		t.Fatalf("dial 3 started at %v, want 1000ms", got)
	}
	if r1 := <-done1; r1.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("probe 1 = %+v, want Success", r1)
	}

	// Next probe on shared-sni.example MUST wait 500ms after Dial 3 (at t=1500ms).
	p2Dialed := make(chan time.Duration, 1)
	done2 := make(chan ProbeResult, 1)
	go func() {
		done2 <- sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{"shared-sni.example"},
			TrackDialStart: true,
			BypassCoalesce: true,
		}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
			if err := adm.MarkDialStart(ctx, "198.51.100.3:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			p2Dialed <- clock.Now().Sub(baseTime)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "probe 2 queued after dial 3", func() bool { return sched.Stats().Queued == 1 })
	clock.Advance(500 * time.Millisecond)
	if got := <-p2Dialed; got != 1500*time.Millisecond {
		t.Fatalf("probe 2 dialed at %v, want 1500ms", got)
	}
	if r2 := <-done2; r2.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("probe 2 = %+v, want Success", r2)
	}
	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

// Regression for Round 2 P1 Finding #4: simultaneous dynamic IP swap A(learned=X)->Y and
// B(learned=Y)->X MUST NOT deadlock, and any scheduling wait abort inside MarkDialStart
// MUST classify as non-failure (never server failure evidence).
func TestProbeSchedulerDynamicIPSwapDoesNotDeadlockAndAbortIsNonFailure(t *testing.T) {
	t.Run("simultaneous_learned_ip_swap_completes_without_deadlock", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-ip-swap",
			MaxGlobalConcurrency: 4,
			MaxPerKeyConcurrency: 1,
			MinKeySpacing:        DefaultProbeKeySpacing,
			Clock:                clock,
		})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "tag-a", Keys: []string{"host-a.example"}})
		sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "tag-b", Keys: []string{"host-b.example"}})

		// Warm up: tag-a learns X (198.51.100.1), tag-b learns Y (198.51.100.2).
		warm := func(tag, host, ip string) {
			res := sched.Run(context.Background(), ProbeRequest{
				Keys: []string{host}, OutboundTag: tag, TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, ip+":443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
			if res.Outcome != ProbeOutcomeSuccess {
				t.Fatalf("warm %s failed: %+v", tag, res)
			}
		}
		warm("tag-a", "host-a.example", "198.51.100.1")
		warm("tag-b", "host-b.example", "198.51.100.2")
		clock.Advance(DefaultProbeKeySpacing)

		// Now BOTH enter fn simultaneously (holding speculative X and Y with pendingDialByKey),
		// then swap IPs: A -> Y and B -> X!
		enteredA := make(chan struct{})
		enteredB := make(chan struct{})
		goSwap := make(chan struct{})
		doneA := make(chan ProbeResult, 1)
		doneB := make(chan ProbeResult, 1)

		go func() {
			doneA <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"host-a.example"}, OutboundTag: "tag-a", NetworkTimeout: 3 * time.Second,
				TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				close(enteredA)
				<-goSwap
				if err := adm.MarkDialStart(ctx, "198.51.100.2:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		go func() {
			doneB <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"host-b.example"}, OutboundTag: "tag-b", NetworkTimeout: 3 * time.Second,
				TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				close(enteredB)
				<-goSwap
				if err := adm.MarkDialStart(ctx, "198.51.100.1:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()

		<-enteredA
		<-enteredB
		close(goSwap)

		select {
		case rA := <-doneA:
			if rA.Outcome != ProbeOutcomeSuccess {
				t.Fatalf("swapped probe A = %+v, want Success without deadlock", rA)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("swapped probe A deadlocked waiting on learned IP Y")
		}
		select {
		case rB := <-doneB:
			if rB.Outcome != ProbeOutcomeSuccess {
				t.Fatalf("swapped probe B = %+v, want Success without deadlock", rB)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("swapped probe B deadlocked waiting on learned IP X")
		}
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})

	t.Run("dial_observer_wait_abort_classified_as_non_failure", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-obs-abort",
			MaxGlobalConcurrency: 4,
			MaxPerKeyConcurrency: 1,
			MinKeySpacing:        DefaultProbeKeySpacing,
			Clock:                clock,
		})

		holdStarted := make(chan struct{})
		releaseHold := make(chan struct{})
		holdDone := make(chan ProbeResult, 1)
		go func() {
			holdDone <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"holder.example"}, TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.9:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				close(holdStarted)
				<-releaseHold
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		<-holdStarted

		p2Done := make(chan ProbeResult, 1)
		go func() {
			p2Done <- sched.Run(context.Background(), ProbeRequest{
				Keys:           []string{"waiter.example"},
				NetworkTimeout: 300 * time.Millisecond,
				TrackDialStart: true,
				BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.9:443"); err != nil {
					// Simulate a transport returning a generic error wrapping/dropping observer abort.
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("generic dial failure")}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		waitCondition(t, 2*time.Second, "probe 2 waiting in dynamicWaiters", func() bool {
			sched.mu.Lock()
			n := len(sched.dynamicWaiters)
			sched.mu.Unlock()
			return n == 1
		})

		clock.Advance(300 * time.Millisecond)
		r2 := <-p2Done
		if r2.Outcome != ProbeOutcomeQueueTimeout || r2.Outcome.IsFailureEvidence() || !errors.Is(r2.Err, ErrProbeQueueTimeout) {
			t.Fatalf("observer wait timeout probe = %+v (failure=%v), want non-failure ProbeOutcomeQueueTimeout", r2, r2.Outcome.IsFailureEvidence())
		}
		close(releaseHold)
		<-holdDone
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})
}

// Regression for Round 2 P1 Finding #5: a queued ReserveProbeStart whose target is removed by
// ReloadRoutingWithPolicy while waiting MUST fail cleanly and immediately release its permit slot.
func TestReserveProbeStartRejectsAndReleasesQueuedPermitAfterReloadRemovesTarget(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	exitA := newPolicyHTTPExit(t, "exit-a")
	exitB := newPolicyHTTPExit(t, "exit-b")
	freedomTrap := newFailoverServer(t, "freedom")
	socksPort := freePort(t)

	buildFixture := func(rev uint64, aPrepared bool) (map[string]any, map[string]any) {
		cfg, manifest := makePolicyFixture(socksPort, exitA.port, exitB.port, freedomTrap.address)
		cfg["elarniPolicy"].(map[string]any)["revision"] = rev
		manifest["revision"] = rev
		if !aPrepared {
			rawObs := cfg["outbounds"].([]any)
			filteredObs := make([]any, 0, len(rawObs))
			for _, rawOb := range rawObs {
				if rawOb.(map[string]any)["tag"] == "elarni-policy-client-a" {
					continue
				}
				filteredObs = append(filteredObs, rawOb)
			}
			cfg["outbounds"] = filteredObs
			for _, rawG := range manifest["groups"].([]any) {
				g := rawG.(map[string]any)
				if sel, ok := g["selected"]; ok && sel == 0 {
					g["selected"] = 1
				}
				for _, rawM := range g["members"].([]any) {
					m := rawM.(map[string]any)
					if m["tag"] == "elarni-policy-client-a" {
						m["prepared"] = false
					}
				}
			}
			rawOwners := manifest["owners"].([]any)
			filteredOwners := make([]any, 0, len(rawOwners))
			for _, rawO := range rawOwners {
				if rawO.(map[string]any)["tag"] == "elarni-policy-client-a" {
					continue
				}
				filteredOwners = append(filteredOwners, rawO)
			}
			manifest["owners"] = filteredOwners
		}
		return cfg, manifest
	}

	cfg1, manifest1 := buildFixture(50, true)
	_, snap1 := startPolicyFixture(t, cfg1, manifest1)
	sessID := snap1.Session
	sched := ActiveProbeScheduler()
	g0, m0 := 0, 0
	ttl := int64(5000)

	// Fill MaxPerKeyConcurrency (2) on member 0.
	p1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{Group: &g0, Member: &m0}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p1: %v", err)
	}
	p2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{Group: &g0, Member: &m0}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart p2: %v", err)
	}

	// Queue 3rd reservation on (group=0, member=0).
	type reserveRes struct {
		resp ProbeReserveResponse
		err  error
	}
	p3Ch := make(chan reserveRes, 1)
	go func() {
		r, e := ReserveProbeStart(context.Background(), ProbeReserveRequest{
			Session: sessID, Target: &ProbeReserveTarget{Group: &g0, Member: &m0}, TTLMs: &ttl,
		})
		p3Ch <- reserveRes{r, e}
	}()
	waitCondition(t, 2*time.Second, "3rd ReserveProbeStart queued before reload", func() bool {
		return sched.Stats().Queued == 1
	})

	// Reload removing member 0 while the 3rd permit is queued!
	cfg2, manifest2 := buildFixture(51, false)
	cfg2Raw, _ := json.Marshal(cfg2)
	manifest2["configDigest"] = policySHA256(string(cfg2Raw))
	manifest2Raw, _ := json.Marshal(manifest2)
	if _, err := ReloadRoutingWithPolicy(string(cfg2Raw), manifest2Raw, sessID, 50); err != nil {
		t.Fatalf("ReloadRoutingWithPolicy failed: %v", err)
	}

	// Release p1 and p2 -> p3 gets admitted, re-validates, MUST reject and immediately release its slot!
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p2.PermitID})

	got := <-p3Ch
	if got.err == nil || (!errors.Is(got.err, ErrPolicyMemberUnavailable) && !errors.Is(got.err, ErrPolicySessionChanged)) {
		t.Fatalf("queued ReserveProbeStart after reload removed target = (%+v, %v), want ErrPolicyMemberUnavailable/ErrPolicySessionChanged", got.resp, got.err)
	}
	if st := sched.Stats(); st.ActivePermits != 0 || st.InFlight != 0 {
		t.Fatalf("leaked permit/slot after post-queue revalidation rejection: %+v", st)
	}
}

// Regression for Round 2 P1 Finding #6: a coalesced follower blocked inside OnAdmitted whose
// context cancels while the leader completes with failure MUST strictly receive
// ProbeOutcomeCancelled (IsFailureEvidence() == false) once OnAdmitted returns.
func TestProbeSchedulerCancelledCoalescedFollowerInOnAdmittedNeverReceivesFailureEvidence(t *testing.T) {
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-cancel-onadmitted",
		MaxGlobalConcurrency: 4,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})

	for iter := range 30 {
		compat := ProbeCompatibility{
			EffectiveServerIdentity: fmt.Sprintf("id-onadm-%d", iter),
			DNSView:                 "dns",
			Transport:               "vless|tcp|tls",
			ProbeTarget:             "http://probe.test/",
			ProbeType:               ProbeTypeOrdinary,
		}
		leaderStarted := make(chan struct{})
		releaseLeader := make(chan struct{})
		leaderDone := make(chan ProbeResult, 1)

		go func() {
			leaderDone <- sched.Run(context.Background(), ProbeRequest{
				Keys:   []string{"onadm.example"},
				Compat: compat,
			}, func(context.Context, ProbeAdmission) ProbeRunResult {
				close(leaderStarted)
				<-releaseLeader
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("leader failed")}
			})
		}()
		<-leaderStarted

		inOnAdmitted := make(chan struct{})
		releaseOnAdmitted := make(chan struct{})
		followerCtx, followerCancel := context.WithCancel(context.Background())
		followerDone := make(chan ProbeResult, 1)

		go func() {
			followerDone <- sched.Run(followerCtx, ProbeRequest{
				Keys:   []string{"onadm.example"},
				Compat: compat,
				OnAdmitted: func(ProbeAdmission) {
					close(inOnAdmitted)
					<-releaseOnAdmitted
				},
			}, func(context.Context, ProbeAdmission) ProbeRunResult {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		<-inOnAdmitted

		// Cancel follower context, let leader finish with failure (closing sub.notifyCh),
		// THEN let OnAdmitted return so both sub.notifyCh and followerCtx.Done() are ready!
		followerCancel()
		close(releaseLeader)
		if lRes := <-leaderDone; lRes.Outcome != ProbeOutcomeFailed {
			t.Fatalf("iter %d leader = %+v, want Failed", iter, lRes)
		}
		close(releaseOnAdmitted)

		fRes := <-followerDone
		if fRes.Outcome != ProbeOutcomeCancelled || fRes.Outcome.IsFailureEvidence() || !errors.Is(fRes.Err, ErrProbeCancelled) {
			t.Fatalf("iter %d cancelled follower after OnAdmitted received %+v (failure=%v), want ProbeOutcomeCancelled", iter, fRes, fRes.Outcome.IsFailureEvidence())
		}
		sched.mu.Lock()
		activeSubs := sched.activeSubscribers
		sched.mu.Unlock()
		if activeSubs != 0 || sched.Stats().InFlight != 0 {
			t.Fatalf("iter %d leaked subscriber/slot: activeSubscribers=%d stats=%+v", iter, activeSubs, sched.Stats())
		}
		clock.Advance(DefaultProbeKeySpacing)
	}
	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

// Regression for Verify Edge Case #1 (Item 2): if routing/balancer selection switches from
// outbound A to outbound B while PingRunningCore is queued, the admitted callback MUST abort
// without dialing A and re-queue against B's hostname/SNI keys so B is properly paced and capped.
func TestPingRunningCoreRouteSwitchWhileQueuedRequeuesAndPacesNewOutbound(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backendSrv := &http.Server{Handler: mux}
	go backendSrv.Serve(backendLn)
	t.Cleanup(func() { _ = backendSrv.Close() })
	backendAddr := backendLn.Addr().String()

	startConnectProxy := func(hits *atomic.Int32) int {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				hits.Add(1)
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					if _, rerr := conn.Read(buf); rerr != nil {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
					if derr != nil {
						return
					}
					defer up.Close()
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					done := make(chan struct{})
					go func() {
						defer close(done)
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
		return ln.Addr().(*net.TCPAddr).Port
	}

	var hitsA, hitsB atomic.Int32
	portA := startConnectProxy(&hitsA)
	portB := startConnectProxy(&hitsB)

	cfgRaw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"dns": map[string]any{
			"hosts": map[string]any{
				"proxy-a.local": "198.51.100.1",
				"proxy-b.local": "127.0.0.1",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{
					"tag":      "elarni-failover",
					"selector": []string{"elarni-exact:ob-a", "elarni-exact:ob-b"},
				},
			},
			"rules": []any{
				map[string]any{
					"type":        "field",
					"network":     "tcp,udp",
					"balancerTag": "elarni-failover",
				},
			},
		},
		"outbounds": []any{
			map[string]any{
				"tag":      "ob-a",
				"protocol": "http",
				"settings": map[string]any{"address": "proxy-a.local", "port": portA},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "sni-a.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
			map[string]any{
				"tag":      "ob-b",
				"protocol": "http",
				"settings": map[string]any{"address": "proxy-b.local", "port": portB},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "sni-b.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
		},
	})
	if err := RunXrayFromJSON(string(cfgRaw)); err != nil {
		t.Fatal(err)
	}

	coreServerMu.Lock()
	routes := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	coreServerMu.Unlock()
	if _, err := routes.Select("elarni-failover", "ob-a", ""); err != nil {
		t.Fatalf("Select(ob-a) failed: %v", err)
	}

	sched := ActiveProbeScheduler()
	sessID := ActiveCoreSessionID()
	ttl := int64(5000)

	// Fill MaxPerKeyConcurrency (2) on ob-a so PingRunningCore queues against ob-a.
	pA1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-a"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart pA1: %v", err)
	}
	pA2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-a"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart pA2: %v", err)
	}

	pingDone := make(chan error, 1)
	go func() {
		_, _, perr := PingRunningCore(context.Background(), 2, "http://route-switch.test/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204})
		pingDone <- perr
	}()
	waitCondition(t, 2*time.Second, "PingRunningCore queued against ob-a", func() bool {
		return sched.Stats().Queued == 1
	})

	// While queued against ob-a, switch Recovery selection to ob-b AND hold ob-b's cap busy!
	if _, err := routes.Select("elarni-failover", "ob-b", ""); err != nil {
		t.Fatalf("Select(ob-b) failed: %v", err)
	}
	pB1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-b"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart pB1: %v", err)
	}
	pB2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-b"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart pB2: %v", err)
	}

	// Release ob-a permits -> PingRunningCore must detect route change, skip dialing ob-a,
	// and re-queue against ob-b!
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: pA1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: pA2.PermitID})

	waitCondition(t, 2*time.Second, "PingRunningCore re-queued behind ob-b permits", func() bool {
		st := sched.Stats()
		return st.ActivePermits == 2 && st.Queued == 1
	})
	if hitsA.Load() != 0 || hitsB.Load() != 0 {
		t.Fatalf("PingRunningCore dialed prematurely while ob-b permits held: hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}

	// Release ob-b permits -> PingRunningCore dials ob-b and succeeds!
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: pB1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: pB2.PermitID})

	if perr := <-pingDone; perr != nil {
		t.Fatalf("PingRunningCore after route switch to ob-b failed: %v", perr)
	}
	if hitsA.Load() != 0 || hitsB.Load() == 0 {
		t.Fatalf("unexpected proxy hits after route switch: hitsA=%d hitsB=%d", hitsA.Load(), hitsB.Load())
	}

	// Immediately verify ob-b's hostname & SNI keys are paced (>= 500ms spacing charged)!
	for _, key := range []string{"sni-b.example", "proxy-b.local"} {
		resB := sched.Run(context.Background(), ProbeRequest{
			Keys:           []string{key},
			MaxQueueWait:   10 * time.Millisecond,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
		if resB.Outcome != ProbeOutcomeQueueTimeout {
			t.Fatalf("new routed outbound key %s was not paced after route switch: %+v", key, resB)
		}
	}
}

// Regression for Verify Edge Case #2b (Item 3): with per-key concurrency 2, when Probe A holds
// speculative IP X pending its first dial and Probe B waits for X in dynamicWaiters, confirming
// X on A's first dial MUST record lastStart[X] = now BEFORE waking B so startB - startA >= 500ms.
func TestProbeSchedulerConfirmedSpeculativeIPSpacesWaitingDynamicProbe500ms(t *testing.T) {
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-confirm-spec",
		MaxGlobalConcurrency: 4,
		MaxPerKeyConcurrency: 2,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "tag-a", Keys: []string{"host-a.example"}})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "tag-b", Keys: []string{"host-b.example"}})

	// Warm up tag-a so it learns IP X (198.51.100.55) as a speculative dynamic IP.
	warm := sched.Run(context.Background(), ProbeRequest{
		Keys: []string{"host-a.example"}, OutboundTag: "tag-a", TrackDialStart: true, BypassCoalesce: true,
	}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
		if err := adm.MarkDialStart(ctx, "198.51.100.55:443"); err != nil {
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
		}
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if warm.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("warm tag-a failed: %+v", warm)
	}
	clock.Advance(DefaultProbeKeySpacing) // now = +500ms

	aEntered := make(chan struct{})
	allowADial := make(chan struct{})
	aDialedAt := make(chan time.Duration, 1)
	releaseA := make(chan struct{})
	doneA := make(chan ProbeResult, 1)

	// Probe A is admitted at t=500ms holding speculative IP X with pendingDial=true.
	go func() {
		doneA <- sched.Run(context.Background(), ProbeRequest{
			Keys: []string{"host-a.example"}, OutboundTag: "tag-a", TrackDialStart: true, BypassCoalesce: true,
		}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
			close(aEntered)
			<-allowADial
			if err := adm.MarkDialStart(ctx, "198.51.100.55:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			aDialedAt <- clock.Now().Sub(baseTime)
			<-releaseA
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	<-aEntered

	// Probe B is admitted on host-b.example at t=500ms and tries to dial X -> blocks behind A's pendingDial!
	bDialedAt := make(chan time.Duration, 1)
	doneB := make(chan ProbeResult, 1)
	go func() {
		doneB <- sched.Run(context.Background(), ProbeRequest{
			Keys: []string{"host-b.example"}, OutboundTag: "tag-b", TrackDialStart: true, BypassCoalesce: true,
		}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
			if err := adm.MarkDialStart(ctx, "198.51.100.55:443"); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			}
			bDialedAt <- clock.Now().Sub(baseTime)
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "probe B queued in dynamicWaiters behind A's pendingDial", func() bool {
		sched.mu.Lock()
		n := len(sched.dynamicWaiters)
		sched.mu.Unlock()
		return n == 1
	})

	// Probe A confirms speculative IP X at t=500ms!
	close(allowADial)
	startA := <-aDialedAt
	if startA != 500*time.Millisecond {
		t.Fatalf("probe A actual dial start = %v, want 500ms", startA)
	}

	// Probe B MUST NOT start at t=500ms or t=999ms!
	select {
	case startB := <-bDialedAt:
		t.Fatalf("probe B started simultaneously with A at %v (gap=%v < 500ms)", startB, startB-startA)
	default:
	}
	clock.Advance(499 * time.Millisecond)
	select {
	case startB := <-bDialedAt:
		t.Fatalf("probe B started prematurely at %v (gap=%v < 500ms)", startB, startB-startA)
	default:
	}

	// At t=1000ms (exactly 500ms after A's actual dial start), Probe B starts while A is still in flight!
	clock.Advance(1 * time.Millisecond)
	startB := <-bDialedAt
	if gap := startB - startA; gap < DefaultProbeKeySpacing {
		t.Fatalf("probe B started too soon after A confirmed X: startA=%v startB=%v gap=%v", startA, startB, gap)
	}
	close(releaseA)
	if rA, rB := <-doneA, <-doneB; rA.Outcome != ProbeOutcomeSuccess || rB.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("unexpected outcomes: A=%+v B=%+v", rA, rB)
	}
	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

// Regression for Verify Edge Case #3 (Item 4): when an asynchronous dispatcher goroutine is still
// blocked inside MarkDialStart when probeFn returns on deadline (before the observer goroutine
// writes slot.waitAbortErr), both inline and coalesced paths MUST classify the outcome as
// non-failure (ProbeOutcomeQueueTimeout), never server failure evidence.
func TestProbeSchedulerAsyncDispatcherDynamicWaitAbortNeverBecomesFailureEvidence(t *testing.T) {
	for _, bypassCoalesce := range []bool{true, false} {
		name := "coalesced"
		if bypassCoalesce {
			name = "inline"
		}
		t.Run(name, func(t *testing.T) {
			beforeGoroutines := baselineGoroutines()
			baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			clock := newFakeProbeClock(baseTime)
			sched := NewProbeScheduler(ProbeSchedulerOptions{
				SessionID:            "sess-async-dyn-" + name,
				MaxGlobalConcurrency: 4,
				MaxPerKeyConcurrency: 1,
				MinKeySpacing:        DefaultProbeKeySpacing,
				Clock:                clock,
			})

			holdStarted := make(chan struct{})
			releaseHold := make(chan struct{})
			holdDone := make(chan ProbeResult, 1)
			go func() {
				holdDone <- sched.Run(context.Background(), ProbeRequest{
					Keys: []string{"holder-async.example"}, TrackDialStart: true, BypassCoalesce: true,
				}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
					if err := adm.MarkDialStart(ctx, "198.51.100.77:443"); err != nil {
						return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
					}
					close(holdStarted)
					<-releaseHold
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				})
			}()
			<-holdStarted

			for iter := range 20 {
				var asyncWG sync.WaitGroup
				obsEntered := make(chan struct{})
				resCh := make(chan ProbeResult, 1)
				go func() {
					resCh <- sched.Run(context.Background(), ProbeRequest{
						Keys:           []string{fmt.Sprintf("async-waiter-%d.example", iter)},
						NetworkTimeout: 300 * time.Millisecond,
						TrackDialStart: true,
						BypassCoalesce: bypassCoalesce,
						Compat: ProbeCompatibility{
							EffectiveServerIdentity: fmt.Sprintf("id-async-%s-%d", name, iter),
							DNSView:                 "dns",
							Transport:               "vless|tcp|tls",
							ProbeTarget:             "http://probe.test/",
							ProbeType:               ProbeTypeOrdinary,
						},
					}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
						// Simulate asynchronous dispatcher.Dispatch: launch MarkDialStart on another
						// goroutine using a context that is NOT immediately cancelled by dialCtx so
						// probeFn deterministically returns BEFORE the observer goroutine writes waitAbortErr.
						obsCtx, obsCancel := context.WithCancel(context.Background())
						asyncWG.Add(1)
						go func() {
							defer asyncWG.Done()
							defer obsCancel()
							close(obsEntered)
							_ = adm.MarkDialStart(obsCtx, "198.51.100.77:443")
						}()
						<-obsEntered
						<-dialCtx.Done()
						return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("dispatcher timed out")}
					})
				}()

				waitCondition(t, 2*time.Second, "async observer queued in dynamicWaiters", func() bool {
					sched.mu.Lock()
					n := len(sched.dynamicWaiters)
					sched.mu.Unlock()
					return n == 1
				})

				clock.Advance(300 * time.Millisecond)
				res := <-resCh
				asyncWG.Wait()
				if res.Outcome != ProbeOutcomeQueueTimeout || res.Outcome.IsFailureEvidence() || !errors.Is(res.Err, ErrProbeQueueTimeout) {
					t.Fatalf("iter %d async dynamic-wait abort returned %+v (failure=%v), want non-failure ProbeOutcomeQueueTimeout",
						iter, res, res.Outcome.IsFailureEvidence())
				}
			}

			close(releaseHold)
			<-holdDone
			sched.Stop()
			assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
		})
	}
}

// Regression for Verify Edge Case #4 (Item 6): versioned descriptor publication strictly under
// coreServerMu prevents a delayed/stale config from overwriting newer descriptors or letting
// ReserveProbeStart bypass the installed target's hostname/SNI pacing keys.
func TestProbeSchedulerVersionedDescriptorsIgnoreStaleConfigAndReserveAtomically(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	v1CfgObj := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          []any{},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
		},
	}
	v1Raw, _ := json.Marshal(v1CfgObj)
	if err := RunXrayFromJSON(string(v1Raw)); err != nil {
		t.Fatal(err)
	}

	v2CfgObj := map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "domain": []string{"full:v2.example"}, "outboundTag": "ob-v2"},
			},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom"},
			map[string]any{
				"tag":      "ob-v2",
				"protocol": "http",
				"settings": map[string]any{"address": "v2-host.local", "port": 18080},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "v2-sni.example"},
				},
			},
		},
	}
	v2Raw, _ := json.Marshal(v2CfgObj)
	if err := ReloadRouting(string(v2Raw)); err != nil {
		t.Fatalf("ReloadRouting to v2 failed: %v", err)
	}

	sched := ActiveProbeScheduler()
	sessID := ActiveCoreSessionID()

	// Simulate delayed callers attempting to republish older v1 config (both unversioned and lower version).
	sched.UpdateConfigDescriptorsVersioned(string(v1Raw), 0)
	sched.UpdateConfigDescriptorsVersioned(string(v1Raw), 1)

	// Descriptor for ob-v2 MUST remain intact with v2-sni.example and v2-host.local!
	staticKeys, desc, ok := sched.OutboundDescriptorSnapshot("ob-v2")
	if !ok || !slices.Contains(staticKeys, "v2-sni.example") || !slices.Contains(desc.Keys, "v2-host.local") {
		t.Fatalf("stale config overwrote newer v2 descriptor: ok=%v static=%v desc=%+v", ok, staticKeys, desc)
	}

	// ReserveProbeStart on ob-v2 with omitted keys MUST atomically enforce v2-sni.example!
	ttl := int64(5000)
	p1, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-v2"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart ob-v2 p1: %v", err)
	}
	p2, err := ReserveProbeStart(context.Background(), ProbeReserveRequest{
		Session: sessID, Target: &ProbeReserveTarget{OutboundTag: "ob-v2"}, TTLMs: &ttl,
	})
	if err != nil {
		t.Fatalf("ReserveProbeStart ob-v2 p2: %v", err)
	}

	coreRes := sched.Run(context.Background(), ProbeRequest{
		Keys:           []string{"v2-sni.example"},
		MaxQueueWait:   20 * time.Millisecond,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if coreRes.Outcome != ProbeOutcomeQueueTimeout {
		t.Fatalf("core probe on v2-sni.example bypassed ReserveProbeStart permits: %+v", coreRes)
	}
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p1.PermitID})
	_, _ = ReleaseProbeStart(ProbeReleaseRequest{Session: sessID, PermitID: p2.PermitID})
}

// Regression for Verify Edge Case #5 (Item 7): when multiple queued coalesced subscribers are
// admitted together and subscriber #2 is cancelled while subscriber #1's OnAdmitted callback is
// blocking, subscriber #2's OnAdmitted callback MUST NOT execute.
func TestProbeSchedulerCancelledQueuedFollowerOnAdmittedCallbackNeverRuns(t *testing.T) {
	beforeGoroutines := baselineGoroutines()
	baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clock := newFakeProbeClock(baseTime)
	sched := NewProbeScheduler(ProbeSchedulerOptions{
		SessionID:            "sess-cancel-cb",
		MaxGlobalConcurrency: 4,
		MaxPerKeyConcurrency: 1,
		MinKeySpacing:        DefaultProbeKeySpacing,
		Clock:                clock,
	})
	sched.RegisterTargetDescriptor(OutboundProbeDescriptor{Tag: "cb-ob", Keys: []string{"coal-cb.example"}})

	// Hold coal-cb.example busy so both coalesced subscribers wait in queue together.
	ttl := int64(500)
	if _, err := sched.ReserveExternal(context.Background(), ProbeReserveRequest{
		Session: "sess-cancel-cb", Target: &ProbeReserveTarget{OutboundTag: "cb-ob"}, TTLMs: &ttl,
	}); err != nil {
		t.Fatalf("ReserveExternal: %v", err)
	}

	compat := ProbeCompatibility{
		EffectiveServerIdentity: "id-cancel-cb",
		DNSView:                 "dns",
		Transport:               "vless|tcp|tls",
		ProbeTarget:             "http://probe.test/",
		ProbeType:               ProbeTypeOrdinary,
	}

	f1InOnAdmitted := make(chan struct{})
	releaseF1OnAdmitted := make(chan struct{})
	f1Done := make(chan ProbeResult, 1)
	go func() {
		f1Done <- sched.Run(context.Background(), ProbeRequest{
			Keys:   []string{"coal-cb.example"},
			Compat: compat,
			OnAdmitted: func(ProbeAdmission) {
				close(f1InOnAdmitted)
				<-releaseF1OnAdmitted
			},
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "subscriber 1 queued", func() bool { return sched.Stats().Queued == 1 })

	var f2OnAdmittedCalls atomic.Int32
	ctx2, cancel2 := context.WithCancel(context.Background())
	f2Done := make(chan ProbeResult, 1)
	go func() {
		f2Done <- sched.Run(ctx2, ProbeRequest{
			Keys:   []string{"coal-cb.example"},
			Compat: compat,
			OnAdmitted: func(ProbeAdmission) {
				f2OnAdmittedCalls.Add(1)
			},
		}, func(context.Context, ProbeAdmission) ProbeRunResult {
			return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
		})
	}()
	waitCondition(t, 2*time.Second, "subscriber 2 coalesced onto queued flight", func() bool {
		sched.mu.Lock()
		n := sched.activeSubscribers
		sched.mu.Unlock()
		return n == 1
	})

	// Expire permit -> flight is admitted and executes subscriber #1's OnAdmitted first.
	clock.Advance(500 * time.Millisecond)
	<-f1InOnAdmitted

	// Cancel subscriber #2 while subscriber #1's OnAdmitted is still blocking!
	cancel2()
	if r2 := <-f2Done; r2.Outcome != ProbeOutcomeCancelled || r2.Outcome.IsFailureEvidence() {
		t.Fatalf("cancelled subscriber 2 = %+v, want ProbeOutcomeCancelled", r2)
	}

	// Unblock subscriber #1's OnAdmitted -> executeFlight must skip subscriber #2's callback!
	close(releaseF1OnAdmitted)
	if r1 := <-f1Done; r1.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("subscriber 1 = %+v, want ProbeOutcomeSuccess", r1)
	}
	if got := f2OnAdmittedCalls.Load(); got != 0 {
		t.Fatalf("cancelled subscriber 2 OnAdmitted ran %d times, want 0", got)
	}

	sched.Stop()
	assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
}

// Regression for Verify-2 Item #1: when the active core's default outbound handler is untagged
// (outbounds[0] has no "tag"), PingRunningCore and TransferRunningCore MUST route through that
// untagged default handler and pace its keys rather than substituting the first tagged outbound.
func TestPingAndTransferRunningCoreUntaggedDefaultHandlerNotSubstituted(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/transfer", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(make([]byte, 64*1024))
	})
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	backendSrv := &http.Server{Handler: mux}
	go backendSrv.Serve(backendLn)
	t.Cleanup(func() { _ = backendSrv.Close() })
	backendAddr := backendLn.Addr().String()

	startConnectProxy := func(hits *atomic.Int32) int {
		ln, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				hits.Add(1)
				go func(conn net.Conn) {
					defer conn.Close()
					buf := make([]byte, 4096)
					if _, rerr := conn.Read(buf); rerr != nil {
						return
					}
					up, derr := net.Dial("tcp", backendAddr)
					if derr != nil {
						return
					}
					defer up.Close()
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
					done := make(chan struct{})
					go func() {
						defer close(done)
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
		return ln.Addr().(*net.TCPAddr).Port
	}

	var hitsDefault, hitsOther atomic.Int32
	portDefault := startConnectProxy(&hitsDefault)
	portOther := startConnectProxy(&hitsOther)

	cfgRaw, _ := json.Marshal(map[string]any{
		"log": map[string]any{"loglevel": "none"},
		"dns": map[string]any{
			"hosts": map[string]any{
				"untagged-default.local": "127.0.0.1",
				"other-proxy.local":      "127.0.0.1",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          []any{},
		},
		"outbounds": []any{
			// Untagged default outbound (no "tag" field).
			map[string]any{
				"protocol": "http",
				"settings": map[string]any{
					"address": "untagged-default.local",
					"port":    portDefault,
				},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "sni-default.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
			map[string]any{
				"tag":      "other",
				"protocol": "http",
				"settings": map[string]any{
					"address": "other-proxy.local",
					"port":    portOther,
				},
				"streamSettings": map[string]any{
					"network":     "tcp",
					"security":    "none",
					"tlsSettings": map[string]any{"serverName": "sni-other.example"},
					"sockopt":     map[string]any{"domainStrategy": "UseIP"},
				},
			},
		},
	})
	if err := RunXrayFromJSON(string(cfgRaw)); err != nil {
		t.Fatalf("RunXrayFromJSON failed: %v", err)
	}

	sched := ActiveProbeScheduler()
	if got := sched.PrimaryOutboundTag(); got != "" {
		t.Fatalf("PrimaryOutboundTag() = %q for untagged default outbound, want empty", got)
	}

	if _, _, err := PingRunningCore(context.Background(), 2, "http://untagged-default-target.test/ping", "GET", 0, &nodep.ExpectedResponse{Status: 204}); err != nil {
		t.Fatalf("PingRunningCore via untagged default failed: %v", err)
	}
	if hitsDefault.Load() != 1 || hitsOther.Load() != 0 {
		t.Fatalf("PingRunningCore routed to wrong outbound: default=%d other=%d", hitsDefault.Load(), hitsOther.Load())
	}

	// Verify untagged default's keys are paced while "other"'s keys were not charged.
	defaultKeyRes := sched.Run(context.Background(), ProbeRequest{
		Keys:           []string{"sni-default.example"},
		MaxQueueWait:   10 * time.Millisecond,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if defaultKeyRes.Outcome != ProbeOutcomeQueueTimeout {
		t.Fatalf("untagged default SNI key was not paced: %+v", defaultKeyRes)
	}
	otherKeyRes := sched.Run(context.Background(), ProbeRequest{
		Keys:           []string{"sni-other.example"},
		MaxQueueWait:   10 * time.Millisecond,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(context.Context, ProbeAdmission) ProbeRunResult {
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
	})
	if otherKeyRes.Outcome != ProbeOutcomeSuccess {
		t.Fatalf("unrelated tagged outbound key was unexpectedly paced: %+v", otherKeyRes)
	}

	tr, err := TransferRunningCore(context.Background(), "http://untagged-default-target.test/transfer", nodep.TransferLimits{
		Pass:  32 * 1024,
		Total: 3 * time.Second,
		Idle:  2 * time.Second,
	})
	if err != nil || tr.Verdict != nodep.TransferOK {
		t.Fatalf("TransferRunningCore via untagged default = %+v, err=%v; want TransferOK", tr, err)
	}
	if hitsDefault.Load() != 2 || hitsOther.Load() != 0 {
		t.Fatalf("TransferRunningCore routed to wrong outbound: default=%d other=%d", hitsDefault.Load(), hitsOther.Load())
	}
}

// Regression for Verify-2 Item #3: if a dynamic waiter's probe timeout or context expires
// immediately before another probe releases the contested IP (before captureWaitAbort and the
// observer's cancellation branch run), dispatchDynamicWaitersLocked MUST abort the expired waiter
// rather than granting it and letting the timeout become failure evidence.
func TestProbeSchedulerExpiredDynamicWaiterBeforeHolderReleaseNeverBecomesFailureEvidence(t *testing.T) {
	for _, bypassCoalesce := range []bool{true, false} {
		mode := "coalesced"
		if bypassCoalesce {
			mode = "inline"
		}
		t.Run("probe_timeout_before_holder_release_"+mode, func(t *testing.T) {
			beforeGoroutines := baselineGoroutines()
			baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
			clock := newFakeProbeClock(baseTime)
			sched := NewProbeScheduler(ProbeSchedulerOptions{
				SessionID:            "sess-exp-dyn-" + mode,
				MaxGlobalConcurrency: 4,
				MaxPerKeyConcurrency: 1,
				MinKeySpacing:        DefaultProbeKeySpacing,
				Clock:                clock,
			})

			holdStarted := make(chan struct{})
			releaseHold := make(chan struct{})
			holdDone := make(chan ProbeResult, 1)
			go func() {
				holdDone <- sched.Run(context.Background(), ProbeRequest{
					Keys: []string{"holder-exp.example"}, TrackDialStart: true, BypassCoalesce: true,
				}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
					if err := adm.MarkDialStart(ctx, "198.51.100.77:443"); err != nil {
						return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
					}
					close(holdStarted)
					<-releaseHold
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				})
			}()
			<-holdStarted

			// Advance past the 500ms spacing so releasing holder immediately makes the contested IP
			// eligible under canStartDialLocked.
			clock.Advance(DefaultProbeKeySpacing)

			waiterTimedOut := make(chan struct{})
			allowFnReturn := make(chan struct{})
			markErrCh := make(chan error, 1)
			resCh := make(chan ProbeResult, 1)
			go func() {
				resCh <- sched.Run(context.Background(), ProbeRequest{
					Keys:           []string{"waiter-exp-" + mode + ".example"},
					NetworkTimeout: 300 * time.Millisecond,
					TrackDialStart: true,
					BypassCoalesce: bypassCoalesce,
					Compat: ProbeCompatibility{
						EffectiveServerIdentity: "id-exp-dyn-" + mode,
						DNSView:                 "dns",
						Transport:               "vless|tcp|tls",
						ProbeTarget:             "http://probe.test/",
						ProbeType:               ProbeTypeOrdinary,
					},
				}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
					// Keep obsCtx live until dispatchDynamicWaitersLocked runs so dw stays queued
					// in s.dynamicWaiters at the instant holder releases the contested IP.
					go func() {
						markErrCh <- adm.MarkDialStart(context.Background(), "198.51.100.77:443")
					}()
					<-dialCtx.Done()
					close(waiterTimedOut)
					<-allowFnReturn
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("dispatcher timed out")}
				})
			}()

			waitCondition(t, 2*time.Second, "waiter queued in dynamicWaiters", func() bool {
				sched.mu.Lock()
				n := len(sched.dynamicWaiters)
				sched.mu.Unlock()
				return n == 1
			})

			// 1. Trigger waiter's network timeout BEFORE holder releases the contested IP.
			clock.Advance(300 * time.Millisecond)
			<-waiterTimedOut

			// 2. Release holder while fn is still paused before captureWaitAbort -> triggers
			// releaseSlotsLocked -> processLocked -> dispatchDynamicWaitersLocked!
			close(releaseHold)
			if hRes := <-holdDone; hRes.Outcome != ProbeOutcomeSuccess {
				t.Fatalf("holder result = %+v, want success", hRes)
			}

			// 3. Expired dynamic waiter MUST be aborted with ErrProbeQueueTimeout, never granted!
			markErr := <-markErrCh
			if !errors.Is(markErr, ErrProbeQueueTimeout) {
				t.Fatalf("expired dynamic waiter MarkDialStart err = %v, want ErrProbeQueueTimeout", markErr)
			}

			// 4. Now let fn return ProbeOutcomeFailed -> captureWaitAbort MUST see waitAbortErr
			// and classify the probe as non-failure ProbeOutcomeQueueTimeout!
			close(allowFnReturn)
			res := <-resCh
			if res.Outcome != ProbeOutcomeQueueTimeout || res.Outcome.IsFailureEvidence() || !errors.Is(res.Err, ErrProbeQueueTimeout) {
				t.Fatalf("expired waiter released before captureWaitAbort = %+v (failure=%v), want non-failure ProbeOutcomeQueueTimeout",
					res, res.Outcome.IsFailureEvidence())
			}

			sched.Stop()
			assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
		})
	}

	t.Run("waiter_ctx_cancelled_before_dispatch_never_granted", func(t *testing.T) {
		beforeGoroutines := baselineGoroutines()
		baseTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
		clock := newFakeProbeClock(baseTime)
		sched := NewProbeScheduler(ProbeSchedulerOptions{
			SessionID:            "sess-exp-dwctx",
			MaxGlobalConcurrency: 4,
			MaxPerKeyConcurrency: 1,
			MinKeySpacing:        DefaultProbeKeySpacing,
			Clock:                clock,
		})

		holderSlotCh := make(chan *activeProbeSlot, 1)
		releaseHold := make(chan struct{})
		holdDone := make(chan ProbeResult, 1)
		go func() {
			holdDone <- sched.Run(context.Background(), ProbeRequest{
				Keys: []string{"holder-dwctx.example"}, TrackDialStart: true, BypassCoalesce: true,
			}, func(ctx context.Context, adm ProbeAdmission) ProbeRunResult {
				if err := adm.MarkDialStart(ctx, "198.51.100.78:443"); err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
				}
				holderSlotCh <- adm.slot
				<-releaseHold
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			})
		}()
		holderSlot := <-holderSlotCh
		clock.Advance(DefaultProbeKeySpacing)

		obsCtx, obsCancel := context.WithCancel(context.Background())
		allowFnReturn := make(chan struct{})
		markErrCh := make(chan error, 1)
		resCh := make(chan ProbeResult, 1)
		go func() {
			resCh <- sched.Run(context.Background(), ProbeRequest{
				Keys:           []string{"waiter-dwctx.example"},
				NetworkTimeout: 5 * time.Second,
				TrackDialStart: true,
				BypassCoalesce: true,
			}, func(_ context.Context, adm ProbeAdmission) ProbeRunResult {
				go func() {
					markErrCh <- adm.MarkDialStart(obsCtx, "198.51.100.78:443")
				}()
				<-allowFnReturn
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: errors.New("dial aborted")}
			})
		}()

		waitCondition(t, 2*time.Second, "waiter queued in dynamicWaiters", func() bool {
			sched.mu.Lock()
			n := len(sched.dynamicWaiters)
			sched.mu.Unlock()
			return n == 1
		})

		// Cancel dw.ctx and immediately free the contested IP + dispatch while holding sched.mu
		// so the observer goroutine cannot run removeDynamicWaiterLocked first.
		sched.mu.Lock()
		obsCancel()
		sched.releaseSlotsLocked(holderSlot)
		sched.dispatchDynamicWaitersLocked(clock.Now())
		remaining := len(sched.dynamicWaiters)
		sched.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("dynamicWaiters remaining after dispatch = %d, want 0", remaining)
		}

		markErr := <-markErrCh
		if !errors.Is(markErr, ErrProbeCancelled) {
			t.Fatalf("cancelled dw.ctx MarkDialStart err = %v, want ErrProbeCancelled", markErr)
		}

		close(allowFnReturn)
		res := <-resCh
		if res.Outcome != ProbeOutcomeCancelled || res.Outcome.IsFailureEvidence() {
			t.Fatalf("cancelled dw.ctx waiter result = %+v (failure=%v), want non-failure ProbeOutcomeCancelled",
				res, res.Outcome.IsFailureEvidence())
		}

		close(releaseHold)
		<-holdDone
		sched.Stop()
		assertNoSchedulerGoroutineLeak(t, beforeGoroutines)
	})
}
