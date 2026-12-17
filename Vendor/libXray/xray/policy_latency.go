package xray

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"sync"
	"time"

	"github.com/xtls/libxray/nodep"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

const (
	// DefaultPolicyLatencySweepInterval is the provisional interval between periodic
	// comparable latency sweeps for url-test groups (Plan §2.3).
	DefaultPolicyLatencySweepInterval = 300 * time.Second
	// DefaultPolicyLatencyRetryDelay is the provisional minimum delay before re-probing a
	// failed or stalled member of a url-test group (Plan §2.3).
	DefaultPolicyLatencyRetryDelay = 30 * time.Second
	// DefaultPolicyLatencyHold is the provisional minimum hold period before a faster
	// challenger may replace a healthy active url-test member (Plan §2.3).
	DefaultPolicyLatencyHold = 60 * time.Second
	// DefaultPolicyLatencyMinAbsGain is the provisional minimum absolute latency improvement
	// required to switch away from a healthy active url-test member (Plan §2.3).
	DefaultPolicyLatencyMinAbsGain = 20 * time.Millisecond
	// DefaultPolicyLatencyMinRelPercent is the provisional minimum relative latency improvement
	// percentage required alongside DefaultPolicyLatencyMinAbsGain (Plan §2.3).
	DefaultPolicyLatencyMinRelPercent int64 = 20
)

// ErrPolicyLatencyRunning indicates a latency selection controller is already active.
var ErrPolicyLatencyRunning = errors.New("policy_latency_running")

// PolicyLatencySpec configures the session-owned latency selection controller for all
// PolicyStrategyURLTest groups installed in the active PolicySession.
type PolicyLatencySpec struct {
	Targets   []FailoverTarget `json:"targets"`
	Transfers []FailoverTarget `json:"transfers,omitempty"`
}

type policyLatencyTimings struct {
	tick           time.Duration
	stall          time.Duration
	probe          time.Duration
	sweepInterval  time.Duration
	retryDelay     time.Duration
	hold           time.Duration
	minAbsGain     time.Duration
	minRelPercent  int64
	gap            time.Duration
	suspect        time.Duration
	maxSuspectWait time.Duration
	transfer       nodep.TransferLimits
	maxQueueWait   time.Duration

	// Optional test injections (nil in production -> uses session's ProbeScheduler & real clocks).
	scheduler *ProbeScheduler
	clock     ProbeClock
	healthNow func() time.Time
	probeFunc func(ctx context.Context, groupSlot, memberSlot int, targetURL string, probeType ProbeType, priority ProbePriority) (ProbeResult, error)
}

var defaultPolicyLatencyTimings = policyLatencyTimings{
	tick: 250 * time.Millisecond, stall: 3 * time.Second, probe: DefaultProbeNetworkTimeout,
	sweepInterval: DefaultPolicyLatencySweepInterval, retryDelay: DefaultPolicyLatencyRetryDelay,
	hold: DefaultPolicyLatencyHold, minAbsGain: DefaultPolicyLatencyMinAbsGain,
	minRelPercent: DefaultPolicyLatencyMinRelPercent, gap: 5 * time.Second,
	suspect: time.Minute, maxSuspectWait: 15 * time.Minute,
	transfer: nodep.DefaultTransferLimits, maxQueueWait: DefaultProbeMaxQueueWait,
}

type latencyGroupMeta struct {
	selectedAt      time.Time
	nextSweepAt     time.Time
	forceFreshSweep bool
	sweepInterval   time.Duration
	minAbsGain      time.Duration
}

func (c *policyLatencyController) groupSweepInterval(meta *latencyGroupMeta) time.Duration {
	if meta != nil && meta.sweepInterval > 0 {
		return meta.sweepInterval
	}
	return c.sweepInterval
}

type latencyProbeOutcome struct {
	cand           fallbackCandidate
	res            ProbeResult
	probeBeganReal time.Time
}

type latencyFailureRecord struct {
	slot    int
	reason  string
	stalled bool
}

// latencySweepTracker aggregates per-candidate target outcomes across a multi-target sweep
// so failure evidence is only recorded when every configured target conclusively failed.
type latencySweepTracker struct {
	cands           []fallbackCandidate
	everSucceeded   []bool
	everFailed      []bool
	everNonFail     []bool
	lastFailOutcome []ProbeOutcome
	stalledConfirm  []latencyFailureRecord
	sawNonFailure   bool
}

func newLatencySweepTracker(cands []fallbackCandidate) *latencySweepTracker {
	n := len(cands)
	return &latencySweepTracker{
		cands: cands, everSucceeded: make([]bool, n), everFailed: make([]bool, n),
		everNonFail: make([]bool, n), lastFailOutcome: make([]ProbeOutcome, n),
	}
}

func (t *latencySweepTracker) observe(outcomes []latencyProbeOutcome) []latencyProbeOutcome {
	var winners []latencyProbeOutcome
	for i, o := range outcomes {
		switch {
		case o.res.Outcome == ProbeOutcomeSuccess:
			t.everSucceeded[i] = true
			winners = append(winners, o)
		case o.res.Outcome.IsFailureEvidence():
			t.everFailed[i] = true
			t.lastFailOutcome[i] = o.res.Outcome
		default:
			t.everNonFail[i] = true
			t.sawNonFailure = true
		}
	}
	return winners
}

func (t *latencySweepTracker) conclusiveFailures(startIdx int, includeTargetFailures bool) []latencyFailureRecord {
	var out []latencyFailureRecord
	if includeTargetFailures {
		for i := startIdx; i < len(t.cands); i++ {
			if t.everFailed[i] && !t.everNonFail[i] && !t.everSucceeded[i] {
				out = append(out, latencyFailureRecord{
					slot: t.cands[i].slot, reason: probeFailureReason(t.lastFailOutcome[i]),
					stalled: t.lastFailOutcome[i] == ProbeOutcomeStalled,
				})
			}
		}
	}
	return append(out, t.stalledConfirm...)
}

// policyLatencyController drives all PolicyStrategyURLTest groups in the active PolicySession,
// reusing policyFallbackController's lock-ordered runtime primitives on its own isolated instance
// (strict lock hierarchy: coreLifecycleMu -> coreServerMu -> mu -> router.mu).
type policyLatencyController struct {
	*policyFallbackController
	sweepInterval time.Duration
	hold          time.Duration
	minAbsGain    time.Duration
	minRelPercent int64
	meta          map[int]*latencyGroupMeta
}

// corePolicyLatency holds the active policy session's url-test latency controller under coreServerMu.
var corePolicyLatency *policyLatencyController

// StartPolicyLatency starts the session-owned latency selection controller for all
// PolicyStrategyURLTest groups installed in the active PolicySession.
func StartPolicyLatency(spec PolicyLatencySpec) error {
	return startPolicyLatency(spec, defaultPolicyLatencyTimings)
}

// StopPolicyLatency stops the active latency selection controller without disturbing
// unrelated policy groups, Recovery, or open listeners.
func StopPolicyLatency() {
	notify := false
	coreServerMu.Lock()
	lt := corePolicyLatency
	corePolicyLatency = nil
	if lt != nil && coreServer == lt.server && coreServer != nil && coreServer.IsHealthy() &&
		corePolicy != nil && corePolicy.sessionID == lt.sessionID && lt.routes != nil {
		beforeSeq := lt.routes.PolicySequence()
		if afterSnap, err := lt.routes.AdvancePolicySequence(); err == nil && afterSnap != nil && afterSnap.PolicySequence() != beforeSeq {
			notify = true
		}
	}
	coreServerMu.Unlock()
	lt.stop()
	if notify {
		policyChanged()
	}
}

// CheckPolicyLatencyGroup requests an immediate coalesced latency check of one installed
// PolicyStrategyURLTest group without accepting any caller-supplied probe URL.
func CheckPolicyLatencyGroup(groupSlot int) error {
	if ActivePolicyReleaseCapabilities().Selection < 1 {
		return fmt.Errorf("%w: policy group check disabled in this release stage", ErrPolicyRuntimeUnsupported)
	}
	coreServerMu.Lock()
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	if groupSlot < 0 || groupSlot >= len(corePolicy.manifest.Groups) {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: group slot %d out of bounds", ErrPolicyInvalid, groupSlot)
	}
	if group := corePolicy.manifest.Groups[groupSlot]; group.Strategy != PolicyStrategyURLTest {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: group %d strategy %s is not managed by latency selection", ErrPolicyStrategyUnsupported, groupSlot, group.Strategy)
	}
	lt := corePolicyLatency
	coreServerMu.Unlock()
	if lt != nil {
		lt.triggerGroupCheck(groupSlot)
	}
	return nil
}

// ValidatePolicyLatencySpec validates probe target and transfer URLs before starting a controller.
func ValidatePolicyLatencySpec(spec PolicyLatencySpec) error {
	if err := validatePolicyFallbackSpec(PolicyFallbackSpec{Targets: spec.Targets, Transfers: spec.Transfers}); err != nil {
		return fmt.Errorf("%w: invalid policy latency probe targets", ErrPolicyInvalid)
	}
	return nil
}

func normalizePolicyLatencyTimings(t policyLatencyTimings) policyLatencyTimings {
	d := defaultPolicyLatencyTimings
	t.tick = fallbackDurOr(t.tick, d.tick)
	t.stall = fallbackDurOr(t.stall, d.stall)
	t.probe = fallbackDurOr(t.probe, d.probe)
	t.sweepInterval = fallbackDurOr(t.sweepInterval, d.sweepInterval)
	t.retryDelay = fallbackDurOr(t.retryDelay, d.retryDelay)
	t.hold = fallbackDurOr(t.hold, d.hold)
	t.minAbsGain = fallbackDurOr(t.minAbsGain, d.minAbsGain)
	t.gap = fallbackDurOr(t.gap, d.gap)
	t.suspect = fallbackDurOr(t.suspect, d.suspect)
	t.maxSuspectWait = max(fallbackDurOr(t.maxSuspectWait, d.maxSuspectWait), t.suspect)
	t.maxQueueWait = fallbackDurOr(t.maxQueueWait, d.maxQueueWait)
	if t.minRelPercent <= 0 {
		t.minRelPercent = d.minRelPercent
	}
	if t.transfer.Pass <= 0 || t.transfer.Total <= 0 || t.transfer.Idle <= 0 {
		t.transfer = nodep.DefaultTransferLimits
	}
	return t
}

// latencyImprovesOverActive reports whether a comparable challenger latency strictly improves
// over the active member by BOTH >= minAbsGain AND >= minRelPercent% using overflow-safe integer math.
func latencyImprovesOverActive(activeLatency, candLatency, minAbsGain time.Duration, minRelPercent int64) bool {
	if activeLatency < 0 || candLatency < 0 || candLatency >= activeLatency {
		return false
	}
	diff := activeLatency - candLatency
	if diff < minAbsGain {
		return false
	}
	if minRelPercent <= 0 {
		return true
	}
	hiL, loL := bits.Mul64(uint64(diff), 100)
	hiR, loR := bits.Mul64(uint64(activeLatency), uint64(minRelPercent))
	return hiL > hiR || (hiL == hiR && loL >= loR)
}

func sortLatencyWinners(winners []latencyProbeOutcome) {
	slices.SortFunc(winners, func(a, b latencyProbeOutcome) int {
		if c := cmp.Compare(max(a.res.Latency, 0), max(b.res.Latency, 0)); c != 0 {
			return c
		}
		return cmp.Compare(a.cand.slot, b.cand.slot)
	})
}

func startPolicyLatency(spec PolicyLatencySpec, timings policyLatencyTimings) error {
	if err := ValidatePolicyLatencySpec(spec); err != nil {
		return err
	}
	timings = normalizePolicyLatencyTimings(timings)

	notify := false
	defer func() {
		if notify {
			policyChanged()
		}
	}()

	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil {
		return fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	if corePolicyLatency != nil {
		return ErrPolicyLatencyRunning
	}
	baseTimings := normalizePolicyFallbackTimings(policyFallbackTimings{
		tick: timings.tick, stall: timings.stall, probe: timings.probe,
		retryDelay: timings.retryDelay, recoveryInterval: timings.hold,
		gap: timings.gap, suspect: timings.suspect, maxSuspectWait: timings.maxSuspectWait,
		transfer: timings.transfer, maxQueueWait: timings.maxQueueWait,
		scheduler: timings.scheduler, clock: timings.clock, healthNow: timings.healthNow, probeFunc: timings.probeFunc,
	})
	base, err := initPolicyControllerBaseLocked(PolicyFallbackSpec{Targets: spec.Targets, Transfers: spec.Transfers}, baseTimings)
	if err != nil {
		return err
	}
	base.probeType = ProbeTypeLatency
	ctrl := &policyLatencyController{
		policyFallbackController: base,
		sweepInterval:            timings.sweepInterval,
		hold:                     timings.hold,
		minAbsGain:               timings.minAbsGain,
		minRelPercent:            timings.minRelPercent,
		meta:                     make(map[int]*latencyGroupMeta),
	}

	curSnap, now, nowReal := ctrl.routes.Snapshot(), ctrl.now(), ctrl.healthNow()
	anyChecking := false
	var startGroups []*fallbackGroupState
	for _, g := range corePolicy.manifest.Groups {
		if g.Strategy != PolicyStrategyURLTest {
			continue
		}
		lg := &fallbackGroupState{
			slot: g.Slot, balancer: g.Balancer,
			members: make([]*fallbackMemberState, len(g.Members)),
			active:  -1, wakeCh: make(chan struct{}, 1),
		}
		for j, m := range g.Members {
			lg.members[j] = &fallbackMemberState{slot: m.Slot, tag: m.Tag, clearedReal: nowReal}
		}
		sweepInterval := ctrl.sweepInterval
		if g.IntervalSeconds != nil {
			sweepInterval = time.Duration(*g.IntervalSeconds) * time.Second
		}
		minAbsGain := ctrl.minAbsGain
		if g.ToleranceMs != nil {
			minAbsGain = time.Duration(*g.ToleranceMs) * time.Millisecond
		}
		meta := &latencyGroupMeta{
			sweepInterval: sweepInterval,
			minAbsGain:    minAbsGain,
		}
		ctrl.meta[g.Slot] = meta
		anyEligible, _ := ctrl.syncLatencyGroupMembersLocked(lg, meta, g.Members, curSnap, ctrl.manager, now, nowReal)
		if lg.active < 0 && anyEligible {
			lg.checking, lg.needsInitialSweep, anyChecking = true, true, true
		}
		ctrl.groups[g.Slot] = lg
		if len(lg.members) > 0 {
			startGroups = append(startGroups, lg)
		}
	}

	if anyChecking {
		if _, err := ctrl.routes.AdvancePolicySequence(); err == nil {
			notify = true
		}
	}
	corePolicyLatency = ctrl
	for _, lg := range startGroups {
		ctrl.wg.Add(1)
		go ctrl.runGroupWith(lg, ctrl.stepGroup)
	}
	return nil
}

func (c *policyLatencyController) stop() {
	if c != nil && c.policyFallbackController != nil {
		c.policyFallbackController.stop()
	}
}

func (c *policyLatencyController) overlayForGroup(slot int) (policyGroupOverlay, bool) {
	if c == nil || c.policyFallbackController == nil {
		return policyGroupOverlay{}, false
	}
	return c.policyFallbackController.overlayForGroup(slot)
}

func (c *policyLatencyController) syncLatencyGroupMembersLocked(
	lg *fallbackGroupState, meta *latencyGroupMeta, members []PolicyMember,
	snap routing.PolicyPinned, manager outbound.Manager, now, nowReal time.Time,
) (anyEligible, anyNewlyPrepared bool) {
	prevActive := lg.active
	for j, nm := range members {
		ms := lg.members[j]
		wasPrepared := ms.prepared
		ms.prepared = nm.Prepared
		if nm.Prepared {
			if h := manager.GetHandler(nm.Tag); isUsablePolicyMemberHandler(h) {
				anyEligible = true
				if pm, ok := h.(*proxyman.Handler); ok && pm != nil {
					ms.health = pm.Health()
				}
				if !wasPrepared {
					anyNewlyPrepared = true
					ms.clearFailure()
					ms.clearedReal, ms.hasSample = nowReal, false
				}
			} else {
				ms.health = nil
			}
		} else {
			ms.health, ms.hasSample = nil, false
			ms.clearFailure()
		}
	}
	lg.active = -1
	if snap != nil {
		if choice, found := snap.PolicySelection(lg.balancer); found && choice.Member != "" && choice.EffectiveTag == choice.Member {
			for j, ms := range lg.members {
				if ms.tag == choice.Member && c.isMemberEligible(ms) {
					lg.active = j
					if meta.selectedAt.IsZero() || prevActive != j {
						meta.selectedAt = now
					}
					if anyNewlyPrepared {
						meta.nextSweepAt = now
					} else if meta.nextSweepAt.IsZero() {
						meta.nextSweepAt = now.Add(c.groupSweepInterval(meta))
					}
					break
				}
			}
		}
	}
	return anyEligible, anyNewlyPrepared
}

func notifyPolicyLatencyNetworkChanged() {
	coreServerMu.Lock()
	lt, sched := corePolicyLatency, coreProbeScheduler
	coreServerMu.Unlock()
	if lt != nil {
		lt.notifyNetworkChanged(sched)
	}
}

func (c *policyLatencyController) notifyNetworkChanged(alreadyNotified *ProbeScheduler) {
	if c == nil {
		return
	}
	if c.customScheduler && c.scheduler != nil && c.scheduler != alreadyNotified {
		c.scheduler.NotifyNetworkChanged()
	}
	var (
		oldCancel context.CancelFunc
		notify    bool
	)
	// Lock order: coreServerMu (L2) -> c.mu (L3) -> r.mu (L4).
	coreServerMu.Lock()
	c.mu.Lock()
	if !c.stopped {
		now, nowReal := c.now(), c.healthNow()
		c.netEpoch++
		oldCancel = c.probeCancel
		c.probeCtx, c.probeCancel = context.WithCancel(c.rootCtx)
		observableChanged := false
		for slot, g := range c.groups {
			meta, anyEligible := c.meta[slot], false
			for _, m := range g.members {
				if m.resetForNetworkChange(nowReal) {
					observableChanged = true
				}
				if c.isMemberEligible(m) {
					anyEligible = true
				}
			}
			g.resetActiveTransient()
			meta.forceFreshSweep = false
			if g.active >= 0 {
				g.unchecked, meta.nextSweepAt = true, now.Add(c.groupSweepInterval(meta))
			} else if anyEligible {
				if g.exhausted || !g.checking {
					observableChanged = true
				}
				g.exhausted, g.needsInitialSweep, g.checking, g.nextRetryAt = false, true, true, time.Time{}
				meta.selectedAt, meta.nextSweepAt = time.Time{}, time.Time{}
			}
			g.wake()
		}
		if observableChanged && coreServer == c.server && coreServer != nil && coreServer.IsHealthy() &&
			corePolicy != nil && corePolicy.sessionID == c.sessionID {
			beforeSeq := c.routes.PolicySequence()
			if afterSnap, err := c.routes.AdvancePolicySequence(); err == nil && afterSnap != nil && afterSnap.PolicySequence() != beforeSeq {
				notify = true
			}
		}
	}
	c.mu.Unlock()
	coreServerMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
	if notify {
		policyChanged()
	}
}

func (c *policyLatencyController) triggerGroupCheck(groupSlot int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	g, meta := c.groups[groupSlot], c.meta[groupSlot]
	if g == nil || meta == nil || len(g.members) == 0 {
		return
	}
	now := c.now()
	if g.active >= 0 {
		meta.nextSweepAt, meta.forceFreshSweep = now, true
	} else {
		g.nextRetryAt = now
		if !g.exhausted {
			g.needsInitialSweep = true
		}
	}
	g.wake()
}

// onReloadLocked reconciles the controller with a newly committed compatible PolicyManifest.
// Caller MUST hold coreServerMu; acquires only c.mu (strict L2 -> L3 order) and never blocks.
func (c *policyLatencyController) onReloadLocked(nextSession *PolicySession, postSnap routing.PolicyPinned, manager outbound.Manager) {
	if c == nil || nextSession == nil || c.sessionID != nextSession.sessionID {
		return
	}
	if c.customScheduler && c.scheduler != nil && runningConfig != "" {
		c.scheduler.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
	}
	c.mu.Lock()
	if c.stopped {
		c.mu.Unlock()
		return
	}
	now, nowReal := c.now(), c.healthNow()
	c.revision = nextSession.manifest.Revision
	c.reloadEpoch++
	oldCancel := c.probeCancel
	c.probeCtx, c.probeCancel = context.WithCancel(c.rootCtx)

	for _, mg := range nextSession.manifest.Groups {
		if mg.Strategy != PolicyStrategyURLTest {
			continue
		}
		lg, meta := c.groups[mg.Slot], c.meta[mg.Slot]
		if lg == nil || meta == nil || len(lg.members) != len(mg.Members) {
			continue
		}
		hadEligible, prevActive := c.anyEligibleLocked(lg), lg.active
		prevActiveStalled := prevActive >= 0 && prevActive < len(lg.members) && lg.members[prevActive].stalled
		anyEligible, anyNewlyPrepared := c.syncLatencyGroupMembersLocked(lg, meta, mg.Members, postSnap, manager, now, nowReal)
		if lg.active < 0 {
			if prevActiveStalled {
				lg.requireTransferOnRecovery = true
			}
			lg.resetActiveTransient()
			meta.selectedAt, meta.nextSweepAt, meta.forceFreshSweep = time.Time{}, time.Time{}, false
			if anyEligible {
				if prevActive >= 0 || !hadEligible || anyNewlyPrepared {
					lg.exhausted, lg.needsInitialSweep, lg.checking, lg.nextRetryAt = false, true, true, time.Time{}
				}
			} else {
				lg.checking, lg.needsInitialSweep, lg.exhausted, lg.nextRetryAt = false, false, false, time.Time{}
			}
		} else {
			lg.checking, lg.needsInitialSweep, lg.exhausted = false, false, false
			if activeM := lg.members[lg.active]; !activeM.failedAt.IsZero() || activeM.stalled {
				lg.needsActiveFailover = true
			}
		}
		lg.wake()
	}
	c.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
}

func (c *policyLatencyController) activateMemberLocked(g *fallbackGroupState, slot int, res ProbeResult, probeBeganReal, now time.Time, transferConfirmed bool) {
	m := g.members[slot]
	m.clearFailure()
	m.clearedReal, m.probedAt = probeBeganReal, now
	if transferConfirmed {
		m.transferredAt = now
	}
	m.recordSample(res, now)
	g.active, g.checking, g.needsInitialSweep, g.exhausted, g.requireTransferOnRecovery = slot, false, false, false, false
	g.nextRetryAt = time.Time{}
	g.resetActiveTransient()
	meta := c.meta[g.slot]
	meta.selectedAt, meta.nextSweepAt, meta.forceFreshSweep = now, now.Add(c.groupSweepInterval(meta)), false
}

func (c *policyLatencyController) applySweepOutcomesLocked(
	g *fallbackGroupState, skipSlot int, outcomes []latencyProbeOutcome, failures []latencyFailureRecord, now time.Time,
) bool {
	changed := false
	for _, o := range outcomes {
		if o.cand.slot == skipSlot || o.cand.slot < 0 || o.cand.slot >= len(g.members) || o.res.Outcome != ProbeOutcomeSuccess {
			continue
		}
		m := g.members[o.cand.slot]
		m.probedAt = now
		// A small 204 alone MUST NEVER clear a confirmed stall; ordinary failures clear on success.
		if !m.stalled && !m.failedAt.IsZero() {
			m.clearFailure()
			changed = true
		}
		if m.recordSample(o.res, now) {
			changed = true
		}
	}
	for _, f := range failures {
		if f.slot == skipSlot || f.slot < 0 || f.slot >= len(g.members) {
			continue
		}
		m := g.members[f.slot]
		if m.failedAt.IsZero() || m.reason != f.reason || (f.stalled && !m.stalled) {
			changed = true
		}
		m.probedAt = now
		m.recordFailure(f.reason, f.stalled, time.Time{}, 0, now)
	}
	return changed
}

func (c *policyLatencyController) nextRetryDueLocked(g *fallbackGroupState, now time.Time, sawNonFailure bool) time.Time {
	nextAt := c.computeNextRetryAtLocked(g, now)
	if sawNonFailure {
		if floor := now.Add(min(c.timings.retryDelay, max(c.timings.tick, time.Second))); nextAt.Before(floor) {
			nextAt = floor
		}
	}
	return nextAt
}

func (c *policyLatencyController) stepGroup(g *fallbackGroupState) (time.Duration, bool) {
	ep, ok := c.snapshotEpoch()
	if !ok || !c.server.IsHealthy() {
		return 0, false
	}
	c.mu.Lock()
	activeIdx, needsInitial, exhausted, nextRetryAt := g.active, g.needsInitialSweep, g.exhausted, g.nextRetryAt
	anyEligible := c.anyEligibleLocked(g)
	c.mu.Unlock()

	if !anyEligible && activeIdx < 0 {
		return 0, false
	}
	if activeIdx < 0 && (needsInitial || !exhausted) {
		c.runInitialSweep(g, ep)
	} else if activeIdx < 0 {
		if now := c.now(); nextRetryAt.IsZero() || !now.Before(nextRetryAt) {
			c.runBlockedRecoveryPass(g, ep)
		}
	} else {
		c.stepActiveGroup(g, ep)
	}
	return c.nextDelayForGroup(g)
}

func (c *policyLatencyController) nextDelayForGroup(g *fallbackGroupState) (time.Duration, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return 0, false
	}
	now := c.now()
	if g.active < 0 {
		if !c.anyEligibleLocked(g) {
			return 0, false
		}
		if g.needsInitialSweep {
			return 0, true
		}
		if g.exhausted {
			if g.nextRetryAt.IsZero() || !now.Before(g.nextRetryAt) {
				return 0, true
			}
			return g.nextRetryAt.Sub(now), true
		}
		return c.timings.retryDelay, true
	}
	if g.needsActiveFailover {
		return 0, true
	}
	delay := c.timings.tick
	clamp := func(at time.Time) {
		if at.IsZero() {
			delay = 0
		} else if rem := at.Sub(now); rem < delay {
			delay = max(rem, 0)
		}
	}
	if g.unchecked {
		clamp(g.nextUncheckedAt)
	}
	if meta := c.meta[g.slot]; meta != nil && !meta.nextSweepAt.IsZero() {
		clamp(meta.nextSweepAt)
	}
	if g.suspected && !g.nextTransferAt.IsZero() {
		clamp(g.nextTransferAt)
	}
	return delay, true
}

func (c *policyLatencyController) probeCandidatesOnTarget(
	ctx context.Context, groupSlot int, cands []fallbackCandidate, targetURL string, priority ProbePriority, forceBypassCache bool,
) []latencyProbeOutcome {
	results := make([]latencyProbeOutcome, len(cands))
	probeOne := func(idx int, cand fallbackCandidate) {
		bypass := forceBypassCache || cand.failed || cand.stalled
		began := c.healthNow()
		res := c.runOneProbe(ctx, groupSlot, cand.slot, targetURL, ProbeTypeLatency, priority, bypass, false)
		results[idx] = latencyProbeOutcome{cand: cand, res: res, probeBeganReal: began}
	}
	if len(cands) <= 1 {
		if len(cands) == 1 {
			probeOne(0, cands[0])
		}
		return results
	}
	var wg sync.WaitGroup
	wg.Add(len(cands))
	for i, item := range cands {
		go func(idx int, cand fallbackCandidate) {
			defer wg.Done()
			probeOne(idx, cand)
		}(i, item)
	}
	wg.Wait()
	return results
}

func (c *policyLatencyController) confirmCandidateTransfer(
	ep fallbackEpoch, groupSlot, memberSlot int, priority ProbePriority, trk *latencySweepTracker,
) (ok, aborted bool) {
	tr := c.probeTransfer(ep.probeCtx, groupSlot, memberSlot, priority)
	if !c.epochValid(ep) {
		return false, true
	}
	if tr.Outcome == ProbeOutcomeStalled {
		trk.stalledConfirm = append(trk.stalledConfirm, latencyFailureRecord{slot: memberSlot, reason: "stalled", stalled: true})
		return false, false
	}
	if tr.Outcome != ProbeOutcomeSuccess {
		trk.sawNonFailure = true
		return false, false
	}
	return true, false
}

func (c *policyLatencyController) selectLowestLatencyCandidate(
	g *fallbackGroupState, ep fallbackEpoch, cands []fallbackCandidate,
	requireTransfer, forceBypassCache bool, eventName, eventCode string,
) (selected, sawNonFailure bool) {
	if len(cands) == 0 {
		return false, false
	}
	trk := newLatencySweepTracker(cands)
	for ti, target := range c.spec.Targets {
		if !c.epochValid(ep) {
			return false, false
		}
		outcomes := c.probeCandidatesOnTarget(ep.probeCtx, g.slot, cands, target.URL, ProbePriorityOutage, forceBypassCache)
		if !c.epochValid(ep) {
			return false, false
		}
		winners := trk.observe(outcomes)
		if len(winners) == 0 {
			continue
		}
		sortLatencyWinners(winners)
		includeTargetFails := ti == len(c.spec.Targets)-1
		for _, w := range winners {
			if !c.epochValid(ep) {
				return false, false
			}
			transferConfirmed := false
			if len(c.spec.Transfers) > 0 && (requireTransfer || w.cand.stalled) {
				ok, aborted := c.confirmCandidateTransfer(ep, g.slot, w.cand.slot, ProbePriorityOutage, trk)
				if aborted {
					return false, false
				}
				if !ok {
					continue
				}
				transferConfirmed = true
			}
			failures := trk.conclusiveFailures(0, includeTargetFails)
			if c.commitSelection(g, ep, w.cand.slot, func(g *fallbackGroupState, commitNow time.Time) {
				c.activateMemberLocked(g, w.cand.slot, w.res, w.probeBeganReal, commitNow, transferConfirmed)
				c.applySweepOutcomesLocked(g, w.cand.slot, outcomes, failures, commitNow)
			}) {
				c.recordFallbackEvent(eventName, g.slot, w.cand.slot, eventCode)
				return true, false
			}
			if !c.epochValid(ep) {
				return false, false
			}
		}
	}
	if !c.epochValid(ep) {
		return false, false
	}
	if failures := trk.conclusiveFailures(0, true); len(failures) > 0 {
		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, failNow time.Time) bool {
			return c.applySweepOutcomesLocked(g, -1, nil, failures, failNow)
		})
	}
	return false, trk.sawNonFailure
}

func (c *policyLatencyController) runInitialSweep(g *fallbackGroupState, ep fallbackEpoch) {
	now := c.now()
	c.mu.Lock()
	cands := c.eligibleCandidatesLocked(g, -1, -1, now, true)
	anyEligible := c.anyEligibleLocked(g)
	requireTransfer := g.requireTransferOnRecovery
	c.mu.Unlock()
	if len(cands) == 0 {
		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, commitNow time.Time) bool {
			if !anyEligible {
				changed := g.checking || g.needsInitialSweep || g.exhausted
				g.checking, g.needsInitialSweep, g.exhausted = false, false, false
				return changed
			}
			changed := g.checking || g.needsInitialSweep || !g.exhausted
			g.active, g.needsInitialSweep, g.exhausted, g.checking = -1, false, true, false
			meta := c.meta[g.slot]
			meta.selectedAt, meta.nextSweepAt = time.Time{}, time.Time{}
			g.nextRetryAt = c.computeNextRetryAtLocked(g, commitNow)
			return changed
		})
		return
	}
	c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, _ time.Time) bool {
		if g.checking {
			return false
		}
		g.checking = true
		return true
	})
	if selected, sawNonFailure := c.selectLowestLatencyCandidate(g, ep, cands, requireTransfer, false, "policy_latency_select", "initial"); selected || !c.epochValid(ep) {
		return
	} else {
		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, now time.Time) bool {
			anyFailed := false
			for _, m := range g.members {
				if c.isMemberEligible(m) && (!m.failedAt.IsZero() || m.stalled) {
					anyFailed = true
					break
				}
			}
			changed := g.checking != !anyFailed || !g.exhausted
			g.active, g.needsInitialSweep, g.exhausted, g.checking = -1, false, true, !anyFailed
			meta := c.meta[g.slot]
			meta.selectedAt, meta.nextSweepAt = time.Time{}, time.Time{}
			g.nextRetryAt = c.nextRetryDueLocked(g, now, sawNonFailure)
			return changed
		})
	}
	c.recordFallbackEvent("policy_latency_exhausted", g.slot, -1, "initial")
}

func (c *policyLatencyController) runBlockedRecoveryPass(g *fallbackGroupState, ep fallbackEpoch) {
	now := c.now()
	c.mu.Lock()
	cands := c.eligibleCandidatesLocked(g, -1, -1, now, true)
	requireTransfer := g.requireTransferOnRecovery
	c.mu.Unlock()
	selected, sawNonFailure := c.selectLowestLatencyCandidate(g, ep, cands, requireTransfer, true, "policy_latency_recover", "blocked_recovery")
	if selected || !c.epochValid(ep) {
		return
	}
	c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, doneNow time.Time) bool {
		if g.active >= 0 {
			return false
		}
		anyFailed := false
		for _, m := range g.members {
			if c.isMemberEligible(m) && (!m.failedAt.IsZero() || m.stalled) {
				anyFailed = true
				break
			}
		}
		wantChecking := !anyFailed
		changed := g.checking != wantChecking || !g.exhausted
		g.checking, g.exhausted = wantChecking, true
		g.nextRetryAt = c.nextRetryDueLocked(g, doneNow, sawNonFailure)
		return changed
	})
}

func (c *policyLatencyController) stepActiveGroup(g *fallbackGroupState, ep fallbackEpoch) {
	activeIdx, ok := c.stepActiveBase(g, ep, func(failedIdx int, reason string, doubtedReal time.Time) {
		c.failoverRound(g, ep, failedIdx, reason, doubtedReal)
	})
	if !ok {
		return
	}
	c.mu.Lock()
	nextSweepAt := c.meta[g.slot].nextSweepAt
	c.mu.Unlock()
	if nextSweepAt.IsZero() || !c.now().Before(nextSweepAt) {
		c.runPeriodicSweep(g, ep, activeIdx)
	}
}

func (c *policyLatencyController) runPeriodicSweep(g *fallbackGroupState, ep fallbackEpoch, activeIdx int) {
	now := c.now()
	c.mu.Lock()
	if !c.epochMatchesLocked(ep) || g.active != activeIdx {
		c.mu.Unlock()
		return
	}
	meta := c.meta[g.slot]
	meta.nextSweepAt = now.Add(c.groupSweepInterval(meta))
	minAbsGain := meta.minAbsGain
	forceFresh := meta.forceFreshSweep
	meta.forceFreshSweep = false
	activeM := g.members[activeIdx]
	sweepCands := append(
		[]fallbackCandidate{{slot: activeIdx, stalled: activeM.stalled, failed: !activeM.failedAt.IsZero()}},
		c.eligibleCandidatesLocked(g, activeIdx, -1, now, true)...,
	)
	c.mu.Unlock()

	trk := newLatencySweepTracker(sweepCands)
	for ti, target := range c.spec.Targets {
		if !c.epochValid(ep) {
			return
		}
		outcomes := c.probeCandidatesOnTarget(ep.probeCtx, g.slot, sweepCands, target.URL, ProbePriorityBackground, forceFresh)
		if !c.epochValid(ep) {
			return
		}
		trk.observe(outcomes)
		activeOut := outcomes[0]
		if activeOut.res.Outcome != ProbeOutcomeSuccess {
			continue
		}

		// Active succeeded on target.URL: compare ONLY challengers measured on this exact target.
		activeLatency := max(activeOut.res.Latency, 0)
		var challengers []latencyProbeOutcome
		for _, o := range outcomes[1:] {
			if o.res.Outcome == ProbeOutcomeSuccess {
				challengers = append(challengers, o)
			}
		}
		sortLatencyWinners(challengers)
		includeTargetFails := ti == len(c.spec.Targets)-1

		c.mu.Lock()
		holdElapsed := c.epochMatchesLocked(ep) && g.active == activeIdx && !c.now().Before(meta.selectedAt.Add(c.hold))
		c.mu.Unlock()

		if holdElapsed {
			for _, cand := range challengers {
				if !latencyImprovesOverActive(activeLatency, max(cand.res.Latency, 0), minAbsGain, c.minRelPercent) {
					break
				}
				if !c.epochValid(ep) {
					return
				}
				transferConfirmed := false
				if len(c.spec.Transfers) > 0 && cand.cand.stalled {
					ok, aborted := c.confirmCandidateTransfer(ep, g.slot, cand.cand.slot, ProbePriorityBackground, trk)
					if aborted {
						return
					}
					if !ok {
						continue
					}
					transferConfirmed = true
				}
				failures := trk.conclusiveFailures(1, includeTargetFails)
				guard := func(g *fallbackGroupState, commitNow time.Time) bool {
					return g.active == activeIdx && !commitNow.Before(c.meta[g.slot].selectedAt.Add(c.hold))
				}
				if c.commitSelectionGuarded(g, ep, cand.cand.slot, guard, func(g *fallbackGroupState, commitNow time.Time) {
					c.activateMemberLocked(g, cand.cand.slot, cand.res, cand.probeBeganReal, commitNow, transferConfirmed)
					c.applySweepOutcomesLocked(g, cand.cand.slot, outcomes, failures, commitNow)
				}) {
					c.recordFallbackEvent("policy_latency_switch", g.slot, cand.cand.slot, "hysteresis")
					return
				}
				if !c.epochValid(ep) {
					return
				}
			}
		}

		// Stay on activeIdx: record fresh comparable samples & failures without advancing groupGeneration.
		failures := trk.conclusiveFailures(1, includeTargetFails)
		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, doneNow time.Time) bool {
			if g.active != activeIdx {
				return false
			}
			m := g.members[activeIdx]
			m.clearedReal, m.probedAt = activeOut.probeBeganReal, doneNow
			changed := m.recordSample(activeOut.res, doneNow)
			return c.applySweepOutcomesLocked(g, activeIdx, outcomes[1:], failures, doneNow) || changed
		})
		return
	}

	if !c.epochValid(ep) {
		return
	}
	// Bypass hold immediately ONLY on confirmed failure evidence for active; never evict on non-failure.
	if trk.everFailed[0] && !trk.everNonFail[0] && !trk.everSucceeded[0] {
		c.failoverRound(g, ep, activeIdx, probeFailureReason(trk.lastFailOutcome[0]), time.Time{})
		return
	}
	if failures := trk.conclusiveFailures(1, true); len(failures) > 0 {
		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, failNow time.Time) bool {
			return c.applySweepOutcomesLocked(g, activeIdx, nil, failures, failNow)
		})
	}
}

func (c *policyLatencyController) failoverRound(g *fallbackGroupState, ep fallbackEpoch, failedIdx int, reason string, doubtedReal time.Time) {
	if !c.epochValid(ep) {
		return
	}
	now := c.now()
	oldGen, _ := c.routes.GroupGeneration(g.balancer)
	stalledFailure := reason == "stalled"

	c.mu.Lock()
	if !c.epochMatchesLocked(ep) {
		c.mu.Unlock()
		return
	}
	if failedIdx >= 0 && failedIdx < len(g.members) {
		m := g.members[failedIdx]
		if m.stalled {
			stalledFailure = true
		}
		m.probedAt = now
		m.recordFailure(reason, stalledFailure, doubtedReal, oldGen, now)
	}
	if stalledFailure {
		g.requireTransferOnRecovery = true
	}
	cands := c.eligibleCandidatesLocked(g, failedIdx, -1, now, true)
	c.mu.Unlock()

	if selected, sawNonFailure := c.selectLowestLatencyCandidate(g, ep, cands, stalledFailure, false, "policy_latency_failover", reason); selected {
		c.reapFailedMembers(g)
		return
	} else {
		if !c.epochValid(ep) {
			return
		}
		// All eligible candidates failed, returned non-failure, or are in backoff: fail closed to blackhole.
		if c.commitSelection(g, ep, -1, func(g *fallbackGroupState, commitNow time.Time) {
			g.active, g.checking, g.needsInitialSweep, g.exhausted = -1, false, false, true
			if stalledFailure {
				g.requireTransferOnRecovery = true
			}
			g.resetActiveTransient()
			meta := c.meta[g.slot]
			meta.selectedAt, meta.nextSweepAt, meta.forceFreshSweep = time.Time{}, time.Time{}, false
			g.nextRetryAt = c.nextRetryDueLocked(g, commitNow, sawNonFailure)
		}) {
			c.reapFailedMembers(g)
			c.recordFallbackEvent("policy_latency_exhausted", g.slot, -1, reason)
		}
	}
}
