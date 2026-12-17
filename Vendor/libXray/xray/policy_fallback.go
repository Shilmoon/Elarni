package xray

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/app/dispatcher"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
)

const (
	// DefaultPolicyFallbackRetryDelay is the provisional minimum delay before re-probing a
	// failed or stalled member of an ordered fallback group (Plan §2.3).
	DefaultPolicyFallbackRetryDelay = 30 * time.Second
	// DefaultPolicyFallbackRecoveryInterval is the provisional interval between higher-priority
	// recovery checks while a fallback group is degraded on a lower-priority member (Plan §2.3).
	DefaultPolicyFallbackRecoveryInterval = 60 * time.Second
	// DefaultPolicyFallbackConfirmations is the number of consecutive successful confirmations
	// required before failing back to a higher-priority member (Plan §2.3).
	DefaultPolicyFallbackConfirmations = 2
)

// ErrPolicyFallbackRunning indicates an ordered fallback controller is already active.
var ErrPolicyFallbackRunning = errors.New("policy_fallback_running")

// PolicyFallbackSpec configures the session-owned ordered fallback controller for all
// PolicyStrategyFallback groups installed in the active PolicySession.
type PolicyFallbackSpec struct {
	// Targets are HTTP/HTTPS URLs fetched through a member to verify reachability (1..8).
	Targets []FailoverTarget `json:"targets"`
	// Transfers are >= 96,000-byte download URLs used for suspected stalls and post-stall
	// candidate/recovery confirmation (0..8). When empty, transfer stall checks are disabled.
	Transfers []FailoverTarget `json:"transfers,omitempty"`
}

type policyFallbackTimings struct {
	tick                  time.Duration
	stall                 time.Duration
	probe                 time.Duration
	retryDelay            time.Duration
	recoveryInterval      time.Duration
	failbackConfirmations int
	gap                   time.Duration
	suspect               time.Duration
	maxSuspectWait        time.Duration
	transfer              nodep.TransferLimits
	maxQueueWait          time.Duration

	// Optional test injections (nil in production -> uses session's ProbeScheduler & real clocks).
	scheduler *ProbeScheduler
	clock     ProbeClock
	healthNow func() time.Time
	probeFunc func(ctx context.Context, groupSlot, memberSlot int, targetURL string, probeType ProbeType, priority ProbePriority) (ProbeResult, error)
}

var defaultPolicyFallbackTimings = policyFallbackTimings{
	tick:                  250 * time.Millisecond,
	stall:                 3 * time.Second,
	probe:                 DefaultProbeNetworkTimeout,
	retryDelay:            DefaultPolicyFallbackRetryDelay,
	recoveryInterval:      DefaultPolicyFallbackRecoveryInterval,
	failbackConfirmations: DefaultPolicyFallbackConfirmations,
	gap:                   5 * time.Second,
	suspect:               time.Minute,
	maxSuspectWait:        15 * time.Minute,
	transfer:              nodep.DefaultTransferLimits,
	maxQueueWait:          DefaultProbeMaxQueueWait,
}

type fallbackMemberState struct {
	slot          int
	tag           string
	prepared      bool
	health        *proxyman.Health
	clearedReal   time.Time
	probedAt      time.Time
	askedAt       time.Time
	transferredAt time.Time
	failedAt      time.Time
	reason        string
	stalled       bool
	confirmations int
	doubtedReal   time.Time
	failedGen     uint64
	ended         bool
	hasSample     bool
	latencyMs     int64
	sampledAt     time.Time
}

func (m *fallbackMemberState) clearFailure() {
	m.failedAt, m.reason, m.stalled, m.confirmations = time.Time{}, "", false, 0
	m.doubtedReal, m.failedGen, m.ended, m.askedAt = time.Time{}, 0, false, time.Time{}
}

// resetForNetworkChange clears transient backoff, confirmation, passive-reap, and sample state
// while preserving any confirmed stall so a small 204 alone cannot clear a stall across path changes.
func (m *fallbackMemberState) resetForNetworkChange(nowReal time.Time) (observableChanged bool) {
	prevFailed := !m.failedAt.IsZero() || m.stalled
	prevReason := m.reason
	prevHasSample := m.hasSample
	m.failedAt, m.confirmations = time.Time{}, 0
	m.doubtedReal, m.failedGen, m.ended, m.askedAt = time.Time{}, 0, false, time.Time{}
	m.clearedReal, m.probedAt, m.transferredAt = nowReal, time.Time{}, time.Time{}
	m.hasSample, m.latencyMs, m.sampledAt = false, 0, time.Time{}
	if m.stalled {
		m.reason = "stalled"
	} else {
		m.reason = ""
	}
	nextFailed := !m.failedAt.IsZero() || m.stalled
	return prevFailed != nextFailed || prevReason != m.reason || prevHasSample != m.hasSample
}

func (m *fallbackMemberState) recordFailure(reason string, stalled bool, doubtedReal time.Time, failedGen uint64, now time.Time) {
	if m.failedAt.IsZero() {
		m.doubtedReal, m.failedGen, m.ended = doubtedReal, failedGen, false
	} else if !doubtedReal.IsZero() && (m.doubtedReal.IsZero() || doubtedReal.Before(m.doubtedReal)) {
		m.doubtedReal = doubtedReal
	}
	if failedGen > m.failedGen {
		m.failedGen = failedGen
	}
	m.failedAt, m.reason, m.confirmations = now, reason, 0
	if stalled {
		m.stalled = true
	}
}

func (m *fallbackMemberState) recordSample(res ProbeResult, now time.Time) bool {
	if res.Outcome != ProbeOutcomeSuccess {
		return false
	}
	lat := max(res.Latency.Milliseconds(), 0)
	at := now
	if !res.CompletedAt.IsZero() {
		at = res.CompletedAt
	}
	changed := !m.hasSample || m.latencyMs != lat || !m.sampledAt.Equal(at)
	m.hasSample, m.latencyMs, m.sampledAt = true, lat, at
	return changed
}

type fallbackGroupState struct {
	slot                      int
	balancer                  string
	members                   []*fallbackMemberState
	active                    int // -1 when blocked / no active member
	checking                  bool
	needsInitialSweep         bool
	exhausted                 bool
	requireTransferOnRecovery bool
	needsActiveFailover       bool
	unchecked                 bool
	nextUncheckedAt           time.Time
	passes                    int
	doubts                    int
	suspected                 bool
	suspectedBeganReal        time.Time
	nextTransferAt            time.Time
	nextRetryAt               time.Time
	nextRecoveryCheckAt       time.Time
	recoveryInterval          time.Duration
	wakeCh                    chan struct{}
}

func (g *fallbackGroupState) wake() {
	select {
	case g.wakeCh <- struct{}{}:
	default:
	}
}

func (g *fallbackGroupState) resetActiveTransient() {
	g.needsActiveFailover = false
	g.unchecked, g.nextUncheckedAt = false, time.Time{}
	g.passes, g.doubts, g.suspected, g.suspectedBeganReal, g.nextTransferAt = 0, 0, false, time.Time{}, time.Time{}
}

type policyFallbackGroupOverlay struct {
	checking, exhausted bool
	now                 time.Time
	members             []policyFallbackMemberOverlay
}

type policyFallbackMemberOverlay struct {
	failed, hasSample bool
	reason            string
	latencyMs         int64
	sampledAt         time.Time
}

type fallbackEpoch struct {
	revision, reloadEpoch, netEpoch, netGen uint64
	probeCtx                                context.Context
}

type fallbackCandidate struct {
	slot            int
	stalled, failed bool
}

type policyFallbackController struct {
	sessionID       string
	spec            PolicyFallbackSpec
	timings         policyFallbackTimings
	probeType       ProbeType
	server          *core.Instance
	routes          *router.Router
	manager         outbound.Manager
	open            *dispatcher.DefaultDispatcher
	scheduler       *ProbeScheduler
	customScheduler bool
	clock           ProbeClock
	rootCtx         context.Context
	rootCancel      context.CancelFunc

	// Lock hierarchy: coreLifecycleMu -> coreServerMu -> mu -> (router.mu | scheduler.mu) (NEVER invert!).
	mu          sync.Mutex
	stopped     bool
	revision    uint64
	reloadEpoch uint64
	netEpoch    uint64
	probeCtx    context.Context
	probeCancel context.CancelFunc
	groups      map[int]*fallbackGroupState

	stopOnce sync.Once
	wg       sync.WaitGroup
}

// corePolicyFallback holds the active policy session's ordered fallback controller under coreServerMu.
var corePolicyFallback *policyFallbackController

// StartPolicyFallback starts the session-owned ordered fallback controller for all
// PolicyStrategyFallback groups installed in the active PolicySession.
func StartPolicyFallback(spec PolicyFallbackSpec) error {
	return startPolicyFallback(spec, defaultPolicyFallbackTimings)
}

// StopPolicyFallback stops the active ordered fallback controller without disturbing
// unrelated policy groups, Recovery, or open listeners.
func StopPolicyFallback() {
	notify := false
	coreServerMu.Lock()
	fb := corePolicyFallback
	corePolicyFallback = nil
	if fb != nil && coreServer == fb.server && coreServer != nil && coreServer.IsHealthy() &&
		corePolicy != nil && corePolicy.sessionID == fb.sessionID && fb.routes != nil {
		beforeSeq := fb.routes.PolicySequence()
		if afterSnap, err := fb.routes.AdvancePolicySequence(); err == nil && afterSnap != nil && afterSnap.PolicySequence() != beforeSeq {
			notify = true
		}
	}
	coreServerMu.Unlock()
	fb.stop()
	if notify {
		policyChanged()
	}
}

// CheckPolicyFallbackGroup requests an immediate coalesced check of one installed
// PolicyStrategyFallback group without accepting any caller-supplied probe URL.
func CheckPolicyFallbackGroup(groupSlot int) error {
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
	if group := corePolicy.manifest.Groups[groupSlot]; group.Strategy != PolicyStrategyFallback {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: group %d strategy %s is not managed by ordered fallback", ErrPolicyStrategyUnsupported, groupSlot, group.Strategy)
	}
	fb := corePolicyFallback
	coreServerMu.Unlock()
	if fb != nil {
		fb.triggerGroupCheck(groupSlot)
	}
	return nil
}

// ActivePolicyHasStrategy reports whether the active running policy session has at least one
// installed group with the given strategy.
func ActivePolicyHasStrategy(strategy PolicyStrategy) bool {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil {
		return false
	}
	for _, g := range corePolicy.manifest.Groups {
		if g.Strategy == strategy {
			return true
		}
	}
	return false
}

// ValidatePolicyFallbackSpec validates probe target and transfer URLs before starting a controller.
func ValidatePolicyFallbackSpec(spec PolicyFallbackSpec) error {
	return validatePolicyFallbackSpec(spec)
}

func validatePolicyFallbackSpec(spec PolicyFallbackSpec) error {
	if len(spec.Targets) == 0 || len(spec.Targets) > failoverPages || len(spec.Transfers) > failoverPages {
		return fmt.Errorf("%w: invalid policy fallback probe targets", ErrPolicyInvalid)
	}
	for _, target := range append(append([]FailoverTarget(nil), spec.Targets...), spec.Transfers...) {
		u, err := url.Parse(target.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return fmt.Errorf("%w: invalid policy fallback probe target URL", ErrPolicyInvalid)
		}
	}
	return nil
}

func fallbackDurOr(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func normalizePolicyFallbackTimings(t policyFallbackTimings) policyFallbackTimings {
	d := defaultPolicyFallbackTimings
	t.tick = fallbackDurOr(t.tick, d.tick)
	t.stall = fallbackDurOr(t.stall, d.stall)
	t.probe = fallbackDurOr(t.probe, d.probe)
	t.retryDelay = fallbackDurOr(t.retryDelay, d.retryDelay)
	t.recoveryInterval = fallbackDurOr(t.recoveryInterval, d.recoveryInterval)
	t.gap = fallbackDurOr(t.gap, d.gap)
	t.suspect = fallbackDurOr(t.suspect, d.suspect)
	t.maxSuspectWait = max(fallbackDurOr(t.maxSuspectWait, d.maxSuspectWait), t.suspect)
	t.maxQueueWait = fallbackDurOr(t.maxQueueWait, d.maxQueueWait)
	if t.failbackConfirmations <= 0 {
		t.failbackConfirmations = d.failbackConfirmations
	}
	if t.transfer.Pass <= 0 || t.transfer.Total <= 0 || t.transfer.Idle <= 0 {
		t.transfer = nodep.DefaultTransferLimits
	}
	return t
}

func initPolicyControllerBaseLocked(spec PolicyFallbackSpec, timings policyFallbackTimings) (*policyFallbackController, error) {
	if coreServer == nil || !coreServer.IsHealthy() || corePolicy == nil {
		return nil, fmt.Errorf("%w: no active policy session", ErrPolicySessionChanged)
	}
	routes, routed := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	open, dispatched := coreServer.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if !routed || routes == nil || !managed || manager == nil || !dispatched || open == nil {
		return nil, fmt.Errorf("%w: policy runtime unavailable", ErrPolicySessionChanged)
	}
	sched := timings.scheduler
	customScheduler := false
	if sched != nil {
		customScheduler = sched != coreProbeScheduler
		if runningConfig != "" {
			sched.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
		}
	} else if sched = coreProbeScheduler; sched == nil {
		return nil, fmt.Errorf("%w: probe scheduler unavailable", ErrPolicySessionChanged)
	}
	clk := timings.clock
	if clk == nil {
		clk = sched.Clock()
	}
	if clk == nil {
		clk = realProbeClock{}
	}
	rootCtx, rootCancel := context.WithCancel(context.Background())
	probeCtx, probeCancel := context.WithCancel(rootCtx)
	return &policyFallbackController{
		sessionID: corePolicy.sessionID,
		spec: PolicyFallbackSpec{
			Targets:   append([]FailoverTarget(nil), spec.Targets...),
			Transfers: append([]FailoverTarget(nil), spec.Transfers...),
		},
		timings: timings, server: coreServer, routes: routes, manager: manager, open: open,
		scheduler: sched, customScheduler: customScheduler, clock: clk,
		rootCtx: rootCtx, rootCancel: rootCancel, revision: corePolicy.manifest.Revision,
		probeCtx: probeCtx, probeCancel: probeCancel, groups: make(map[int]*fallbackGroupState),
	}, nil
}

func startPolicyFallback(spec PolicyFallbackSpec, timings policyFallbackTimings) error {
	if err := validatePolicyFallbackSpec(spec); err != nil {
		return err
	}
	timings = normalizePolicyFallbackTimings(timings)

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
	if corePolicyFallback != nil {
		return ErrPolicyFallbackRunning
	}
	ctrl, err := initPolicyControllerBaseLocked(spec, timings)
	if err != nil {
		return err
	}
	routes, manager := ctrl.routes, ctrl.manager

	curSnap, now, nowReal := routes.Snapshot(), ctrl.now(), ctrl.healthNow()
	anyChecking := false
	var startGroups []*fallbackGroupState
	for _, g := range corePolicy.manifest.Groups {
		if g.Strategy != PolicyStrategyFallback {
			continue
		}
		recInterval := ctrl.timings.recoveryInterval
		if g.IntervalSeconds != nil {
			recInterval = time.Duration(*g.IntervalSeconds) * time.Second
		}
		fg := &fallbackGroupState{
			slot: g.Slot, balancer: g.Balancer,
			members: make([]*fallbackMemberState, len(g.Members)),
			active:  -1, recoveryInterval: recInterval, wakeCh: make(chan struct{}, 1),
		}
		for j, m := range g.Members {
			fg.members[j] = &fallbackMemberState{slot: m.Slot, tag: m.Tag, clearedReal: nowReal}
		}
		anyEligible, _ := ctrl.syncGroupMembersLocked(fg, g.Members, curSnap, manager, now, nowReal)
		if fg.active < 0 && anyEligible {
			fg.checking, fg.needsInitialSweep, anyChecking = true, true, true
		}
		ctrl.groups[g.Slot] = fg
		if len(fg.members) > 0 {
			startGroups = append(startGroups, fg)
		}
	}

	if anyChecking {
		if _, err := routes.AdvancePolicySequence(); err == nil {
			notify = true
		}
	}
	corePolicyFallback = ctrl
	for _, fg := range startGroups {
		ctrl.wg.Add(1)
		go ctrl.runGroup(fg)
	}
	return nil
}

func (c *policyFallbackController) syncGroupMembersLocked(
	fg *fallbackGroupState,
	members []PolicyMember,
	snap routing.PolicyPinned,
	manager outbound.Manager,
	now, nowReal time.Time,
) (anyEligible, anyNewlyPrepared bool) {
	higherBecamePrepared := false
	for j, nm := range members {
		ms := fg.members[j]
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
					if fg.active >= 0 && j < fg.active {
						higherBecamePrepared = true
					}
				}
			} else {
				ms.health = nil
			}
		} else {
			ms.health, ms.hasSample = nil, false
			ms.clearFailure()
		}
	}
	fg.active = -1
	if snap != nil {
		if choice, found := snap.PolicySelection(fg.balancer); found && choice.Member != "" && choice.EffectiveTag == choice.Member {
			for j, ms := range fg.members {
				if ms.tag == choice.Member && c.isMemberEligible(ms) {
					fg.active = j
					if c.hasHigherEligibleLocked(fg, j) {
						if higherBecamePrepared {
							fg.nextRecoveryCheckAt = now
						} else if fg.nextRecoveryCheckAt.IsZero() {
							fg.nextRecoveryCheckAt = now.Add(c.groupRecoveryInterval(fg))
						}
					} else {
						fg.nextRecoveryCheckAt = time.Time{}
					}
					break
				}
			}
		}
	}
	return anyEligible, anyNewlyPrepared
}

func (c *policyFallbackController) groupRecoveryInterval(g *fallbackGroupState) time.Duration {
	if g != nil && g.recoveryInterval > 0 {
		return g.recoveryInterval
	}
	return c.timings.recoveryInterval
}

func (c *policyFallbackController) now() time.Time { return c.clock.Now() }

func (c *policyFallbackController) healthNow() time.Time {
	if c.timings.healthNow != nil {
		return c.timings.healthNow()
	}
	return time.Now()
}

func (c *policyFallbackController) stop() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() {
		c.mu.Lock()
		c.stopped = true
		probeCancel := c.probeCancel
		c.mu.Unlock()
		if probeCancel != nil {
			probeCancel()
		}
		c.rootCancel()
		c.wg.Wait()
	})
}

func notifyPolicyFallbackNetworkChanged() {
	coreServerMu.Lock()
	fb, sched := corePolicyFallback, coreProbeScheduler
	coreServerMu.Unlock()
	if fb != nil {
		fb.notifyNetworkChanged(sched)
	}
}

func (c *policyFallbackController) notifyNetworkChanged(alreadyNotified *ProbeScheduler) {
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
		for _, g := range c.groups {
			anyEligible := false
			for _, m := range g.members {
				if m.resetForNetworkChange(nowReal) {
					observableChanged = true
				}
				if c.isMemberEligible(m) {
					anyEligible = true
				}
			}
			g.resetActiveTransient()
			if g.active >= 0 {
				g.unchecked = true
				if c.hasHigherEligibleLocked(g, g.active) {
					g.nextRecoveryCheckAt = now.Add(c.groupRecoveryInterval(g))
				} else {
					g.nextRecoveryCheckAt = time.Time{}
				}
			} else if anyEligible {
				if g.exhausted || !g.checking {
					observableChanged = true
				}
				g.exhausted, g.needsInitialSweep, g.checking, g.nextRetryAt = false, true, true, time.Time{}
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

func (c *policyFallbackController) triggerGroupCheck(groupSlot int) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return
	}
	g := c.groups[groupSlot]
	if g == nil || len(g.members) == 0 {
		return
	}
	now := c.now()
	if g.active >= 0 {
		g.unchecked, g.nextUncheckedAt = true, time.Time{}
		if c.hasHigherEligibleLocked(g, g.active) {
			g.nextRecoveryCheckAt = now
		}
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
func (c *policyFallbackController) onReloadLocked(nextSession *PolicySession, postSnap routing.PolicyPinned, manager outbound.Manager) {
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
		if mg.Strategy != PolicyStrategyFallback {
			continue
		}
		fg := c.groups[mg.Slot]
		if fg == nil || len(fg.members) != len(mg.Members) {
			continue
		}
		hadEligible := c.anyEligibleLocked(fg)
		prevActive := fg.active
		prevActiveStalled := prevActive >= 0 && prevActive < len(fg.members) && fg.members[prevActive].stalled
		anyEligible, anyNewlyPrepared := c.syncGroupMembersLocked(fg, mg.Members, postSnap, manager, now, nowReal)
		if fg.active < 0 {
			if prevActiveStalled {
				fg.requireTransferOnRecovery = true
			}
			fg.resetActiveTransient()
			fg.nextRecoveryCheckAt = time.Time{}
			if anyEligible {
				if prevActive >= 0 || !hadEligible || anyNewlyPrepared {
					fg.exhausted, fg.needsInitialSweep, fg.checking, fg.nextRetryAt = false, true, true, time.Time{}
				}
			} else {
				fg.checking, fg.needsInitialSweep, fg.exhausted, fg.nextRetryAt = false, false, false, time.Time{}
			}
		} else {
			fg.checking, fg.needsInitialSweep, fg.exhausted = false, false, false
			if activeM := fg.members[fg.active]; !activeM.failedAt.IsZero() || activeM.stalled {
				fg.needsActiveFailover = true
			}
		}
		fg.wake()
	}
	c.mu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}
}

func (c *policyFallbackController) overlayForGroup(slot int) (policyFallbackGroupOverlay, bool) {
	if c == nil {
		return policyFallbackGroupOverlay{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.groups[slot]
	if !ok || g == nil {
		return policyFallbackGroupOverlay{}, false
	}
	members := make([]policyFallbackMemberOverlay, len(g.members))
	for i, m := range g.members {
		members[i] = policyFallbackMemberOverlay{
			failed: !m.failedAt.IsZero() || m.stalled, reason: m.reason,
			hasSample: m.hasSample, latencyMs: m.latencyMs, sampledAt: m.sampledAt,
		}
	}
	return policyFallbackGroupOverlay{checking: g.checking, exhausted: g.exhausted, now: c.now(), members: members}, true
}

func (c *policyFallbackController) isMemberEligible(m *fallbackMemberState) bool {
	return m != nil && m.prepared && isUsablePolicyMemberHandler(c.manager.GetHandler(m.tag))
}

func (c *policyFallbackController) anyEligibleLocked(g *fallbackGroupState) bool {
	for _, m := range g.members {
		if c.isMemberEligible(m) {
			return true
		}
	}
	return false
}

func (c *policyFallbackController) eligibleCandidatesLocked(g *fallbackGroupState, excludeSlot, maxSlot int, now time.Time, respectBackoff bool) []fallbackCandidate {
	limit := len(g.members)
	if maxSlot >= 0 && maxSlot < limit {
		limit = maxSlot
	}
	cands := make([]fallbackCandidate, 0, limit)
	for i := 0; i < limit; i++ {
		m := g.members[i]
		if i == excludeSlot || !c.isMemberEligible(m) {
			continue
		}
		if respectBackoff && !m.failedAt.IsZero() && now.Sub(m.failedAt) < c.timings.retryDelay {
			continue
		}
		cands = append(cands, fallbackCandidate{slot: m.slot, stalled: m.stalled, failed: !m.failedAt.IsZero()})
	}
	return cands
}

func (c *policyFallbackController) hasHigherEligibleLocked(g *fallbackGroupState, activeIdx int) bool {
	for i := 0; i < activeIdx && i < len(g.members); i++ {
		if c.isMemberEligible(g.members[i]) {
			return true
		}
	}
	return false
}

func (c *policyFallbackController) sessionActiveLocked(rev uint64) bool {
	return coreServer == c.server && coreServer != nil && coreServer.IsHealthy() &&
		corePolicy != nil && corePolicy.sessionID == c.sessionID && corePolicy.manifest.Revision == rev
}

func (c *policyFallbackController) epochMatchesLocked(ep fallbackEpoch) bool {
	if c.stopped || c.revision != ep.revision || c.reloadEpoch != ep.reloadEpoch || c.netEpoch != ep.netEpoch {
		return false
	}
	return c.scheduler == nil || c.scheduler.NetworkGeneration() == ep.netGen
}

func (c *policyFallbackController) snapshotEpoch() (fallbackEpoch, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return fallbackEpoch{}, false
	}
	var netGen uint64
	if c.scheduler != nil {
		netGen = c.scheduler.NetworkGeneration()
	}
	return fallbackEpoch{revision: c.revision, reloadEpoch: c.reloadEpoch, netEpoch: c.netEpoch, netGen: netGen, probeCtx: c.probeCtx}, true
}

func (c *policyFallbackController) epochValid(ep fallbackEpoch) bool {
	if c.rootCtx.Err() != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.epochMatchesLocked(ep)
}

func (c *policyFallbackController) activateMemberLocked(g *fallbackGroupState, slot int, res ProbeResult, probeBeganReal, now time.Time) {
	m := g.members[slot]
	m.clearFailure()
	m.clearedReal, m.probedAt = probeBeganReal, now
	m.recordSample(res, now)
	g.active = slot
	g.checking, g.needsInitialSweep, g.exhausted, g.requireTransferOnRecovery = false, false, false, false
	g.nextRetryAt = time.Time{}
	g.resetActiveTransient()
	if c.hasHigherEligibleLocked(g, slot) {
		g.nextRecoveryCheckAt = now.Add(c.groupRecoveryInterval(g))
	} else {
		g.nextRecoveryCheckAt = time.Time{}
	}
}

func (c *policyFallbackController) runGroup(g *fallbackGroupState) {
	c.runGroupWith(g, c.stepGroup)
}

func (c *policyFallbackController) runGroupWith(g *fallbackGroupState, step func(*fallbackGroupState) (time.Duration, bool)) {
	defer c.wg.Done()
	timer := c.clock.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()

	for c.rootCtx.Err() == nil {
		nextDelay, waitTimer := step(g)
		if c.rootCtx.Err() != nil {
			return
		}
		if waitTimer {
			timer.Reset(max(nextDelay, 0))
			select {
			case <-c.rootCtx.Done():
				return
			case <-g.wakeCh:
				timer.Stop()
			case <-timer.C():
			}
		} else {
			select {
			case <-c.rootCtx.Done():
				return
			case <-g.wakeCh:
			}
		}
	}
}

func (c *policyFallbackController) stepGroup(g *fallbackGroupState) (time.Duration, bool) {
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

func (c *policyFallbackController) nextDelayForGroup(g *fallbackGroupState) (time.Duration, bool) {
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
	if !g.nextRecoveryCheckAt.IsZero() {
		clamp(g.nextRecoveryCheckAt)
	}
	if g.suspected && !g.nextTransferAt.IsZero() {
		clamp(g.nextTransferAt)
	}
	return delay, true
}

func (c *policyFallbackController) recordProbeFailure(g *fallbackGroupState, ep fallbackEpoch, slot int, outcome ProbeOutcome) {
	failNow := c.now()
	reason, stalled := probeFailureReason(outcome), outcome == ProbeOutcomeStalled
	c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, _ time.Time) bool {
		m := g.members[slot]
		changed := m.failedAt.IsZero() || m.reason != reason || (stalled && !m.stalled)
		m.probedAt = failNow
		m.recordFailure(reason, stalled, time.Time{}, 0, failNow)
		return changed
	})
}

func (c *policyFallbackController) selectFirstUsableCandidate(
	g *fallbackGroupState,
	ep fallbackEpoch,
	cands []fallbackCandidate,
	requireTransfer, forceBypassCache bool,
	eventName, eventCode string,
) (selected, sawNonFailure bool) {
	for _, item := range cands {
		if !c.epochValid(ep) {
			return false, false
		}
		probeBeganReal := c.healthNow()
		reqTransfer := requireTransfer || item.stalled
		bypassCache := forceBypassCache || reqTransfer || item.failed
		res := c.checkMemberUsable(ep.probeCtx, g.slot, item.slot, item.stalled, ProbePriorityOutage, reqTransfer, bypassCache)
		if !c.epochValid(ep) {
			return false, false
		}
		if res.Outcome == ProbeOutcomeSuccess {
			if c.commitSelection(g, ep, item.slot, func(g *fallbackGroupState, now time.Time) {
				c.activateMemberLocked(g, item.slot, res, probeBeganReal, now)
			}) {
				c.recordFallbackEvent(eventName, g.slot, item.slot, eventCode)
				return true, false
			}
			continue
		}
		if res.Outcome.IsFailureEvidence() {
			c.recordProbeFailure(g, ep, item.slot, res.Outcome)
		} else {
			sawNonFailure = true
		}
	}
	return false, sawNonFailure
}

func (c *policyFallbackController) runInitialSweep(g *fallbackGroupState, ep fallbackEpoch) {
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

	if selected, sawNonFailure := c.selectFirstUsableCandidate(g, ep, cands, requireTransfer, false, "policy_fallback_select", "initial"); selected || !c.epochValid(ep) {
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
			nextAt := c.computeNextRetryAtLocked(g, now)
			if sawNonFailure {
				if floor := now.Add(min(c.timings.retryDelay, max(c.timings.tick, time.Second))); nextAt.Before(floor) {
					nextAt = floor
				}
			}
			g.nextRetryAt = nextAt
			return changed
		})
	}
	c.recordFallbackEvent("policy_fallback_exhausted", g.slot, -1, "initial")
}

func (c *policyFallbackController) runBlockedRecoveryPass(g *fallbackGroupState, ep fallbackEpoch) {
	now := c.now()
	c.mu.Lock()
	cands := c.eligibleCandidatesLocked(g, -1, -1, now, true)
	requireTransfer := g.requireTransferOnRecovery
	c.mu.Unlock()

	selected, sawNonFailure := c.selectFirstUsableCandidate(g, ep, cands, requireTransfer, true, "policy_fallback_recover", "blocked_recovery")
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
		nextAt := c.computeNextRetryAtLocked(g, doneNow)
		if sawNonFailure {
			if floor := doneNow.Add(min(c.timings.retryDelay, max(c.timings.tick, time.Second))); nextAt.Before(floor) {
				nextAt = floor
			}
		}
		g.nextRetryAt = nextAt
		return changed
	})
}

func (c *policyFallbackController) stepActiveGroup(g *fallbackGroupState, ep fallbackEpoch) {
	activeIdx, ok := c.stepActiveBase(g, ep, func(failedIdx int, reason string, doubtedReal time.Time) {
		c.failoverRound(g, ep, failedIdx, reason, doubtedReal)
	})
	if !ok {
		return
	}
	c.mu.Lock()
	nextRecoveryCheckAt, hasHigher := g.nextRecoveryCheckAt, c.hasHigherEligibleLocked(g, activeIdx)
	c.mu.Unlock()
	// Periodic higher-priority recovery checks while degraded (60 s, 2 consecutive confirmations).
	if hasHigher && (nextRecoveryCheckAt.IsZero() || !c.now().Before(nextRecoveryCheckAt)) {
		c.runHigherPriorityRecoveryCheck(g, ep, activeIdx)
	}
}

func (c *policyFallbackController) stepActiveBase(
	g *fallbackGroupState, ep fallbackEpoch,
	onFailover func(failedIdx int, reason string, doubtedReal time.Time),
) (int, bool) {
	c.mu.Lock()
	activeIdx := g.active
	if activeIdx < 0 || activeIdx >= len(g.members) {
		c.mu.Unlock()
		return -1, false
	}
	active := g.members[activeIdx]
	activeTag, activePrepared, activeHealth := active.tag, active.prepared, active.health
	activeStalled, activeReason, activeDoubtedReal := active.stalled, active.reason, active.doubtedReal
	clearedReal, askedAt, transferredAt := active.clearedReal, active.askedAt, active.transferredAt
	needsActiveFailover := g.needsActiveFailover
	unchecked, nextUncheckedAt := g.unchecked, g.nextUncheckedAt
	passes, doubts := g.passes, g.doubts
	c.mu.Unlock()

	if !activePrepared || !isUsablePolicyMemberHandler(c.manager.GetHandler(activeTag)) {
		c.reconcileAvailability(ep)
		onFailover(activeIdx, "unavailable", time.Time{})
		return -1, false
	}
	c.reapFailedMembers(g)

	// Resume failover immediately if a compatible reload retained an already confirmed failed/stalled member.
	if needsActiveFailover {
		reason := activeReason
		if reason == "" {
			if activeStalled {
				reason = "stalled"
			} else {
				reason = "probe"
			}
		}
		c.mu.Lock()
		if c.epochMatchesLocked(ep) && g.active == activeIdx {
			g.needsActiveFailover = false
		}
		c.mu.Unlock()
		onFailover(activeIdx, reason, activeDoubtedReal)
		return -1, false
	}

	// Immediate active verification after network change or explicit check request.
	if unchecked && (nextUncheckedAt.IsZero() || !c.now().Before(nextUncheckedAt)) {
		probeBeganReal := c.healthNow()
		res := c.checkMemberUsable(ep.probeCtx, g.slot, activeIdx, activeStalled, ProbePriorityOutage, false, true)
		if !c.epochValid(ep) {
			return -1, false
		}
		if res.Outcome == ProbeOutcomeSuccess {
			c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, now time.Time) bool {
				if g.active != activeIdx {
					return false
				}
				m := g.members[activeIdx]
				wasFailed := !m.failedAt.IsZero() || m.stalled
				if wasFailed {
					m.clearFailure()
				}
				m.clearedReal, m.probedAt = probeBeganReal, now
				sampleChanged := m.recordSample(res, now)
				g.unchecked, g.nextUncheckedAt = false, time.Time{}
				return wasFailed || sampleChanged
			})
		} else if res.Outcome.IsFailureEvidence() {
			onFailover(activeIdx, probeFailureReason(res.Outcome), time.Time{})
			return -1, false
		} else {
			c.mu.Lock()
			if c.epochMatchesLocked(ep) && g.active == activeIdx {
				g.nextUncheckedAt = c.now().Add(c.timings.tick)
			}
			c.mu.Unlock()
			return -1, false
		}
	}

	// Passive health observation strictly scoped to this group's logical owner.
	var view proxyman.HealthView
	if activeHealth != nil {
		view = activeHealth.ViewOwner(proxyman.PolicyGroupHealthOwner(g.balancer), clearedReal)
	}
	now := c.now()
	if reason, beganReal, alive := evaluatePolicyHealthEvidence(view, clearedReal, c.healthNow(), c.timings.stall); reason != "" {
		gap := c.timings.gap
		if alive {
			gap = doubled(gap, passes, max(c.groupRecoveryInterval(g), c.timings.gap))
		}
		if askedAt.IsZero() || now.Sub(askedAt) >= gap {
			probeBeganReal := c.healthNow()
			res := c.probeTargets(ep.probeCtx, g.slot, activeIdx, ProbePriorityOutage, true, true)
			if !c.epochValid(ep) {
				return -1, false
			}
			if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess {
				c.mu.Lock()
				if c.epochMatchesLocked(ep) && g.active == activeIdx {
					active.askedAt = c.now()
				}
				c.mu.Unlock()
				return -1, false
			}
			probeEnd := c.now()
			if res.Outcome != ProbeOutcomeSuccess {
				doubtedReal := beganReal
				if reason == "dial" {
					doubtedReal = time.Time{}
				}
				onFailover(activeIdx, reason, doubtedReal)
				return -1, false
			}
			c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, _ time.Time) bool {
				if g.active != activeIdx {
					return false
				}
				m := g.members[activeIdx]
				m.clearedReal, m.probedAt, m.askedAt = probeBeganReal, probeEnd, probeEnd
				g.passes++
				return m.recordSample(res, probeEnd)
			})

			if reason == "silent" && len(c.spec.Transfers) > 0 {
				wait := doubled(c.timings.suspect, doubts, c.timings.maxSuspectWait)
				if transferredAt.IsZero() || probeEnd.Sub(transferredAt) >= wait {
					if c.runSuspectedTransferCheckWith(g, ep, activeIdx, beganReal, onFailover) {
						return -1, false
					}
				} else {
					c.mu.Lock()
					if c.epochMatchesLocked(ep) && g.active == activeIdx {
						g.suspected = true
						if !beganReal.IsZero() && (g.suspectedBeganReal.IsZero() || beganReal.Before(g.suspectedBeganReal)) {
							g.suspectedBeganReal = beganReal
						}
						if due := transferredAt.Add(wait); g.nextTransferAt.IsZero() || due.Before(g.nextTransferAt) {
							g.nextTransferAt = due
						}
					}
					c.mu.Unlock()
				}
			}
		}
	}

	// Deferred suspected-stall 96,000-byte transfer check once suspect backoff elapses.
	// Re-read live state after passive checks so an immediate transfer result or backoff is honored.
	if len(c.spec.Transfers) > 0 {
		c.mu.Lock()
		runDeferred := c.epochMatchesLocked(ep) && g.active == activeIdx &&
			g.suspected && !g.nextTransferAt.IsZero() && !c.now().Before(g.nextTransferAt)
		deferredBeganReal := g.suspectedBeganReal
		c.mu.Unlock()
		if runDeferred {
			if c.runSuspectedTransferCheckWith(g, ep, activeIdx, deferredBeganReal, onFailover) {
				return -1, false
			}
		}
	}
	return activeIdx, true
}

func (c *policyFallbackController) runSuspectedTransferCheckWith(
	g *fallbackGroupState, ep fallbackEpoch, activeIdx int, doubtedReal time.Time,
	onFailover func(failedIdx int, reason string, doubtedReal time.Time),
) bool {
	tr := c.probeTransfer(ep.probeCtx, g.slot, activeIdx, ProbePriorityOutage)
	if !c.epochValid(ep) {
		return true
	}
	switch tr.Outcome {
	case ProbeOutcomeStalled:
		onFailover(activeIdx, "stalled", doubtedReal)
		return true
	case ProbeOutcomeSuccess:
		c.mu.Lock()
		if c.epochMatchesLocked(ep) && g.active == activeIdx {
			g.members[activeIdx].transferredAt = c.now()
			g.doubts++
			g.suspected, g.suspectedBeganReal, g.nextTransferAt = false, time.Time{}, time.Time{}
		}
		c.mu.Unlock()
	default:
		backoff := min(c.timings.retryDelay, max(c.timings.gap, max(c.timings.tick, time.Second)))
		c.mu.Lock()
		if c.epochMatchesLocked(ep) && g.active == activeIdx {
			g.suspected = true
			if !doubtedReal.IsZero() && (g.suspectedBeganReal.IsZero() || doubtedReal.Before(g.suspectedBeganReal)) {
				g.suspectedBeganReal = doubtedReal
			}
			g.nextTransferAt = c.now().Add(backoff)
		}
		c.mu.Unlock()
	}
	return false
}

func (c *policyFallbackController) runHigherPriorityRecoveryCheck(g *fallbackGroupState, ep fallbackEpoch, activeIdx int) {
	now := c.now()
	c.mu.Lock()
	if !c.epochMatchesLocked(ep) || g.active != activeIdx {
		c.mu.Unlock()
		return
	}
	g.nextRecoveryCheckAt = now.Add(c.groupRecoveryInterval(g))
	cands := c.eligibleCandidatesLocked(g, -1, activeIdx, now, true)
	c.mu.Unlock()

	for _, item := range cands {
		if !c.epochValid(ep) {
			return
		}
		probeBeganReal := c.healthNow()
		// Bypass cache for independent confirmation; stalled members require 96,000-byte transfer.
		res := c.checkMemberUsable(ep.probeCtx, g.slot, item.slot, item.stalled, ProbePriorityBackground, false, true)
		if !c.epochValid(ep) {
			return
		}
		if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess {
			continue
		}
		if res.Outcome.IsFailureEvidence() {
			c.recordProbeFailure(g, ep, item.slot, res.Outcome)
			continue
		}

		c.mu.Lock()
		if !c.epochMatchesLocked(ep) || g.active != activeIdx {
			c.mu.Unlock()
			return
		}
		willConfirm := g.members[item.slot].confirmations+1 >= c.timings.failbackConfirmations
		c.mu.Unlock()

		if willConfirm {
			if c.commitSelection(g, ep, item.slot, func(g *fallbackGroupState, commitNow time.Time) {
				c.activateMemberLocked(g, item.slot, res, probeBeganReal, commitNow)
			}) {
				c.recordFallbackEvent("policy_fallback_failback", g.slot, item.slot, "confirmed")
				return
			}
			continue
		}

		c.commitStatusUpdate(g, ep, func(g *fallbackGroupState, doneNow time.Time) bool {
			if g.active != activeIdx {
				return false
			}
			m := g.members[item.slot]
			m.probedAt = doneNow
			m.confirmations++
			return m.recordSample(res, doneNow)
		})
	}
}

func (c *policyFallbackController) failoverRound(g *fallbackGroupState, ep fallbackEpoch, failedIdx int, reason string, doubtedReal time.Time) {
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

	if selected, sawNonFailure := c.selectFirstUsableCandidate(g, ep, cands, stalledFailure, false, "policy_fallback_failover", reason); selected {
		c.reapFailedMembers(g)
		return
	} else {
		if !c.epochValid(ep) {
			return
		}
		// All eligible candidates failed, returned inconclusive, or are in backoff: fail closed to blackhole.
		if c.commitSelection(g, ep, -1, func(g *fallbackGroupState, commitNow time.Time) {
			g.active, g.checking, g.needsInitialSweep, g.exhausted = -1, false, false, true
			if stalledFailure {
				g.requireTransferOnRecovery = true
			}
			g.resetActiveTransient()
			g.nextRecoveryCheckAt = time.Time{}
			nextAt := c.computeNextRetryAtLocked(g, commitNow)
			if sawNonFailure {
				if floor := commitNow.Add(min(c.timings.retryDelay, max(c.timings.tick, time.Second))); nextAt.Before(floor) {
					nextAt = floor
				}
			}
			g.nextRetryAt = nextAt
		}) {
			c.reapFailedMembers(g)
			c.recordFallbackEvent("policy_fallback_exhausted", g.slot, -1, reason)
		}
	}
}

func (c *policyFallbackController) computeNextRetryAtLocked(g *fallbackGroupState, now time.Time) time.Time {
	var earliest time.Time
	for _, m := range g.members {
		if !c.isMemberEligible(m) {
			continue
		}
		due := now.Add(c.timings.retryDelay)
		if !m.failedAt.IsZero() {
			if due = m.failedAt.Add(c.timings.retryDelay); due.Before(now) {
				due = now
			}
		}
		if earliest.IsZero() || due.Before(earliest) {
			earliest = due
		}
	}
	if earliest.IsZero() {
		return now.Add(c.timings.retryDelay)
	}
	return earliest
}

// reapFailedMembers closes strictly stalled flows (waiting > stall threshold, never healthy idle
// keep-alives) for THIS policy group's logical owner, and sweeps generation-wide only for explicitly
// revoked/unavailable members (Plan §2.3).
func (c *policyFallbackController) reapFailedMembers(g *fallbackGroupState) {
	owner, nowReal := proxyman.PolicyGroupHealthOwner(g.balancer), c.healthNow()
	type reapTarget struct {
		slot      int
		tag       string
		health    *proxyman.Health
		reason    string
		failedGen uint64
		ended     bool
	}
	c.mu.Lock()
	var targets []reapTarget
	for i, m := range g.members {
		if i == g.active || m.failedAt.IsZero() {
			continue
		}
		if m.health == nil && (m.reason != "unavailable" || m.ended) {
			continue
		}
		targets = append(targets, reapTarget{
			slot: m.slot, tag: m.tag, health: m.health, reason: m.reason,
			failedGen: m.failedGen, ended: m.ended,
		})
	}
	c.mu.Unlock()

	for _, t := range targets {
		if t.health != nil {
			_ = t.health.CloseStalledOlderThanForOwner(owner, nowReal, c.timings.stall, false)
		}
		if t.reason == "unavailable" && !t.ended && t.failedGen > 0 {
			c.mu.Lock()
			if t.slot >= 0 && t.slot < len(g.members) {
				if m := g.members[t.slot]; !m.failedAt.IsZero() && m.failedGen == t.failedGen {
					m.ended = true
				}
			}
			c.mu.Unlock()
			if c.open != nil {
				_ = c.open.ClosePolicyGroupConnections(g.balancer, t.tag, t.failedGen)
			}
		}
	}
}

func (c *policyFallbackController) reconcileAvailability(ep fallbackEpoch) {
	notify := false
	coreServerMu.Lock()
	if c.sessionActiveLocked(ep.revision) {
		beforeSeq := c.routes.PolicySequence()
		if snap, err := c.routes.ReconcilePolicyAvailability(); err == nil && snap != nil && snap.PolicySequence() != beforeSeq {
			notify = true
		}
	}
	coreServerMu.Unlock()
	if notify {
		policyChanged()
	}
}

func (c *policyFallbackController) commitSelection(g *fallbackGroupState, ep fallbackEpoch, memberIdx int, mutate func(g *fallbackGroupState, now time.Time)) bool {
	return c.commitSelectionGuarded(g, ep, memberIdx, nil, mutate)
}

func (c *policyFallbackController) commitSelectionGuarded(
	g *fallbackGroupState, ep fallbackEpoch, memberIdx int,
	guard func(g *fallbackGroupState, now time.Time) bool,
	mutate func(g *fallbackGroupState, now time.Time),
) bool {
	notify, committed := false, false
	// Hold c.mu atomically across epoch check, guard, router update, state mutation, and sequence advance
	// (strict lock order coreServerMu -> c.mu -> r.mu) so notifyNetworkChanged cannot interleave.
	coreServerMu.Lock()
	if c.sessionActiveLocked(ep.revision) {
		c.mu.Lock()
		commitNow := c.now()
		if c.epochMatchesLocked(ep) && (guard == nil || guard(g, commitNow)) {
			targetTag, memberOK := "", true
			if memberIdx >= 0 {
				if memberIdx >= len(g.members) || !g.members[memberIdx].prepared {
					memberOK = false
				} else {
					targetTag = g.members[memberIdx].tag
				}
			}
			if memberOK && (targetTag == "" || isUsablePolicyMemberHandler(c.manager.GetHandler(targetTag))) {
				beforeSeq := c.routes.PolicySequence()
				if afterSnap, err := c.routes.UpdatePolicySelections([]router.PolicySelectionUpdate{{
					Balancer: g.balancer, Member: targetTag,
				}}); err == nil && afterSnap != nil {
					if mutate != nil {
						mutate(g, commitNow)
					}
					if afterSnap.PolicySequence() != beforeSeq {
						notify = true
					} else if seqSnap, seqErr := c.routes.AdvancePolicySequence(); seqErr == nil && seqSnap != nil && seqSnap.PolicySequence() != beforeSeq {
						notify = true
					}
					committed = true
				}
			}
		}
		c.mu.Unlock()
	}
	coreServerMu.Unlock()
	if notify {
		policyChanged()
	}
	return committed
}

func (c *policyFallbackController) commitStatusUpdate(g *fallbackGroupState, ep fallbackEpoch, mutate func(g *fallbackGroupState, now time.Time) bool) {
	notify := false
	// Atomic lock scope (coreServerMu -> c.mu -> r.mu) matching commitSelection.
	coreServerMu.Lock()
	if c.sessionActiveLocked(ep.revision) {
		c.mu.Lock()
		if c.epochMatchesLocked(ep) && mutate(g, c.now()) {
			beforeSeq := c.routes.PolicySequence()
			if afterSnap, err := c.routes.AdvancePolicySequence(); err == nil && afterSnap != nil && afterSnap.PolicySequence() != beforeSeq {
				notify = true
			}
		}
		c.mu.Unlock()
	}
	coreServerMu.Unlock()
	if notify {
		policyChanged()
	}
}

func (c *policyFallbackController) checkMemberUsable(
	ctx context.Context,
	groupSlot, memberSlot int,
	previouslyStalled bool,
	priority ProbePriority,
	requireTransfer, bypassCache bool,
) ProbeResult {
	res := c.probeTargets(ctx, groupSlot, memberSlot, priority, bypassCache, false)
	if res.Outcome != ProbeOutcomeSuccess {
		return res
	}
	if len(c.spec.Transfers) > 0 && (requireTransfer || previouslyStalled) {
		tr := c.probeTransfer(ctx, groupSlot, memberSlot, priority)
		if tr.Outcome == ProbeOutcomeSuccess {
			out := res
			out.TransferVerdict, out.TransferBytes = nodep.TransferOK, tr.TransferBytes
			if !tr.CompletedAt.IsZero() {
				out.CompletedAt = tr.CompletedAt
			}
			return out
		}
		// A small 204 success alone MUST NEVER clear a stall or satisfy a transfer-required check.
		return tr
	}
	return res
}

func (c *policyFallbackController) runOneProbe(
	ctx context.Context,
	groupSlot, memberSlot int,
	targetURL string,
	probeType ProbeType,
	priority ProbePriority,
	bypassCache, bypassCoalesce bool,
) ProbeResult {
	if c.timings.probeFunc != nil {
		res, err := c.timings.probeFunc(ctx, groupSlot, memberSlot, targetURL, probeType, priority)
		if err != nil {
			if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
				return ProbeResult{Outcome: mapped, Err: err}
			}
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: err}
		}
		return res
	}
	netGen := c.scheduler.NetworkGeneration()
	res, err := probePolicyMember(ctx, c.scheduler, PolicyMemberProbeRequest{
		GroupSlot: groupSlot, MemberSlot: memberSlot, TargetURL: targetURL,
		ProbeType: probeType, Priority: priority,
		NetworkTimeout: c.timings.probe, MaxQueueWait: c.timings.maxQueueWait,
		TransferLimits: c.timings.transfer, ExpectNetworkGeneration: &netGen,
		BypassCache: bypassCache, BypassCoalesce: bypassCoalesce,
	})
	if err != nil {
		if errors.Is(err, ErrPolicySessionChanged) || errors.Is(err, ErrPolicyMemberUnavailable) {
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: err}
		}
		if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
			return ProbeResult{Outcome: mapped, Err: err}
		}
		return ProbeResult{Outcome: ProbeOutcomeInconclusive, Err: err}
	}
	return res
}

func (c *policyFallbackController) probeTargets(parent context.Context, groupSlot, memberSlot int, priority ProbePriority, bypassCache, bypassCoalesce bool) ProbeResult {
	probeType := c.probeType
	if probeType == "" {
		probeType = ProbeTypeOrdinary
	}
	var sawFailure bool
	var lastNonFail ProbeResult
	for _, target := range c.spec.Targets {
		if parent.Err() != nil {
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: parent.Err()}
		}
		res := c.runOneProbe(parent, groupSlot, memberSlot, target.URL, probeType, priority, bypassCache, bypassCoalesce)
		if res.Outcome == ProbeOutcomeSuccess {
			return res
		}
		if res.Outcome.IsFailureEvidence() {
			sawFailure = true
		} else {
			lastNonFail = res
			if res.Outcome == ProbeOutcomeCancelled && parent.Err() != nil {
				return res
			}
		}
	}
	if parent.Err() != nil {
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: parent.Err()}
	}
	// Only return failure evidence when every configured target conclusively failed.
	if lastNonFail.Outcome != "" {
		return lastNonFail
	}
	if sawFailure {
		return ProbeResult{Outcome: ProbeOutcomeFailed}
	}
	return ProbeResult{Outcome: ProbeOutcomeInconclusive}
}

func (c *policyFallbackController) probeTransfer(parent context.Context, groupSlot, memberSlot int, priority ProbePriority) ProbeResult {
	var sawStall bool
	var stalledRes, schedNonFail, lastOther ProbeResult
	for _, target := range c.spec.Transfers {
		if parent.Err() != nil {
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: parent.Err()}
		}
		res := c.runOneProbe(parent, groupSlot, memberSlot, target.URL, ProbeTypeTransfer, priority, true, true)
		if res.Outcome == ProbeOutcomeSuccess || res.TransferVerdict == nodep.TransferOK {
			res.Outcome, res.TransferVerdict = ProbeOutcomeSuccess, nodep.TransferOK
			return res
		}
		if res.Outcome == ProbeOutcomeStalled || res.TransferVerdict == nodep.TransferStalled {
			sawStall, stalledRes = true, res
			stalledRes.Outcome, stalledRes.TransferVerdict = ProbeOutcomeStalled, nodep.TransferStalled
			continue
		}
		if res.Outcome == ProbeOutcomeQueueTimeout || res.Outcome == ProbeOutcomeRateLimited || res.Outcome == ProbeOutcomeCancelled {
			schedNonFail = res
			continue
		}
		lastOther = res
	}
	if parent.Err() != nil {
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: parent.Err()}
	}
	if schedNonFail.Outcome != "" {
		return schedNonFail
	}
	if sawStall {
		return stalledRes
	}
	if lastOther.Outcome != "" {
		return lastOther
	}
	return ProbeResult{Outcome: ProbeOutcomeInconclusive}
}

func (c *policyFallbackController) recordFallbackEvent(name string, groupSlot, memberSlot int, code string) {
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{
			Name: name, Code: code,
			Values: map[string]int64{"group": int64(groupSlot), "member": int64(memberSlot)},
		})
	}
}

func probeFailureReason(outcome ProbeOutcome) string {
	if outcome == ProbeOutcomeStalled {
		return "stalled"
	}
	return "probe"
}

func evaluatePolicyHealthEvidence(view proxyman.HealthView, clearedReal, nowReal time.Time, stall time.Duration) (reason string, began time.Time, alive bool) {
	if view.DialFailures > 0 && view.FailedAt.After(clearedReal) {
		return "dial", view.FailedAt, false
	}
	if !view.Asked.IsZero() && nowReal.Sub(view.Asked) >= stall {
		began = view.Asked
	}
	if view.LeftFor >= stall/2 && nowReal.Sub(view.Left) >= stall && (began.IsZero() || view.Left.Before(began)) {
		began = view.Left
	}
	if began.IsZero() {
		return "", time.Time{}, false
	}
	return "silent", began, view.Heard.After(began)
}
