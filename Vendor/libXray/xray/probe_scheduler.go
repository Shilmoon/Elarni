package xray

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/session"
)

const (
	// DefaultProbeKeySpacing is the minimum interval between actual probe starts sharing
	// any normalized host, SNI, or resolved-address key (Plan §2.3, §5).
	DefaultProbeKeySpacing = 500 * time.Millisecond
	// DefaultProbeNetworkTimeout is the ordinary probe network timeout, started only after admission.
	DefaultProbeNetworkTimeout = 3 * time.Second
	// DefaultProbeMaxQueueWait bounds how long a probe waits in the admission queue by default.
	DefaultProbeMaxQueueWait = 15 * time.Second
	// DefaultProbeFreshSampleTTL bounds reuse of a fresh compatible probe sample.
	DefaultProbeFreshSampleTTL = 5 * time.Second
	// DefaultProbePerKeyConcurrency is the default maximum simultaneous probes per overlapping key.
	DefaultProbePerKeyConcurrency = 2
	// DefaultProbeUrgentBurstLimit bounds consecutive higher-priority admissions while lower-priority
	// eligible work is queued, preventing starvation under sustained contention.
	DefaultProbeUrgentBurstLimit = 3
	// DefaultProbeMaxQueueDepth bounds total queued waiters so memory stays strictly bounded.
	DefaultProbeMaxQueueDepth = 4096
	// DefaultProbeMaxCachedSamples bounds the in-memory fresh sample cache size.
	DefaultProbeMaxCachedSamples = 512

	// DefaultExternalReservationTTL and MaxExternalReservationTTL bound expiring external permits.
	DefaultExternalReservationTTL      = 10 * time.Second
	MaxExternalReservationTTL          = 30 * time.Second
	MaxExternalQueueWait               = 30 * time.Second
	maxExternalReservationRequestTTLMs = 120_000
	maxExternalQueueWaitRequestMs      = 120_000
	maxExternalActivePermits           = 64
	maxProbeKeysPerRequest             = 16
	maxInternalProbeKeys               = 256
	maxDynamicIPsPerTag                = 32
	maxProbeKeyBytes                   = 253
	maxProbeReservePayloadBytes        = 16 * 1024
	maxProbePermitIDBytes              = 128

	// hostlessKeyPrefix and the tag are the key of an outbound that names no host. No host, name or
	// address is one: NormalizeProbeKey refuses the colon.
	hostlessKeyPrefix = "outbound:"
)

var (
	// ErrProbeQueueTimeout indicates admission waited longer than maxQueueWait. Never server failure evidence.
	ErrProbeQueueTimeout = errors.New("probe_queue_timeout")
	// ErrProbeRateLimited indicates the scheduler queue or reservation cap is full. Never server failure evidence.
	ErrProbeRateLimited = errors.New("probe_rate_limited")
	// ErrProbeCancelled indicates the caller cancelled before or during execution. Never server failure evidence.
	ErrProbeCancelled = errors.New("probe_cancelled")
	// ErrProbeNetworkChanged indicates the network/path generation changed. Never server failure evidence.
	ErrProbeNetworkChanged = errors.New("probe_network_changed")
	// ErrProbeSchedulerClosed indicates the core/scheduler stopped. Never server failure evidence.
	ErrProbeSchedulerClosed = errors.New("probe_scheduler_closed")

	// errProbeNetworkTimeout distinguishes an admitted probe's own network timeout from caller cancellation.
	errProbeNetworkTimeout = fmt.Errorf("probe_network_timeout: %w", context.DeadlineExceeded)
)

// probeGlobalConcurrency is how many probes run at once on goos (Plan §2.2).
func probeGlobalConcurrency(goos string) int {
	switch goos {
	case "ios":
		return 2
	case "android":
		return 4
	default:
		return 8
	}
}

// ProbeClock abstracts time and timers so tests can drive ProbeScheduler deterministically.
type ProbeClock interface {
	Now() time.Time
	NewTimer(d time.Duration) ProbeTimer
	WithTimeout(parent context.Context, d time.Duration, cause error) (context.Context, context.CancelFunc)
}

// ProbeTimer matches the subset of time.Timer used by ProbeScheduler.
type ProbeTimer interface {
	C() <-chan time.Time
	Reset(d time.Duration) bool
	Stop() bool
}

type realProbeClock struct{}

func (realProbeClock) Now() time.Time { return time.Now() }

func (realProbeClock) NewTimer(d time.Duration) ProbeTimer {
	return realProbeTimer{timer: time.NewTimer(d)}
}

func (realProbeClock) WithTimeout(parent context.Context, d time.Duration, cause error) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(parent, d, cause)
}

type realProbeTimer struct {
	timer *time.Timer
}

func (t realProbeTimer) C() <-chan time.Time        { return t.timer.C }
func (t realProbeTimer) Reset(d time.Duration) bool { return t.timer.Reset(d) }
func (t realProbeTimer) Stop() bool                 { return t.timer.Stop() }

// ProbePriority orders queued probes while preserving fairness against starvation.
type ProbePriority int

const (
	ProbePriorityBackground ProbePriority = 0
	ProbePriorityNormal     ProbePriority = 1
	ProbePriorityOutage     ProbePriority = 2

	probePriorityLevels = 3
)

func parseProbePriority(raw string) (ProbePriority, bool) {
	switch raw {
	case "background":
		return ProbePriorityBackground, true
	case "normal":
		return ProbePriorityNormal, true
	case "outage":
		return ProbePriorityOutage, true
	default:
		return ProbePriorityNormal, false
	}
}

// ProbeType distinguishes ordinary reachability probes, strict valid-response latency probes,
// and 96,000-byte stall-confirmation transfer checks.
type ProbeType string

const (
	ProbeTypeOrdinary ProbeType = "ordinary"
	ProbeTypeLatency  ProbeType = "latency"
	ProbeTypeTransfer ProbeType = "transfer"
)

// ProbeOutcome classifies every probe or reservation result.
type ProbeOutcome string

const (
	ProbeOutcomeSuccess      ProbeOutcome = "success"
	ProbeOutcomeFailed       ProbeOutcome = "failed"
	ProbeOutcomeStalled      ProbeOutcome = "stalled"
	ProbeOutcomeInconclusive ProbeOutcome = "inconclusive"
	ProbeOutcomeQueueTimeout ProbeOutcome = "queue_timeout"
	ProbeOutcomeRateLimited  ProbeOutcome = "rate_limited"
	ProbeOutcomeCancelled    ProbeOutcome = "cancelled"
)

// IsFailureEvidence reports whether this outcome constitutes evidence that the target server
// failed or stalled. Queue timeouts, rate-limit refusals, cancellations, and inconclusive results
// NEVER count as server failure evidence.
func (o ProbeOutcome) IsFailureEvidence() bool {
	return o == ProbeOutcomeFailed || o == ProbeOutcomeStalled
}

// ClassifyProbeSchedulerError maps scheduler/lifecycle errors to non-failure ProbeOutcomes.
// It returns (outcome, true) when err is a non-failure scheduler or cancellation error.
func ClassifyProbeSchedulerError(err error) (ProbeOutcome, bool) {
	switch {
	case err == nil:
		return ProbeOutcomeSuccess, false
	case errors.Is(err, ErrProbeQueueTimeout):
		return ProbeOutcomeQueueTimeout, true
	case errors.Is(err, ErrProbeRateLimited):
		return ProbeOutcomeRateLimited, true
	case errors.Is(err, ErrProbeCancelled),
		errors.Is(err, ErrProbeNetworkChanged),
		errors.Is(err, ErrProbeSchedulerClosed),
		errors.Is(err, context.Canceled):
		return ProbeOutcomeCancelled, true
	default:
		return ProbeOutcomeFailed, false
	}
}

// ProbeCompatibility defines the exact equivalence key required for in-flight coalescing
// and fresh cached sample reuse. EffectiveServerIdentity is strictly in-memory and never
// exposed in status, logs, or invoke responses.
type ProbeCompatibility struct {
	EffectiveServerIdentity string
	NetworkGeneration       uint64
	DNSView                 string
	Transport               string
	ProbeTarget             string
	ProbeType               ProbeType
}

func (c ProbeCompatibility) isCacheable() bool {
	return c.EffectiveServerIdentity != "" && c.ProbeTarget != "" && c.ProbeType != ""
}

// ProbeRequest describes one core-owned probe scheduled through ProbeScheduler.
type ProbeRequest struct {
	Keys           []string
	OutboundTag    string
	Priority       ProbePriority
	NetworkTimeout time.Duration
	MaxQueueWait   time.Duration
	Compat         ProbeCompatibility
	// ExpectNetworkGeneration, when non-nil, binds admission strictly to that generation.
	ExpectNetworkGeneration *uint64
	// BypassCache skips fresh cached sample lookup while still enforcing spacing/concurrency.
	BypassCache bool
	// BypassCoalesce prevents joining an existing in-flight probe (implies BypassCache).
	BypassCoalesce bool
	// TrackDialStart, when true, holds intersecting-key spacing admission for subsequent probes
	// until DialObserver fires immediately before the physical connect (or until
	// the probe finishes), guaranteeing >= MinKeySpacing between actual physical dial starts even
	// if the admitted goroutine is delayed before dialing.
	TrackDialStart bool
}

// ProbeAdmission carries admission timing metadata and dial-start hooks for an admitted probe.
type ProbeAdmission struct {
	AdmittedAt time.Time
	QueueWait  time.Duration

	scheduler *ProbeScheduler
	slot      *activeProbeSlot
}

// DialObserver returns a session.ProbeDialObserver for Xray-core's system dialer. It records the
// actual physical dial start on the scheduler and enforces per-key concurrency and minimum spacing
// for any dynamically resolved IP.
func (a ProbeAdmission) DialObserver() session.ProbeDialObserver {
	return func(ctx context.Context, _ string, address string) error {
		return a.scheduler.markDialStart(ctx, a.slot, address)
	}
}

// ProbeRunResult is returned by the caller's probe execution callback.
type ProbeRunResult struct {
	Outcome         ProbeOutcome
	TransferVerdict string
	Err             error
}

// ProbeResult is the full outcome returned by ProbeScheduler.Run.
type ProbeResult struct {
	Outcome         ProbeOutcome
	Latency         time.Duration
	QueueWait       time.Duration
	AdmittedAt      time.Time
	CompletedAt     time.Time
	TransferVerdict string
	Coalesced       bool
	ReusedSample    bool
	Err             error
}

// ProbeSchedulerOptions configures a ProbeScheduler instance; a zero value means the default.
type ProbeSchedulerOptions struct {
	SessionID                string
	MaxGlobalConcurrency     int
	MaxPerKeyConcurrency     int
	MinKeySpacing            time.Duration
	AllowZeroSpacing         bool
	DefaultNetworkTimeout    time.Duration
	DefaultMaxQueueWait      time.Duration
	MaxQueueDepth            int
	MaxCachedSamples         int
	InitialNetworkGeneration uint64
	Clock                    ProbeClock
}

// ProbeReserveTarget identifies an installed core target bound to an external reservation.
// Exactly one form is valid: {"group": <int>, "member": <int>} or {"outboundTag": "<tag>"}.
type ProbeReserveTarget struct {
	Group       *int   `json:"group,omitempty"`
	Member      *int   `json:"member,omitempty"`
	OutboundTag string `json:"outboundTag,omitempty"`
}

// ProbeReserveRequest is the closed JSON contract for reserveProbeStart.
type ProbeReserveRequest struct {
	Session        string              `json:"session"`
	Target         *ProbeReserveTarget `json:"target"`
	Keys           []string            `json:"keys,omitempty"`
	Priority       string              `json:"priority,omitempty"`
	TTLMs          *int64              `json:"ttlMs,omitempty"`
	MaxQueueWaitMs *int64              `json:"maxQueueWaitMs,omitempty"`
}

// ProbeReserveResponse is the secret-free response returned by reserveProbeStart.
type ProbeReserveResponse struct {
	PermitID     string `json:"permitId"`
	Session      string `json:"session"`
	AdmittedAtMs int64  `json:"admittedAtMs"`
	ExpiresAtMs  int64  `json:"expiresAtMs"`
	TTLMs        int64  `json:"ttlMs"`
	QueueWaitMs  int64  `json:"queueWaitMs"`
}

// ProbeReleaseRequest is the closed JSON contract for releaseProbeStart.
type ProbeReleaseRequest struct {
	Session  string `json:"session"`
	PermitID string `json:"permitId"`
}

// ProbeReleaseResponse reports whether releaseProbeStart freed an active permit.
type ProbeReleaseResponse struct {
	Released bool `json:"released"`
}

// OutboundProbeDescriptor holds in-memory normalized pacing keys and compatibility metadata
// extracted from a compiled Xray outbound configuration. Never exposed in status or logs.
type OutboundProbeDescriptor struct {
	Tag                     string
	Keys                    []string
	EffectiveServerIdentity string
	Transport               string
}

type activeProbeSlot struct {
	netGen      uint64
	outboundTag string
	baseKeys    []string
	allKeys     []string
	// speculative holds the learned addresses among allKeys that no dial has confirmed yet.
	speculative  []string
	pendingDial  bool
	dialed       bool
	released     bool
	waitAbortErr error
	baseCtx      context.Context
	probeCtx     context.Context
}

// abort records err as the reason a dial of the slot did not start, unless there is one, and
// returns err.
func (slot *activeProbeSlot) abort(err error) error {
	if slot.waitAbortErr == nil {
		slot.waitAbortErr = err
	}
	return err
}

// outlivedBy reports whether dial, a dial of the slot that starts now, comes after the probe, whose context ends before
// its slot is released. The probe's flow left behind what makes it, as a tunnel or a connection that others share: it is
// no probe's any more, and neither refused nor counted. One that waited for its turn as the slot was released is refused:
// a dialerProxy hop of the probe may be behind it.
func (slot *activeProbeSlot) outlivedBy(dial context.Context) bool {
	return slot.released && dial.Err() == nil
}

// contextErr returns why the probe or this dial of it was given up, nil while it is wanted.
func (slot *activeProbeSlot) contextErr(dial context.Context) error {
	for _, ctx := range []context.Context{slot.baseCtx, dial, slot.probeCtx} {
		if ctx != nil && ctx.Err() != nil {
			return classifyDialWaitContextError(ctx)
		}
	}
	return nil
}

type dynamicKeyWaiter struct {
	ctx         context.Context
	newKey      string
	spacingKeys []string
	slot        *activeProbeSlot
	resCh       chan error
}

func (dw *dynamicKeyWaiter) finish(err error) {
	dw.resCh <- dw.slot.abort(err)
}

type probeAdmissionResult struct {
	ProbeAdmission
	netCtx    context.Context
	permitID  string
	expiresAt time.Time
	err       error
}

// probeWaiter is a queued probe or reservation. It gets exactly one answer: on resultCh, or
// through its flight when callers share it.
type probeWaiter struct {
	priority       ProbePriority
	keys           []string
	speculativeIPs []string
	outboundTag    string
	trackDialStart bool
	enqueuedAt     time.Time
	queueDeadline  time.Time
	resultCh       chan probeAdmissionResult
	isPermit       bool
	permitTTL      time.Duration
	flight         *inFlightProbe
}

type flightSubscriber struct {
	enqueuedAt    time.Time
	queueDeadline time.Time
	isLeader      bool

	// Guarded by s.mu; final once done is closed.
	result ProbeResult
	done   chan struct{}
}

// inFlightProbe is a queued or running probe with every caller that still waits for it.
type inFlightProbe struct {
	compat         ProbeCompatibility
	networkTimeout time.Duration
	fn             func(context.Context, ProbeAdmission) ProbeRunResult
	waiter         *probeWaiter
	subscribers    []*flightSubscriber
	ctx            context.Context
	cancel         context.CancelCauseFunc
}

type activePermit struct {
	slot      *activeProbeSlot
	expiresAt time.Time
}

type cachedProbeSample struct {
	result    ProbeResult
	expiresAt time.Time
}

// ProbeScheduler is the single core-owned scheduler enforcing 500 ms intersecting-key spacing,
// per-key and global concurrency caps, priority without starvation, separate queue/network
// timeouts, in-flight coalescing, fresh sample reuse, and expiring external reservations.
type ProbeScheduler struct {
	opts  ProbeSchedulerOptions
	clock ProbeClock

	mu                sync.Mutex
	closed            bool
	sessionCtx        context.Context
	sessionCancel     context.CancelCauseFunc
	netGen            uint64
	netCtx            context.Context
	netCancel         context.CancelCauseFunc
	globalInFlight    int
	inFlightByKey     map[string]int
	pendingDialByKey  map[string]int
	lastStart         map[string]time.Time
	queues            [probePriorityLevels][]*probeWaiter
	starveCount       [probePriorityLevels]int
	totalQueued       int
	activeSubscribers int
	dynamicWaiters    []*dynamicKeyWaiter
	dynamicIPsByTag   map[string][]string
	permits           map[string]activePermit
	inFlight          map[ProbeCompatibility]*inFlightProbe
	samples           map[ProbeCompatibility]cachedProbeSample
	sampleOrder       []ProbeCompatibility

	timer ProbeTimer
	wg    sync.WaitGroup

	descMu      sync.RWMutex
	descVersion uint64
	descConfig  string
	// By outbound tag; the default outbound is under "" when it has none.
	descriptors map[string]OutboundProbeDescriptor
}

// NewProbeScheduler creates and starts a ProbeScheduler.
func NewProbeScheduler(opts ProbeSchedulerOptions) *ProbeScheduler {
	opts.MaxGlobalConcurrency = cmp.Or(opts.MaxGlobalConcurrency, probeGlobalConcurrency(runtime.GOOS))
	opts.MaxPerKeyConcurrency = cmp.Or(opts.MaxPerKeyConcurrency, DefaultProbePerKeyConcurrency)
	if !opts.AllowZeroSpacing {
		opts.MinKeySpacing = cmp.Or(opts.MinKeySpacing, DefaultProbeKeySpacing)
	}
	opts.DefaultNetworkTimeout = cmp.Or(opts.DefaultNetworkTimeout, DefaultProbeNetworkTimeout)
	opts.DefaultMaxQueueWait = cmp.Or(opts.DefaultMaxQueueWait, DefaultProbeMaxQueueWait)
	opts.MaxQueueDepth = cmp.Or(opts.MaxQueueDepth, DefaultProbeMaxQueueDepth)
	opts.MaxCachedSamples = cmp.Or(opts.MaxCachedSamples, DefaultProbeMaxCachedSamples)
	if opts.Clock == nil {
		opts.Clock = realProbeClock{}
	}

	s := &ProbeScheduler{
		opts:             opts,
		clock:            opts.Clock,
		netGen:           opts.InitialNetworkGeneration,
		inFlightByKey:    make(map[string]int),
		pendingDialByKey: make(map[string]int),
		lastStart:        make(map[string]time.Time),
		dynamicIPsByTag:  make(map[string][]string),
		permits:          make(map[string]activePermit),
		inFlight:         make(map[ProbeCompatibility]*inFlightProbe),
		samples:          make(map[ProbeCompatibility]cachedProbeSample),
		timer:            opts.Clock.NewTimer(time.Hour),
		descriptors:      make(map[string]OutboundProbeDescriptor),
	}
	s.timer.Stop()
	s.sessionCtx, s.sessionCancel = context.WithCancelCause(context.Background())
	s.netCtx, s.netCancel = context.WithCancelCause(s.sessionCtx)
	s.wg.Go(s.loop)
	return s
}

func (s *ProbeScheduler) loop() {
	for {
		select {
		case <-s.sessionCtx.Done():
			return
		case <-s.timer.C():
			s.mu.Lock()
			s.processLocked(s.clock.Now())
			s.mu.Unlock()
		}
	}
}

// Clock returns the scheduler's clock.
func (s *ProbeScheduler) Clock() ProbeClock { return s.clock }

// MinKeySpacing returns the configured minimum intersecting-key spacing.
func (s *ProbeScheduler) MinKeySpacing() time.Duration { return s.opts.MinKeySpacing }

// NetworkGeneration returns the scheduler's current network/path generation.
func (s *ProbeScheduler) NetworkGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.netGen
}

// Stop cancels all queued and in-flight probes, invalidates all external permits, stops the
// scheduler timer loop, and waits for all scheduler-owned goroutines to exit.
func (s *ProbeScheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		s.timer.Stop()
		s.dropAllLocked(ErrProbeSchedulerClosed)
		s.sessionCancel(ErrProbeSchedulerClosed)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// NotifyNetworkChanged advances the network generation, cancels all queued and in-flight probes
// from the old path, invalidates old-path external permits, and clears stale cached samples.
func (s *ProbeScheduler) NotifyNetworkChanged() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return s.netGen
	}
	s.netGen++
	s.dropAllLocked(ErrProbeNetworkChanged)
	s.netCancel(ErrProbeNetworkChanged)
	s.netCtx, s.netCancel = context.WithCancelCause(s.sessionCtx)
	s.rearmTimerLocked(s.clock.Now())
	return s.netGen
}

// dropAllLocked refuses everything that waits and forgets every permit, sample and learned address.
func (s *ProbeScheduler) dropAllLocked(err error) {
	for p, queue := range s.queues {
		for _, w := range queue {
			s.refuseWaiterLocked(w, err)
		}
		s.queues[p], s.starveCount[p] = nil, 0
	}
	s.totalQueued = 0
	for _, dw := range s.dynamicWaiters {
		dw.finish(err)
	}
	s.dynamicWaiters = nil
	for _, p := range s.permits {
		s.releaseSlotsLocked(p.slot)
	}
	clear(s.permits)
	clear(s.samples)
	s.sampleOrder = nil
	clear(s.dynamicIPsByTag)
	clear(s.inFlight)
}

// refuseWaiterLocked answers a waiter that was taken out of its queue without a turn.
func (s *ProbeScheduler) refuseWaiterLocked(w *probeWaiter, err error) {
	if f := w.flight; f != nil {
		s.finishFlightLocked(f, refusedProbe(err))
		f.cancel(err)
		return
	}
	w.resultCh <- probeAdmissionResult{err: err}
}

func (s *ProbeScheduler) enqueueLocked(w *probeWaiter, now time.Time) {
	s.queues[w.priority] = append(s.queues[w.priority], w)
	s.totalQueued++
	s.processLocked(now)
}

// dequeueLocked takes w out of its queue; false when it is not queued any more.
func (s *ProbeScheduler) dequeueLocked(w *probeWaiter) bool {
	queue := s.queues[w.priority]
	i := slices.Index(queue, w)
	if i < 0 {
		return false
	}
	s.queues[w.priority] = slices.Delete(queue, i, i+1)
	s.totalQueued--
	return true
}

// refusedProbe is the result of a probe that did not run, or whose caller gave up on it.
func refusedProbe(err error) ProbeResult {
	outcome, _ := ClassifyProbeSchedulerError(err)
	return ProbeResult{Outcome: outcome, Err: err}
}

func cancelledBy(err error) error {
	return fmt.Errorf("%w: %w", ErrProbeCancelled, err)
}

// Run executes a core-owned probe through the shared scheduler.
// Admission wait is measured strictly separately from req.NetworkTimeout; the network timeout
// begins only after admission is granted.
func (s *ProbeScheduler) Run(parent context.Context, req ProbeRequest, fn func(context.Context, ProbeAdmission) ProbeRunResult) ProbeResult {
	if err := parent.Err(); err != nil {
		return refusedProbe(cancelledBy(err))
	}
	keys := normalizeInternalProbeKeys(req.Keys)
	staticKeys := s.staticDescriptorKeys(req.OutboundTag)
	netTimeout := req.NetworkTimeout
	if netTimeout <= 0 {
		netTimeout = s.opts.DefaultNetworkTimeout
	}
	maxQueueWait := req.MaxQueueWait
	if maxQueueWait <= 0 {
		maxQueueWait = s.opts.DefaultMaxQueueWait
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return refusedProbe(ErrProbeSchedulerClosed)
	}
	now := s.clock.Now()
	s.processLocked(now)

	compat := req.Compat
	compat.NetworkGeneration = cmp.Or(compat.NetworkGeneration, s.netGen)
	if compat.NetworkGeneration != s.netGen || (req.ExpectNetworkGeneration != nil && *req.ExpectNetworkGeneration != s.netGen) {
		s.mu.Unlock()
		return refusedProbe(ErrProbeNetworkChanged)
	}
	coalesce := compat.isCacheable() && !req.BypassCoalesce

	// 1. Fresh compatible sample reuse; processLocked dropped the expired ones.
	if sample, ok := s.samples[compat]; ok && coalesce && !req.BypassCache {
		s.mu.Unlock()
		reused := sample.result
		reused.QueueWait = 0
		reused.ReusedSample = true
		return reused
	}
	if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth {
		s.mu.Unlock()
		return refusedProbe(ErrProbeRateLimited)
	}

	// 2. Coalesced in-flight path.
	deadline := now.Add(maxQueueWait)
	sub := &flightSubscriber{enqueuedAt: now, queueDeadline: deadline, done: make(chan struct{})}
	if f := s.inFlight[compat]; f != nil && coalesce {
		f.subscribers = append(f.subscribers, sub)
		s.activeSubscribers++
		// Avoid priority inversion: promote a still-queued flight if a higher-priority caller joins.
		if w := f.waiter; req.Priority > w.priority && s.dequeueLocked(w) {
			w.priority = req.Priority
			s.enqueueLocked(w, now)
		} else {
			s.rearmTimerLocked(now)
		}
		s.mu.Unlock()
		return s.waitForFlight(parent, f, sub)
	}

	keys, speculativeIPs := s.enrichKeysWithDynamicIPsLocked(req.OutboundTag, keys, staticKeys)
	w := &probeWaiter{
		priority:       req.Priority,
		keys:           keys,
		speculativeIPs: speculativeIPs,
		outboundTag:    req.OutboundTag,
		trackDialStart: req.TrackDialStart,
		enqueuedAt:     now,
		queueDeadline:  deadline,
		resultCh:       make(chan probeAdmissionResult, 1),
	}
	if coalesce {
		sub.isLeader = true
		f := &inFlightProbe{
			compat:         compat,
			networkTimeout: netTimeout,
			fn:             fn,
			waiter:         w,
			subscribers:    []*flightSubscriber{sub},
		}
		f.ctx, f.cancel = context.WithCancelCause(s.netCtx)
		w.flight = f
		s.inFlight[compat] = f
		s.enqueueLocked(w, now)
		s.mu.Unlock()
		return s.waitForFlight(parent, f, sub)
	}

	// 3. Direct non-coalesced execution path (runs inline on caller's goroutine once admitted).
	s.enqueueLocked(w, now)
	s.mu.Unlock()
	admitted := s.awaitAdmission(parent, w)
	if admitted.err != nil {
		return refusedProbe(admitted.err)
	}
	baseCtx, baseCancel := context.WithCancelCause(parent)
	defer baseCancel(nil)
	stop := context.AfterFunc(admitted.netCtx, func() {
		baseCancel(context.Cause(admitted.netCtx))
	})
	defer stop()
	res := s.runAdmitted(baseCtx, admitted.ProbeAdmission, netTimeout, fn)

	s.mu.Lock()
	defer s.mu.Unlock()
	s.finishRunLocked(admitted.slot, compat, res)
	return res
}

// awaitAdmission waits for w's turn. A caller that gives up leaves the queue, or gives back at once
// what it was granted meanwhile.
func (s *ProbeScheduler) awaitAdmission(parent context.Context, w *probeWaiter) probeAdmissionResult {
	select {
	case res := <-w.resultCh:
		return res
	case <-parent.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dequeueLocked(w) {
		s.rearmTimerLocked(s.clock.Now())
	} else if res := <-w.resultCh; res.err == nil {
		delete(s.permits, res.permitID)
		s.releaseSlotsLocked(res.slot)
		s.processLocked(s.clock.Now())
	}
	return probeAdmissionResult{err: cancelledBy(parent.Err())}
}

func (s *ProbeScheduler) finishSubscriberLocked(sub *flightSubscriber, res ProbeResult) {
	sub.result = res
	close(sub.done)
	if !sub.isLeader {
		s.activeSubscribers--
	}
}

// finishFlightLocked answers every caller that still waits for f.
func (s *ProbeScheduler) finishFlightLocked(f *inFlightProbe, res ProbeResult) {
	s.forgetFlightLocked(f)
	for _, sub := range f.subscribers {
		own := res
		if !sub.isLeader && !res.AdmittedAt.IsZero() {
			own.Coalesced = true
			own.QueueWait = max(res.AdmittedAt.Sub(sub.enqueuedAt), 0)
		}
		s.finishSubscriberLocked(sub, own)
	}
	f.subscribers = nil
}

func (s *ProbeScheduler) forgetFlightLocked(f *inFlightProbe) {
	if s.inFlight[f.compat] == f {
		delete(s.inFlight, f.compat)
	}
}

// waitForFlight returns sub's share of f. A caller that gives up leaves the flight, which goes on
// for the others and ends with the last one, and never takes failure evidence.
func (s *ProbeScheduler) waitForFlight(parent context.Context, f *inFlightProbe, sub *flightSubscriber) ProbeResult {
	select {
	case <-sub.done:
	case <-parent.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.Index(f.subscribers, sub); i >= 0 {
		f.subscribers = slices.Delete(f.subscribers, i, i+1)
		s.finishSubscriberLocked(sub, refusedProbe(cancelledBy(parent.Err())))
		if len(f.subscribers) == 0 {
			s.forgetFlightLocked(f)
			s.dequeueLocked(f.waiter)
			f.cancel(ErrProbeCancelled)
		}
		s.rearmTimerLocked(s.clock.Now())
	}
	if err := parent.Err(); err != nil && sub.result.Outcome.IsFailureEvidence() {
		return refusedProbe(cancelledBy(err))
	}
	return sub.result
}

func (s *ProbeScheduler) executeFlight(f *inFlightProbe, adm ProbeAdmission) {
	defer f.cancel(nil)
	res := s.runAdmitted(f.ctx, adm, f.networkTimeout, f.fn)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.finishRunLocked(adm.slot, f.compat, res)
	s.finishFlightLocked(f, res)
}

// runAdmitted runs fn under its network timeout, which starts here.
func (s *ProbeScheduler) runAdmitted(
	baseCtx context.Context,
	adm ProbeAdmission,
	networkTimeout time.Duration,
	fn func(context.Context, ProbeAdmission) ProbeRunResult,
) ProbeResult {
	probeCtx, cancelTimeout := s.clock.WithTimeout(baseCtx, networkTimeout, errProbeNetworkTimeout)
	s.mu.Lock()
	adm.slot.baseCtx, adm.slot.probeCtx = baseCtx, probeCtx
	s.mu.Unlock()
	run := fn(probeCtx, adm)
	waitAbortErr := s.captureWaitAbort(adm.slot)
	cancelTimeout()
	return buildProbeResult(baseCtx, probeCtx, adm, s.clock.Now(), run, waitAbortErr)
}

// finishRunLocked frees what a run held, keeps a sample others may reuse and starts what waited.
func (s *ProbeScheduler) finishRunLocked(slot *activeProbeSlot, compat ProbeCompatibility, res ProbeResult) {
	s.releaseSlotsLocked(slot)
	answered := res.Outcome == ProbeOutcomeSuccess || res.Outcome.IsFailureEvidence()
	if answered && compat.isCacheable() && !s.closed && slot.netGen == s.netGen {
		s.storeSampleLocked(compat, res)
	}
	s.processLocked(s.clock.Now())
}

// captureWaitAbort returns why a dial of the slot did not start; one that still waits as its probe
// returns ran out of time.
func (s *ProbeScheduler) captureWaitAbort(slot *activeProbeSlot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.dynamicWaiters, func(dw *dynamicKeyWaiter) bool { return dw.slot == slot }) {
		slot.abort(cmp.Or(slot.contextErr(nil), ErrProbeQueueTimeout))
	}
	return slot.waitAbortErr
}

func buildProbeResult(baseCtx, probeCtx context.Context, adm ProbeAdmission, completedAt time.Time, run ProbeRunResult, waitAbortErr error) ProbeResult {
	outcome, err := run.Outcome, run.Err
	if outcome != ProbeOutcomeSuccess {
		// A probe its caller, the network or the scheduler stopped says nothing about the server.
		stopped := waitAbortErr
		if baseCtx.Err() != nil {
			stopped = context.Cause(baseCtx)
			if _, nonFailure := ClassifyProbeSchedulerError(stopped); !nonFailure {
				stopped = cancelledBy(stopped)
			}
		}
		if stopped != nil {
			outcome, _ = ClassifyProbeSchedulerError(stopped)
			err = stopped
		} else if err != nil && !errors.Is(context.Cause(probeCtx), errProbeNetworkTimeout) {
			if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
				outcome = mapped
			}
		}
	}
	if outcome == "" {
		outcome = ProbeOutcomeSuccess
		if err != nil {
			outcome = ProbeOutcomeFailed
		}
	}

	return ProbeResult{
		Outcome:         outcome,
		Latency:         max(completedAt.Sub(adm.AdmittedAt), 0),
		QueueWait:       adm.QueueWait,
		AdmittedAt:      adm.AdmittedAt,
		CompletedAt:     completedAt,
		TransferVerdict: run.TransferVerdict,
		Err:             err,
	}
}

func (s *ProbeScheduler) storeSampleLocked(compat ProbeCompatibility, res ProbeResult) {
	s.pruneSamplesLocked(res.CompletedAt)
	if _, exists := s.samples[compat]; !exists {
		if len(s.sampleOrder) >= s.opts.MaxCachedSamples {
			delete(s.samples, s.sampleOrder[0])
			s.sampleOrder = s.sampleOrder[1:]
		}
		s.sampleOrder = append(s.sampleOrder, compat)
	}
	s.samples[compat] = cachedProbeSample{result: res, expiresAt: res.CompletedAt.Add(DefaultProbeFreshSampleTTL)}
}

func (s *ProbeScheduler) pruneSamplesLocked(now time.Time) {
	s.sampleOrder = slices.DeleteFunc(s.sampleOrder, func(compat ProbeCompatibility) bool {
		expired := now.After(s.samples[compat].expiresAt)
		if expired {
			delete(s.samples, compat)
		}
		return expired
	})
}

// reserve queues for an expiring permit on the keys of outbound tag and the caller's extra ones.
func (s *ProbeScheduler) reserve(
	parent context.Context,
	tag string,
	targetKeys, extraKeys []string,
	priority ProbePriority,
	ttl, maxQueueWait time.Duration,
) (ProbeReserveResponse, error) {
	if err := parent.Err(); err != nil {
		return ProbeReserveResponse{}, cancelledBy(err)
	}
	if len(extraKeys) != 0 {
		// The caller names what its probe dials, so the stand-in key of an outbound without a host
		// would only make every probe reserved on that outbound wait for each other.
		targetKeys = slices.DeleteFunc(slices.Clone(targetKeys), func(key string) bool {
			return strings.HasPrefix(key, hostlessKeyPrefix)
		})
	}
	keys := slices.Concat(targetKeys, extraKeys)
	if len(keys) == 0 {
		keys = []string{hostlessKeyPrefix + tag}
	}
	keys = normalizeInternalProbeKeys(keys)
	if len(keys) == 0 {
		return ProbeReserveResponse{}, fmt.Errorf("%w: reserveProbeStart target resolved no pacing keys", ErrPolicyInvalid)
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ProbeReserveResponse{}, ErrProbeSchedulerClosed
	}
	now := s.clock.Now()
	s.processLocked(now)
	if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth || len(s.permits) >= maxExternalActivePermits {
		s.mu.Unlock()
		return ProbeReserveResponse{}, ErrProbeRateLimited
	}
	keys, _ = s.enrichKeysWithDynamicIPsLocked(tag, keys, nil)
	w := &probeWaiter{
		priority:      priority,
		keys:          keys,
		outboundTag:   tag,
		enqueuedAt:    now,
		queueDeadline: now.Add(maxQueueWait),
		resultCh:      make(chan probeAdmissionResult, 1),
		isPermit:      true,
		permitTTL:     ttl,
	}
	s.enqueueLocked(w, now)
	s.mu.Unlock()

	admitted := s.awaitAdmission(parent, w)
	if admitted.err != nil {
		return ProbeReserveResponse{}, admitted.err
	}
	return ProbeReserveResponse{
		PermitID:     admitted.permitID,
		Session:      s.opts.SessionID,
		AdmittedAtMs: admitted.AdmittedAt.UnixMilli(),
		ExpiresAtMs:  admitted.expiresAt.UnixMilli(),
		TTLMs:        ttl.Milliseconds(),
		QueueWaitMs:  admitted.QueueWait.Milliseconds(),
	}, nil
}

// release gives a permit back; false when it is not held any more.
func (s *ProbeScheduler) release(permitID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	s.expirePermitsLocked(now)
	p, ok := s.permits[permitID]
	if ok {
		delete(s.permits, permitID)
		s.releaseSlotsLocked(p.slot)
		s.processLocked(now)
	}
	return ok
}

// markDialStart waits until a dial of the slot to resolvedAddr may start and stamps its keys.
func (s *ProbeScheduler) markDialStart(ctx context.Context, slot *activeProbeSlot, resolvedAddr string) error {
	s.mu.Lock()
	dw, err := s.startDialLocked(ctx, slot, extractResolvedIPKey(resolvedAddr))
	s.mu.Unlock()
	if dw == nil {
		return err
	}
	select {
	case err = <-dw.resCh:
	case <-ctx.Done():
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if i := slices.Index(s.dynamicWaiters, dw); i >= 0 {
		s.dynamicWaiters = slices.Delete(s.dynamicWaiters, i, i+1)
		s.rearmTimerLocked(s.clock.Now())
	}
	if err == nil {
		err = slot.contextErr(ctx)
	}
	return slot.abort(err)
}

// startDialLocked starts the dial, refuses it, or returns the waiter for its turn.
func (s *ProbeScheduler) startDialLocked(ctx context.Context, slot *activeProbeSlot, ipKey string) (*dynamicKeyWaiter, error) {
	if ctx.Err() != nil {
		return nil, slot.abort(classifyDialWaitContextError(ctx))
	}
	if slot.outlivedBy(ctx) {
		return nil, nil
	}
	now := s.clock.Now()
	s.processLocked(now)
	if err := s.slotStoppedLocked(slot, ctx); err != nil {
		return nil, slot.abort(err)
	}

	// Break circular hold-and-wait before checking dynamic IP readiness: drop pendingDialByKey
	// and release any stale previously-learned speculative IP keys that do not match ipKey.
	// Defer waking other dynamic waiters until AFTER this slot either completes its own dial
	// start (stamping lastStart on any confirmed speculative key) or queues into dynamicWaiters,
	// so another probe waiting on the same confirmed key cannot start at the exact same timestamp.
	confirmedKey := s.dropStaleAddressesLocked(slot, ipKey)
	newKey := ipKey
	if slices.Contains(slot.allKeys, ipKey) {
		newKey = ""
	}
	spacingKeys := []string{cmp.Or(newKey, confirmedKey)}
	if slot.dialed {
		// Every subsequent physical dial within one admission MUST respect full >= MinKeySpacing
		// across ALL original hostname/SNI/IP keys as well as any newly discovered IP.
		spacingKeys = append(spacingKeys, slot.allKeys...)
	}

	var dw *dynamicKeyWaiter
	if s.canStartDialLocked(newKey, spacingKeys, now) {
		s.completeSlotDialStartLocked(slot, newKey, now)
	} else {
		dw = &dynamicKeyWaiter{ctx: ctx, newKey: newKey, spacingKeys: spacingKeys, slot: slot, resCh: make(chan error, 1)}
		s.dynamicWaiters = append(s.dynamicWaiters, dw)
	}
	s.processLocked(now)
	return dw, nil
}

// slotStoppedLocked returns why no dial of the slot may start any more, nil when one may.
func (s *ProbeScheduler) slotStoppedLocked(slot *activeProbeSlot, dial context.Context) error {
	switch {
	case s.closed:
		return ErrProbeSchedulerClosed
	case slot.released:
		return ErrProbeCancelled
	case slot.netGen != s.netGen:
		return ErrProbeNetworkChanged
	default:
		return slot.contextErr(dial)
	}
}

func classifyDialWaitContextError(ctx context.Context) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, errProbeNetworkTimeout) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrProbeQueueTimeout
	}
	if _, nonFailure := ClassifyProbeSchedulerError(cause); nonFailure && !errors.Is(cause, context.Canceled) {
		return cause
	}
	return cancelledBy(ctx.Err())
}

// dropStaleAddressesLocked frees the learned addresses the slot holds but does not dial, and
// returns ipKey when it is one of them.
func (s *ProbeScheduler) dropStaleAddressesLocked(slot *activeProbeSlot, ipKey string) (confirmed string) {
	s.clearPendingDialLocked(slot)
	for _, k := range slot.speculative {
		if k == ipKey {
			confirmed = k
			continue
		}
		if i := slices.Index(slot.allKeys, k); i >= 0 {
			slot.allKeys = slices.Delete(slot.allKeys, i, i+1)
			decrement(s.inFlightByKey, k)
		}
		if ips := s.dynamicIPsByTag[slot.outboundTag]; ipKey != "" && len(ips) != 0 {
			s.dynamicIPsByTag[slot.outboundTag] = slices.DeleteFunc(ips, func(ip string) bool { return ip == k })
		}
	}
	slot.speculative = nil
	return confirmed
}

func (s *ProbeScheduler) clearPendingDialLocked(slot *activeProbeSlot) {
	if slot.pendingDial {
		slot.pendingDial = false
		for _, k := range slot.baseKeys {
			decrement(s.pendingDialByKey, k)
		}
	}
}

func decrement(counts map[string]int, key string) {
	if counts[key]--; counts[key] <= 0 {
		delete(counts, key)
	}
}

func (s *ProbeScheduler) canStartDialLocked(newKey string, spacingKeys []string, now time.Time) bool {
	return s.inFlightByKey[newKey] < s.opts.MaxPerKeyConcurrency &&
		!s.hasPendingDialLocked(spacingKeys) &&
		!s.spacingReadyAtLocked(spacingKeys).After(now)
}

func (s *ProbeScheduler) completeSlotDialStartLocked(slot *activeProbeSlot, newIPKey string, now time.Time) {
	if newIPKey != "" {
		if !slices.Contains(slot.allKeys, newIPKey) {
			slot.allKeys = append(slot.allKeys, newIPKey)
			s.inFlightByKey[newIPKey]++
		}
		ips := s.dynamicIPsByTag[slot.outboundTag]
		if slot.outboundTag != "" && len(ips) < maxDynamicIPsPerTag && !slices.Contains(ips, newIPKey) {
			s.dynamicIPsByTag[slot.outboundTag] = append(ips, newIPKey)
		}
	}
	slot.dialed = true
	for _, k := range slot.allKeys {
		s.lastStart[k] = now
	}
}

func (s *ProbeScheduler) dispatchDynamicWaitersLocked(now time.Time) {
	s.dynamicWaiters = slices.DeleteFunc(s.dynamicWaiters, func(dw *dynamicKeyWaiter) bool {
		err := s.slotStoppedLocked(dw.slot, dw.ctx)
		if err == nil {
			if !s.canStartDialLocked(dw.newKey, dw.spacingKeys, now) {
				return false
			}
			s.completeSlotDialStartLocked(dw.slot, dw.newKey, now)
		}
		dw.finish(err)
		return true
	})
}

// enrichKeysWithDynamicIPsLocked adds the addresses dials of the outbound resolved to, and returns
// those of them its configuration does not name.
func (s *ProbeScheduler) enrichKeysWithDynamicIPsLocked(tag string, keys, staticKeys []string) (all, speculative []string) {
	ips := s.dynamicIPsByTag[tag]
	if len(ips) == 0 {
		return keys, nil
	}
	all = slices.Clone(keys)
	for _, ip := range ips {
		if !slices.Contains(staticKeys, ip) {
			speculative = append(speculative, ip)
		}
		if !slices.Contains(all, ip) && len(all) < maxInternalProbeKeys {
			all = append(all, ip)
		}
	}
	slices.Sort(all)
	return all, speculative
}

func extractResolvedIPKey(address string) string {
	s := strings.TrimSpace(address)
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	addr, err := netip.ParseAddr(strings.TrimPrefix(strings.TrimSuffix(s, "]"), "["))
	if err != nil {
		return ""
	}
	return addr.WithZone("").Unmap().String()
}

// processLocked expires due permits and waiters, prunes stale spacing/sample entries,
// dispatches eligible dynamic-key waiters and queued probes, and re-arms the single scheduler timer.
func (s *ProbeScheduler) processLocked(now time.Time) {
	if s.closed {
		return
	}
	s.expirePermitsLocked(now)
	s.expireWaitersLocked(func(deadline time.Time) bool { return deadline.Before(now) })
	maps.DeleteFunc(s.lastStart, func(_ string, at time.Time) bool { return now.Sub(at) >= s.opts.MinKeySpacing })
	s.pruneSamplesLocked(now)
	s.dispatchDynamicWaitersLocked(now)
	s.dispatchLocked(now)
	// A waiter whose time ends now had its last chance.
	s.expireWaitersLocked(func(deadline time.Time) bool { return !deadline.After(now) })
	s.rearmTimerLocked(now)
}

func (s *ProbeScheduler) expirePermitsLocked(now time.Time) {
	for id, p := range s.permits {
		if !p.expiresAt.After(now) {
			delete(s.permits, id)
			s.releaseSlotsLocked(p.slot)
		}
	}
}

// expireWaitersLocked refuses every queued caller whose deadline is over; a shared probe stays
// queued while one of its callers still waits.
func (s *ProbeScheduler) expireWaitersLocked(over func(deadline time.Time) bool) {
	for p, queue := range s.queues {
		s.queues[p] = slices.DeleteFunc(queue, func(w *probeWaiter) bool {
			if f := w.flight; f != nil {
				f.subscribers = slices.DeleteFunc(f.subscribers, func(sub *flightSubscriber) bool {
					expired := over(sub.queueDeadline)
					if expired {
						s.finishSubscriberLocked(sub, refusedProbe(ErrProbeQueueTimeout))
					}
					return expired
				})
				if len(f.subscribers) != 0 {
					return false
				}
			} else if !over(w.queueDeadline) {
				return false
			}
			s.totalQueued--
			s.refuseWaiterLocked(w, ErrProbeQueueTimeout)
			return true
		})
	}
}

func (s *ProbeScheduler) canAcquireConcurrencyLocked(keys []string) bool {
	if s.globalInFlight >= s.opts.MaxGlobalConcurrency {
		return false
	}
	for _, k := range keys {
		if s.inFlightByKey[k] >= s.opts.MaxPerKeyConcurrency {
			return false
		}
	}
	return true
}

func (s *ProbeScheduler) hasPendingDialLocked(keys []string) bool {
	return slices.ContainsFunc(keys, func(k string) bool { return s.pendingDialByKey[k] > 0 })
}

// spacingReadyAtLocked returns when the last start on any of keys is MinKeySpacing old, zero when
// none is recent.
func (s *ProbeScheduler) spacingReadyAtLocked(keys []string) (ready time.Time) {
	for _, k := range keys {
		if at, ok := s.lastStart[k]; ok && at.Add(s.opts.MinKeySpacing).After(ready) {
			ready = at.Add(s.opts.MinKeySpacing)
		}
	}
	return ready
}

func (s *ProbeScheduler) canAdmitNowLocked(w *probeWaiter, now time.Time) bool {
	return (!w.isPermit || len(s.permits) < maxExternalActivePermits) &&
		s.canAcquireConcurrencyLocked(w.keys) &&
		!s.hasPendingDialLocked(w.keys) &&
		!s.spacingReadyAtLocked(w.keys).After(now)
}

func (s *ProbeScheduler) acquireSlotsLocked(w *probeWaiter, now time.Time) *activeProbeSlot {
	slot := &activeProbeSlot{
		netGen:      s.netGen,
		outboundTag: w.outboundTag,
		baseKeys:    w.keys,
		allKeys:     slices.Clone(w.keys),
		speculative: w.speculativeIPs,
		pendingDial: w.trackDialStart && s.opts.MinKeySpacing > 0,
	}
	s.globalInFlight++
	for _, k := range w.keys {
		s.inFlightByKey[k]++
		if slot.pendingDial {
			s.pendingDialByKey[k]++
		}
		if !slot.pendingDial || !slices.Contains(slot.speculative, k) {
			s.lastStart[k] = now
		}
	}
	return slot
}

func (s *ProbeScheduler) releaseSlotsLocked(slot *activeProbeSlot) {
	if slot.released {
		return
	}
	slot.released = true
	s.clearPendingDialLocked(slot)
	s.globalInFlight--
	for _, k := range slot.allKeys {
		decrement(s.inFlightByKey, k)
	}
}

func (s *ProbeScheduler) dispatchLocked(now time.Time) {
	for s.globalInFlight < s.opts.MaxGlobalConcurrency {
		var eligible [probePriorityLevels]*probeWaiter
		chosen := -1
		for p, queue := range s.queues {
			if i := slices.IndexFunc(queue, func(w *probeWaiter) bool { return s.canAdmitNowLocked(w, now) }); i >= 0 {
				eligible[p], chosen = queue[i], p
			}
		}
		if chosen < 0 {
			return
		}
		// Grant a fairness slot to any lower-priority queue that has been bypassed UrgentBurstLimit times.
		for p := range chosen {
			if eligible[p] != nil && s.starveCount[p] >= DefaultProbeUrgentBurstLimit {
				chosen = p
				break
			}
		}
		// Update anti-starvation counters.
		s.starveCount[chosen] = 0
		for p := range chosen {
			if eligible[p] != nil {
				s.starveCount[p]++
			}
		}
		s.dequeueLocked(eligible[chosen])
		s.admitWaiterLocked(eligible[chosen], now)
	}
}

func (s *ProbeScheduler) admitWaiterLocked(w *probeWaiter, now time.Time) {
	adm := ProbeAdmission{
		AdmittedAt: now,
		QueueWait:  max(now.Sub(w.enqueuedAt), 0),
		scheduler:  s,
		slot:       s.acquireSlotsLocked(w, now),
	}
	if w.flight != nil {
		s.wg.Go(func() { s.executeFlight(w.flight, adm) })
		return
	}
	res := probeAdmissionResult{ProbeAdmission: adm, netCtx: s.netCtx}
	if w.isPermit {
		res.permitID, res.expiresAt = randomHex(16), now.Add(w.permitTTL)
		s.permits[res.permitID] = activePermit{slot: adm.slot, expiresAt: res.expiresAt}
	}
	w.resultCh <- res
}

// rearmTimerLocked wakes the loop when the next permit or wait ends or spacing lets a waiter start.
func (s *ProbeScheduler) rearmTimerLocked(now time.Time) {
	if s.closed {
		return
	}
	var next time.Time
	consider := func(at time.Time) {
		if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	considerSpacing := func(keys []string) {
		if ready := s.spacingReadyAtLocked(keys); ready.After(now) && !s.hasPendingDialLocked(keys) {
			consider(ready)
		}
	}
	for _, p := range s.permits {
		consider(p.expiresAt)
	}
	for _, dw := range s.dynamicWaiters {
		if s.inFlightByKey[dw.newKey] < s.opts.MaxPerKeyConcurrency {
			considerSpacing(dw.spacingKeys)
		}
	}
	for _, queue := range s.queues {
		for _, w := range queue {
			if w.flight == nil {
				consider(w.queueDeadline)
			} else {
				for _, sub := range w.flight.subscribers {
					consider(sub.queueDeadline)
				}
			}
			if s.canAcquireConcurrencyLocked(w.keys) {
				considerSpacing(w.keys)
			}
		}
	}
	if next.IsZero() {
		s.timer.Stop()
		return
	}
	s.timer.Reset(max(next.Sub(now), time.Nanosecond))
}

func randomHex(bytes int) string {
	b := make([]byte, bytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NormalizeProbeKey canonicalizes one host, SNI, or IP key for intersecting-key enforcement:
// case-insensitive ASCII lowercase, trimmed single trailing dot, canonical IP string (IPv4-mapped
// IPv6 unmapped). Rejects URLs, paths, ports, interface zones, credentials, and control characters.
func NormalizeProbeKey(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) > maxProbeKeyBytes {
		return "", false
	}
	host := s
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.Unmap().String(), true
	}
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return "", false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
			return "", false
		}
	}
	return s, true
}

func normalizeProbeKeysStrictOptional(raw []string) ([]string, error) {
	if len(raw) > maxProbeKeysPerRequest {
		return nil, fmt.Errorf("%w: keys count exceeds limit %d", ErrPolicyInvalid, maxProbeKeysPerRequest)
	}
	keys := make([]string, len(raw))
	for i, k := range raw {
		norm, ok := NormalizeProbeKey(k)
		if !ok {
			return nil, fmt.Errorf("%w: invalid probe key", ErrPolicyInvalid)
		}
		keys[i] = norm
	}
	slices.Sort(keys)
	return slices.Compact(keys), nil
}

// normalizeInternalProbeKeys drops what is no key; "outbound:<tag>", which a caller cannot name, is
// the key of an outbound without a host.
func normalizeInternalProbeKeys(raw []string) []string {
	var keys []string
	for _, k := range raw {
		norm, ok := NormalizeProbeKey(k)
		if !ok {
			norm = strings.ToLower(strings.TrimSpace(k))
			tag, internal := strings.CutPrefix(norm, hostlessKeyPrefix)
			if !internal || !isPlainText(tag) || len(norm) > maxProbeKeyBytes {
				continue
			}
		}
		if !slices.Contains(keys, norm) && len(keys) < maxInternalProbeKeys {
			keys = append(keys, norm)
		}
	}
	slices.Sort(keys)
	return keys
}

// DecodeProbeReserveRequest strictly decodes a closed reserveProbeStart JSON payload.
// Validation errors never echo caller-supplied values, keys, or URLs.
func DecodeProbeReserveRequest(raw json.RawMessage) (req ProbeReserveRequest, err error) {
	if len(raw) > maxProbeReservePayloadBytes || share.DecodeClosedJSON(raw, &req) != nil {
		return req, fmt.Errorf("%w: invalid reserveProbeStart payload", ErrPolicyInvalid)
	}
	_, _, _, _, err = validateProbeReserveRequest(req)
	return req, err
}

func validateProbeReserveTarget(target *ProbeReserveTarget) error {
	if target == nil {
		return fmt.Errorf("%w: target is required", ErrPolicyInvalid)
	}
	hasTag := target.OutboundTag != ""
	if hasTag == (target.Group != nil || target.Member != nil) {
		return fmt.Errorf("%w: target must specify either outboundTag or group and member", ErrPolicyInvalid)
	}
	if hasTag {
		if strings.TrimSpace(target.OutboundTag) == "" || len(target.OutboundTag) > maxProbeKeyBytes || !isPlainText(target.OutboundTag) {
			return fmt.Errorf("%w: invalid target.outboundTag", ErrPolicyInvalid)
		}
	} else if target.Group == nil || target.Member == nil || *target.Group < 0 || *target.Member < 0 {
		return fmt.Errorf("%w: invalid target group or member", ErrPolicyInvalid)
	}
	return nil
}

func validateProbeReserveRequest(req ProbeReserveRequest) ([]string, ProbePriority, time.Duration, time.Duration, error) {
	if !isPolicySessionID(req.Session) {
		return nil, 0, 0, 0, fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if err := validateProbeReserveTarget(req.Target); err != nil {
		return nil, 0, 0, 0, err
	}
	keys, err := normalizeProbeKeysStrictOptional(req.Keys)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	priority := ProbePriorityNormal
	if req.Priority != "" {
		p, ok := parseProbePriority(req.Priority)
		if !ok {
			return nil, 0, 0, 0, fmt.Errorf("%w: invalid priority", ErrPolicyInvalid)
		}
		priority = p
	}
	ttl := DefaultExternalReservationTTL
	if req.TTLMs != nil {
		if *req.TTLMs <= 0 || *req.TTLMs > maxExternalReservationRequestTTLMs {
			return nil, 0, 0, 0, fmt.Errorf("%w: ttlMs out of bounds", ErrPolicyInvalid)
		}
		ttl = min(time.Duration(*req.TTLMs)*time.Millisecond, MaxExternalReservationTTL)
	}
	maxWait := DefaultProbeMaxQueueWait
	if req.MaxQueueWaitMs != nil {
		if *req.MaxQueueWaitMs < 0 || *req.MaxQueueWaitMs > maxExternalQueueWaitRequestMs {
			return nil, 0, 0, 0, fmt.Errorf("%w: maxQueueWaitMs out of bounds", ErrPolicyInvalid)
		}
		maxWait = min(time.Duration(*req.MaxQueueWaitMs)*time.Millisecond, MaxExternalQueueWait)
	}
	return keys, priority, ttl, maxWait, nil
}

// DecodeProbeReleaseRequest strictly decodes a closed releaseProbeStart JSON payload.
// Validation errors never echo caller-supplied values or keys.
func DecodeProbeReleaseRequest(raw json.RawMessage) (req ProbeReleaseRequest, err error) {
	if len(raw) > maxProbeReservePayloadBytes || share.DecodeClosedJSON(raw, &req) != nil {
		return req, fmt.Errorf("%w: invalid releaseProbeStart payload", ErrPolicyInvalid)
	}
	return req, validateProbeReleaseRequest(req)
}

func validateProbeReleaseRequest(req ProbeReleaseRequest) error {
	if !isPolicySessionID(req.Session) {
		return fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if !isPlainText(req.PermitID) || strings.TrimSpace(req.PermitID) == "" || len(req.PermitID) > maxProbePermitIDBytes {
		return fmt.Errorf("%w: invalid permitId", ErrPolicyInvalid)
	}
	return nil
}

// ReserveProbeStart acquires an expiring start permit on the running core's shared ProbeScheduler,
// strictly validating that req.Target names an installed outbound or prepared policy member and
// merging the core's authoritative host/SNI/IP pacing keys so callers cannot bypass shared limits.
// After queue admission, it re-validates that the target handler and descriptor are still installed;
// if removed or changed across a concurrent reload/stop, it immediately releases the permit.
func ReserveProbeStart(ctx context.Context, req ProbeReserveRequest) (ProbeReserveResponse, error) {
	extraKeys, priority, ttl, maxQueueWait, err := validateProbeReserveRequest(req)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	sched, queued, err := resolvePermitTarget(req)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	resp, err := sched.reserve(ctx, queued.tag, queued.keys, extraKeys, priority, ttl, maxQueueWait)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	_, current, err := resolvePermitTarget(req)
	sameGroup := queued.group != "" && current.group == queued.group
	switch {
	case sameGroup && (errors.Is(err, ErrPolicyMemberUnavailable) || current.tag != queued.tag || current.handler != queued.handler):
		err = fmt.Errorf("%w: target policy member unavailable after reload", ErrPolicyMemberUnavailable)
	case err != nil || current.group != queued.group || current.handler != queued.handler || !slices.Equal(current.keys, queued.keys):
		err = fmt.Errorf("%w: target changed while reservation was queued", ErrPolicySessionChanged)
	default:
		return resp, nil
	}
	sched.release(resp.PermitID)
	return ProbeReserveResponse{}, err
}

// permitTarget is what a reservation is made for: an outbound in place, the keys its configuration
// paces it by, and the balancer of the group it was asked for through.
type permitTarget struct {
	group   string
	tag     string
	handler outbound.Handler
	keys    []string
}

// resolvePermitTarget finds the target of a reservation in the running core. An unavailable member
// is returned with its group and tag.
func resolvePermitTarget(req ProbeReserveRequest) (*ProbeScheduler, permitTarget, error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if !probeSessionActiveLocked(req.Session) {
		return nil, permitTarget{}, fmt.Errorf("%w: active core session does not match", ErrPolicySessionChanged)
	}
	manager := coreServer.Outbound
	found := permitTarget{tag: req.Target.OutboundTag}
	if req.Target.Group != nil {
		if corePolicy == nil || *req.Target.Group >= len(corePolicy.manifest.Groups) {
			return nil, permitTarget{}, fmt.Errorf("%w: target group out of bounds", ErrPolicyInvalid)
		}
		group := corePolicy.manifest.Groups[*req.Target.Group]
		if *req.Target.Member >= len(group.Members) {
			return nil, permitTarget{}, fmt.Errorf("%w: target member out of bounds", ErrPolicyInvalid)
		}
		member := group.Members[*req.Target.Member]
		found = permitTarget{group: group.Balancer, tag: member.Tag, handler: manager.GetHandler(member.Tag)}
		if !member.Prepared || !isUsablePolicyMemberHandler(found.handler) {
			return nil, found, fmt.Errorf("%w: target policy member is unavailable", ErrPolicyMemberUnavailable)
		}
	} else if found.handler = manager.GetHandler(found.tag); found.handler == nil {
		return nil, permitTarget{}, fmt.Errorf("%w: target outbound is not installed", ErrPolicyInvalid)
	}
	found.keys = coreProbeScheduler.staticDescriptorKeys(found.tag)
	if found.keys == nil && found.group == "" {
		return nil, permitTarget{}, fmt.Errorf("%w: target outbound is not installed", ErrPolicyInvalid)
	}
	return coreProbeScheduler, found, nil
}

func probeSessionActiveLocked(session string) bool {
	return coreServer != nil && coreServer.IsHealthy() && coreProbeScheduler != nil && session == coreSessionID
}

// ReleaseProbeStart idempotently releases an active external start permit on the running core's scheduler.
func ReleaseProbeStart(req ProbeReleaseRequest) (ProbeReleaseResponse, error) {
	if err := validateProbeReleaseRequest(req); err != nil {
		return ProbeReleaseResponse{}, err
	}
	coreServerMu.Lock()
	sched, active := coreProbeScheduler, probeSessionActiveLocked(req.Session)
	coreServerMu.Unlock()
	if !active {
		return ProbeReleaseResponse{}, fmt.Errorf("%w: active core session does not match", ErrPolicySessionChanged)
	}
	return ProbeReleaseResponse{Released: sched.release(req.PermitID)}, nil
}

// UpdateConfigDescriptorsVersioned refreshes the scheduler's in-memory outbound probe descriptors
// with a monotonic version guard so delayed callers carrying older configs can never overwrite
// newer descriptors.
func (s *ProbeScheduler) UpdateConfigDescriptorsVersioned(configJSON string, version uint64) {
	s.descMu.Lock()
	defer s.descMu.Unlock()
	if version < s.descVersion || (version == s.descVersion && configJSON == s.descConfig) {
		return
	}
	s.descVersion, s.descConfig = version, configJSON
	s.descriptors = extractOutboundProbeDescriptors(configJSON)
}

// staticDescriptorKeys returns the keys the outbound's configuration names, nil when it is unknown.
func (s *ProbeScheduler) staticDescriptorKeys(tag string) []string {
	s.descMu.RLock()
	defer s.descMu.RUnlock()
	return s.descriptors[tag].Keys
}

// OutboundDescriptorSnapshot returns both the static config descriptor keys and the
// dynamically enriched OutboundProbeDescriptor from one consistent descriptor read.
func (s *ProbeScheduler) OutboundDescriptorSnapshot(tag string) ([]string, OutboundProbeDescriptor, bool) {
	s.descMu.RLock()
	desc, ok := s.descriptors[tag]
	s.descMu.RUnlock()
	if !ok {
		return nil, desc, false
	}
	staticKeys := desc.Keys
	s.mu.Lock()
	desc.Keys, _ = s.enrichKeysWithDynamicIPsLocked(tag, staticKeys, nil)
	s.mu.Unlock()
	return staticKeys, desc, true
}

// OutboundDescriptor returns the in-memory probe descriptor for outbound tag, enriched with any
// dynamically resolved IP addresses observed for that outbound in the current network generation.
func (s *ProbeScheduler) OutboundDescriptor(tag string) (OutboundProbeDescriptor, bool) {
	_, desc, ok := s.OutboundDescriptorSnapshot(tag)
	return desc, ok
}

// extractOutboundProbeDescriptors describes every tagged outbound of a configuration and, under "",
// a default one without a tag; primaryTag is the tag of the default one.
func extractOutboundProbeDescriptors(configJSON string) (descriptors map[string]OutboundProbeDescriptor) {
	descriptors = make(map[string]OutboundProbeDescriptor)
	var root map[string]any
	if json.Unmarshal([]byte(configJSON), &root) != nil {
		return descriptors
	}
	outbounds, _ := foldedValue(root, "outbounds").([]any)
	byTag := make(map[string]map[string]any, len(outbounds))
	for _, item := range outbounds {
		if ob, ok := item.(map[string]any); ok {
			tag, _ := foldedString(ob, "tag")
			if tag != "" || len(byTag) == 0 {
				byTag[tag] = ob
			}
		}
	}
	globalHosts := make(map[string][]string)
	extractHostsFromMap(foldedObject(foldedObject(root, "dns"), "hosts"), globalHosts)
	perTagHosts := extractPerTagStaticDNSHosts(root)
	for tag, ob := range byTag {
		descriptors[tag] = buildOutboundProbeDescriptor(tag, ob, byTag, globalHosts, perTagHosts)
	}
	return descriptors
}

func foldedObject(obj map[string]any, want string) map[string]any {
	val, _ := foldedValue(obj, want).(map[string]any)
	return val
}

func extractHostsFromMap(hosts map[string]any, dst map[string][]string) {
	for key, val := range hosts {
		host, ok := NormalizeProbeKey(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(key), "full:"), "domain:"))
		if !ok {
			continue
		}
		values, isList := val.([]any)
		if !isList {
			values = []any{val}
		}
		for _, value := range values {
			text, _ := value.(string)
			if norm, ok := NormalizeProbeKey(text); ok && !slices.Contains(dst[host], norm) {
				dst[host] = append(dst[host], norm)
			}
		}
	}
}

func extractPerTagStaticDNSHosts(root map[string]any) map[string]map[string][]string {
	out := make(map[string]map[string][]string)
	addHosts := func(tag string, hosts map[string]any) {
		if tag != "" {
			if out[tag] == nil {
				out[tag] = make(map[string][]string)
			}
			extractHostsFromMap(hosts, out[tag])
		}
	}

	// 1. elarniFailoverHosts: { "<outboundTag>": { "<hostname>": "<ip>" | ["<ip>", ...] } }
	for tag, rawHosts := range foldedObject(root, "elarnifailoverhosts") {
		hosts, _ := rawHosts.(map[string]any)
		addHosts(tag, hosts)
	}

	// 2. elarniRuleSets.sets[*]: { "members": ["<tag>", ...], "dns": { "hosts": { ... } } }
	sets, _ := foldedValue(foldedObject(root, "elarnirulesets"), "sets").([]any)
	for _, rawSet := range sets {
		set, _ := rawSet.(map[string]any)
		hosts := foldedObject(foldedObject(set, "dns"), "hosts")
		members, _ := foldedValue(set, "members").([]any)
		for _, rawMember := range members {
			tag, _ := rawMember.(string)
			addHosts(tag, hosts)
		}
	}
	return out
}

func buildOutboundProbeDescriptor(
	tag string,
	ob map[string]any,
	byTag map[string]map[string]any,
	globalHosts map[string][]string,
	perTagHosts map[string]map[string][]string,
) OutboundProbeDescriptor {
	word := func(obj map[string]any, key, fallback string) string {
		text, _ := foldedString(obj, key)
		return cmp.Or(strings.ToLower(strings.TrimSpace(text)), fallback)
	}
	stream := foldedObject(ob, "streamsettings")

	var keys []string
	add := func(key string) {
		if !slices.Contains(keys, key) && len(keys) < maxInternalProbeKeys {
			keys = append(keys, key)
		}
	}

	// Collect all primary host/address/SNI keys first across the outbound + dialerProxy chain,
	// then expand static DNS / elarniFailoverHosts / elarniRuleSets mappings, so primary host,
	// shared SNI, and resolved IPs are never discarded.
	var chainTags []string
	for next, cur := tag, ob; cur != nil && !slices.Contains(chainTags, next); cur = byTag[next] {
		chainTags = append(chainTags, next)
		collectOutboundKeys(cur, func(raw string) {
			candidate := strings.TrimSpace(raw)
			if host, _, err := net.SplitHostPort(candidate); err == nil && host != "" {
				candidate = host
			}
			if norm, ok := NormalizeProbeKey(candidate); ok {
				add(norm)
			}
		})
		next, _ = foldedString(foldedObject(foldedObject(cur, "streamsettings"), "sockopt"), "dialerproxy")
		if next == "" {
			break
		}
	}
	for depth, start := 0, 0; depth < 8 && start < len(keys); depth++ {
		hosts := keys[start:]
		start = len(keys)
		for _, host := range hosts {
			for _, ip := range globalHosts[host] {
				add(ip)
			}
			for _, chainTag := range chainTags {
				for _, ip := range perTagHosts[chainTag][host] {
					add(ip)
				}
			}
		}
	}
	slices.Sort(keys)
	if len(keys) == 0 {
		keys = []string{hostlessKeyPrefix + cmp.Or(strings.ToLower(tag), "__default__")}
	}

	return OutboundProbeDescriptor{
		Tag:                     tag,
		Keys:                    keys,
		EffectiveServerIdentity: computeOutboundEffectiveIdentity(ob),
		Transport:               word(ob, "protocol", "") + "|" + word(stream, "network", "tcp") + "|" + word(stream, "security", "none"),
	}
}

func collectOutboundKeys(ob map[string]any, addKey func(string)) {
	add := func(obj map[string]any, fields ...string) {
		for _, field := range fields {
			text, _ := foldedString(obj, field)
			addKey(text)
		}
	}
	settings := foldedObject(ob, "settings")
	add(settings, "address", "redirect", "servername")
	for _, listKey := range []string{"vnext", "servers", "peers"} {
		items, _ := foldedValue(settings, listKey).([]any)
		for _, item := range items {
			entry, _ := item.(map[string]any)
			add(entry, "address", "endpoint")
		}
	}
	for stream := foldedObject(ob, "streamsettings"); stream != nil; {
		add(foldedObject(stream, "realitysettings"), "servername")
		add(foldedObject(stream, "tlssettings"), "servername")
		stream = foldedObject(foldedObject(foldedObject(stream, "xhttpsettings"), "extra"), "downloadsettings")
		add(stream, "address")
	}
}

// computeOutboundEffectiveIdentity hashes the canonical outbound configuration without its tag
// so identical physical endpoints across F1 owners share an in-memory identity token while differing
// credentials, endpoints, or stream settings remain strictly distinct. Never exposed externally.
func computeOutboundEffectiveIdentity(ob map[string]any) string {
	untagged := maps.Clone(ob)
	maps.DeleteFunc(untagged, func(key string, _ any) bool {
		folded, _ := share.FoldJSONKey(key)
		return folded == "tag"
	})
	raw, err := json.Marshal(untagged)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
