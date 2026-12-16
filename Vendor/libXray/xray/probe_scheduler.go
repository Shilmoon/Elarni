package xray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/xtls/libxray/share"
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

	// ProbeGlobalConcurrencyIOS, ProbeGlobalConcurrencyAndroid, ProbeGlobalConcurrencyDesktop
	// match the Plan §2.2 admission limits table.
	ProbeGlobalConcurrencyIOS     = 2
	ProbeGlobalConcurrencyAndroid = 4
	ProbeGlobalConcurrencyDesktop = 8

	maxAllowedGlobalConcurrency = 16
	maxAllowedPerKeyConcurrency = 8

	// DefaultExternalReservationTTL and MaxExternalReservationTTL bound expiring external permits.
	DefaultExternalReservationTTL      = 10 * time.Second
	MaxExternalReservationTTL          = 30 * time.Second
	MaxExternalQueueWait               = 30 * time.Second
	maxExternalReservationRequestTTLMs = 120_000
	maxExternalQueueWaitRequestMs      = 120_000
	maxExternalActivePermits           = 64
	maxProbeKeysPerRequest             = 16
	maxProbeKeyBytes                   = 253
	maxProbeReservePayloadBytes        = 16 * 1024
	maxProbePermitIDBytes              = 128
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

// ProbeDeviceClass identifies the platform concurrency class from Plan §2.2.
type ProbeDeviceClass string

const (
	ProbeDeviceClassIOS     ProbeDeviceClass = "ios"
	ProbeDeviceClassAndroid ProbeDeviceClass = "android"
	ProbeDeviceClassDesktop ProbeDeviceClass = "desktop"
	ProbeDeviceClassCLI     ProbeDeviceClass = "cli"
)

// DefaultProbeDeviceClass returns the default device concurrency class for the current GOOS.
func DefaultProbeDeviceClass() ProbeDeviceClass {
	switch runtime.GOOS {
	case "ios":
		return ProbeDeviceClassIOS
	case "android":
		return ProbeDeviceClassAndroid
	default:
		return ProbeDeviceClassDesktop
	}
}

// ProbeGlobalConcurrencyForDeviceClass returns the Plan §2.2 simultaneous probe cap for class.
func ProbeGlobalConcurrencyForDeviceClass(class ProbeDeviceClass) (int, error) {
	switch class {
	case ProbeDeviceClassIOS:
		return ProbeGlobalConcurrencyIOS, nil
	case ProbeDeviceClassAndroid:
		return ProbeGlobalConcurrencyAndroid, nil
	case ProbeDeviceClassDesktop, ProbeDeviceClassCLI:
		return ProbeGlobalConcurrencyDesktop, nil
	default:
		return 0, fmt.Errorf("%w: unsupported probe device class %q", ErrPolicyInvalid, class)
	}
}

// ProbeClock abstracts time and timers so tests can drive ProbeScheduler deterministically.
type ProbeClock interface {
	Now() time.Time
	NewTimer(d time.Duration) ProbeTimer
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

// ProbeType distinguishes ordinary probes from 96,000-byte stall-confirmation transfer checks.
type ProbeType string

const (
	ProbeTypeOrdinary ProbeType = "ordinary"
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
	return c.EffectiveServerIdentity != "" &&
		c.ProbeTarget != "" &&
		(c.ProbeType == ProbeTypeOrdinary || c.ProbeType == ProbeTypeTransfer)
}

// ProbeRequest describes one core-owned probe scheduled through ProbeScheduler.
type ProbeRequest struct {
	Keys           []string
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
	// OnAdmitted, when set, is invoked once admission is granted and before execution starts.
	OnAdmitted func(ProbeAdmission)
}

// ProbeAdmission carries admission timing metadata for an admitted probe.
type ProbeAdmission struct {
	AdmittedAt        time.Time
	QueueWait         time.Duration
	NetworkGeneration uint64
}

// ProbeRunResult is returned by the caller's probe execution callback.
type ProbeRunResult struct {
	Outcome         ProbeOutcome
	TransferVerdict string
	TransferBytes   int64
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
	TransferBytes   int64
	Coalesced       bool
	ReusedSample    bool
	Err             error
}

// ProbeSchedulerOptions configures a ProbeScheduler instance.
type ProbeSchedulerOptions struct {
	SessionID                string
	DeviceClass              ProbeDeviceClass
	MaxGlobalConcurrency     int
	MaxPerKeyConcurrency     int
	MinKeySpacing            time.Duration
	AllowZeroSpacing         bool
	DefaultNetworkTimeout    time.Duration
	DefaultMaxQueueWait      time.Duration
	FreshSampleTTL           time.Duration
	DisableSampleCache       bool
	UrgentBurstLimit         int
	MaxQueueDepth            int
	MaxCachedSamples         int
	InitialNetworkGeneration uint64
	Clock                    ProbeClock
}

// DefaultProbeSchedulerOptions returns production defaults bound to sessionID and netGen.
func DefaultProbeSchedulerOptions(sessionID string, netGen uint64) ProbeSchedulerOptions {
	class := DefaultProbeDeviceClass()
	globalCap, err := ProbeGlobalConcurrencyForDeviceClass(class)
	if err != nil {
		globalCap = ProbeGlobalConcurrencyDesktop
	}
	return ProbeSchedulerOptions{
		SessionID:                sessionID,
		DeviceClass:              class,
		MaxGlobalConcurrency:     globalCap,
		MaxPerKeyConcurrency:     DefaultProbePerKeyConcurrency,
		MinKeySpacing:            DefaultProbeKeySpacing,
		DefaultNetworkTimeout:    DefaultProbeNetworkTimeout,
		DefaultMaxQueueWait:      DefaultProbeMaxQueueWait,
		FreshSampleTTL:           DefaultProbeFreshSampleTTL,
		UrgentBurstLimit:         DefaultProbeUrgentBurstLimit,
		MaxQueueDepth:            DefaultProbeMaxQueueDepth,
		MaxCachedSamples:         DefaultProbeMaxCachedSamples,
		InitialNetworkGeneration: netGen,
		Clock:                    realProbeClock{},
	}
}

// ProbeSchedulerStats exposes secret-free diagnostic counters for tests and observability.
type ProbeSchedulerStats struct {
	Queued            int
	InFlight          int
	ActivePermits     int
	CachedSamples     int
	NetworkGeneration uint64
}

// ProbeReserveRequest is the closed JSON contract for reserveProbeStart.
type ProbeReserveRequest struct {
	Session           string   `json:"session"`
	NetworkGeneration uint64   `json:"networkGeneration"`
	Keys              []string `json:"keys"`
	Priority          string   `json:"priority,omitempty"`
	TTLMs             *int64   `json:"ttlMs,omitempty"`
	MaxQueueWaitMs    *int64   `json:"maxQueueWaitMs,omitempty"`
}

// ProbeReserveResponse is the secret-free response returned by reserveProbeStart.
type ProbeReserveResponse struct {
	PermitID          string `json:"permitId"`
	Session           string `json:"session"`
	NetworkGeneration uint64 `json:"networkGeneration"`
	AdmittedAtMs      int64  `json:"admittedAtMs"`
	ExpiresAtMs       int64  `json:"expiresAtMs"`
	TTLMs             int64  `json:"ttlMs"`
	QueueWaitMs       int64  `json:"queueWaitMs"`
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

type probeWaitQueue struct {
	head *probeWaiter
	tail *probeWaiter
	len  int
}

func (q *probeWaitQueue) push(w *probeWaiter) {
	w.prev = q.tail
	w.next = nil
	if q.tail != nil {
		q.tail.next = w
	} else {
		q.head = w
	}
	q.tail = w
	w.inQueue = true
	q.len++
}

func (q *probeWaitQueue) remove(w *probeWaiter) {
	if !w.inQueue {
		return
	}
	if w.prev != nil {
		w.prev.next = w.next
	} else {
		q.head = w.next
	}
	if w.next != nil {
		w.next.prev = w.prev
	} else {
		q.tail = w.prev
	}
	w.prev = nil
	w.next = nil
	w.inQueue = false
	q.len--
}

type probeAdmissionResult struct {
	admittedAt time.Time
	queueWait  time.Duration
	netGen     uint64
	netCtx     context.Context
	permitID   string
	expiresAt  time.Time
	ttl        time.Duration
	err        error
}

type probeWaiter struct {
	priority      ProbePriority
	keys          []string
	netGen        uint64
	enqueuedAt    time.Time
	queueDeadline time.Time
	resultCh      chan probeAdmissionResult
	isPermit      bool
	permitTTL     time.Duration
	flight        *inFlightProbe

	inQueue bool
	prev    *probeWaiter
	next    *probeWaiter
}

type flightSubscriber struct {
	enqueuedAt    time.Time
	queueDeadline time.Time
	errCh         chan error
	onAdmitted    func(ProbeAdmission)
	active        bool
}

type inFlightProbe struct {
	compat         ProbeCompatibility
	keys           []string
	cacheable      bool
	networkTimeout time.Duration
	netGen         uint64
	fn             func(context.Context, ProbeAdmission) ProbeRunResult

	waiter      *probeWaiter
	subscribers []*flightSubscriber

	admitted   bool
	admittedAt time.Time
	queueWait  time.Duration
	admittedCh chan struct{}

	cancelCtx context.Context
	cancelFn  context.CancelCauseFunc

	done     chan struct{}
	finished bool
	result   ProbeResult
}

type activePermit struct {
	id        string
	keys      []string
	netGen    uint64
	expiresAt time.Time
}

type cachedProbeSample struct {
	key       ProbeCompatibility
	result    ProbeResult
	sampledAt time.Time
	expiresAt time.Time
}

// ProbeScheduler is the single core-owned scheduler enforcing 500 ms intersecting-key spacing,
// per-key and global concurrency caps, priority without starvation, separate queue/network
// timeouts, in-flight coalescing, fresh sample reuse, and expiring external reservations.
type ProbeScheduler struct {
	opts  ProbeSchedulerOptions
	clock ProbeClock

	mu             sync.Mutex
	closed         bool
	sessionCtx     context.Context
	sessionCancel  context.CancelCauseFunc
	netGen         uint64
	netCtx         context.Context
	netCancel      context.CancelCauseFunc
	globalInFlight int
	inFlightByKey  map[string]int
	lastStart      map[string]time.Time
	queues         [probePriorityLevels]probeWaitQueue
	starveCount    [probePriorityLevels]int
	totalQueued    int
	permits        map[string]*activePermit
	inFlight       map[ProbeCompatibility]*inFlightProbe
	samples        map[ProbeCompatibility]*cachedProbeSample
	sampleOrder    []ProbeCompatibility

	timer      ProbeTimer
	timerArmed bool
	stopCh     chan struct{}
	loopDone   chan struct{}
	wg         sync.WaitGroup

	descMu      sync.RWMutex
	descConfig  string
	descriptors map[string]OutboundProbeDescriptor
}

// NewProbeScheduler creates and starts a ProbeScheduler with validated options.
func NewProbeScheduler(opts ProbeSchedulerOptions) *ProbeScheduler {
	if opts.DeviceClass == "" {
		opts.DeviceClass = DefaultProbeDeviceClass()
	}
	if opts.MaxGlobalConcurrency <= 0 {
		if capForClass, err := ProbeGlobalConcurrencyForDeviceClass(opts.DeviceClass); err == nil {
			opts.MaxGlobalConcurrency = capForClass
		} else {
			opts.MaxGlobalConcurrency = ProbeGlobalConcurrencyDesktop
		}
	}
	opts.MaxGlobalConcurrency = min(max(opts.MaxGlobalConcurrency, 1), maxAllowedGlobalConcurrency)
	if opts.MaxPerKeyConcurrency <= 0 {
		opts.MaxPerKeyConcurrency = DefaultProbePerKeyConcurrency
	}
	opts.MaxPerKeyConcurrency = min(max(opts.MaxPerKeyConcurrency, 1), maxAllowedPerKeyConcurrency)
	if opts.MinKeySpacing < 0 {
		opts.MinKeySpacing = 0
	} else if opts.MinKeySpacing == 0 && !opts.AllowZeroSpacing {
		opts.MinKeySpacing = DefaultProbeKeySpacing
	}
	if opts.DefaultNetworkTimeout <= 0 {
		opts.DefaultNetworkTimeout = DefaultProbeNetworkTimeout
	}
	if opts.DefaultMaxQueueWait <= 0 {
		opts.DefaultMaxQueueWait = DefaultProbeMaxQueueWait
	}
	if opts.FreshSampleTTL <= 0 && !opts.DisableSampleCache {
		opts.FreshSampleTTL = DefaultProbeFreshSampleTTL
	}
	if opts.UrgentBurstLimit <= 0 {
		opts.UrgentBurstLimit = DefaultProbeUrgentBurstLimit
	}
	if opts.MaxQueueDepth <= 0 {
		opts.MaxQueueDepth = DefaultProbeMaxQueueDepth
	}
	if opts.MaxCachedSamples <= 0 {
		opts.MaxCachedSamples = DefaultProbeMaxCachedSamples
	}
	if opts.Clock == nil {
		opts.Clock = realProbeClock{}
	}

	sessionCtx, sessionCancel := context.WithCancelCause(context.Background())
	netCtx, netCancel := context.WithCancelCause(sessionCtx)
	timer := opts.Clock.NewTimer(time.Hour)
	timer.Stop()

	s := &ProbeScheduler{
		opts:          opts,
		clock:         opts.Clock,
		sessionCtx:    sessionCtx,
		sessionCancel: sessionCancel,
		netGen:        opts.InitialNetworkGeneration,
		netCtx:        netCtx,
		netCancel:     netCancel,
		inFlightByKey: make(map[string]int),
		lastStart:     make(map[string]time.Time),
		permits:       make(map[string]*activePermit),
		inFlight:      make(map[ProbeCompatibility]*inFlightProbe),
		samples:       make(map[ProbeCompatibility]*cachedProbeSample),
		timer:         timer,
		stopCh:        make(chan struct{}),
		loopDone:      make(chan struct{}),
		descriptors:   make(map[string]OutboundProbeDescriptor),
	}
	go s.loop()
	return s
}

func (s *ProbeScheduler) loop() {
	defer close(s.loopDone)
	for {
		select {
		case <-s.stopCh:
			return
		case <-s.timer.C():
			s.mu.Lock()
			if !s.closed {
				s.timerArmed = false
				s.processLocked(s.clock.Now())
			}
			s.mu.Unlock()
		}
	}
}

// Clock returns the scheduler's clock.
func (s *ProbeScheduler) Clock() ProbeClock { return s.clock }

// Now returns the current time on the scheduler's clock.
func (s *ProbeScheduler) Now() time.Time { return s.clock.Now() }

// SessionID returns the session ID bound to this scheduler.
func (s *ProbeScheduler) SessionID() string { return s.opts.SessionID }

// MinKeySpacing returns the configured minimum intersecting-key spacing.
func (s *ProbeScheduler) MinKeySpacing() time.Duration { return s.opts.MinKeySpacing }

// NetworkGeneration returns the scheduler's current network/path generation.
func (s *ProbeScheduler) NetworkGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.netGen
}

// Stats returns secret-free counts of queued, in-flight, permit, and cached entries.
func (s *ProbeScheduler) Stats() ProbeSchedulerStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ProbeSchedulerStats{
		Queued:            s.totalQueued,
		InFlight:          s.globalInFlight,
		ActivePermits:     len(s.permits),
		CachedSamples:     len(s.samples),
		NetworkGeneration: s.netGen,
	}
}

// Stop cancels all queued and in-flight probes, invalidates all external permits, stops the
// scheduler timer loop, and waits for all scheduler-owned goroutines to exit.
func (s *ProbeScheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.loopDone
		s.wg.Wait()
		return
	}
	s.closed = true
	s.timer.Stop()
	s.timerArmed = false
	s.failAllQueuedLocked(ErrProbeSchedulerClosed)
	s.clearAllPermitsLocked()
	s.clearSamplesLocked()
	s.inFlight = make(map[ProbeCompatibility]*inFlightProbe)
	netCancel := s.netCancel
	sessionCancel := s.sessionCancel
	close(s.stopCh)
	s.mu.Unlock()

	netCancel(ErrProbeSchedulerClosed)
	sessionCancel(ErrProbeSchedulerClosed)
	<-s.loopDone
	s.wg.Wait()
}

// Close aliases Stop so ProbeScheduler satisfies io.Closer-style teardown patterns.
func (s *ProbeScheduler) Close() error {
	s.Stop()
	return nil
}

// NotifyNetworkChanged advances the network generation, cancels all queued and in-flight probes
// from the old path, invalidates old-path external permits, and clears stale cached samples.
func (s *ProbeScheduler) NotifyNetworkChanged() uint64 {
	s.mu.Lock()
	if s.closed {
		gen := s.netGen
		s.mu.Unlock()
		return gen
	}
	gen, oldCancel := s.advanceNetworkGenerationLocked(s.netGen + 1)
	s.mu.Unlock()
	if oldCancel != nil {
		oldCancel(ErrProbeNetworkChanged)
	}
	return gen
}

// SyncNetworkGeneration advances the network generation to at least targetGen (always advancing
// monotonically by at least 1 when notified of a socket path change).
func (s *ProbeScheduler) SyncNetworkGeneration(targetGen uint64) uint64 {
	s.mu.Lock()
	if s.closed {
		gen := s.netGen
		s.mu.Unlock()
		return gen
	}
	next := max(targetGen, s.netGen+1)
	gen, oldCancel := s.advanceNetworkGenerationLocked(next)
	s.mu.Unlock()
	if oldCancel != nil {
		oldCancel(ErrProbeNetworkChanged)
	}
	return gen
}

func (s *ProbeScheduler) advanceNetworkGenerationLocked(next uint64) (uint64, context.CancelCauseFunc) {
	s.netGen = next
	oldCancel := s.netCancel
	s.netCtx, s.netCancel = context.WithCancelCause(s.sessionCtx)
	s.failAllQueuedLocked(ErrProbeNetworkChanged)
	s.clearAllPermitsLocked()
	s.clearSamplesLocked()
	s.inFlight = make(map[ProbeCompatibility]*inFlightProbe)
	s.rearmTimerLocked(s.clock.Now())
	return s.netGen, oldCancel
}

func (s *ProbeScheduler) failAllQueuedLocked(err error) {
	for p := range probePriorityLevels {
		for s.queues[p].head != nil {
			w := s.queues[p].head
			s.queues[p].remove(w)
			s.totalQueued--
			if w.flight != nil {
				s.failQueuedFlightLocked(w.flight, err)
			} else {
				trySendAdmission(w.resultCh, probeAdmissionResult{err: err})
			}
		}
		s.starveCount[p] = 0
	}
}

func (s *ProbeScheduler) failQueuedFlightLocked(f *inFlightProbe, err error) {
	if existing, ok := s.inFlight[f.compat]; ok && existing == f {
		delete(s.inFlight, f.compat)
	}
	outcome, _ := ClassifyProbeSchedulerError(err)
	f.result = ProbeResult{Outcome: outcome, Err: err}
	f.finished = true
	for _, sub := range f.subscribers {
		if sub.active {
			sub.active = false
			trySendErr(sub.errCh, err)
		}
	}
	select {
	case <-f.done:
	default:
		close(f.done)
	}
	if f.cancelFn != nil {
		f.cancelFn(err)
	}
}

func (s *ProbeScheduler) clearAllPermitsLocked() {
	for id, p := range s.permits {
		s.releaseSlotsLocked(p.keys)
		delete(s.permits, id)
	}
}

func (s *ProbeScheduler) clearSamplesLocked() {
	clear(s.samples)
	s.sampleOrder = s.sampleOrder[:0]
}

// Run executes a core-owned probe through the shared scheduler.
// Admission wait is measured strictly separately from req.NetworkTimeout; the network timeout
// begins only after admission is granted.
func (s *ProbeScheduler) Run(parent context.Context, req ProbeRequest, fn func(context.Context, ProbeAdmission) ProbeRunResult) ProbeResult {
	if parent == nil {
		parent = context.Background()
	}
	if fn == nil {
		return ProbeResult{Outcome: ProbeOutcomeInconclusive, Err: errors.New("nil probe callback")}
	}
	if err := parent.Err(); err != nil {
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, err)}
	}

	keys, err := normalizeInternalProbeKeys(req.Keys)
	if err != nil {
		return ProbeResult{Outcome: ProbeOutcomeInconclusive, Err: err}
	}
	priority := clampProbePriority(req.Priority)
	netTimeout := req.NetworkTimeout
	if netTimeout <= 0 {
		netTimeout = s.opts.DefaultNetworkTimeout
	}
	maxQueueWait := req.MaxQueueWait
	if maxQueueWait <= 0 {
		maxQueueWait = s.opts.DefaultMaxQueueWait
	}
	if req.BypassCoalesce {
		req.BypassCache = true
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeSchedulerClosed}
	}
	now := s.clock.Now()
	s.processLocked(now)

	if req.ExpectNetworkGeneration != nil && *req.ExpectNetworkGeneration != s.netGen {
		s.mu.Unlock()
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeNetworkChanged}
	}
	compat := req.Compat
	if compat.NetworkGeneration == 0 {
		compat.NetworkGeneration = s.netGen
	} else if compat.NetworkGeneration != s.netGen {
		s.mu.Unlock()
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: ErrProbeNetworkChanged}
	}
	cacheable := compat.isCacheable() && !s.opts.DisableSampleCache

	// 1. Fresh compatible sample reuse.
	if cacheable && !req.BypassCache {
		if sample, ok := s.samples[compat]; ok {
			if !now.After(sample.expiresAt) {
				reused := sample.result
				reused.QueueWait = 0
				reused.ReusedSample = true
				reused.Coalesced = false
				s.mu.Unlock()
				return reused
			}
			delete(s.samples, compat)
		}
	}

	// 2. Coalesced in-flight path (when cacheable and coalescing is allowed).
	if cacheable && !req.BypassCoalesce {
		sub := &flightSubscriber{
			enqueuedAt: now,
			errCh:      make(chan error, 1),
			onAdmitted: req.OnAdmitted,
			active:     true,
		}
		if maxQueueWait > 0 {
			sub.queueDeadline = now.Add(maxQueueWait)
		}
		if existing, ok := s.inFlight[compat]; ok && !existing.finished {
			existing.subscribers = append(existing.subscribers, sub)
			// Avoid priority inversion: promote a still-queued flight if a higher-priority caller joins.
			if !existing.admitted && existing.waiter != nil && existing.waiter.inQueue {
				if priority > existing.waiter.priority {
					s.queues[existing.waiter.priority].remove(existing.waiter)
					existing.waiter.priority = priority
					s.queues[priority].push(existing.waiter)
				}
				if sub.queueDeadline.IsZero() || (!existing.waiter.queueDeadline.IsZero() && sub.queueDeadline.After(existing.waiter.queueDeadline)) {
					existing.waiter.queueDeadline = sub.queueDeadline
				}
				s.processLocked(now)
			}
			admittedAlready := existing.admitted
			adm := ProbeAdmission{
				AdmittedAt:        existing.admittedAt,
				QueueWait:         0,
				NetworkGeneration: existing.netGen,
			}
			s.mu.Unlock()
			if admittedAlready && sub.onAdmitted != nil {
				sub.onAdmitted(adm)
			}
			return s.waitForFlight(parent, existing, sub, false)
		}

		if s.totalQueued >= s.opts.MaxQueueDepth {
			s.mu.Unlock()
			return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}
		}

		cancelCtx, cancelFn := context.WithCancelCause(s.netCtx)
		f := &inFlightProbe{
			compat:         compat,
			keys:           keys,
			cacheable:      true,
			networkTimeout: netTimeout,
			netGen:         s.netGen,
			fn:             fn,
			subscribers:    []*flightSubscriber{sub},
			admittedCh:     make(chan struct{}),
			cancelCtx:      cancelCtx,
			cancelFn:       cancelFn,
			done:           make(chan struct{}),
		}
		w := &probeWaiter{
			priority:      priority,
			keys:          keys,
			netGen:        s.netGen,
			enqueuedAt:    now,
			queueDeadline: sub.queueDeadline,
			flight:        f,
		}
		f.waiter = w
		s.inFlight[compat] = f
		s.queues[priority].push(w)
		s.totalQueued++
		s.processLocked(now)
		s.mu.Unlock()
		return s.waitForFlight(parent, f, sub, true)
	}

	// 3. Direct non-coalesced execution path (runs inline on caller's goroutine once admitted).
	if s.totalQueued >= s.opts.MaxQueueDepth {
		s.mu.Unlock()
		return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}
	}
	w := &probeWaiter{
		priority:   priority,
		keys:       keys,
		netGen:     s.netGen,
		enqueuedAt: now,
		resultCh:   make(chan probeAdmissionResult, 1),
	}
	if maxQueueWait > 0 {
		w.queueDeadline = now.Add(maxQueueWait)
	}
	s.queues[priority].push(w)
	s.totalQueued++
	s.processLocked(now)
	s.mu.Unlock()

	admRes, ok := s.awaitDirectAdmission(parent, w)
	if !ok {
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, parent.Err())}
	}
	if admRes.err != nil {
		outcome, _ := ClassifyProbeSchedulerError(admRes.err)
		return ProbeResult{Outcome: outcome, Err: admRes.err}
	}

	adm := ProbeAdmission{
		AdmittedAt:        admRes.admittedAt,
		QueueWait:         admRes.queueWait,
		NetworkGeneration: admRes.netGen,
	}
	if req.OnAdmitted != nil {
		req.OnAdmitted(adm)
	}

	res := s.executeInline(parent, admRes.netCtx, adm, keys, netTimeout, fn)

	s.mu.Lock()
	s.releaseSlotsLocked(keys)
	if cacheable && !s.closed && adm.NetworkGeneration == s.netGen && shouldCacheProbeOutcome(res.Outcome) {
		s.storeSampleLocked(compat, res, res.CompletedAt)
	}
	if !s.closed {
		s.processLocked(s.clock.Now())
	}
	s.mu.Unlock()
	return res
}

func (s *ProbeScheduler) awaitDirectAdmission(parent context.Context, w *probeWaiter) (probeAdmissionResult, bool) {
	select {
	case res := <-w.resultCh:
		return res, true
	case <-parent.Done():
		s.mu.Lock()
		if w.inQueue {
			s.queues[w.priority].remove(w)
			s.totalQueued--
			if !s.closed {
				s.rearmTimerLocked(s.clock.Now())
			}
			s.mu.Unlock()
			return probeAdmissionResult{}, false
		}
		s.mu.Unlock()
		// Admitted concurrently with parent cancellation; drain and immediately release slot/permit.
		res := <-w.resultCh
		if res.err == nil {
			s.mu.Lock()
			if w.isPermit && res.permitID != "" {
				if p, exists := s.permits[res.permitID]; exists {
					delete(s.permits, res.permitID)
					s.releaseSlotsLocked(p.keys)
				}
			} else if !w.isPermit {
				s.releaseSlotsLocked(w.keys)
			}
			if !s.closed {
				s.processLocked(s.clock.Now())
			}
			s.mu.Unlock()
		}
		return probeAdmissionResult{}, false
	}
}

func (s *ProbeScheduler) waitForFlight(parent context.Context, f *inFlightProbe, sub *flightSubscriber, isLeader bool) ProbeResult {
	// Phase 1: wait for admission, completion, queue timeout, or caller cancellation.
	select {
	case <-f.done:
		return finalizeFlightResult(f, sub, isLeader)
	case err := <-sub.errCh:
		outcome, _ := ClassifyProbeSchedulerError(err)
		return ProbeResult{Outcome: outcome, Err: err}
	case <-parent.Done():
		s.detachFlightSubscriber(f, sub)
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, parent.Err())}
	case <-f.admittedCh:
	}

	// Phase 2: flight is admitted and running; queue timeout no longer applies.
	select {
	case <-f.done:
		return finalizeFlightResult(f, sub, isLeader)
	case <-parent.Done():
		s.detachFlightSubscriber(f, sub)
		return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, parent.Err())}
	}
}

func finalizeFlightResult(f *inFlightProbe, sub *flightSubscriber, isLeader bool) ProbeResult {
	res := f.result
	res.Coalesced = !isLeader
	res.ReusedSample = false
	if !isLeader && !f.admittedAt.IsZero() && !sub.enqueuedAt.IsZero() {
		qw := f.admittedAt.Sub(sub.enqueuedAt)
		if qw < 0 {
			qw = 0
		}
		res.QueueWait = qw
	}
	return res
}

func (s *ProbeScheduler) detachFlightSubscriber(f *inFlightProbe, sub *flightSubscriber) {
	s.mu.Lock()
	sub.active = false
	remaining := 0
	for _, other := range f.subscribers {
		if other.active {
			remaining++
		}
	}
	if remaining > 0 {
		s.mu.Unlock()
		return
	}
	if existing, ok := s.inFlight[f.compat]; ok && existing == f {
		delete(s.inFlight, f.compat)
	}
	if !f.admitted && f.waiter != nil && f.waiter.inQueue {
		s.queues[f.waiter.priority].remove(f.waiter)
		s.totalQueued--
		f.finished = true
		select {
		case <-f.done:
		default:
			close(f.done)
		}
		if !s.closed {
			s.rearmTimerLocked(s.clock.Now())
		}
	}
	cancelFn := f.cancelFn
	s.mu.Unlock()
	if cancelFn != nil {
		cancelFn(ErrProbeCancelled)
	}
}

func (s *ProbeScheduler) executeFlight(f *inFlightProbe, onAdmitted []func(ProbeAdmission)) {
	defer s.wg.Done()
	defer f.cancelFn(nil)

	adm := ProbeAdmission{
		AdmittedAt:        f.admittedAt,
		QueueWait:         f.queueWait,
		NetworkGeneration: f.netGen,
	}
	for _, cb := range onAdmitted {
		cb(adm)
	}
	probeCtx, cancelTimeout := withClockTimeout(f.cancelCtx, s.clock, f.networkTimeout, errProbeNetworkTimeout)
	runRes := f.fn(probeCtx, adm)
	cancelTimeout()

	completedAt := s.clock.Now()
	res := buildProbeResult(f.cancelCtx, probeCtx, adm, completedAt, runRes)

	s.mu.Lock()
	s.releaseSlotsLocked(f.keys)
	if existing, ok := s.inFlight[f.compat]; ok && existing == f {
		delete(s.inFlight, f.compat)
	}
	if f.cacheable && !s.closed && f.netGen == s.netGen && shouldCacheProbeOutcome(res.Outcome) {
		s.storeSampleLocked(f.compat, res, completedAt)
	}
	f.result = res
	f.finished = true
	close(f.done)
	if !s.closed {
		s.processLocked(completedAt)
	}
	s.mu.Unlock()
}

func (s *ProbeScheduler) executeInline(
	parent, netCtx context.Context,
	adm ProbeAdmission,
	keys []string,
	networkTimeout time.Duration,
	fn func(context.Context, ProbeAdmission) ProbeRunResult,
) ProbeResult {
	baseCtx, baseCancel := context.WithCancelCause(parent)
	stopNet := context.AfterFunc(netCtx, func() {
		baseCancel(context.Cause(netCtx))
	})
	defer func() {
		stopNet()
		baseCancel(nil)
	}()

	probeCtx, cancelTimeout := withClockTimeout(baseCtx, s.clock, networkTimeout, errProbeNetworkTimeout)
	runRes := fn(probeCtx, adm)
	cancelTimeout()

	completedAt := s.clock.Now()
	return buildProbeResult(baseCtx, probeCtx, adm, completedAt, runRes)
}

func buildProbeResult(baseCtx, probeCtx context.Context, adm ProbeAdmission, completedAt time.Time, runRes ProbeRunResult) ProbeResult {
	latency := completedAt.Sub(adm.AdmittedAt)
	if latency < 0 {
		latency = 0
	}
	outcome := runRes.Outcome
	err := runRes.Err

	// If parent/network/scheduler cancelled (not the admitted network timeout), never classify as server failure.
	if baseErr := baseCtx.Err(); baseErr != nil && outcome != ProbeOutcomeSuccess {
		cause := context.Cause(baseCtx)
		if cause == nil {
			cause = baseErr
		}
		if mapped, nonFailure := ClassifyProbeSchedulerError(cause); nonFailure {
			outcome = mapped
			err = cause
		} else {
			outcome = ProbeOutcomeCancelled
			err = fmt.Errorf("%w: %w", ErrProbeCancelled, cause)
		}
	} else if outcome == "" {
		if err == nil {
			outcome = ProbeOutcomeSuccess
		} else if errors.Is(context.Cause(probeCtx), errProbeNetworkTimeout) {
			outcome = ProbeOutcomeFailed
		} else if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
			outcome = mapped
		} else {
			outcome = ProbeOutcomeFailed
		}
	}

	return ProbeResult{
		Outcome:         outcome,
		Latency:         latency,
		QueueWait:       adm.QueueWait,
		AdmittedAt:      adm.AdmittedAt,
		CompletedAt:     completedAt,
		TransferVerdict: runRes.TransferVerdict,
		TransferBytes:   runRes.TransferBytes,
		Err:             err,
	}
}

func shouldCacheProbeOutcome(outcome ProbeOutcome) bool {
	return outcome == ProbeOutcomeSuccess || outcome == ProbeOutcomeFailed || outcome == ProbeOutcomeStalled
}

func (s *ProbeScheduler) storeSampleLocked(compat ProbeCompatibility, res ProbeResult, now time.Time) {
	if s.opts.DisableSampleCache || s.opts.FreshSampleTTL <= 0 {
		return
	}
	s.pruneSamplesLocked(now)
	if _, exists := s.samples[compat]; !exists {
		for len(s.samples) >= s.opts.MaxCachedSamples && len(s.sampleOrder) > 0 {
			oldest := s.sampleOrder[0]
			s.sampleOrder = s.sampleOrder[1:]
			delete(s.samples, oldest)
		}
		s.sampleOrder = append(s.sampleOrder, compat)
	}
	s.samples[compat] = &cachedProbeSample{
		key:       compat,
		result:    res,
		sampledAt: now,
		expiresAt: now.Add(s.opts.FreshSampleTTL),
	}
}

func (s *ProbeScheduler) pruneSamplesLocked(now time.Time) {
	if len(s.sampleOrder) == 0 {
		return
	}
	kept := s.sampleOrder[:0]
	for _, key := range s.sampleOrder {
		sample, ok := s.samples[key]
		if !ok {
			continue
		}
		if now.After(sample.expiresAt) {
			delete(s.samples, key)
			continue
		}
		kept = append(kept, key)
	}
	s.sampleOrder = kept
}

// ReserveExternal acquires an expiring start reservation on this scheduler participating in
// the exact same 500 ms intersecting-key spacing, concurrency, priority, and cancellation rules.
func (s *ProbeScheduler) ReserveExternal(parent context.Context, req ProbeReserveRequest) (ProbeReserveResponse, error) {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return ProbeReserveResponse{}, fmt.Errorf("%w: %w", ErrProbeCancelled, err)
	}
	keys, priority, ttl, maxQueueWait, err := validateProbeReserveRequest(req)
	if err != nil {
		return ProbeReserveResponse{}, err
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ProbeReserveResponse{}, ErrProbeSchedulerClosed
	}
	if s.opts.SessionID != "" && req.Session != s.opts.SessionID {
		s.mu.Unlock()
		return ProbeReserveResponse{}, fmt.Errorf("%w: active session does not match", ErrPolicySessionChanged)
	}
	now := s.clock.Now()
	s.processLocked(now)
	if req.NetworkGeneration != s.netGen {
		s.mu.Unlock()
		return ProbeReserveResponse{}, fmt.Errorf("%w: expected generation %d, active %d", ErrProbeNetworkChanged, req.NetworkGeneration, s.netGen)
	}
	if s.totalQueued >= s.opts.MaxQueueDepth || len(s.permits) >= maxExternalActivePermits {
		s.mu.Unlock()
		return ProbeReserveResponse{}, ErrProbeRateLimited
	}

	w := &probeWaiter{
		priority:   priority,
		keys:       keys,
		netGen:     s.netGen,
		enqueuedAt: now,
		resultCh:   make(chan probeAdmissionResult, 1),
		isPermit:   true,
		permitTTL:  ttl,
	}
	if maxQueueWait >= 0 {
		w.queueDeadline = now.Add(maxQueueWait)
	}
	s.queues[priority].push(w)
	s.totalQueued++
	s.processLocked(now)
	s.mu.Unlock()

	admRes, ok := s.awaitDirectAdmission(parent, w)
	if !ok {
		return ProbeReserveResponse{}, fmt.Errorf("%w: %w", ErrProbeCancelled, parent.Err())
	}
	if admRes.err != nil {
		return ProbeReserveResponse{}, admRes.err
	}
	return ProbeReserveResponse{
		PermitID:          admRes.permitID,
		Session:           s.opts.SessionID,
		NetworkGeneration: admRes.netGen,
		AdmittedAtMs:      admRes.admittedAt.UnixMilli(),
		ExpiresAtMs:       admRes.expiresAt.UnixMilli(),
		TTLMs:             admRes.ttl.Milliseconds(),
		QueueWaitMs:       admRes.queueWait.Milliseconds(),
	}, nil
}

// ReleaseExternal releases an active external reservation permit idempotently.
// Duplicate or already-expired releases safely return Released=false without corrupting counts.
func (s *ProbeScheduler) ReleaseExternal(req ProbeReleaseRequest) (ProbeReleaseResponse, error) {
	if err := validateProbeReleaseRequest(req); err != nil {
		return ProbeReleaseResponse{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ProbeReleaseResponse{}, fmt.Errorf("%w: probe scheduler stopped", ErrPolicySessionChanged)
	}
	if s.opts.SessionID != "" && req.Session != s.opts.SessionID {
		return ProbeReleaseResponse{}, fmt.Errorf("%w: active session does not match", ErrPolicySessionChanged)
	}
	now := s.clock.Now()
	s.expirePermitsLocked(now)
	p, ok := s.permits[req.PermitID]
	if !ok {
		return ProbeReleaseResponse{Released: false}, nil
	}
	delete(s.permits, req.PermitID)
	s.releaseSlotsLocked(p.keys)
	s.processLocked(now)
	return ProbeReleaseResponse{Released: true}, nil
}

// processLocked expires due permits and waiters, prunes stale spacing/sample entries,
// dispatches eligible queued probes, and re-arms the single scheduler timer.
func (s *ProbeScheduler) processLocked(now time.Time) {
	if s.closed {
		return
	}
	s.expirePermitsLocked(now)
	s.expireWaitersLocked(now, true)
	s.pruneLastStartLocked(now)
	s.pruneSamplesLocked(now)
	s.dispatchLocked(now)
	s.expireWaitersLocked(now, false)
	s.rearmTimerLocked(now)
}

func (s *ProbeScheduler) expirePermitsLocked(now time.Time) {
	for id, p := range s.permits {
		if !p.expiresAt.After(now) {
			delete(s.permits, id)
			s.releaseSlotsLocked(p.keys)
		}
	}
}

func (s *ProbeScheduler) expireWaitersLocked(now time.Time, strictlyBefore bool) {
	expired := func(deadline time.Time) bool {
		if deadline.IsZero() {
			return false
		}
		if strictlyBefore {
			return deadline.Before(now)
		}
		return !deadline.After(now)
	}
	for p := range probePriorityLevels {
		for w := s.queues[p].head; w != nil; {
			next := w.next
			if w.flight != nil {
				remaining := 0
				var latestDeadline time.Time
				hasUnbounded := false
				for _, sub := range w.flight.subscribers {
					if !sub.active {
						continue
					}
					if expired(sub.queueDeadline) {
						sub.active = false
						trySendErr(sub.errCh, ErrProbeQueueTimeout)
						continue
					}
					remaining++
					if sub.queueDeadline.IsZero() {
						hasUnbounded = true
					} else if sub.queueDeadline.After(latestDeadline) {
						latestDeadline = sub.queueDeadline
					}
				}
				if remaining == 0 {
					s.queues[p].remove(w)
					s.totalQueued--
					s.failQueuedFlightLocked(w.flight, ErrProbeQueueTimeout)
				} else if hasUnbounded {
					w.queueDeadline = time.Time{}
				} else {
					w.queueDeadline = latestDeadline
				}
			} else if expired(w.queueDeadline) {
				s.queues[p].remove(w)
				s.totalQueued--
				trySendAdmission(w.resultCh, probeAdmissionResult{err: ErrProbeQueueTimeout})
			}
			w = next
		}
	}
}

func (s *ProbeScheduler) pruneLastStartLocked(now time.Time) {
	if s.opts.MinKeySpacing <= 0 {
		if len(s.lastStart) > 0 {
			clear(s.lastStart)
		}
		return
	}
	for k, ts := range s.lastStart {
		if now.Sub(ts) >= s.opts.MinKeySpacing {
			delete(s.lastStart, k)
		}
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

func (s *ProbeScheduler) spacingReadyAtLocked(keys []string) time.Time {
	if s.opts.MinKeySpacing <= 0 {
		return time.Time{}
	}
	var ready time.Time
	for _, k := range keys {
		if ts, ok := s.lastStart[k]; ok {
			t := ts.Add(s.opts.MinKeySpacing)
			if t.After(ready) {
				ready = t
			}
		}
	}
	return ready
}

func (s *ProbeScheduler) canAdmitNowLocked(w *probeWaiter, now time.Time) bool {
	if w.isPermit && len(s.permits) >= maxExternalActivePermits {
		return false
	}
	if !s.canAcquireConcurrencyLocked(w.keys) {
		return false
	}
	readyAt := s.spacingReadyAtLocked(w.keys)
	return readyAt.IsZero() || !readyAt.After(now)
}

func (s *ProbeScheduler) acquireSlotsLocked(keys []string, now time.Time) {
	s.globalInFlight++
	for _, k := range keys {
		s.inFlightByKey[k]++
		if s.opts.MinKeySpacing > 0 {
			s.lastStart[k] = now
		}
	}
}

func (s *ProbeScheduler) releaseSlotsLocked(keys []string) {
	if s.globalInFlight > 0 {
		s.globalInFlight--
	}
	for _, k := range keys {
		if n := s.inFlightByKey[k]; n <= 1 {
			delete(s.inFlightByKey, k)
		} else {
			s.inFlightByKey[k] = n - 1
		}
	}
}

func (s *ProbeScheduler) dispatchLocked(now time.Time) {
	for s.totalQueued > 0 && s.globalInFlight < s.opts.MaxGlobalConcurrency {
		var eligible [probePriorityLevels]*probeWaiter
		for p := range probePriorityLevels {
			for w := s.queues[p].head; w != nil; w = w.next {
				if s.canAdmitNowLocked(w, now) {
					eligible[p] = w
					break
				}
			}
		}
		chosen := ProbePriority(-1)
		// Grant a fairness slot to any lower-priority queue that has been bypassed UrgentBurstLimit times.
		for p := ProbePriorityBackground; p < ProbePriorityOutage; p++ {
			if eligible[p] != nil && s.starveCount[p] >= s.opts.UrgentBurstLimit {
				chosen = p
				break
			}
		}
		if chosen < 0 {
			for p := ProbePriorityOutage; p >= ProbePriorityBackground; p-- {
				if eligible[p] != nil {
					chosen = p
					break
				}
			}
		}
		if chosen < 0 {
			return
		}
		// Update anti-starvation counters.
		s.starveCount[chosen] = 0
		for p := ProbePriorityBackground; p < chosen; p++ {
			if eligible[p] != nil {
				s.starveCount[p]++
			}
		}

		w := eligible[chosen]
		s.queues[chosen].remove(w)
		s.totalQueued--
		s.admitWaiterLocked(w, now)
	}
}

func (s *ProbeScheduler) admitWaiterLocked(w *probeWaiter, now time.Time) {
	s.acquireSlotsLocked(w.keys, now)
	queueWait := now.Sub(w.enqueuedAt)
	if queueWait < 0 {
		queueWait = 0
	}
	if w.flight != nil {
		f := w.flight
		f.admitted = true
		f.admittedAt = now
		f.queueWait = queueWait
		var callbacks []func(ProbeAdmission)
		for _, sub := range f.subscribers {
			if sub.active && sub.onAdmitted != nil {
				callbacks = append(callbacks, sub.onAdmitted)
			}
		}
		close(f.admittedCh)
		s.wg.Add(1)
		go s.executeFlight(f, callbacks)
		return
	}
	res := probeAdmissionResult{
		admittedAt: now,
		queueWait:  queueWait,
		netGen:     w.netGen,
		netCtx:     s.netCtx,
	}
	if w.isPermit {
		permitID := newRandomProbeID()
		expiresAt := now.Add(w.permitTTL)
		s.permits[permitID] = &activePermit{
			id:        permitID,
			keys:      w.keys,
			netGen:    w.netGen,
			expiresAt: expiresAt,
		}
		res.permitID = permitID
		res.expiresAt = expiresAt
		res.ttl = w.permitTTL
	}
	trySendAdmission(w.resultCh, res)
}

func (s *ProbeScheduler) rearmTimerLocked(now time.Time) {
	if s.closed {
		return
	}
	var nextWake time.Time
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if nextWake.IsZero() || t.Before(nextWake) {
			nextWake = t
		}
	}
	for _, p := range s.permits {
		consider(p.expiresAt)
	}
	canAcceptGlobal := s.globalInFlight < s.opts.MaxGlobalConcurrency
	for p := range probePriorityLevels {
		for w := s.queues[p].head; w != nil; w = w.next {
			if w.flight != nil {
				for _, sub := range w.flight.subscribers {
					if sub.active {
						consider(sub.queueDeadline)
					}
				}
			} else {
				consider(w.queueDeadline)
			}
			if canAcceptGlobal && s.canAcquireConcurrencyLocked(w.keys) {
				if ready := s.spacingReadyAtLocked(w.keys); ready.After(now) {
					consider(ready)
				}
			}
		}
	}
	if nextWake.IsZero() {
		if s.timerArmed {
			s.timer.Stop()
			s.timerArmed = false
		}
		return
	}
	delay := nextWake.Sub(now)
	if delay < time.Nanosecond {
		delay = time.Nanosecond
	}
	s.timer.Reset(delay)
	s.timerArmed = true
}

func clampProbePriority(p ProbePriority) ProbePriority {
	if p < ProbePriorityBackground {
		return ProbePriorityBackground
	}
	if p > ProbePriorityOutage {
		return ProbePriorityOutage
	}
	return p
}

func trySendAdmission(ch chan probeAdmissionResult, res probeAdmissionResult) {
	select {
	case ch <- res:
	default:
	}
}

func trySendErr(ch chan error, err error) {
	select {
	case ch <- err:
	default:
	}
}

func withClockTimeout(parent context.Context, clock ProbeClock, d time.Duration, cause error) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(parent)
	}
	if _, isReal := clock.(realProbeClock); isReal {
		return context.WithTimeoutCause(parent, d, cause)
	}
	ctx, cancel := context.WithCancelCause(parent)
	timer := clock.NewTimer(d)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		defer timer.Stop()
		select {
		case <-timer.C():
			cancel(cause)
		case <-ctx.Done():
		case <-stopCh:
		}
	}()
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			cancel(context.Canceled)
			close(stopCh)
			<-doneCh
		})
	}
}

func newRandomProbeID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newRandomSessionID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NormalizeProbeKey canonicalizes one host, SNI, or IP key for intersecting-key enforcement:
// case-insensitive ASCII lowercase, trimmed single trailing dot, canonical IP string (IPv4-mapped
// IPv6 unmapped). Rejects URLs, paths, ports, interface zones, credentials, and control characters.
func NormalizeProbeKey(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxProbeKeyBytes {
		return "", false
	}
	if strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) >= 0 {
		return "", false
	}
	// Reject URL schemes, paths, queries, fragments, credentials, interface zones, and backslashes.
	if strings.ContainsAny(s, "/?#@\\%") {
		return "", false
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		inner := s[1 : len(s)-1]
		addr, err := netip.ParseAddr(inner)
		if err != nil || !addr.IsValid() || addr.Zone() != "" {
			return "", false
		}
		return addr.Unmap().String(), true
	}
	if addr, err := netip.ParseAddr(s); err == nil && addr.IsValid() && addr.Zone() == "" {
		return addr.Unmap().String(), true
	}
	// Reject unbracketed colons (ports like host:443 or invalid IPv6 literals).
	if strings.ContainsRune(s, ':') {
		return "", false
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > maxProbeKeyBytes {
		return "", false
	}
	s = strings.ToLower(s)
	// Reject leading/trailing/empty labels or invalid hostname characters.
	if s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return "", false
	}
	return s, true
}

func normalizeProbeKeysStrict(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: keys must not be empty", ErrPolicyInvalid)
	}
	if len(raw) > maxProbeKeysPerRequest {
		return nil, fmt.Errorf("%w: keys count %d exceeds limit %d", ErrPolicyInvalid, len(raw), maxProbeKeysPerRequest)
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, k := range raw {
		norm, ok := NormalizeProbeKey(k)
		if !ok {
			return nil, fmt.Errorf("%w: invalid probe key", ErrPolicyInvalid)
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out, nil
}

func normalizeInternalProbeKeys(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, min(len(raw), maxProbeKeysPerRequest))
	seen := make(map[string]struct{}, len(raw))
	for _, k := range raw {
		norm, ok := NormalizeProbeKey(k)
		if !ok {
			// Allow internal fallback keys like "outbound:<tag>" if explicitly formatted.
			trimmed := strings.ToLower(strings.TrimSpace(k))
			if strings.HasPrefix(trimmed, "outbound:") && len(trimmed) > len("outbound:") && len(trimmed) <= maxProbeKeyBytes && strings.IndexFunc(trimmed, unicode.IsControl) < 0 {
				norm = trimmed
			} else {
				continue
			}
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
			if len(out) >= maxProbeKeysPerRequest {
				break
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

// DecodeProbeReserveRequest strictly decodes a closed reserveProbeStart JSON payload.
func DecodeProbeReserveRequest(raw json.RawMessage) (ProbeReserveRequest, error) {
	if len(raw) > maxProbeReservePayloadBytes {
		return ProbeReserveRequest{}, fmt.Errorf("%w: reserveProbeStart payload exceeds %d bytes", ErrPolicyInvalid, maxProbeReservePayloadBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ProbeReserveRequest{}, fmt.Errorf("%w: reserveProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	rootVal, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return ProbeReserveRequest{}, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return ProbeReserveRequest{}, fmt.Errorf("%w: reserveProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	if err := checkClosedKeys(root,
		[]string{"session", "networkGeneration", "keys"},
		[]string{"priority", "ttlMs", "maxQueueWaitMs"},
		"reserveProbeStart"); err != nil {
		return ProbeReserveRequest{}, err
	}
	var req ProbeReserveRequest
	if req.Session, err = strictValidTag(root["session"], "session"); err != nil {
		return ProbeReserveRequest{}, err
	}
	if req.NetworkGeneration, err = strictUint64(root["networkGeneration"], "networkGeneration"); err != nil {
		return ProbeReserveRequest{}, err
	}
	if req.Keys, err = strictStringSlice(root["keys"], "keys", maxProbeKeysPerRequest); err != nil {
		return ProbeReserveRequest{}, err
	}
	if rawPriority, present := root["priority"]; present {
		p, err := strictNonEmptyString(rawPriority, "priority")
		if err != nil {
			return ProbeReserveRequest{}, err
		}
		req.Priority = p
	}
	if rawTTL, present := root["ttlMs"]; present {
		v, err := strictUint64(rawTTL, "ttlMs")
		if err != nil {
			return ProbeReserveRequest{}, err
		}
		if v == 0 || v > maxExternalReservationRequestTTLMs {
			return ProbeReserveRequest{}, fmt.Errorf("%w: ttlMs out of bounds", ErrPolicyInvalid)
		}
		ms := int64(v)
		req.TTLMs = &ms
	}
	if rawWait, present := root["maxQueueWaitMs"]; present {
		v, err := strictUint64(rawWait, "maxQueueWaitMs")
		if err != nil {
			return ProbeReserveRequest{}, err
		}
		if v > maxExternalQueueWaitRequestMs {
			return ProbeReserveRequest{}, fmt.Errorf("%w: maxQueueWaitMs out of bounds", ErrPolicyInvalid)
		}
		ms := int64(v)
		req.MaxQueueWaitMs = &ms
	}
	if _, _, _, _, err := validateProbeReserveRequest(req); err != nil {
		return ProbeReserveRequest{}, err
	}
	return req, nil
}

func validateProbeReserveRequest(req ProbeReserveRequest) ([]string, ProbePriority, time.Duration, time.Duration, error) {
	if req.Session == "" || len(req.Session) > maxPolicySessionIDBytes || strings.IndexFunc(req.Session, unicode.IsControl) >= 0 {
		return nil, 0, 0, 0, fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	keys, err := normalizeProbeKeysStrict(req.Keys)
	if err != nil {
		return nil, 0, 0, 0, err
	}
	priority := ProbePriorityNormal
	if req.Priority != "" {
		p, ok := parseProbePriority(req.Priority)
		if !ok {
			return nil, 0, 0, 0, fmt.Errorf("%w: invalid priority %q", ErrPolicyInvalid, req.Priority)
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
func DecodeProbeReleaseRequest(raw json.RawMessage) (ProbeReleaseRequest, error) {
	if len(raw) > maxProbeReservePayloadBytes {
		return ProbeReleaseRequest{}, fmt.Errorf("%w: releaseProbeStart payload exceeds %d bytes", ErrPolicyInvalid, maxProbeReservePayloadBytes)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ProbeReleaseRequest{}, fmt.Errorf("%w: releaseProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	rootVal, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return ProbeReleaseRequest{}, fmt.Errorf("%w: %v", ErrPolicyInvalid, err)
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return ProbeReleaseRequest{}, fmt.Errorf("%w: releaseProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	if err := checkClosedKeys(root, []string{"session", "permitId"}, nil, "releaseProbeStart"); err != nil {
		return ProbeReleaseRequest{}, err
	}
	var req ProbeReleaseRequest
	if req.Session, err = strictValidTag(root["session"], "session"); err != nil {
		return ProbeReleaseRequest{}, err
	}
	if req.PermitID, err = strictValidTag(root["permitId"], "permitId"); err != nil {
		return ProbeReleaseRequest{}, err
	}
	if err := validateProbeReleaseRequest(req); err != nil {
		return ProbeReleaseRequest{}, err
	}
	return req, nil
}

func validateProbeReleaseRequest(req ProbeReleaseRequest) error {
	if req.Session == "" || len(req.Session) > maxPolicySessionIDBytes || strings.IndexFunc(req.Session, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: invalid session", ErrPolicyInvalid)
	}
	if req.PermitID == "" || strings.TrimSpace(req.PermitID) == "" || len(req.PermitID) > maxProbePermitIDBytes || strings.IndexFunc(req.PermitID, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: invalid permitId", ErrPolicyInvalid)
	}
	return nil
}

// ReserveProbeStart acquires an expiring start permit on the running core's shared ProbeScheduler.
func ReserveProbeStart(ctx context.Context, req ProbeReserveRequest) (ProbeReserveResponse, error) {
	if _, _, _, _, err := validateProbeReserveRequest(req); err != nil {
		return ProbeReserveResponse{}, err
	}
	coreServerMu.Lock()
	sched := coreProbeScheduler
	active := coreServer != nil && coreServer.IsHealthy() && sched != nil
	sessionID := coreSessionID
	coreServerMu.Unlock()
	if !active || sessionID == "" {
		return ProbeReserveResponse{}, fmt.Errorf("%w: no active core session", ErrPolicySessionChanged)
	}
	if req.Session != sessionID {
		return ProbeReserveResponse{}, fmt.Errorf("%w: active core session does not match", ErrPolicySessionChanged)
	}
	return sched.ReserveExternal(ctx, req)
}

// ReleaseProbeStart idempotently releases an active external start permit on the running core's scheduler.
func ReleaseProbeStart(req ProbeReleaseRequest) (ProbeReleaseResponse, error) {
	if err := validateProbeReleaseRequest(req); err != nil {
		return ProbeReleaseResponse{}, err
	}
	coreServerMu.Lock()
	sched := coreProbeScheduler
	active := coreServer != nil && coreServer.IsHealthy() && sched != nil
	sessionID := coreSessionID
	coreServerMu.Unlock()
	if !active || sessionID == "" {
		return ProbeReleaseResponse{}, fmt.Errorf("%w: no active core session", ErrPolicySessionChanged)
	}
	if req.Session != sessionID {
		return ProbeReleaseResponse{}, fmt.Errorf("%w: active core session does not match", ErrPolicySessionChanged)
	}
	return sched.ReleaseExternal(req)
}

// UpdateConfigDescriptors refreshes the scheduler's in-memory outbound probe descriptors
// whenever the compiled Xray config changes (startup or live reload).
func (s *ProbeScheduler) UpdateConfigDescriptors(configJSON string) {
	if s == nil {
		return
	}
	s.descMu.RLock()
	unchanged := s.descConfig == configJSON
	s.descMu.RUnlock()
	if unchanged {
		return
	}
	descs := extractOutboundProbeDescriptors(configJSON)
	s.descMu.Lock()
	s.descConfig = configJSON
	s.descriptors = descs
	s.descMu.Unlock()
}

// OutboundDescriptor returns the in-memory probe descriptor for outbound tag.
func (s *ProbeScheduler) OutboundDescriptor(tag string) (OutboundProbeDescriptor, bool) {
	if s == nil || tag == "" {
		return OutboundProbeDescriptor{}, false
	}
	s.descMu.RLock()
	desc, ok := s.descriptors[tag]
	s.descMu.RUnlock()
	if !ok {
		return OutboundProbeDescriptor{}, false
	}
	desc.Keys = slices.Clone(desc.Keys)
	return desc, true
}

func extractOutboundProbeDescriptors(configJSON string) map[string]OutboundProbeDescriptor {
	result := make(map[string]OutboundProbeDescriptor)
	if strings.TrimSpace(configJSON) == "" {
		return result
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return result
	}
	hosts := extractStaticDNSHosts(root)
	rawOutbounds, _ := foldedValue(root, "outbounds").([]any)
	byTag := make(map[string]map[string]any, len(rawOutbounds))
	for _, item := range rawOutbounds {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := foldedString(ob, "tag")
		if tag != "" {
			byTag[tag] = ob
		}
	}
	for tag, ob := range byTag {
		desc := buildOutboundProbeDescriptor(tag, ob, byTag, hosts)
		result[tag] = desc
	}
	return result
}

func extractStaticDNSHosts(root map[string]any) map[string][]string {
	out := make(map[string][]string)
	dnsObj, ok := foldedValue(root, "dns").(map[string]any)
	if !ok {
		return out
	}
	hostsObj, ok := foldedValue(dnsObj, "hosts").(map[string]any)
	if !ok {
		return out
	}
	addVal := func(normHost, rawVal string) {
		if normVal, ok := NormalizeProbeKey(rawVal); ok {
			out[normHost] = append(out[normHost], normVal)
		}
	}
	for rawKey, val := range hostsObj {
		key := strings.TrimSpace(rawKey)
		key = strings.TrimPrefix(key, "full:")
		key = strings.TrimPrefix(key, "domain:")
		normHost, ok := NormalizeProbeKey(key)
		if !ok {
			continue
		}
		switch v := val.(type) {
		case string:
			addVal(normHost, v)
		case []any:
			for _, elem := range v {
				if s, ok := elem.(string); ok {
					addVal(normHost, s)
				}
			}
		}
	}
	return out
}

func buildOutboundProbeDescriptor(tag string, ob map[string]any, byTag map[string]map[string]any, hosts map[string][]string) OutboundProbeDescriptor {
	proto, _ := foldedString(ob, "protocol")
	proto = strings.ToLower(strings.TrimSpace(proto))
	stream, _ := foldedValue(ob, "streamsettings").(map[string]any)
	network, _ := foldedString(stream, "network")
	security, _ := foldedString(stream, "security")
	network = strings.ToLower(strings.TrimSpace(network))
	if network == "" {
		network = "tcp"
	}
	security = strings.ToLower(strings.TrimSpace(security))
	if security == "" {
		security = "none"
	}

	keySet := make(map[string]struct{})
	addKey := func(raw string) {
		candidate := strings.TrimSpace(raw)
		if candidate == "" {
			return
		}
		if host, _, err := net.SplitHostPort(candidate); err == nil && host != "" {
			candidate = host
		}
		norm, ok := NormalizeProbeKey(candidate)
		if !ok {
			return
		}
		queue := []string{norm}
		for depth := 0; len(queue) > 0 && depth < 8 && len(keySet) < maxProbeKeysPerRequest*2; depth++ {
			var next []string
			for _, cur := range queue {
				if _, seen := keySet[cur]; seen {
					continue
				}
				keySet[cur] = struct{}{}
				for _, mapped := range hosts[cur] {
					if _, seen := keySet[mapped]; !seen {
						next = append(next, mapped)
					}
				}
			}
			queue = next
		}
	}

	visited := map[string]bool{tag: true}
	cur := ob
	for cur != nil {
		collectOutboundKeys(cur, addKey)
		curStream, _ := foldedValue(cur, "streamsettings").(map[string]any)
		sockopt, _ := foldedValue(curStream, "sockopt").(map[string]any)
		nextTag, _ := foldedString(sockopt, "dialerproxy")
		if nextTag == "" || visited[nextTag] {
			break
		}
		visited[nextTag] = true
		cur = byTag[nextTag]
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) > maxProbeKeysPerRequest {
		keys = keys[:maxProbeKeysPerRequest]
	}
	if len(keys) == 0 {
		keys = []string{"outbound:" + strings.ToLower(tag)}
	}

	return OutboundProbeDescriptor{
		Tag:                     tag,
		Keys:                    keys,
		EffectiveServerIdentity: computeOutboundEffectiveIdentity(ob),
		Transport:               proto + "|" + network + "|" + security,
	}
}

func collectOutboundKeys(ob map[string]any, addKey func(string)) {
	settings, _ := foldedValue(ob, "settings").(map[string]any)
	if settings != nil {
		if addr, ok := foldedString(settings, "address"); ok {
			addKey(addr)
		}
		if redir, ok := foldedString(settings, "redirect"); ok {
			addKey(redir)
		}
		if sni, ok := foldedString(settings, "servername"); ok {
			addKey(sni)
		}
		for _, listKey := range []string{"vnext", "servers", "peers"} {
			items, _ := foldedValue(settings, listKey).([]any)
			for _, item := range items {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if addr, ok := foldedString(entry, "address"); ok {
					addKey(addr)
				}
				if ep, ok := foldedString(entry, "endpoint"); ok {
					addKey(ep)
				}
			}
		}
	}
	stream, _ := foldedValue(ob, "streamsettings").(map[string]any)
	collectStreamProbeKeys(stream, addKey)
}

func collectStreamProbeKeys(stream map[string]any, addKey func(string)) {
	if stream == nil {
		return
	}
	for _, secKey := range []string{"realitysettings", "tlssettings"} {
		sec, _ := foldedValue(stream, secKey).(map[string]any)
		if sec != nil {
			if sni, ok := foldedString(sec, "servername"); ok {
				addKey(sni)
			}
		}
	}
	if xhttp, ok := foldedValue(stream, "xhttpsettings").(map[string]any); ok {
		if extra, ok := foldedValue(xhttp, "extra").(map[string]any); ok {
			if dl, ok := foldedValue(extra, "downloadsettings").(map[string]any); ok {
				if addr, ok := foldedString(dl, "address"); ok {
					addKey(addr)
				}
				collectStreamProbeKeys(dl, addKey)
			}
		}
	}
}

// computeOutboundEffectiveIdentity hashes the canonical outbound configuration without its tag
// so identical physical endpoints across F1 owners share an in-memory identity token while differing
// credentials, endpoints, or stream settings remain strictly distinct. Never exposed externally.
func computeOutboundEffectiveIdentity(ob map[string]any) string {
	cloned := make(map[string]any, len(ob))
	for k, v := range ob {
		if folded, _ := share.FoldJSONKey(k); folded == "tag" {
			continue
		}
		cloned[k] = v
	}
	raw, err := json.Marshal(cloned)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
