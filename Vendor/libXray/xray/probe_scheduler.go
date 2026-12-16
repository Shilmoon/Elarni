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
	"sync/atomic"
	"time"
	"unicode"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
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
	maxInternalProbeKeys               = 256
	maxDynamicIPsPerTag                = 32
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
		return 0, fmt.Errorf("%w: unsupported probe device class", ErrPolicyInvalid)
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
	return c.EffectiveServerIdentity != "" &&
		c.ProbeTarget != "" &&
		(c.ProbeType == ProbeTypeOrdinary || c.ProbeType == ProbeTypeLatency || c.ProbeType == ProbeTypeTransfer)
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
	// until MarkDialStart / DialObserver fires immediately before the physical connect (or until
	// the probe finishes), guaranteeing >= MinKeySpacing between actual physical dial starts even
	// if the admitted goroutine is delayed before dialing.
	TrackDialStart bool
	// OnAdmitted, when set, is invoked once admission is granted and before execution starts.
	OnAdmitted func(ProbeAdmission)
}

// ProbeAdmission carries admission timing metadata and dial-start hooks for an admitted probe.
type ProbeAdmission struct {
	AdmittedAt        time.Time
	QueueWait         time.Duration
	NetworkGeneration uint64

	scheduler *ProbeScheduler
	slot      *activeProbeSlot
}

// MarkDialStart records the actual physical dial start timestamp on the scheduler and enforces
// per-key concurrency and minimum spacing for any dynamically resolved IP in resolvedAddr.
func (a ProbeAdmission) MarkDialStart(ctx context.Context, resolvedAddr string) error {
	if a.scheduler == nil || a.slot == nil {
		return nil
	}
	return a.scheduler.markDialStart(ctx, a.slot, resolvedAddr)
}

// DialObserver returns a session.ProbeDialObserver wired to a.MarkDialStart for Xray-core's
// system dialer, optionally invoking afterMark right after dial-start spacing is granted.
func (a ProbeAdmission) DialObserver(afterMark ...func(address string)) session.ProbeDialObserver {
	if a.scheduler == nil || a.slot == nil {
		if len(afterMark) == 0 {
			return nil
		}
		return func(_ context.Context, _ string, address string) error {
			for _, cb := range afterMark {
				if cb != nil {
					cb(address)
				}
			}
			return nil
		}
	}
	return func(ctx context.Context, _ string, address string) error {
		if err := a.scheduler.markDialStart(ctx, a.slot, address); err != nil {
			return err
		}
		for _, cb := range afterMark {
			if cb != nil {
				cb(address)
			}
		}
		return nil
	}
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
	DynamicWaiting    int
	ActivePermits     int
	CachedSamples     int
	NetworkGeneration uint64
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
	Session           string              `json:"session"`
	NetworkGeneration uint64              `json:"networkGeneration"`
	Target            *ProbeReserveTarget `json:"target"`
	Keys              []string            `json:"keys,omitempty"`
	Priority          string              `json:"priority,omitempty"`
	TTLMs             *int64              `json:"ttlMs,omitempty"`
	MaxQueueWaitMs    *int64              `json:"maxQueueWaitMs,omitempty"`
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

type activeProbeSlot struct {
	netGen         uint64
	outboundTag    string
	baseKeys       []string
	allKeys        []string
	speculativeSet map[string]struct{}
	keySet         map[string]struct{}
	pendingDial    bool
	dialCount      int
	waitingDynamic int
	released       bool
	waitAbortErr   error
	baseCtx        context.Context
	probeCtx       context.Context
}

type dynamicKeyWaiter struct {
	ctx         context.Context
	newKey      string
	spacingKeys []string
	slot        *activeProbeSlot
	resCh       chan error
}

type probeAdmissionResult struct {
	admittedAt time.Time
	queueWait  time.Duration
	netGen     uint64
	netCtx     context.Context
	slot       *activeProbeSlot
	permitID   string
	expiresAt  time.Time
	ttl        time.Duration
	err        error
}

type probeWaiter struct {
	priority       ProbePriority
	keys           []string
	speculativeIPs []string
	outboundTag    string
	trackDialStart bool
	netGen         uint64
	enqueuedAt     time.Time
	queueDeadline  time.Time
	resultCh       chan probeAdmissionResult
	isPermit       bool
	permitTTL      time.Duration
	flight         *inFlightProbe

	inQueue bool
	prev    *probeWaiter
	next    *probeWaiter
}

type flightSubscriber struct {
	parentCtx     context.Context
	enqueuedAt    time.Time
	queueDeadline time.Time
	onAdmitted    func(ProbeAdmission)
	isLeader      bool

	// Guarded strictly by s.mu. Once terminal is true, result is final and notifyCh is closed.
	admitted bool
	terminal bool
	result   ProbeResult
	notifyCh chan struct{}
}

type flightAdmittedCallback struct {
	sub *flightSubscriber
	cb  func(ProbeAdmission)
}

type inFlightProbe struct {
	compat         ProbeCompatibility
	keys           []string
	outboundTag    string
	trackDialStart bool
	cacheable      bool
	networkTimeout time.Duration
	netGen         uint64
	fn             func(context.Context, ProbeAdmission) ProbeRunResult

	waiter      *probeWaiter
	slot        *activeProbeSlot
	subscribers []*flightSubscriber

	admitted   bool
	admittedAt time.Time
	queueWait  time.Duration

	cancelCtx context.Context
	cancelFn  context.CancelCauseFunc

	finished bool
	result   ProbeResult
}

type activePermit struct {
	id        string
	slot      *activeProbeSlot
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
	queues            [probePriorityLevels]probeWaitQueue
	starveCount       [probePriorityLevels]int
	totalQueued       int
	activeSubscribers int
	dynamicWaiters    []*dynamicKeyWaiter
	dynamicIPsByTag   map[string]map[string]struct{}
	permits           map[string]*activePermit
	inFlight          map[ProbeCompatibility]*inFlightProbe
	samples           map[ProbeCompatibility]*cachedProbeSample
	sampleOrder       []ProbeCompatibility

	timer      ProbeTimer
	timerArmed bool
	stopCh     chan struct{}
	loopDone   chan struct{}
	wg         sync.WaitGroup

	descMu         sync.RWMutex
	descVersion    uint64
	descConfig     string
	primaryTag     string
	defaultDesc    OutboundProbeDescriptor
	hasDefaultDesc bool
	descriptors    map[string]OutboundProbeDescriptor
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
		opts:             opts,
		clock:            opts.Clock,
		sessionCtx:       sessionCtx,
		sessionCancel:    sessionCancel,
		netGen:           opts.InitialNetworkGeneration,
		netCtx:           netCtx,
		netCancel:        netCancel,
		inFlightByKey:    make(map[string]int),
		pendingDialByKey: make(map[string]int),
		lastStart:        make(map[string]time.Time),
		dynamicIPsByTag:  make(map[string]map[string]struct{}),
		permits:          make(map[string]*activePermit),
		inFlight:         make(map[ProbeCompatibility]*inFlightProbe),
		samples:          make(map[ProbeCompatibility]*cachedProbeSample),
		timer:            timer,
		stopCh:           make(chan struct{}),
		loopDone:         make(chan struct{}),
		descriptors:      make(map[string]OutboundProbeDescriptor),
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
		DynamicWaiting:    len(s.dynamicWaiters),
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
	s.failAllDynamicWaitersLocked(ErrProbeSchedulerClosed)
	s.clearAllPermitsLocked()
	s.clearSamplesLocked()
	clear(s.dynamicIPsByTag)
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
	s.failAllDynamicWaitersLocked(ErrProbeNetworkChanged)
	s.clearAllPermitsLocked()
	s.clearSamplesLocked()
	clear(s.dynamicIPsByTag)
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
	res := ProbeResult{Outcome: outcome, Err: err}
	f.result = res
	f.finished = true
	for i, sub := range f.subscribers {
		s.finishSubscriberLocked(sub, res)
		if !sub.isLeader && s.activeSubscribers > 0 {
			s.activeSubscribers--
		}
		f.subscribers[i] = nil
	}
	f.subscribers = nil
	if f.cancelFn != nil {
		f.cancelFn(err)
	}
}

func (s *ProbeScheduler) failAllDynamicWaitersLocked(err error) {
	for i, dw := range s.dynamicWaiters {
		if dw.slot != nil {
			if dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			if dw.slot.waitAbortErr == nil {
				dw.slot.waitAbortErr = err
			}
		}
		trySendErr(dw.resCh, err)
		s.dynamicWaiters[i] = nil
	}
	s.dynamicWaiters = s.dynamicWaiters[:0]
}

func (s *ProbeScheduler) clearAllPermitsLocked() {
	for id, p := range s.permits {
		s.releaseSlotsLocked(p.slot)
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

	var staticKeySet map[string]struct{}
	if req.OutboundTag != "" {
		staticKeys := s.staticDescriptorKeys(req.OutboundTag)
		if len(staticKeys) > 0 {
			staticKeySet = make(map[string]struct{}, len(staticKeys))
			for _, k := range staticKeys {
				staticKeySet[k] = struct{}{}
			}
		}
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
	var speculativeIPs []string
	if req.OutboundTag != "" {
		keys, speculativeIPs = s.enrichKeysWithDynamicIPsLocked(req.OutboundTag, keys, staticKeySet)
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
		if existing, ok := s.inFlight[compat]; ok && !existing.finished {
			if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth {
				s.mu.Unlock()
				return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}
			}
			sub := &flightSubscriber{
				parentCtx:  parent,
				enqueuedAt: now,
				onAdmitted: req.OnAdmitted,
				isLeader:   false,
				admitted:   existing.admitted,
				notifyCh:   make(chan struct{}),
			}
			if maxQueueWait > 0 {
				sub.queueDeadline = now.Add(maxQueueWait)
			}
			existing.subscribers = append(existing.subscribers, sub)
			s.activeSubscribers++
			wasAdmitted := existing.admitted
			adm := ProbeAdmission{
				AdmittedAt:        existing.admittedAt,
				QueueWait:         0,
				NetworkGeneration: existing.netGen,
				scheduler:         s,
				slot:              existing.slot,
			}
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
			s.mu.Unlock()
			if wasAdmitted && sub.onAdmitted != nil && parent.Err() == nil {
				sub.onAdmitted(adm)
			}
			return s.waitForFlight(parent, existing, sub)
		}

		if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth {
			s.mu.Unlock()
			return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}
		}

		sub := &flightSubscriber{
			parentCtx:  parent,
			enqueuedAt: now,
			onAdmitted: req.OnAdmitted,
			isLeader:   true,
			notifyCh:   make(chan struct{}),
		}
		if maxQueueWait > 0 {
			sub.queueDeadline = now.Add(maxQueueWait)
		}
		cancelCtx, cancelFn := context.WithCancelCause(s.netCtx)
		f := &inFlightProbe{
			compat:         compat,
			keys:           keys,
			outboundTag:    req.OutboundTag,
			trackDialStart: req.TrackDialStart,
			cacheable:      true,
			networkTimeout: netTimeout,
			netGen:         s.netGen,
			fn:             fn,
			subscribers:    []*flightSubscriber{sub},
			cancelCtx:      cancelCtx,
			cancelFn:       cancelFn,
		}
		w := &probeWaiter{
			priority:       priority,
			keys:           keys,
			speculativeIPs: speculativeIPs,
			outboundTag:    req.OutboundTag,
			trackDialStart: req.TrackDialStart,
			netGen:         s.netGen,
			enqueuedAt:     now,
			queueDeadline:  sub.queueDeadline,
			flight:         f,
		}
		f.waiter = w
		s.inFlight[compat] = f
		s.queues[priority].push(w)
		s.totalQueued++
		s.processLocked(now)
		s.mu.Unlock()
		return s.waitForFlight(parent, f, sub)
	}

	// 3. Direct non-coalesced execution path (runs inline on caller's goroutine once admitted).
	if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth {
		s.mu.Unlock()
		return ProbeResult{Outcome: ProbeOutcomeRateLimited, Err: ErrProbeRateLimited}
	}
	w := &probeWaiter{
		priority:       priority,
		keys:           keys,
		speculativeIPs: speculativeIPs,
		outboundTag:    req.OutboundTag,
		trackDialStart: req.TrackDialStart,
		netGen:         s.netGen,
		enqueuedAt:     now,
		resultCh:       make(chan probeAdmissionResult, 1),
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
		scheduler:         s,
		slot:              admRes.slot,
	}
	if req.OnAdmitted != nil {
		req.OnAdmitted(adm)
	}

	res := s.executeInline(parent, admRes.netCtx, adm, netTimeout, fn)

	s.mu.Lock()
	s.releaseSlotsLocked(admRes.slot)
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
					s.releaseSlotsLocked(p.slot)
				}
			} else if !w.isPermit {
				s.releaseSlotsLocked(res.slot)
			}
			if !s.closed {
				s.processLocked(s.clock.Now())
			}
			s.mu.Unlock()
		}
		return probeAdmissionResult{}, false
	}
}

func (s *ProbeScheduler) finishSubscriberLocked(sub *flightSubscriber, res ProbeResult) {
	if sub.terminal {
		return
	}
	sub.terminal = true
	sub.result = res
	close(sub.notifyCh)
}

func (s *ProbeScheduler) removeFlightSubscriberLocked(f *inFlightProbe, target *flightSubscriber) bool {
	for i, sub := range f.subscribers {
		if sub == target {
			last := len(f.subscribers) - 1
			f.subscribers[i] = f.subscribers[last]
			f.subscribers[last] = nil
			f.subscribers = f.subscribers[:last]
			if !target.isLeader && s.activeSubscribers > 0 {
				s.activeSubscribers--
			}
			return true
		}
	}
	return false
}

func (s *ProbeScheduler) recomputeFlightDeadlineLocked(f *inFlightProbe) {
	if f.waiter == nil {
		return
	}
	var latest time.Time
	hasUnbounded := false
	for _, sub := range f.subscribers {
		if sub.terminal {
			continue
		}
		if sub.queueDeadline.IsZero() {
			hasUnbounded = true
			break
		}
		if sub.queueDeadline.After(latest) {
			latest = sub.queueDeadline
		}
	}
	if hasUnbounded {
		f.waiter.queueDeadline = time.Time{}
	} else {
		f.waiter.queueDeadline = latest
	}
}

func (s *ProbeScheduler) waitForFlight(parent context.Context, f *inFlightProbe, sub *flightSubscriber) ProbeResult {
	if err := parent.Err(); err != nil {
		return s.cancelFlightSubscriber(f, sub, err)
	}
	select {
	case <-sub.notifyCh:
		s.mu.Lock()
		res := sub.result
		s.mu.Unlock()
		if err := parent.Err(); err != nil && res.Outcome.IsFailureEvidence() {
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, err)}
		}
		return res
	case <-parent.Done():
		return s.cancelFlightSubscriber(f, sub, parent.Err())
	}
}

func finalizeFlightResult(f *inFlightProbe, base ProbeResult, sub *flightSubscriber) ProbeResult {
	res := base
	res.Coalesced = !sub.isLeader
	res.ReusedSample = false
	if !sub.isLeader && !f.admittedAt.IsZero() && !sub.enqueuedAt.IsZero() {
		qw := f.admittedAt.Sub(sub.enqueuedAt)
		if qw < 0 {
			qw = 0
		}
		res.QueueWait = qw
	}
	return res
}

func (s *ProbeScheduler) cancelFlightSubscriber(f *inFlightProbe, sub *flightSubscriber, parentErr error) ProbeResult {
	s.mu.Lock()
	if sub.terminal {
		res := sub.result
		s.mu.Unlock()
		if res.Outcome.IsFailureEvidence() {
			return ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, parentErr)}
		}
		return res
	}
	cancelRes := ProbeResult{Outcome: ProbeOutcomeCancelled, Err: fmt.Errorf("%w: %w", ErrProbeCancelled, parentErr)}
	s.finishSubscriberLocked(sub, cancelRes)
	s.removeFlightSubscriberLocked(f, sub)
	if len(f.subscribers) > 0 {
		if !f.admitted && f.waiter != nil && f.waiter.inQueue {
			s.recomputeFlightDeadlineLocked(f)
			if !s.closed {
				s.rearmTimerLocked(s.clock.Now())
			}
		}
		s.mu.Unlock()
		return cancelRes
	}
	if existing, ok := s.inFlight[f.compat]; ok && existing == f {
		delete(s.inFlight, f.compat)
	}
	if !f.admitted && f.waiter != nil && f.waiter.inQueue {
		s.queues[f.waiter.priority].remove(f.waiter)
		s.totalQueued--
		f.finished = true
		if !s.closed {
			s.rearmTimerLocked(s.clock.Now())
		}
	}
	cancelFn := f.cancelFn
	s.mu.Unlock()
	if cancelFn != nil {
		cancelFn(ErrProbeCancelled)
	}
	return cancelRes
}

func (s *ProbeScheduler) executeFlight(f *inFlightProbe, onAdmitted []flightAdmittedCallback) {
	defer s.wg.Done()
	defer f.cancelFn(nil)

	adm := ProbeAdmission{
		AdmittedAt:        f.admittedAt,
		QueueWait:         f.queueWait,
		NetworkGeneration: f.netGen,
		scheduler:         s,
		slot:              f.slot,
	}
	for _, item := range onAdmitted {
		s.mu.Lock()
		cancelled := item.sub.terminal || (item.sub.parentCtx != nil && item.sub.parentCtx.Err() != nil)
		s.mu.Unlock()
		if cancelled {
			continue
		}
		item.cb(adm)
	}
	probeCtx, cancelTimeout := withClockTimeout(f.cancelCtx, s.clock, f.networkTimeout, errProbeNetworkTimeout)
	s.setSlotContexts(f.slot, f.cancelCtx, probeCtx)
	runRes := f.fn(probeCtx, adm)
	waitAbortErr := s.captureWaitAbort(f.slot, f.cancelCtx, probeCtx)
	cancelTimeout()

	completedAt := s.clock.Now()
	res := buildProbeResult(f.cancelCtx, probeCtx, adm, completedAt, runRes, waitAbortErr)

	s.mu.Lock()
	s.releaseSlotsLocked(f.slot)
	if existing, ok := s.inFlight[f.compat]; ok && existing == f {
		delete(s.inFlight, f.compat)
	}
	if f.cacheable && !s.closed && f.netGen == s.netGen && shouldCacheProbeOutcome(res.Outcome) {
		s.storeSampleLocked(f.compat, res, completedAt)
	}
	f.result = res
	f.finished = true
	for i, sub := range f.subscribers {
		s.finishSubscriberLocked(sub, finalizeFlightResult(f, res, sub))
		if !sub.isLeader && s.activeSubscribers > 0 {
			s.activeSubscribers--
		}
		f.subscribers[i] = nil
	}
	f.subscribers = nil
	if !s.closed {
		s.processLocked(completedAt)
	}
	s.mu.Unlock()
}

func (s *ProbeScheduler) executeInline(
	parent, netCtx context.Context,
	adm ProbeAdmission,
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
	s.setSlotContexts(adm.slot, baseCtx, probeCtx)
	runRes := fn(probeCtx, adm)
	waitAbortErr := s.captureWaitAbort(adm.slot, baseCtx, probeCtx)
	cancelTimeout()

	completedAt := s.clock.Now()
	return buildProbeResult(baseCtx, probeCtx, adm, completedAt, runRes, waitAbortErr)
}

func (s *ProbeScheduler) setSlotContexts(slot *activeProbeSlot, baseCtx, probeCtx context.Context) {
	if slot == nil {
		return
	}
	s.mu.Lock()
	slot.baseCtx = baseCtx
	slot.probeCtx = probeCtx
	s.mu.Unlock()
}

func slotContextAbortErrLocked(slot *activeProbeSlot, ctx context.Context) error {
	if slot != nil && slot.baseCtx != nil && slot.baseCtx.Err() != nil {
		return classifyDialWaitContextError(slot.baseCtx)
	}
	if ctx != nil && ctx.Err() != nil {
		return classifyDialWaitContextError(ctx)
	}
	if slot != nil && slot.probeCtx != nil && slot.probeCtx.Err() != nil {
		return classifyDialWaitContextError(slot.probeCtx)
	}
	return nil
}

func (s *ProbeScheduler) captureWaitAbort(slot *activeProbeSlot, baseCtx, probeCtx context.Context) error {
	if slot == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slot.waitAbortErr != nil {
		return slot.waitAbortErr
	}
	if slot.waitingDynamic > 0 {
		var abortErr error
		if baseCtx != nil && baseCtx.Err() != nil {
			abortErr = classifyDialWaitContextError(baseCtx)
		} else if probeCtx != nil && probeCtx.Err() != nil {
			abortErr = classifyDialWaitContextError(probeCtx)
		} else {
			abortErr = ErrProbeQueueTimeout
		}
		slot.waitAbortErr = abortErr
		return abortErr
	}
	return nil
}

func buildProbeResult(baseCtx, probeCtx context.Context, adm ProbeAdmission, completedAt time.Time, runRes ProbeRunResult, waitAbortErr error) ProbeResult {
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
	} else if waitAbortErr != nil && outcome != ProbeOutcomeSuccess {
		if mapped, nonFailure := ClassifyProbeSchedulerError(waitAbortErr); nonFailure {
			outcome = mapped
			err = waitAbortErr
		}
	} else if outcome != ProbeOutcomeSuccess && err != nil && !errors.Is(context.Cause(probeCtx), errProbeNetworkTimeout) {
		if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
			outcome = mapped
		}
	}
	if outcome == "" {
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
// External permits must bind to an installed target descriptor registered on this scheduler.
func (s *ProbeScheduler) ReserveExternal(parent context.Context, req ProbeReserveRequest) (ProbeReserveResponse, error) {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return ProbeReserveResponse{}, fmt.Errorf("%w: %w", ErrProbeCancelled, err)
	}
	extraKeys, priority, ttl, maxQueueWait, err := validateProbeReserveRequest(req)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	if req.Target == nil || req.Target.OutboundTag == "" {
		return ProbeReserveResponse{}, fmt.Errorf("%w: reserveProbeStart target must reference an installed outboundTag", ErrPolicyInvalid)
	}
	desc, ok := s.OutboundDescriptor(req.Target.OutboundTag)
	if !ok {
		return ProbeReserveResponse{}, fmt.Errorf("%w: reserveProbeStart target is not installed", ErrPolicyInvalid)
	}
	return s.reserveExternalResolved(parent, req, req.Target.OutboundTag, desc.Keys, extraKeys, priority, ttl, maxQueueWait)
}

func (s *ProbeScheduler) reserveExternalResolved(
	parent context.Context,
	req ProbeReserveRequest,
	resolvedTag string,
	targetKeys []string,
	extraKeys []string,
	priority ProbePriority,
	ttl time.Duration,
	maxQueueWait time.Duration,
) (ProbeReserveResponse, error) {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return ProbeReserveResponse{}, fmt.Errorf("%w: %w", ErrProbeCancelled, err)
	}
	combined := make([]string, 0, len(targetKeys)+len(extraKeys)+1)
	combined = append(combined, targetKeys...)
	combined = append(combined, extraKeys...)
	if len(combined) == 0 && resolvedTag != "" {
		combined = append(combined, "outbound:"+strings.ToLower(resolvedTag))
	}
	keys, err := normalizeInternalProbeKeys(combined)
	if err != nil {
		return ProbeReserveResponse{}, err
	}
	if len(keys) == 0 {
		return ProbeReserveResponse{}, fmt.Errorf("%w: reserveProbeStart target resolved no pacing keys", ErrPolicyInvalid)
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
		return ProbeReserveResponse{}, fmt.Errorf("%w: network generation mismatch", ErrProbeNetworkChanged)
	}
	if s.totalQueued+s.activeSubscribers >= s.opts.MaxQueueDepth || len(s.permits) >= maxExternalActivePermits {
		s.mu.Unlock()
		return ProbeReserveResponse{}, ErrProbeRateLimited
	}
	if resolvedTag != "" {
		keys, _ = s.enrichKeysWithDynamicIPsLocked(resolvedTag, keys, nil)
	}

	w := &probeWaiter{
		priority:    priority,
		keys:        keys,
		outboundTag: resolvedTag,
		netGen:      s.netGen,
		enqueuedAt:  now,
		resultCh:    make(chan probeAdmissionResult, 1),
		isPermit:    true,
		permitTTL:   ttl,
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
	s.releaseSlotsLocked(p.slot)
	s.processLocked(now)
	return ProbeReleaseResponse{Released: true}, nil
}

func (s *ProbeScheduler) markDialStart(ctx context.Context, slot *activeProbeSlot, resolvedAddr string) error {
	if s == nil || slot == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		abortErr := classifyDialWaitContextError(ctx)
		s.mu.Lock()
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = abortErr
		}
		s.mu.Unlock()
		return abortErr
	}
	ipKey := extractResolvedIPKey(resolvedAddr)

	s.mu.Lock()
	if s.closed {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeSchedulerClosed
		}
		s.mu.Unlock()
		return ErrProbeSchedulerClosed
	}
	if slot.released {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeCancelled
		}
		s.mu.Unlock()
		return ErrProbeCancelled
	}
	if slot.netGen != s.netGen {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeNetworkChanged
		}
		s.mu.Unlock()
		return ErrProbeNetworkChanged
	}

	now := s.clock.Now()
	s.processLocked(now)
	if s.closed {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeSchedulerClosed
		}
		s.mu.Unlock()
		return ErrProbeSchedulerClosed
	}
	if slot.released {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeCancelled
		}
		s.mu.Unlock()
		return ErrProbeCancelled
	}
	if slot.netGen != s.netGen {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = ErrProbeNetworkChanged
		}
		s.mu.Unlock()
		return ErrProbeNetworkChanged
	}
	if abortErr := slotContextAbortErrLocked(slot, ctx); abortErr != nil {
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = abortErr
		}
		s.mu.Unlock()
		return abortErr
	}

	// Break circular hold-and-wait before checking dynamic IP readiness: drop pendingDialByKey
	// and release any stale previously-learned speculative IP keys that do not match ipKey.
	// Defer waking other dynamic waiters until AFTER this slot either completes its own dial
	// start (stamping lastStart on any confirmed speculative key) or queues into dynamicWaiters,
	// so another probe waiting on the same confirmed key cannot start at the exact same timestamp.
	confirmedSpecKey := s.releasePendingAndStaleSpeculativeLocked(slot, ipKey)

	newKey := ""
	if ipKey != "" {
		if _, held := slot.keySet[ipKey]; !held {
			newKey = ipKey
		}
	}

	var spacingKeys []string
	if slot.dialCount > 0 {
		// Every subsequent physical dial within one admission MUST respect full >= MinKeySpacing
		// across ALL original hostname/SNI/IP keys as well as any newly discovered IP.
		spacingKeys = make([]string, 0, len(slot.allKeys)+1)
		spacingKeys = append(spacingKeys, slot.allKeys...)
		if newKey != "" {
			spacingKeys = append(spacingKeys, newKey)
		}
	} else if newKey != "" {
		spacingKeys = []string{newKey}
	} else if confirmedSpecKey != "" {
		spacingKeys = []string{confirmedSpecKey}
	}

	if s.canStartDialLocked(newKey, spacingKeys, now) {
		s.completeSlotDialStartLocked(slot, newKey, now)
		s.processLocked(now)
		s.mu.Unlock()
		return nil
	}

	dw := &dynamicKeyWaiter{
		ctx:         ctx,
		newKey:      newKey,
		spacingKeys: spacingKeys,
		slot:        slot,
		resCh:       make(chan error, 1),
	}
	slot.waitingDynamic++
	s.dynamicWaiters = append(s.dynamicWaiters, dw)
	s.processLocked(now)
	s.mu.Unlock()

	select {
	case err := <-dw.resCh:
		if err == nil {
			s.mu.Lock()
			if abortErr := slotContextAbortErrLocked(slot, ctx); abortErr != nil {
				if slot.waitAbortErr == nil {
					slot.waitAbortErr = abortErr
				}
				err = abortErr
			}
			s.mu.Unlock()
		} else {
			s.mu.Lock()
			if slot.waitAbortErr == nil {
				slot.waitAbortErr = err
			}
			s.mu.Unlock()
		}
		return err
	case <-ctx.Done():
		abortErr := classifyDialWaitContextError(ctx)
		s.mu.Lock()
		s.removeDynamicWaiterLocked(dw)
		if slot.waitAbortErr == nil {
			slot.waitAbortErr = abortErr
		}
		if !s.closed {
			s.rearmTimerLocked(s.clock.Now())
		}
		s.mu.Unlock()
		return abortErr
	}
}

func classifyDialWaitContextError(ctx context.Context) error {
	cause := context.Cause(ctx)
	if errors.Is(cause, errProbeNetworkTimeout) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrProbeQueueTimeout
	}
	if _, nonFailure := ClassifyProbeSchedulerError(cause); nonFailure && cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w", ErrProbeCancelled, err)
	}
	return ErrProbeCancelled
}

func (s *ProbeScheduler) releasePendingAndStaleSpeculativeLocked(slot *activeProbeSlot, actualIPKey string) string {
	if slot.pendingDial {
		slot.pendingDial = false
		for _, k := range slot.baseKeys {
			if n := s.pendingDialByKey[k]; n <= 1 {
				delete(s.pendingDialByKey, k)
			} else {
				s.pendingDialByKey[k] = n - 1
			}
		}
	}
	if len(slot.speculativeSet) == 0 {
		return ""
	}
	confirmedSpecKey := ""
	if actualIPKey != "" {
		if _, wasSpec := slot.speculativeSet[actualIPKey]; wasSpec {
			confirmedSpecKey = actualIPKey
		}
	}
	kept := slot.allKeys[:0]
	for _, k := range slot.allKeys {
		if _, isSpec := slot.speculativeSet[k]; isSpec && k != actualIPKey {
			delete(slot.keySet, k)
			delete(slot.speculativeSet, k)
			if n := s.inFlightByKey[k]; n <= 1 {
				delete(s.inFlightByKey, k)
			} else {
				s.inFlightByKey[k] = n - 1
			}
			if slot.outboundTag != "" && actualIPKey != "" {
				if tagIPs := s.dynamicIPsByTag[slot.outboundTag]; tagIPs != nil {
					delete(tagIPs, k)
				}
			}
			continue
		}
		kept = append(kept, k)
	}
	slot.allKeys = kept
	if actualIPKey != "" {
		delete(slot.speculativeSet, actualIPKey)
	}
	return confirmedSpecKey
}

func (s *ProbeScheduler) canStartDialLocked(newKey string, spacingKeys []string, now time.Time) bool {
	if newKey != "" && s.inFlightByKey[newKey] >= s.opts.MaxPerKeyConcurrency {
		return false
	}
	if s.opts.MinKeySpacing > 0 {
		for _, k := range spacingKeys {
			if s.pendingDialByKey[k] > 0 {
				return false
			}
		}
		if len(spacingKeys) > 0 {
			if ready := s.spacingReadyAtLocked(spacingKeys); !ready.IsZero() && ready.After(now) {
				return false
			}
		}
	}
	return true
}

func (s *ProbeScheduler) completeSlotDialStartLocked(slot *activeProbeSlot, newIPKey string, now time.Time) {
	if newIPKey != "" {
		if _, exists := slot.keySet[newIPKey]; !exists {
			slot.keySet[newIPKey] = struct{}{}
			slot.allKeys = append(slot.allKeys, newIPKey)
			s.inFlightByKey[newIPKey]++
		}
		s.recordDynamicIPLocked(slot.outboundTag, newIPKey)
	}
	if slot.pendingDial {
		slot.pendingDial = false
		for _, k := range slot.baseKeys {
			if n := s.pendingDialByKey[k]; n <= 1 {
				delete(s.pendingDialByKey, k)
			} else {
				s.pendingDialByKey[k] = n - 1
			}
		}
	}
	slot.dialCount++
	if s.opts.MinKeySpacing > 0 {
		for _, k := range slot.allKeys {
			s.lastStart[k] = now
		}
	}
}

func (s *ProbeScheduler) dispatchDynamicWaitersLocked(now time.Time) {
	if len(s.dynamicWaiters) == 0 {
		return
	}
	kept := s.dynamicWaiters[:0]
	for _, dw := range s.dynamicWaiters {
		if dw.slot.released {
			if dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			if dw.slot.waitAbortErr == nil {
				dw.slot.waitAbortErr = ErrProbeCancelled
			}
			trySendErr(dw.resCh, ErrProbeCancelled)
			continue
		}
		if dw.slot.netGen != s.netGen {
			if dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			if dw.slot.waitAbortErr == nil {
				dw.slot.waitAbortErr = ErrProbeNetworkChanged
			}
			trySendErr(dw.resCh, ErrProbeNetworkChanged)
			continue
		}
		if abortErr := slotContextAbortErrLocked(dw.slot, dw.ctx); abortErr != nil {
			if dw.slot.waitAbortErr == nil {
				dw.slot.waitAbortErr = abortErr
			}
			if dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			trySendErr(dw.resCh, abortErr)
			continue
		}
		if s.canStartDialLocked(dw.newKey, dw.spacingKeys, now) {
			if dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			s.completeSlotDialStartLocked(dw.slot, dw.newKey, now)
			trySendErr(dw.resCh, nil)
			continue
		}
		kept = append(kept, dw)
	}
	for i := len(kept); i < len(s.dynamicWaiters); i++ {
		s.dynamicWaiters[i] = nil
	}
	s.dynamicWaiters = kept
}

func (s *ProbeScheduler) removeDynamicWaiterLocked(target *dynamicKeyWaiter) {
	for i, dw := range s.dynamicWaiters {
		if dw == target {
			if dw.slot != nil && dw.slot.waitingDynamic > 0 {
				dw.slot.waitingDynamic--
			}
			copy(s.dynamicWaiters[i:], s.dynamicWaiters[i+1:])
			s.dynamicWaiters[len(s.dynamicWaiters)-1] = nil
			s.dynamicWaiters = s.dynamicWaiters[:len(s.dynamicWaiters)-1]
			return
		}
	}
}

func (s *ProbeScheduler) recordDynamicIPLocked(outboundTag, ipKey string) {
	if outboundTag == "" || ipKey == "" {
		return
	}
	set := s.dynamicIPsByTag[outboundTag]
	if set == nil {
		set = make(map[string]struct{})
		s.dynamicIPsByTag[outboundTag] = set
	}
	if _, exists := set[ipKey]; exists {
		return
	}
	if len(set) >= maxDynamicIPsPerTag {
		return
	}
	set[ipKey] = struct{}{}
}

func (s *ProbeScheduler) enrichKeysWithDynamicIPsLocked(outboundTag string, keys []string, staticKeySet map[string]struct{}) ([]string, []string) {
	ips := s.dynamicIPsByTag[outboundTag]
	if len(ips) == 0 {
		return keys, nil
	}
	seen := make(map[string]struct{}, len(keys)+len(ips))
	out := make([]string, 0, len(keys)+len(ips))
	for _, k := range keys {
		if _, dup := seen[k]; !dup {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	var speculative []string
	for ip := range ips {
		if _, isStatic := staticKeySet[ip]; !isStatic {
			speculative = append(speculative, ip)
		}
		if _, dup := seen[ip]; !dup && len(out) < maxInternalProbeKeys {
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	slices.Sort(out)
	return out, speculative
}

func extractResolvedIPKey(address string) string {
	s := strings.TrimSpace(address)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil || !addr.IsValid() {
		return ""
	}
	if addr.Zone() != "" {
		addr = addr.WithZone("")
	}
	return addr.Unmap().String()
}

// processLocked expires due permits and waiters, prunes stale spacing/sample entries,
// dispatches eligible dynamic-key waiters and queued probes, and re-arms the single scheduler timer.
func (s *ProbeScheduler) processLocked(now time.Time) {
	if s.closed {
		return
	}
	s.expirePermitsLocked(now)
	s.expireWaitersLocked(now, true)
	s.pruneLastStartLocked(now)
	s.pruneSamplesLocked(now)
	s.dispatchDynamicWaitersLocked(now)
	s.dispatchLocked(now)
	s.expireWaitersLocked(now, false)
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
				f := w.flight
				kept := f.subscribers[:0]
				for _, sub := range f.subscribers {
					if sub.terminal {
						continue
					}
					if !sub.admitted && expired(sub.queueDeadline) {
						s.finishSubscriberLocked(sub, ProbeResult{Outcome: ProbeOutcomeQueueTimeout, Err: ErrProbeQueueTimeout})
						if !sub.isLeader && s.activeSubscribers > 0 {
							s.activeSubscribers--
						}
						continue
					}
					kept = append(kept, sub)
				}
				for i := len(kept); i < len(f.subscribers); i++ {
					f.subscribers[i] = nil
				}
				f.subscribers = kept
				if len(f.subscribers) == 0 {
					s.queues[p].remove(w)
					s.totalQueued--
					s.failQueuedFlightLocked(f, ErrProbeQueueTimeout)
				} else {
					s.recomputeFlightDeadlineLocked(f)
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

func (s *ProbeScheduler) hasPendingDialLocked(keys []string) bool {
	if s.opts.MinKeySpacing <= 0 {
		return false
	}
	for _, k := range keys {
		if s.pendingDialByKey[k] > 0 {
			return true
		}
	}
	return false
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
	if s.hasPendingDialLocked(w.keys) {
		return false
	}
	readyAt := s.spacingReadyAtLocked(w.keys)
	return readyAt.IsZero() || !readyAt.After(now)
}

func (s *ProbeScheduler) acquireSlotsLocked(keys, speculativeIPs []string, outboundTag string, netGen uint64, trackDialStart bool, now time.Time) *activeProbeSlot {
	var specSet map[string]struct{}
	if len(speculativeIPs) > 0 {
		specSet = make(map[string]struct{}, len(speculativeIPs))
		for _, k := range speculativeIPs {
			specSet[k] = struct{}{}
		}
	}
	slot := &activeProbeSlot{
		netGen:         netGen,
		outboundTag:    outboundTag,
		baseKeys:       slices.Clone(keys),
		allKeys:        slices.Clone(keys),
		speculativeSet: specSet,
		keySet:         make(map[string]struct{}, len(keys)+2),
		pendingDial:    trackDialStart && s.opts.MinKeySpacing > 0,
	}
	s.globalInFlight++
	for _, k := range keys {
		slot.keySet[k] = struct{}{}
		s.inFlightByKey[k]++
		if slot.pendingDial {
			s.pendingDialByKey[k]++
		}
		if s.opts.MinKeySpacing > 0 {
			if _, isSpec := specSet[k]; !isSpec || !slot.pendingDial {
				s.lastStart[k] = now
			}
		}
	}
	return slot
}

func (s *ProbeScheduler) releaseSlotsLocked(slot *activeProbeSlot) {
	if slot == nil || slot.released {
		return
	}
	slot.released = true
	if slot.pendingDial {
		slot.pendingDial = false
		for _, k := range slot.baseKeys {
			if n := s.pendingDialByKey[k]; n <= 1 {
				delete(s.pendingDialByKey, k)
			} else {
				s.pendingDialByKey[k] = n - 1
			}
		}
	}
	if s.globalInFlight > 0 {
		s.globalInFlight--
	}
	for _, k := range slot.allKeys {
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
	slot := s.acquireSlotsLocked(w.keys, w.speculativeIPs, w.outboundTag, w.netGen, w.trackDialStart, now)
	queueWait := now.Sub(w.enqueuedAt)
	if queueWait < 0 {
		queueWait = 0
	}
	if w.flight != nil {
		f := w.flight
		f.slot = slot
		f.admitted = true
		f.admittedAt = now
		f.queueWait = queueWait
		var callbacks []flightAdmittedCallback
		for _, sub := range f.subscribers {
			if !sub.terminal {
				sub.admitted = true
				if sub.onAdmitted != nil {
					callbacks = append(callbacks, flightAdmittedCallback{sub: sub, cb: sub.onAdmitted})
				}
			}
		}
		s.wg.Add(1)
		go s.executeFlight(f, callbacks)
		return
	}
	res := probeAdmissionResult{
		admittedAt: now,
		queueWait:  queueWait,
		netGen:     w.netGen,
		netCtx:     s.netCtx,
		slot:       slot,
	}
	if w.isPermit {
		permitID := newRandomProbeID()
		expiresAt := now.Add(w.permitTTL)
		s.permits[permitID] = &activePermit{
			id:        permitID,
			slot:      slot,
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
	for _, dw := range s.dynamicWaiters {
		if (dw.newKey == "" || s.inFlightByKey[dw.newKey] < s.opts.MaxPerKeyConcurrency) && (s.opts.MinKeySpacing <= 0 || !s.hasPendingDialLocked(dw.spacingKeys)) {
			if ready := s.spacingReadyAtLocked(dw.spacingKeys); ready.After(now) {
				consider(ready)
			}
		}
	}
	canAcceptGlobal := s.globalInFlight < s.opts.MaxGlobalConcurrency
	for p := range probePriorityLevels {
		for w := s.queues[p].head; w != nil; w = w.next {
			if w.flight != nil {
				for _, sub := range w.flight.subscribers {
					if !sub.terminal && !sub.admitted {
						consider(sub.queueDeadline)
					}
				}
			} else {
				consider(w.queueDeadline)
			}
			if canAcceptGlobal && s.canAcquireConcurrencyLocked(w.keys) && !s.hasPendingDialLocked(w.keys) {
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

// clockTimeoutContext enforces timeout cancellation via an injected non-real ProbeClock
// without overriding Deadline() with a synthetic virtual timestamp (which net.Dialer and
// net/http would compare against real OS wall-clock time.Now()).
type clockTimeoutContext struct {
	context.Context
	timedOut *atomic.Bool
}

func (c clockTimeoutContext) Err() error {
	if c.timedOut.Load() {
		return context.DeadlineExceeded
	}
	return c.Context.Err()
}

func withClockTimeout(parent context.Context, clock ProbeClock, d time.Duration, cause error) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return context.WithCancel(parent)
	}
	if _, isReal := clock.(realProbeClock); isReal {
		return context.WithTimeoutCause(parent, d, cause)
	}
	ctx, cancel := context.WithCancelCause(parent)
	timedOut := &atomic.Bool{}
	timer := clock.NewTimer(d)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		defer timer.Stop()
		select {
		case <-timer.C():
			timedOut.Store(true)
			cancel(cause)
		case <-ctx.Done():
		case <-stopCh:
		}
	}()
	var once sync.Once
	wrapped := clockTimeoutContext{Context: ctx, timedOut: timedOut}
	return wrapped, func() {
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
	return normalizeProbeKeysStrictOptional(raw)
}

func normalizeProbeKeysStrictOptional(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > maxProbeKeysPerRequest {
		return nil, fmt.Errorf("%w: keys count exceeds limit %d", ErrPolicyInvalid, maxProbeKeysPerRequest)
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
	out := make([]string, 0, min(len(raw), maxInternalProbeKeys))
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
			if len(out) >= maxInternalProbeKeys {
				break
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func checkClosedKeysSecretFree(obj map[string]any, required, optional []string, label string) error {
	for key := range obj {
		if !slices.Contains(required, key) && !slices.Contains(optional, key) {
			return fmt.Errorf("%w: unknown %s field", ErrPolicyInvalid, label)
		}
	}
	for _, key := range required {
		if _, ok := obj[key]; !ok {
			return fmt.Errorf("%w: %s missing required field %q", ErrPolicyInvalid, label, key)
		}
	}
	return nil
}

// DecodeProbeReserveRequest strictly decodes a closed reserveProbeStart JSON payload.
// Validation errors never echo caller-supplied values, keys, or URLs.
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
		return ProbeReserveRequest{}, fmt.Errorf("%w: invalid reserveProbeStart JSON", ErrPolicyInvalid)
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return ProbeReserveRequest{}, fmt.Errorf("%w: reserveProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	if err := checkClosedKeysSecretFree(root,
		[]string{"session", "networkGeneration", "target"},
		[]string{"keys", "priority", "ttlMs", "maxQueueWaitMs"},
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
	targetObj, ok := root["target"].(map[string]any)
	if !ok {
		return ProbeReserveRequest{}, fmt.Errorf("%w: target must be a JSON object", ErrPolicyInvalid)
	}
	target := &ProbeReserveTarget{}
	if _, hasTag := targetObj["outboundTag"]; hasTag {
		if err := checkClosedKeysSecretFree(targetObj, []string{"outboundTag"}, nil, "reserveProbeStart.target"); err != nil {
			return ProbeReserveRequest{}, err
		}
		if target.OutboundTag, err = strictValidTag(targetObj["outboundTag"], "target.outboundTag"); err != nil {
			return ProbeReserveRequest{}, err
		}
	} else {
		if err := checkClosedKeysSecretFree(targetObj, []string{"group", "member"}, nil, "reserveProbeStart.target"); err != nil {
			return ProbeReserveRequest{}, err
		}
		g, err := strictNonNegInt(targetObj["group"], "target.group")
		if err != nil {
			return ProbeReserveRequest{}, err
		}
		m, err := strictNonNegInt(targetObj["member"], "target.member")
		if err != nil {
			return ProbeReserveRequest{}, err
		}
		target.Group = &g
		target.Member = &m
	}
	req.Target = target

	if rawKeys, present := root["keys"]; present {
		if req.Keys, err = strictStringSlice(rawKeys, "keys", maxProbeKeysPerRequest); err != nil {
			return ProbeReserveRequest{}, err
		}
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

func validateProbeReserveTarget(target *ProbeReserveTarget) error {
	if target == nil {
		return fmt.Errorf("%w: target is required", ErrPolicyInvalid)
	}
	hasTag := target.OutboundTag != ""
	hasSlot := target.Group != nil || target.Member != nil
	if hasTag == hasSlot {
		return fmt.Errorf("%w: target must specify either outboundTag or group and member", ErrPolicyInvalid)
	}
	if hasTag {
		if strings.TrimSpace(target.OutboundTag) == "" || len(target.OutboundTag) > maxProbeKeyBytes || strings.IndexFunc(target.OutboundTag, unicode.IsControl) >= 0 {
			return fmt.Errorf("%w: invalid target.outboundTag", ErrPolicyInvalid)
		}
		return nil
	}
	if target.Group == nil || target.Member == nil || *target.Group < 0 || *target.Member < 0 {
		return fmt.Errorf("%w: invalid target group or member", ErrPolicyInvalid)
	}
	return nil
}

func validateProbeReserveRequest(req ProbeReserveRequest) ([]string, ProbePriority, time.Duration, time.Duration, error) {
	if req.Session == "" || len(req.Session) > maxPolicySessionIDBytes || strings.IndexFunc(req.Session, unicode.IsControl) >= 0 {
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
		return ProbeReleaseRequest{}, fmt.Errorf("%w: invalid releaseProbeStart JSON", ErrPolicyInvalid)
	}
	root, ok := rootVal.(map[string]any)
	if !ok {
		return ProbeReleaseRequest{}, fmt.Errorf("%w: releaseProbeStart payload must be a JSON object", ErrPolicyInvalid)
	}
	if err := checkClosedKeysSecretFree(root, []string{"session", "permitId"}, nil, "releaseProbeStart"); err != nil {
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
	coreServerMu.Lock()
	server := coreServer
	sched := coreProbeScheduler
	pol := corePolicy
	cfg := runningConfig
	active := server != nil && server.IsHealthy() && sched != nil
	sessionID := coreSessionID
	if !active || sessionID == "" {
		coreServerMu.Unlock()
		return ProbeReserveResponse{}, fmt.Errorf("%w: no active core session", ErrPolicySessionChanged)
	}
	if req.Session != sessionID {
		coreServerMu.Unlock()
		return ProbeReserveResponse{}, fmt.Errorf("%w: active core session does not match", ErrPolicySessionChanged)
	}
	manager, managed := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !managed || manager == nil {
		coreServerMu.Unlock()
		return ProbeReserveResponse{}, fmt.Errorf("%w: outbound manager unavailable", ErrPolicySessionChanged)
	}
	var (
		resolvedTag     string
		expectedHandler outbound.Handler
		expectedGroup   string
	)
	if req.Target.Group != nil {
		if pol == nil {
			coreServerMu.Unlock()
			return ProbeReserveResponse{}, fmt.Errorf("%w: no active policy session", ErrPolicyInvalid)
		}
		gSlot := *req.Target.Group
		mSlot := *req.Target.Member
		if gSlot < 0 || gSlot >= len(pol.manifest.Groups) {
			coreServerMu.Unlock()
			return ProbeReserveResponse{}, fmt.Errorf("%w: target group out of bounds", ErrPolicyInvalid)
		}
		group := pol.manifest.Groups[gSlot]
		if mSlot < 0 || mSlot >= len(group.Members) {
			coreServerMu.Unlock()
			return ProbeReserveResponse{}, fmt.Errorf("%w: target member out of bounds", ErrPolicyInvalid)
		}
		member := group.Members[mSlot]
		h := manager.GetHandler(member.Tag)
		if !member.Prepared || !isUsablePolicyMemberHandler(h) {
			coreServerMu.Unlock()
			return ProbeReserveResponse{}, fmt.Errorf("%w: target policy member is unavailable", ErrPolicyMemberUnavailable)
		}
		resolvedTag = member.Tag
		expectedHandler = h
		expectedGroup = group.Balancer
	} else {
		tag := req.Target.OutboundTag
		h := manager.GetHandler(tag)
		if h == nil {
			coreServerMu.Unlock()
			return ProbeReserveResponse{}, fmt.Errorf("%w: target outbound is not installed", ErrPolicyInvalid)
		}
		resolvedTag = tag
		expectedHandler = h
	}
	if cfg != "" {
		sched.UpdateConfigDescriptorsVersioned(cfg, coreConfigSeq)
	}
	staticBefore, desc, ok := sched.OutboundDescriptorSnapshot(resolvedTag)
	coreServerMu.Unlock()

	if !ok && req.Target.Group == nil {
		return ProbeReserveResponse{}, fmt.Errorf("%w: target outbound is not installed", ErrPolicyInvalid)
	}

	resp, err := sched.reserveExternalResolved(ctx, req, resolvedTag, desc.Keys, extraKeys, priority, ttl, maxQueueWait)
	if err != nil {
		return ProbeReserveResponse{}, err
	}

	// Re-validate after queue wait that the session, target handler incarnation, and authoritative
	// descriptor keys still match what was queued; otherwise release the granted permit immediately.
	if staleErr := revalidateExternalPermitTarget(server, sched, sessionID, req.Target, resolvedTag, expectedGroup, expectedHandler, staticBefore); staleErr != nil {
		_, _ = sched.ReleaseExternal(ProbeReleaseRequest{Session: sessionID, PermitID: resp.PermitID})
		return ProbeReserveResponse{}, staleErr
	}
	return resp, nil
}

func revalidateExternalPermitTarget(
	server *core.Instance,
	sched *ProbeScheduler,
	sessionID string,
	target *ProbeReserveTarget,
	resolvedTag string,
	expectedGroup string,
	expectedHandler outbound.Handler,
	expectedStaticKeys []string,
) error {
	coreServerMu.Lock()
	if coreServer != server || server == nil || !server.IsHealthy() || coreProbeScheduler != sched || coreSessionID != sessionID {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: active core session changed while reservation was queued", ErrPolicySessionChanged)
	}
	manager, managed := server.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !managed || manager == nil {
		coreServerMu.Unlock()
		return fmt.Errorf("%w: outbound manager unavailable", ErrPolicySessionChanged)
	}
	if target.Group != nil {
		pol := corePolicy
		if pol == nil || pol.sessionID != sessionID {
			coreServerMu.Unlock()
			return fmt.Errorf("%w: policy session changed while reservation was queued", ErrPolicySessionChanged)
		}
		gSlot := *target.Group
		mSlot := *target.Member
		if gSlot < 0 || gSlot >= len(pol.manifest.Groups) {
			coreServerMu.Unlock()
			return fmt.Errorf("%w: policy group removed while reservation was queued", ErrPolicySessionChanged)
		}
		curGroup := pol.manifest.Groups[gSlot]
		if curGroup.Balancer != expectedGroup || mSlot < 0 || mSlot >= len(curGroup.Members) {
			coreServerMu.Unlock()
			return fmt.Errorf("%w: policy membership changed while reservation was queued", ErrPolicySessionChanged)
		}
		curMember := curGroup.Members[mSlot]
		curHandler := manager.GetHandler(resolvedTag)
		if curMember.Tag != resolvedTag || !curMember.Prepared || !isUsablePolicyMemberHandler(curHandler) || curHandler != expectedHandler {
			coreServerMu.Unlock()
			return fmt.Errorf("%w: target policy member unavailable after reload", ErrPolicyMemberUnavailable)
		}
	} else {
		curHandler := manager.GetHandler(resolvedTag)
		if curHandler == nil || curHandler != expectedHandler {
			coreServerMu.Unlock()
			return fmt.Errorf("%w: target outbound changed or removed while reservation was queued", ErrPolicySessionChanged)
		}
	}
	if runningConfig != "" {
		sched.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
	}
	staticAfter := sched.staticDescriptorKeys(resolvedTag)
	coreServerMu.Unlock()

	if !slices.Equal(expectedStaticKeys, staticAfter) {
		return fmt.Errorf("%w: target descriptor changed while reservation was queued", ErrPolicySessionChanged)
	}
	return nil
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
// for standalone schedulers. Once a versioned core config has been published via
// UpdateConfigDescriptorsVersioned, unversioned calls cannot downgrade it.
func (s *ProbeScheduler) UpdateConfigDescriptors(configJSON string) {
	s.UpdateConfigDescriptorsVersioned(configJSON, 0)
}

// UpdateConfigDescriptorsVersioned refreshes the scheduler's in-memory outbound probe descriptors
// with a monotonic version guard so delayed callers carrying older configs can never overwrite
// newer descriptors.
func (s *ProbeScheduler) UpdateConfigDescriptorsVersioned(configJSON string, version uint64) {
	if s == nil {
		return
	}
	s.descMu.RLock()
	if version > 0 && version < s.descVersion {
		s.descMu.RUnlock()
		return
	}
	if version == 0 && s.descVersion > 0 {
		s.descMu.RUnlock()
		return
	}
	unchanged := s.descConfig == configJSON && (version == 0 || version <= s.descVersion)
	s.descMu.RUnlock()
	if unchanged {
		return
	}
	descs, primary, defaultDesc, hasDefaultDesc := extractOutboundProbeDescriptors(configJSON)
	s.descMu.Lock()
	if version > 0 {
		if version < s.descVersion {
			s.descMu.Unlock()
			return
		}
		s.descVersion = version
	} else if s.descVersion > 0 {
		s.descMu.Unlock()
		return
	}
	s.descConfig = configJSON
	s.primaryTag = primary
	s.defaultDesc = defaultDesc
	s.hasDefaultDesc = hasDefaultDesc
	s.descriptors = descs
	s.descMu.Unlock()
}

// RegisterTargetDescriptor installs or updates one in-memory outbound descriptor on this scheduler.
func (s *ProbeScheduler) RegisterTargetDescriptor(desc OutboundProbeDescriptor) {
	if s == nil || desc.Tag == "" {
		return
	}
	keys, _ := normalizeInternalProbeKeys(desc.Keys)
	if len(keys) == 0 {
		keys = []string{"outbound:" + strings.ToLower(desc.Tag)}
	}
	desc.Keys = keys
	s.descMu.Lock()
	if s.descriptors == nil {
		s.descriptors = make(map[string]OutboundProbeDescriptor)
	}
	s.descriptors[desc.Tag] = desc
	if s.primaryTag == "" && !s.hasDefaultDesc {
		s.primaryTag = desc.Tag
	}
	s.descMu.Unlock()
}

// PrimaryOutboundTag returns the first outbound's tag extracted from the active config (empty when
// the default outbound is untagged).
func (s *ProbeScheduler) PrimaryOutboundTag() string {
	if s == nil {
		return ""
	}
	s.descMu.RLock()
	tag := s.primaryTag
	s.descMu.RUnlock()
	return tag
}

func (s *ProbeScheduler) defaultStaticDescriptorKeys() []string {
	if s == nil {
		return nil
	}
	s.descMu.RLock()
	has := s.hasDefaultDesc
	var keys []string
	if has {
		keys = slices.Clone(s.defaultDesc.Keys)
	}
	s.descMu.RUnlock()
	return keys
}

func (s *ProbeScheduler) defaultOutboundDescriptorSnapshot() ([]string, OutboundProbeDescriptor, bool) {
	if s == nil {
		return nil, OutboundProbeDescriptor{}, false
	}
	s.descMu.RLock()
	desc := s.defaultDesc
	has := s.hasDefaultDesc
	s.descMu.RUnlock()
	if !has {
		return nil, OutboundProbeDescriptor{}, false
	}
	staticKeys := slices.Clone(desc.Keys)
	desc.Keys = slices.Clone(desc.Keys)
	return staticKeys, desc, true
}

func (s *ProbeScheduler) staticDescriptorKeys(tag string) []string {
	if s == nil || tag == "" {
		return nil
	}
	s.descMu.RLock()
	desc, ok := s.descriptors[tag]
	s.descMu.RUnlock()
	if !ok {
		return nil
	}
	return slices.Clone(desc.Keys)
}

// OutboundDescriptorSnapshot returns both the static config descriptor keys and the
// dynamically enriched OutboundProbeDescriptor from one consistent descriptor read.
func (s *ProbeScheduler) OutboundDescriptorSnapshot(tag string) ([]string, OutboundProbeDescriptor, bool) {
	if s == nil || tag == "" {
		return nil, OutboundProbeDescriptor{}, false
	}
	s.descMu.RLock()
	desc, ok := s.descriptors[tag]
	s.descMu.RUnlock()
	if !ok {
		return nil, OutboundProbeDescriptor{}, false
	}
	staticKeys := slices.Clone(desc.Keys)
	keys := slices.Clone(desc.Keys)
	s.mu.Lock()
	keys, _ = s.enrichKeysWithDynamicIPsLocked(tag, keys, nil)
	s.mu.Unlock()
	desc.Keys = keys
	return staticKeys, desc, true
}

// OutboundDescriptor returns the in-memory probe descriptor for outbound tag, enriched with any
// dynamically resolved IP addresses observed for that outbound in the current network generation.
func (s *ProbeScheduler) OutboundDescriptor(tag string) (OutboundProbeDescriptor, bool) {
	_, desc, ok := s.OutboundDescriptorSnapshot(tag)
	return desc, ok
}

func extractOutboundProbeDescriptors(configJSON string) (map[string]OutboundProbeDescriptor, string, OutboundProbeDescriptor, bool) {
	result := make(map[string]OutboundProbeDescriptor)
	if strings.TrimSpace(configJSON) == "" {
		return result, "", OutboundProbeDescriptor{}, false
	}
	var root map[string]any
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return result, "", OutboundProbeDescriptor{}, false
	}
	globalHosts := extractStaticDNSHosts(root)
	perTagHosts := extractPerTagStaticDNSHosts(root)
	rawOutbounds, _ := foldedValue(root, "outbounds").([]any)
	byTag := make(map[string]map[string]any, len(rawOutbounds))
	primaryTag := ""
	defaultSeen := false
	var untaggedDefault map[string]any
	for _, item := range rawOutbounds {
		ob, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := foldedString(ob, "tag")
		if !defaultSeen {
			defaultSeen = true
			if tag != "" {
				primaryTag = tag
			} else {
				untaggedDefault = ob
			}
		}
		if tag != "" {
			byTag[tag] = ob
		}
	}
	for tag, ob := range byTag {
		desc := buildOutboundProbeDescriptor(tag, ob, byTag, globalHosts, perTagHosts)
		result[tag] = desc
	}
	var defaultDesc OutboundProbeDescriptor
	hasDefaultDesc := false
	if untaggedDefault != nil {
		defaultDesc = buildOutboundProbeDescriptor("", untaggedDefault, byTag, globalHosts, perTagHosts)
		hasDefaultDesc = true
	}
	return result, primaryTag, defaultDesc, hasDefaultDesc
}

func extractHostsFromMap(hostsObj map[string]any, dst map[string][]string) {
	if hostsObj == nil {
		return
	}
	addVal := func(normHost, rawVal string) {
		if normVal, ok := NormalizeProbeKey(rawVal); ok {
			if !slices.Contains(dst[normHost], normVal) {
				dst[normHost] = append(dst[normHost], normVal)
			}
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
	extractHostsFromMap(hostsObj, out)
	return out
}

func extractPerTagStaticDNSHosts(root map[string]any) map[string]map[string][]string {
	out := make(map[string]map[string][]string)
	ensureTag := func(tag string) map[string][]string {
		m := out[tag]
		if m == nil {
			m = make(map[string][]string)
			out[tag] = m
		}
		return m
	}

	// 1. elarniFailoverHosts: { "<outboundTag>": { "<hostname>": "<ip>" | ["<ip>", ...] } }
	if fhObj, ok := foldedValue(root, "elarnifailoverhosts").(map[string]any); ok {
		for tag, rawHosts := range fhObj {
			if tag == "" {
				continue
			}
			if hostsMap, ok := rawHosts.(map[string]any); ok {
				extractHostsFromMap(hostsMap, ensureTag(tag))
			}
		}
	}

	// 2. elarniRuleSets.sets[*]: { "members": ["<tag>", ...], "dns": { "hosts": { ... } } }
	if rsObj, ok := foldedValue(root, "elarnirulesets").(map[string]any); ok {
		if sets, ok := foldedValue(rsObj, "sets").([]any); ok {
			for _, rawSet := range sets {
				setObj, ok := rawSet.(map[string]any)
				if !ok {
					continue
				}
				dnsObj, ok := foldedValue(setObj, "dns").(map[string]any)
				if !ok {
					continue
				}
				hostsObj, ok := foldedValue(dnsObj, "hosts").(map[string]any)
				if !ok {
					continue
				}
				members, _ := foldedValue(setObj, "members").([]any)
				for _, rawMember := range members {
					memberTag, ok := rawMember.(string)
					if !ok || memberTag == "" {
						continue
					}
					extractHostsFromMap(hostsObj, ensureTag(memberTag))
				}
			}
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

	// Collect all primary host/address/SNI keys first across the outbound + dialerProxy chain,
	// then expand static DNS / elarniFailoverHosts / elarniRuleSets mappings without 16-key
	// truncation so primary host, shared SNI, and resolved IPs are never discarded.
	keySet := make(map[string]struct{})
	var seeds []string
	var chainTags []string
	addSeed := func(raw string) {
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
		if _, seen := keySet[norm]; !seen && len(keySet) < maxInternalProbeKeys {
			keySet[norm] = struct{}{}
			seeds = append(seeds, norm)
		}
	}

	visited := map[string]bool{tag: true}
	curTag := tag
	cur := ob
	for cur != nil {
		chainTags = append(chainTags, curTag)
		collectOutboundKeys(cur, addSeed)
		curStream, _ := foldedValue(cur, "streamsettings").(map[string]any)
		sockopt, _ := foldedValue(curStream, "sockopt").(map[string]any)
		nextTag, _ := foldedString(sockopt, "dialerproxy")
		if nextTag == "" || visited[nextTag] {
			break
		}
		visited[nextTag] = true
		curTag = nextTag
		cur = byTag[nextTag]
	}

	lookupHosts := func(host string) []string {
		var merged []string
		if vals := globalHosts[host]; len(vals) > 0 {
			merged = append(merged, vals...)
		}
		for _, t := range chainTags {
			if tagMap := perTagHosts[t]; tagMap != nil {
				if vals := tagMap[host]; len(vals) > 0 {
					merged = append(merged, vals...)
				}
			}
		}
		return merged
	}

	queue := seeds
	for depth := 0; len(queue) > 0 && depth < 8 && len(keySet) < maxInternalProbeKeys; depth++ {
		var next []string
		for _, k := range queue {
			for _, mapped := range lookupHosts(k) {
				if _, seen := keySet[mapped]; !seen && len(keySet) < maxInternalProbeKeys {
					keySet[mapped] = struct{}{}
					next = append(next, mapped)
				}
			}
		}
		queue = next
	}

	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if len(keys) == 0 {
		if tag == "" {
			keys = []string{"outbound:__default__"}
		} else {
			keys = []string{"outbound:" + strings.ToLower(tag)}
		}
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
