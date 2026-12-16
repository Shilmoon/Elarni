package xray

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	proxydns "github.com/xtls/xray-core/proxy/dns"
	"github.com/xtls/xray-core/transport/internet"
)

// Elarni: the apps left a server that died by starting the core again with the next one, about
// 50 s after its first failed check, and the restart cut every connection, the direct ones too.
// Here the running core keeps the backup servers as outbounds and moves new connections itself:
// a balancer holds the server in use, and the selector below changes it. It judges the server by
// its own traffic (a dial that hangs or fails, a connection that sent bytes and gets no answer),
// confirms with one probe through that server, and takes the first backup whose probe passes.
// A server that answers small probes while its connections hang after their first packets is
// found by a transfer check: a download through it that must not stall.

// FailoverTarget is a page a server must fetch to count as working.
type FailoverTarget struct {
	URL string `json:"url"`
}

// FailoverSpec names what the selector works with, all of it in the running core.
type FailoverSpec struct {
	// Balancer is the balancer the routing rules send the servers' traffic to.
	Balancer string `json:"balancer"`
	// Members are the servers' outbounds in the order they are tried; the first is in use at the start.
	Members []string `json:"members"`
	// Targets are fetched through a server to probe it; one answer is enough.
	Targets []FailoverTarget `json:"targets"`
	// Transfers are downloads of 96 KB or more for the transfer checks; without any there are none.
	Transfers []FailoverTarget `json:"transfers,omitempty"`
}

// FailoverMember is one server as the selector sees it.
type FailoverMember struct {
	Tag string `json:"tag"`
	// Its rule set, "" for the tunnel's own rules.
	Set string `json:"set,omitempty"`
	// active, standby, or failed while a failure keeps it from being tried.
	State string `json:"state"`
	// Why it failed last: silent (it owed an answer too long), dial (it took no connection), probe
	// (nobody used it and its probes failed) or stalled (its transfers hang).
	Reason string `json:"reason,omitempty"`
	// When, in Unix milliseconds.
	FailedAt int64 `json:"failedAt,omitempty"`
}

// FailoverStatus is the selector at one moment. Seq grows with every change.
type FailoverStatus struct {
	Seq    uint64 `json:"seq"`
	Active string `json:"active"`
	// Since is when the active server took the traffic, in Unix milliseconds.
	Since    int64 `json:"since"`
	Switches int   `json:"switches"`
	// Checks counts the probes of the server in use, Transfers its transfer checks.
	Checks    int `json:"checks"`
	Transfers int `json:"transfers"`
	// Exhausted says no server answers: the traffic stays where it is until one does.
	Exhausted bool             `json:"exhausted"`
	Members   []FailoverMember `json:"members"`
}

type failoverTimings struct {
	// How often the account of the server in use is read.
	tick time.Duration
	// How long the server may owe an answer before it is probed.
	stall time.Duration
	// A probe's limit.
	probe time.Duration
	// How long a probe waits for one page before it asks the next one too.
	hedge time.Duration
	// The least time between two connections the selector opens for its probes and transfer
	// checks: a censor counts the handshakes to a name that come together.
	spacing time.Duration
	// How long a server that was not heard goes without a probe.
	idle time.Duration
	// The least time between two probes of the server in use that follow evidence. While the
	// server answers other connections it doubles, up to idle, with each such probe that passes:
	// a connection that waits long for a site is no news about a server that is heard, and each
	// probe is a new connection to it.
	gap time.Duration
	// How long a server that failed is passed over while another is left to try. A censor that
	// sees a burst of handshakes to one name freezes that name for about two minutes.
	cooldown time.Duration
	// With no other server left, a failed one is asked again once its failure is this old: the
	// server the traffic left may be back when the one it went to fails. The waits between the
	// rounds space what follows.
	revisit time.Duration
	// The waits between rounds while no server answers; the last repeats.
	retries []time.Duration
	// A lookup that failed (lookupRetry) waits lookupWait after it was asked for a sign that the
	// server in use is failing, which takes stall to count and a tick to be seen, and then for the
	// move that may follow, at most lookupHold after it was asked: a resolver's client asks again
	// for longer than that.
	lookupWait, lookupHold time.Duration
	// The first transfer check comes transferDelay after the start, a switch or a network change,
	// the next ones every transferEvery while the server is used, and one that stalled is
	// repeated after transferRecheck: two stalls in a row are a failure.
	transferDelay, transferEvery, transferRecheck time.Duration
	// The least time between two transfer checks that follow a connection that waited behind a
	// probe that passed; it doubles, up to transferEvery, with each of them that passes. One that
	// stalls is a failure at once: the wait was the first sign.
	suspect time.Duration
	// The limits of one transfer check.
	transfer nodep.TransferLimits
	// Optional overrides for deterministic scheduler and fake-clock tests.
	scheduler    *ProbeScheduler
	memberKeys   map[string][]string
	maxQueueWait time.Duration
	onDialStart  func(memberTag string, dialAt time.Time, queueWait time.Duration)
	onHedgeArmed func()
}

// How many servers a selector takes, and how many pages of each kind.
const (
	failoverMembers = 16
	failoverPages   = 8
)

var defaultFailoverTimings = failoverTimings{
	tick:       250 * time.Millisecond,
	stall:      3 * time.Second,
	probe:      DefaultProbeNetworkTimeout,
	hedge:      time.Second,
	spacing:    DefaultProbeKeySpacing,
	idle:       30 * time.Second,
	gap:        5 * time.Second,
	cooldown:   time.Minute,
	revisit:    10 * time.Second,
	lookupWait: 4 * time.Second,
	lookupHold: 10 * time.Second,
	retries: []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second,
		30 * time.Second, time.Minute},
	transferDelay:   5 * time.Second,
	transferEvery:   15 * time.Minute,
	transferRecheck: 10 * time.Second,
	suspect:         time.Minute,
	transfer:        nodep.DefaultTransferLimits,
}

type failoverMember struct {
	tag string
	// Its rule set, "" for the tunnel's own rules.
	set    string
	health *proxyman.Health
	// In-memory normalized probe keys and compatibility metadata (never exposed externally).
	keys      []string
	identity  string
	transport string
	// The start of its last probe that passed: evidence from before it is stale.
	cleared time.Time
	// When its last probe ended.
	probed time.Time
	// When the last probe that its own traffic asked for ended: the next such probe waits out the
	// gap. A probe nothing asked for, as the one after a network change, holds none back.
	asked time.Time
	// Its last failure; failedAt is zero while it may be tried.
	failedAt time.Time
	reason   string
	// Since when the failure was in the making, when its own traffic or probes showed it; ended
	// says that everything that went through it was ended for that.
	doubted time.Time
	ended   bool
	// It failed while it carried the traffic, and no round has asked it since.
	carried bool
}

type failover struct {
	spec    FailoverSpec
	timings failoverTimings
	server  *core.Instance
	routes  *router.Router
	open    *dispatcher.DefaultDispatcher
	members []*failoverMember
	cancel  context.CancelFunc
	done    chan struct{}
	// The host saw the network change or the device wake.
	changed atomic.Bool

	mu     sync.Mutex
	status FailoverStatus

	// Shared core-owned ProbeScheduler (or a test-scoped scheduler when custom spacing is requested).
	scheduler     *ProbeScheduler
	ownsScheduler bool

	// What follows is the loop's own.

	active   int
	since    time.Time
	switches int
	checks   int
	// The probes of the server in use that failed in a row with no evidence from its traffic,
	// and when the first of them began.
	failures int
	failedAt time.Time
	// The probes that followed evidence and passed in a row.
	passes int
	// For lookupRetry, under mu: when the traffic last moved, whether the server in use shows a
	// sign of failure that no probe has answered yet, and a channel closed at each change of either.
	movedAt time.Time
	doubted bool
	turn    chan struct{}
	// No server answers: the next round's time, and how many rounds went by.
	exhausted bool
	retryAt   time.Time
	rounds    int
	// The server in use has not been probed since the last network change.
	unchecked bool
	// The transfer checks of the server in use: how many, when the last ended and the next is
	// due, and the stalls in a row. due: the next one waits for no traffic. suspected: a
	// connection waited behind a probe that passed since the last one. doubts: the checks that
	// followed such a wait and passed in a row.
	transfers   int
	transferred time.Time
	transferAt  time.Time
	stalls      int
	due         bool
	suspected   bool
	doubts      int
}

// coreFailover is the running core's selector, under coreServerMu.
var coreFailover *failover

// StartFailover starts the selector for the running core. It stops with the core.
func StartFailover(spec FailoverSpec) error {
	return startFailover(spec, defaultFailoverTimings)
}

func startFailover(spec FailoverSpec, timings failoverTimings) error {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return errors.New("xray is not running")
	}
	if coreFailover != nil {
		return errors.New("failover_running")
	}
	routes, routed := coreServer.GetFeature(routing.RouterType()).(*router.Router)
	manager, managed := coreServer.GetFeature(outbound.ManagerType()).(outbound.Manager)
	open, dispatched := coreServer.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if !routed || !managed || !dispatched {
		return errors.New("failover_unsupported")
	}
	if _, err := routes.GetOverrideTarget(spec.Balancer); err != nil || len(spec.Members) < 2 || len(spec.Members) > failoverMembers ||
		len(spec.Targets) == 0 || len(spec.Targets) > failoverPages || len(spec.Transfers) > failoverPages {
		return errors.New("failover_invalid")
	}
	if corePolicy != nil {
		if corePolicy.OwnsBalancer(spec.Balancer) || corePolicy.OwnsOutbound(spec.Balancer) || hasPolicyPrefixFold(spec.Balancer) {
			return errors.New("failover_invalid")
		}
		for _, tag := range spec.Members {
			if corePolicy.OwnsOutbound(tag) || corePolicy.OwnsBalancer(tag) || hasPolicyPrefixFold(tag) {
				return errors.New("failover_invalid")
			}
		}
	}
	for _, target := range append(append([]FailoverTarget{}, spec.Targets...), spec.Transfers...) {
		page, err := url.Parse(target.URL)
		if err != nil || page.Scheme != "http" && page.Scheme != "https" || page.Hostname() == "" {
			return errors.New("failover_invalid")
		}
	}
	sched := timings.scheduler
	ownsScheduler := false
	if sched == nil {
		if coreProbeScheduler != nil && timings.spacing == coreProbeScheduler.MinKeySpacing() {
			if runningConfig != "" {
				coreProbeScheduler.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
			}
			sched = coreProbeScheduler
		} else {
			opts := DefaultProbeSchedulerOptions(coreSessionID, internet.PathGeneration())
			opts.MinKeySpacing = timings.spacing
			opts.AllowZeroSpacing = timings.spacing == 0
			if timings.probe > 0 {
				opts.DefaultNetworkTimeout = timings.probe
			}
			if timings.maxQueueWait > 0 {
				opts.DefaultMaxQueueWait = timings.maxQueueWait
			}
			sched = NewProbeScheduler(opts)
			if runningConfig != "" {
				sched.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
			}
			ownsScheduler = true
		}
	}
	f := &failover{spec: spec, timings: timings, server: coreServer, routes: routes, open: open, done: make(chan struct{}),
		turn: make(chan struct{}), scheduler: sched, ownsScheduler: ownsScheduler}
	stopOwnedScheduler := func() {
		if ownsScheduler && sched != nil {
			sched.Stop()
		}
	}
	seen := map[string]bool{}
	for i, tag := range spec.Members {
		// Only the core's own handlers keep an account of their server.
		handler, watched := manager.GetHandler(tag).(*proxyman.Handler)
		if !watched || seen[tag] {
			stopOwnedScheduler()
			return errors.New("failover_invalid")
		}
		seen[tag] = true
		// A server runs under its own rule set, which the core's configuration names (rule_sets.go).
		// One whose rule set the core does not hold (it was left out at the start), or whose rule
		// set does not lead to the balancer, is none the tunnel can move to. The first one is where
		// the selector begins.
		set, held := coreRuleSets.setOf(tag)
		err := errors.New("the core left its rule set out")
		if held {
			_, err = routes.PinTo(context.Background(), spec.Balancer, tag, set)
		}
		if err != nil {
			if i == 0 {
				stopOwnedScheduler()
				return errors.New("failover_invalid")
			}
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: server [%s] is left out: %v", tag, err)})
			continue
		}
		desc, _ := sched.OutboundDescriptor(tag)
		keys := desc.Keys
		if override, ok := timings.memberKeys[tag]; ok && len(override) > 0 {
			if norm, err := normalizeInternalProbeKeys(override); err == nil && len(norm) > 0 {
				keys = norm
			}
		}
		if len(keys) == 0 {
			keys = []string{"outbound:" + strings.ToLower(tag)}
		}
		f.members = append(f.members, &failoverMember{
			tag: tag, set: set, health: handler.Health(),
			keys: keys, identity: desc.EffectiveServerIdentity, transport: desc.Transport,
		})
	}
	if len(f.members) < 2 {
		stopOwnedScheduler()
		return errors.New("failover_invalid")
	}
	// A core that started on another server than the first (rule_sets.go) is taken as it is, while
	// nothing has moved it since: the tunnel is on that server, and the first one is where a core
	// before this one left it. Anything else the balancer holds is what an earlier selector of
	// this core left, and the selector begins with the first server.
	if seq, set, balancer, member := routes.Selected(); coreRuleSets != nil && seq != 0 && seq == coreRuleSets.startSeq &&
		balancer == spec.Balancer {
		f.active = slices.IndexFunc(f.members, func(known *failoverMember) bool { return known.tag == member && known.set == set })
	} else {
		f.active = -1
	}
	if f.active < 0 {
		f.active = 0
		if _, err := routes.Select(spec.Balancer, f.members[0].tag, f.members[0].set); err != nil {
			stopOwnedScheduler()
			return errors.New("failover_invalid")
		}
	}
	// The app checked the server it connects with: no probe at the start.
	f.since = f.now()
	f.transferAt, f.due = f.since.Add(timings.transferDelay), true
	f.publish()
	ctx, cancel := context.WithCancel(context.Background())
	// The host tells the core's sockets of a network change or a wake, on every platform.
	forget := internet.OnSocketPathChange(func() {
		f.changed.Store(true)
		if f.ownsScheduler && f.scheduler != nil {
			f.scheduler.SyncNetworkGeneration(internet.PathGeneration())
		}
	})
	// A lookup that fails while the server in use is failing is made again once the traffic moved.
	lookups := proxydns.OnFailedLookup(f.lookupRetry)
	f.cancel = func() {
		lookups()
		forget()
		cancel()
	}
	coreFailover = f
	go f.run(ctx)
	return nil
}

// StopFailover stops the selector; the server in use stays in use.
func StopFailover() {
	coreServerMu.Lock()
	f := coreFailover
	coreFailover = nil
	coreServerMu.Unlock()
	f.stop()
}

func (f *failover) stop() {
	if f != nil {
		f.cancel()
		<-f.done
		if f.ownsScheduler && f.scheduler != nil {
			f.scheduler.Stop()
		}
	}
}

// ReadFailover is the selector's status; running is false without one.
func ReadFailover() (status FailoverStatus, running bool) {
	coreServerMu.Lock()
	f := coreFailover
	coreServerMu.Unlock()
	if f == nil {
		return FailoverStatus{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	status = f.status
	status.Members = append([]FailoverMember(nil), status.Members...)
	return status, true
}

// FailoverNetworkChanged tells the selector that the device's network changed or the device woke:
// what the servers failed before says nothing about the new path, so every server may be tried
// again and the one in use is probed now. internet.SocketPathChanged tells it the same.
func FailoverNetworkChanged() {
	coreServerMu.Lock()
	f := coreFailover
	fb := corePolicyFallback
	lt := corePolicyLatency
	sched := coreProbeScheduler
	coreServerMu.Unlock()
	if f != nil {
		f.changed.Store(true)
		if f.ownsScheduler && f.scheduler != nil {
			f.scheduler.NotifyNetworkChanged()
		}
	}
	if sched != nil {
		sched.NotifyNetworkChanged()
	}
	if fb != nil {
		fb.notifyNetworkChanged(sched)
	}
	if lt != nil {
		lt.notifyNetworkChanged(sched)
	}
}

// publish writes the status; the selector's own loop is its only caller after the start.
func (f *failover) publish() {
	members := make([]FailoverMember, len(f.members))
	for i, member := range f.members {
		members[i] = FailoverMember{Tag: member.tag, Set: member.set, State: "standby", Reason: member.reason}
		if !member.failedAt.IsZero() {
			members[i].State, members[i].FailedAt = "failed", member.failedAt.UnixMilli()
		}
		if i == f.active {
			members[i].State = "active"
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The host follows the server in use and whether one is left to move to: it is told when either
	// changed, not of the start, which it made itself.
	told := f.status.Seq != 0 && (f.status.Active != f.members[f.active].tag || f.status.Exhausted != f.exhausted)
	f.status = FailoverStatus{Seq: f.status.Seq + 1, Active: f.members[f.active].tag, Since: f.since.UnixMilli(),
		Switches: f.switches, Checks: f.checks, Transfers: f.transfers, Exhausted: f.exhausted, Members: members}
	if told {
		coreChanged()
	}
}

// checkConnection is a connection of a probe or a transfer check. heard, when set, is told of any
// byte that comes back; release takes the connection off the check that would close it, and cancel
// ends the physical outbound opened for it.
type checkConnection struct {
	net.Conn
	heard   *atomic.Bool
	release func() bool
	cancel  context.CancelFunc
}

func (c *checkConnection) Read(buffer []byte) (int, error) {
	n, err := c.Conn.Read(buffer)
	if n > 0 && c.heard != nil {
		c.heard.Store(true)
	}
	return n, err
}

func (c *checkConnection) Close() error {
	c.release()
	if c.cancel != nil {
		c.cancel()
	}
	return c.Conn.Close()
}

func (f *failover) clock() ProbeClock {
	if f.scheduler != nil {
		return f.scheduler.Clock()
	}
	return realProbeClock{}
}

func (f *failover) now() time.Time {
	return f.clock().Now()
}

func (member *failoverMember) probeKeys() []string {
	if len(member.keys) > 0 {
		return member.keys
	}
	return []string{"outbound:" + strings.ToLower(member.tag)}
}

// owner returns the logical health/reaping owner key for this global Recovery controller.
func (f *failover) owner() routing.FlowOwnerKey {
	return proxyman.RecoveryHealthOwner(f.spec.Balancer)
}

// client fetches through a member, a new connection for each request, for a check that ends
// with check. heard, when set, is told of any byte that comes back. Admission and spacing are
// enforced by ProbeScheduler before client.Do is invoked; dialObs, when set, runs immediately
// before the physical socket connect to stamp actual dial start and resolved IP overlap.
func (f *failover) client(check context.Context, member *failoverMember, heard *atomic.Bool, dialObs session.ProbeDialObserver) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			destination, err := xnet.ParseDestination(network + ":" + address)
			if err != nil {
				return nil, err
			}
			// Bind the outbound's lifetime to check rather than http.Transport's dial ctx (which
			// net/http detaches from the request context): when the probe ends or times out, the
			// physical socket opened by the outbound closes too instead of hanging in a handshake.
			dialCtx, dialCancel := context.WithCancel(check)
			stopTransport := context.AfterFunc(ctx, dialCancel)
			defer stopTransport()
			// The server resolves the name, no rule may send the fetch elsewhere, and the
			// server's account takes it for what it is.
			dialCtx = session.ContextWithContent(dialCtx, &session.Content{SkipDNSResolve: true})
			dialCtx = session.SetForcedOutboundTagToContext(dialCtx, member.tag)
			// It goes as the server's traffic would, by that server's rules and DNS, whichever
			// server is in use: the DNS in use may not know where a backup's server is.
			dialCtx, err = f.routes.PinTo(dialCtx, f.spec.Balancer, member.tag, member.set)
			if err != nil {
				dialCancel()
				return nil, err
			}
			dialCtx = routing.ContextWithFlowOwner(dialCtx, f.owner())
			if dialObs != nil {
				dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
			}
			connection, err := core.Dial(proxyman.ContextWithProbe(dialCtx), f.server, destination)
			if err != nil {
				dialCancel()
				return nil, err
			}
			// The HTTP client dials apart from its request and ends neither the dial nor the TLS
			// handshake after it with the request: a server that takes the hello and says nothing
			// would keep the connection for good. The check's end closes both the pipe and the
			// physical outbound.
			return &checkConnection{Conn: connection, heard: heard, cancel: dialCancel,
				release: context.AfterFunc(check, func() {
					dialCancel()
					_ = connection.Close()
				})}, nil
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probe fetches the targets through a member via the shared ProbeScheduler and reports a
// classified ProbeOutcome. Queue wait is separated from the 3 s network timeout (which begins
// only at admission), and a queue timeout, rate-limit refusal, or cancellation NEVER counts as
// server failure evidence.
func (f *failover) probe(parent context.Context, member *failoverMember, priority ProbePriority) ProbeOutcome {
	if len(f.spec.Targets) == 0 {
		return ProbeOutcomeInconclusive
	}
	began := f.now()
	probeCtx, probeCancel := context.WithCancel(parent)
	defer probeCancel()

	runAttempt := func(page string, admittedCh chan<- struct{}) ProbeOutcome {
		if f.scheduler != nil {
			res := f.scheduler.Run(probeCtx, ProbeRequest{
				Keys:           member.probeKeys(),
				OutboundTag:    member.tag,
				Priority:       priority,
				NetworkTimeout: f.timings.probe,
				MaxQueueWait:   f.timings.maxQueueWait,
				TrackDialStart: true,
				Compat: ProbeCompatibility{
					EffectiveServerIdentity: member.identity,
					DNSView:                 member.set,
					Transport:               member.transport,
					ProbeTarget:             page,
					ProbeType:               ProbeTypeOrdinary,
				},
				BypassCache:    true,
				BypassCoalesce: true,
				OnAdmitted: func(_ ProbeAdmission) {
					select {
					case admittedCh <- struct{}{}:
					default:
					}
				},
			}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
				var dialObs session.ProbeDialObserver
				if f.timings.onDialStart != nil {
					dialObs = adm.DialObserver(func(_ string) {
						f.timings.onDialStart(member.tag, f.now(), adm.QueueWait)
					})
				} else {
					dialObs = adm.DialObserver()
				}
				var heard atomic.Bool
				client := f.client(dialCtx, member, &heard, dialObs)
				request, err := http.NewRequestWithContext(dialCtx, http.MethodGet, page, nil)
				if err != nil {
					return ProbeRunResult{Outcome: ProbeOutcomeInconclusive, Err: err}
				}
				response, err := client.Do(request)
				if err == nil {
					_ = response.Body.Close()
				}
				if err == nil || heard.Load() {
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
				}
				if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
					return ProbeRunResult{Outcome: mapped, Err: err}
				}
				return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
			})
			return res.Outcome
		}

		// Bare struct-literal fallback (used by direct unit tests without startFailover).
		select {
		case admittedCh <- struct{}{}:
		default:
		}
		dialCtx, dialCancel := context.WithTimeout(probeCtx, f.timings.probe)
		defer dialCancel()
		var heard atomic.Bool
		client := f.client(dialCtx, member, &heard, nil)
		request, err := http.NewRequestWithContext(dialCtx, http.MethodGet, page, nil)
		if err != nil {
			return ProbeOutcomeInconclusive
		}
		response, err := client.Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if err == nil || heard.Load() {
			return ProbeOutcomeSuccess
		}
		if probeCtx.Err() != nil {
			return ProbeOutcomeCancelled
		}
		return ProbeOutcomeFailed
	}

	answers := make(chan ProbeOutcome, len(f.spec.Targets))
	var wg sync.WaitGroup
	launch := func(page string) chan struct{} {
		admittedCh := make(chan struct{}, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers <- runAttempt(page, admittedCh)
		}()
		return admittedCh
	}

	var (
		passed         bool
		sawFailure     bool
		lastNonFailure ProbeOutcome
		admittedCh     chan struct{}
		hedgeTimer     ProbeTimer
		hedgeC         <-chan time.Time
		launched       int
		answered       int
	)
	stopHedge := func() {
		if hedgeTimer != nil {
			hedgeTimer.Stop()
			hedgeTimer = nil
		}
		hedgeC = nil
	}
	defer stopHedge()

probeLoop:
	for !passed {
		if launched == answered {
			if launched == len(f.spec.Targets) || probeCtx.Err() != nil || f.changed.Load() {
				break
			}
			stopHedge()
			admittedCh = launch(f.spec.Targets[launched].URL)
			launched++
		}
		if launched < len(f.spec.Targets) {
			select {
			case outcome := <-answers:
				answered++
				if outcome == ProbeOutcomeSuccess {
					passed = true
					break probeLoop
				}
				if outcome.IsFailureEvidence() {
					sawFailure = true
				} else {
					lastNonFailure = outcome
				}
				if outcome == ProbeOutcomeCancelled && (parent.Err() != nil || f.changed.Load()) {
					break probeLoop
				}
			case <-admittedCh:
				admittedCh = nil
				if f.timings.hedge > 0 {
					stopHedge()
					hedgeTimer = f.clock().NewTimer(f.timings.hedge)
					hedgeC = hedgeTimer.C()
					if f.timings.onHedgeArmed != nil {
						f.timings.onHedgeArmed()
					}
				}
			case <-hedgeC:
				stopHedge()
				if probeCtx.Err() != nil || f.changed.Load() {
					break probeLoop
				}
				admittedCh = launch(f.spec.Targets[launched].URL)
				launched++
			case <-parent.Done():
				break probeLoop
			}
		} else {
			select {
			case outcome := <-answers:
				answered++
				if outcome == ProbeOutcomeSuccess {
					passed = true
					break probeLoop
				}
				if outcome.IsFailureEvidence() {
					sawFailure = true
				} else {
					lastNonFailure = outcome
				}
				if outcome == ProbeOutcomeCancelled && (parent.Err() != nil || f.changed.Load()) {
					break probeLoop
				}
			case <-parent.Done():
				break probeLoop
			}
		}
	}
	stopHedge()
	probeCancel()
	wg.Wait()

	if passed {
		member.probed = f.now()
		member.cleared = began
		return ProbeOutcomeSuccess
	}
	if parent.Err() != nil || f.changed.Load() {
		return ProbeOutcomeCancelled
	}
	if sawFailure {
		member.probed = f.now()
		return ProbeOutcomeFailed
	}
	if lastNonFailure != "" {
		return lastNonFailure
	}
	return ProbeOutcomeInconclusive
}

// transfer downloads through a member via ProbeScheduler, one target after another: ok when one
// passed, stalled when none did and one hung after its answer began, and else inconclusive, which
// says nothing about the server (including queue timeouts or cancellations).
func (f *failover) transfer(parent context.Context, member *failoverMember, priority ProbePriority) string {
	verdict := nodep.TransferInconclusive
	for _, target := range f.spec.Transfers {
		if parent.Err() != nil || f.changed.Load() {
			break
		}
		if f.scheduler != nil {
			res := f.scheduler.Run(parent, ProbeRequest{
				Keys:           member.probeKeys(),
				OutboundTag:    member.tag,
				Priority:       priority,
				NetworkTimeout: f.timings.probe + f.timings.transfer.Total,
				MaxQueueWait:   f.timings.maxQueueWait,
				TrackDialStart: true,
				Compat: ProbeCompatibility{
					EffectiveServerIdentity: member.identity,
					DNSView:                 member.set,
					Transport:               member.transport,
					ProbeTarget:             target.URL,
					ProbeType:               ProbeTypeTransfer,
				},
				BypassCache:    true,
				BypassCoalesce: true,
			}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
				result := nodep.TransferHTTPRequestWithHeaderTimeout(dialCtx, f.client(dialCtx, member, nil, adm.DialObserver()), target.URL, f.timings.probe, f.timings.transfer)
				switch result.Verdict {
				case nodep.TransferOK:
					return ProbeRunResult{Outcome: ProbeOutcomeSuccess, TransferVerdict: result.Verdict, TransferBytes: result.Bytes}
				case nodep.TransferStalled:
					return ProbeRunResult{Outcome: ProbeOutcomeStalled, TransferVerdict: result.Verdict, TransferBytes: result.Bytes}
				default:
					return ProbeRunResult{Outcome: ProbeOutcomeInconclusive, TransferVerdict: result.Verdict, TransferBytes: result.Bytes, Err: result.Err}
				}
			})
			if res.Outcome == ProbeOutcomeSuccess || res.TransferVerdict == nodep.TransferOK {
				return nodep.TransferOK
			}
			if res.Outcome == ProbeOutcomeStalled && res.TransferVerdict == nodep.TransferStalled {
				verdict = nodep.TransferStalled
			}
			if !res.Outcome.IsFailureEvidence() && (parent.Err() != nil || f.changed.Load()) {
				break
			}
			continue
		}
		// Bare struct-literal fallback without a scheduler.
		ctx, cancel := context.WithTimeout(parent, f.timings.probe+f.timings.transfer.Total)
		result := nodep.TransferHTTPRequestWithHeaderTimeout(ctx, f.client(ctx, member, nil, nil), target.URL, f.timings.probe, f.timings.transfer)
		cancel()
		if result.Verdict == nodep.TransferOK {
			return nodep.TransferOK
		}
		if result.Verdict == nodep.TransferStalled {
			verdict = nodep.TransferStalled
		}
	}
	return verdict
}

// check probes the server in use.
func (f *failover) check(ctx context.Context, priority ProbePriority) ProbeOutcome {
	outcome := f.probe(ctx, f.members[f.active], priority)
	if outcome == ProbeOutcomeSuccess || outcome.IsFailureEvidence() {
		f.checks++
	}
	return outcome
}

// transferCheck checks a transfer through the server in use; the next one is transferEvery away
// unless the caller says otherwise.
func (f *failover) transferCheck(ctx context.Context, priority ProbePriority) string {
	verdict := f.transfer(ctx, f.members[f.active], priority)
	f.transfers++
	f.transferred = f.now()
	f.transferAt = f.transferred.Add(f.timings.transferEvery)
	f.due, f.suspected = false, false
	if verdict == nodep.TransferOK {
		f.stalls = 0
	}
	return verdict
}

// doubled is base doubled times times, and no more than limit.
func doubled(base time.Duration, times int, limit time.Duration) time.Duration {
	for range times {
		if base >= limit {
			break
		}
		base *= 2
	}
	return min(base, max(limit, 0))
}

// evidence is what a member's own traffic holds against it: dial when its dials fail, silent when
// a connection or a dial has waited too long for it, or nothing. began is when that started, and
// alive says the server was heard since, on another connection.
func (f *failover) evidence(member *failoverMember, view proxyman.HealthView, now time.Time) (reason string, began time.Time, alive bool) {
	if view.DialFailures > 0 && view.FailedAt.After(member.cleared) {
		return "dial", view.FailedAt, false
	}
	if !view.Asked.IsZero() && now.Sub(view.Asked) >= f.timings.stall {
		began = view.Asked
	}
	// A wait an app gave up counts like one that lasts, when it lasted: a connection that closes
	// right after its last bytes, as each does when its app is done with it, waited for nothing.
	if view.LeftFor >= f.timings.stall/2 && now.Sub(view.Left) >= f.timings.stall && (began.IsZero() || view.Left.Before(began)) {
		began = view.Left
	}
	if began.IsZero() {
		return "", began, false
	}
	return "silent", began, view.Heard.After(began)
}

// reap ends what waits in vain on the servers that failed, so the apps connect again, through the
// server in use: the connections that have waited long for an answer, all of them on a server
// whose transfers hang but the ones that still get bytes, and everything on a server that went
// silent and sent nothing since (doubted). A server that only takes no new connections keeps the
// ones it has, the idle ones too, and so does one nothing is held against. Reaping is scoped
// strictly to Recovery's own logical owner (F1), never touching policy-group, Per-App, Direct, or
// fixed-outbound connections.
func (f *failover) reap(now time.Time) {
	owner := f.owner()
	for i, member := range f.members {
		if i == f.active || member.failedAt.IsZero() {
			continue
		}
		ended := member.health.CloseStalledOlderThanForOwner(owner, now, f.timings.stall, member.reason == "stalled")
		if !member.ended && !member.doubted.IsZero() && now.Sub(member.doubted) >= f.timings.stall &&
			!member.health.ViewOwner(owner, time.Time{}).Heard.After(member.doubted) {
			member.ended = true
			ended += f.open.CloseRecoveryConnections(f.spec.Balancer, member.tag)
		}
		if ended > 0 {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: %d connections that waited for server [%s] ended.", ended, member.tag)})
		}
	}
}

// fail marks a member failed at now.
func (member *failoverMember) fail(reason string, doubted, now time.Time) {
	if member.failedAt.IsZero() {
		member.doubted, member.ended = doubted, false
	}
	member.failedAt, member.reason = now, reason
}

func (member *failoverMember) recovered() {
	member.failedAt, member.reason, member.doubted, member.ended, member.asked = time.Time{}, "", time.Time{}, false, time.Time{}
	member.carried = false
}

// doubt notes whether the server in use shows a sign of failure that no probe has answered yet.
func (f *failover) doubt(doubted bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.doubted != doubted {
		f.doubted = doubted
		close(f.turn)
		f.turn = make(chan struct{})
	}
}

// lookupRetry answers the DNS handler about a lookup that failed and was asked at asked: whether
// the traffic moved to another server since, so that the lookup is worth one more try. A lookup
// fails sooner than its server is found failing, so the answer waits: lookupWait for a sign of
// failure, then, while the sign is being looked into, for the move, until lookupHold. With no sign,
// or with no server left to move to, the lookup failed for a reason of its own.
func (f *failover) lookupRetry(asked time.Time) bool {
	hold := time.NewTimer(time.Until(asked.Add(f.timings.lookupHold)))
	defer hold.Stop()
	wait := time.NewTimer(time.Until(asked.Add(f.timings.lookupWait)))
	defer wait.Stop()
	waited := false
	for {
		f.mu.Lock()
		moved, doubted, turn := f.movedAt, f.doubted, f.turn
		f.mu.Unlock()
		if moved.After(asked) {
			return true
		}
		if waited && !doubted {
			return false
		}
		select {
		case <-turn:
		case <-wait.C:
			waited = true
		case <-hold.C:
			return false
		case <-f.done:
			return false
		}
	}
}

// round follows a failure of the server in use, in the making since doubted: the first backup
// that answers, and whose transfer does not hang, takes the traffic. Without one the traffic
// stays, and the next round waits.
//
// A network change ends the round where it is: what the servers did on the old path decides
// nothing on the new one, and the loop begins again from the server in use.
func (f *failover) round(ctx context.Context, reason string, doubted time.Time) {
	if f.changed.Load() {
		return
	}
	now := f.now()
	failed := f.members[f.active]
	failed.fail(reason, doubted, now)
	failed.carried = true
	// First the servers that did not fail lately, in the user's order; with none of them to take
	// the traffic, those that failed at least revisit ago. One that failed in this round waits.
	var candidates, cooling []int
	for i, member := range f.members {
		switch age := now.Sub(member.failedAt); {
		case i == f.active:
		case member.failedAt.IsZero() || age >= f.timings.cooldown:
			candidates = append(candidates, i)
		case age >= f.timings.revisit:
			cooling = append(cooling, i)
		}
	}
	for _, i := range append(candidates, cooling...) {
		member := f.members[i]
		if ctx.Err() != nil || f.changed.Load() {
			return
		}
		outcome := f.probe(ctx, member, ProbePriorityOutage)
		if outcome == ProbeOutcomeCancelled {
			return
		}
		if outcome != ProbeOutcomeSuccess {
			if outcome.IsFailureEvidence() {
				member.fail("probe", time.Time{}, f.now())
				member.carried = false
			}
			continue
		}
		if len(f.spec.Transfers) != 0 && f.transfer(ctx, member, ProbePriorityOutage) == nodep.TransferStalled {
			member.fail("stalled", time.Time{}, f.now())
			member.carried = false
			continue
		}
		// The move is the server, its rules and its DNS in one step, made when the checks that
		// allowed it still speak for the network the device is on; one that cannot be made
		// changes nothing.
		if ctx.Err() != nil || f.changed.Load() {
			return
		}
		if _, err := f.routes.Select(f.spec.Balancer, member.tag, member.set); err != nil {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: server [%s] could not be selected (%v); skipping it.", member.tag, err)})
			member.fail("select", time.Time{}, f.now())
			member.carried = false
			continue
		}
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
			"Failover: server [%s] failed (%s); new connections go through [%s].", failed.tag, reason, member.tag)})
		member.recovered()
		f.active, f.since, f.switches = i, f.now(), f.switches+1
		f.exhausted, f.rounds, f.failures, f.passes, f.unchecked = false, 0, 0, 0, false
		// It passed a transfer check just now.
		f.transferred, f.transferAt = f.since, f.since.Add(f.timings.transferEvery)
		f.stalls, f.due, f.suspected, f.doubts = 0, false, false, 0
		f.publish()
		f.reap(f.since)
		// After the reap: what a lookup left on the failed server is closed before it is made again,
		// and it must not wait for a query that the core's DNS client sent through that server.
		appdns.AskAnew()
		f.mu.Lock()
		f.movedAt, f.doubted = time.Now(), false
		close(f.turn)
		f.turn = make(chan struct{})
		f.mu.Unlock()
		return
	}
	if f.changed.Load() {
		return
	}
	if !f.exhausted {
		if len(candidates)+len(cooling) > 0 {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: server [%s] failed (%s) and no other server answers; the traffic stays with it.", failed.tag, reason)})
		} else {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: server [%s] failed (%s); the other servers failed less than %s ago and are asked again then; the traffic stays with it.",
				failed.tag, reason, f.timings.revisit)})
		}
	}
	f.exhausted = true
	f.retryAt = f.now().Add(f.timings.retries[min(f.rounds, len(f.timings.retries)-1)])
	// A server the traffic left that failed too lately to be asked in this round may be back: it is
	// asked once its failure is revisit old, not at the next retry step. One that a round asked and
	// that failed keeps the spacing of the retries.
	for i, member := range f.members {
		if i == f.active || !member.carried || member.failedAt.IsZero() || now.Sub(member.failedAt) >= f.timings.revisit {
			continue
		}
		if next := member.failedAt.Add(f.timings.revisit); next.Before(f.retryAt) {
			f.retryAt = next
		}
	}
	f.rounds++
	f.publish()
	// No move is coming that a failed lookup could wait for.
	f.doubt(false)
}

func (f *failover) run(ctx context.Context) {
	defer close(f.done)
	ticker := time.NewTicker(f.timings.tick)
	defer ticker.Stop()
	transfers := len(f.spec.Transfers) != 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if !f.server.IsHealthy() {
			return
		}
		now := f.now()
		member := f.members[f.active]
		if f.changed.Swap(false) {
			for _, other := range f.members {
				other.recovered()
			}
			// The server in use is probed now, however lately it was on the old path.
			member.probed = time.Time{}
			f.exhausted, f.rounds, f.failures, f.passes, f.unchecked = false, 0, 0, 0, true
			f.transferAt, f.stalls, f.due, f.suspected, f.doubts = now.Add(f.timings.transferDelay), 0, true, false, 0
			f.publish()
		}
		if f.exhausted {
			if now.Before(f.retryAt) {
				continue
			}
			reason := member.reason
			outcome := f.check(ctx, ProbePriorityOutage)
			if !outcome.IsFailureEvidence() && outcome != ProbeOutcomeSuccess {
				continue
			}
			recovered := outcome == ProbeOutcomeSuccess
			// Its small probes passed all along: only a transfer that passes says the stall is
			// over, and a check that says nothing leaves it as it was.
			if recovered && reason == "stalled" && transfers {
				recovered = f.transferCheck(ctx, ProbePriorityOutage) == nodep.TransferOK
			}
			if recovered {
				member.recovered()
				f.exhausted, f.rounds, f.failures, f.stalls = false, 0, 0, 0
				f.publish()
				continue
			}
			f.round(ctx, reason, member.doubted)
			continue
		}
		f.reap(now)
		view := member.health.ViewOwner(f.owner(), member.cleared)
		reason, began, alive := f.evidence(member, view, now)
		// For lookupRetry; it stays through the probe and the round that may follow.
		f.doubt(reason != "" || f.failures > 0)
		if reason != "" {
			// Its traffic is the first failure; one probe that fails too confirms it.
			gap := f.timings.gap
			if alive {
				gap = doubled(gap, f.passes, f.timings.idle)
			}
			if !member.asked.IsZero() && now.Sub(member.asked) < gap {
				continue
			}
			outcome := f.check(ctx, ProbePriorityOutage)
			if !outcome.IsFailureEvidence() && outcome != ProbeOutcomeSuccess {
				continue
			}
			member.asked = member.probed
			if outcome != ProbeOutcomeSuccess {
				// A server that takes no new connections may carry the ones it has: nothing
				// is held against those.
				if reason == "dial" {
					began = time.Time{}
				}
				f.round(ctx, reason, began)
				continue
			}
			f.failures, f.passes, f.unchecked = 0, f.passes+1, false
			// Something waits for a server that answers small probes: a path that drops each
			// connection past its first packets looks like that, and so does a slow site.
			if transfers && reason == "silent" {
				if wait := doubled(f.timings.suspect, f.doubts, f.timings.transferEvery); f.transferred.IsZero() || f.now().Sub(f.transferred) >= wait {
					switch f.transferCheck(ctx, ProbePriorityOutage) {
					case nodep.TransferStalled:
						f.round(ctx, "stalled", time.Time{})
						continue
					case nodep.TransferOK:
						f.doubts++
					}
				} else if f.suspected = true; f.transferred.Add(wait).Before(f.transferAt) {
					f.transferAt = f.transferred.Add(wait)
				}
			}
			f.publish()
			continue
		}
		if !member.probed.IsZero() && now.Sub(member.probed) >= f.timings.idle {
			f.passes = 0
		}
		if transfers && !now.Before(f.transferAt) {
			// A scheduled check waits for traffic: a download nobody needs is not made for a
			// server that carries nothing. The first one, one that a wait asked for and the one
			// after a stall do not.
			if !f.due && !f.suspected && f.stalls == 0 && !view.Used.After(f.transferred) {
				f.transferAt = now.Add(f.timings.transferEvery)
			} else {
				suspected := f.suspected
				priority := ProbePriorityBackground
				if suspected || f.stalls > 0 {
					priority = ProbePriorityOutage
				}
				switch f.transferCheck(ctx, priority) {
				case nodep.TransferStalled:
					if f.stalls++; suspected || f.stalls >= 2 {
						f.round(ctx, "stalled", time.Time{})
						continue
					}
					f.transferAt = f.transferred.Add(f.timings.transferRecheck)
				case nodep.TransferOK:
					if suspected {
						f.doubts++
					}
				}
				f.publish()
				continue
			}
		}
		// With no evidence either way the server is probed after a network change, and when it
		// was neither heard nor probed for a while, nor just taken into use; two probes in a row
		// that fail are a failure.
		heard := view.Heard
		if heard.Before(member.probed) {
			heard = member.probed
		}
		if heard.Before(f.since) {
			heard = f.since
		}
		if !f.unchecked && f.failures == 0 && now.Sub(heard) < f.timings.idle {
			continue
		}
		began = f.now()
		priority := ProbePriorityBackground
		if f.unchecked || f.failures > 0 {
			priority = ProbePriorityOutage
		}
		outcome := f.check(ctx, priority)
		if !outcome.IsFailureEvidence() && outcome != ProbeOutcomeSuccess {
			continue
		}
		if outcome == ProbeOutcomeSuccess {
			f.failures, f.unchecked = 0, false
			f.publish()
			continue
		}
		if f.failures++; f.failures == 1 {
			f.failedAt = began
			f.publish()
			continue
		}
		f.round(ctx, "probe", f.failedAt)
	}
}
