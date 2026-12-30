package xray

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/dispatcher"
	appdns "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/app/outbound"
	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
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
	// ExpectedStatus is the status a server qualifies by under a reserve policy (204); 0 for none.
	ExpectedStatus int `json:"expectedStatus,omitempty"`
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
	// Reserve names the members that are a provider's metered reserve (docs/PROVIDERS.md): they
	// take the traffic only when no other member qualifies, and the traffic goes back from them
	// when one does again. Without it every member is ordinary.
	Reserve []string `json:"reserve,omitempty"`
	// Missing are members of a reserve policy whose outbounds are closed: their servers' names had
	// no address when the host prepared the start. They stay in the policy, are neither asked nor
	// taken, and the selector asks the host to look them up again (FailoverStatus.Resolve) until
	// RestoreFailover gives them their outbounds.
	Missing []string `json:"missing,omitempty"`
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
	// Reserve: a provider's metered reserve server.
	Reserve bool `json:"reserve,omitempty"`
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
	// Pending: a reserve policy's start has not yet found the server it begins with.
	Pending bool `json:"pending,omitempty"`
	// Resolve grows each time the selector asks the host to look up the names of its missing
	// servers (FailoverSpec.Missing) again and restore those that have an address.
	Resolve uint64 `json:"resolve,omitempty"`
	// RestoreToken, while a server is missing, names this selector and the network path it is on:
	// a restore (RestoreFailover, ReloadRoutingRestoring) carries the one its lookups were made
	// under, and is refused (ErrRestoreStale) once the path or the selector changed.
	RestoreToken string `json:"restoreToken,omitempty"`
}

// ErrFailoverNoServer says a reserve policy has no server whose outbound is open: the tunnel does
// not start on it.
var ErrFailoverNoServer = errors.New("failover_no_server")

// ErrRestoreStale says a restore was looked up for another network path or another selector than
// the running one: nothing changed, and the host looks the names up again when it is next asked.
var ErrRestoreStale = errors.New("failover_restore_stale")

type failoverTimings struct {
	// How often the account of the server in use is read.
	tick time.Duration
	// How long the server may owe an answer before it is probed.
	stall time.Duration
	// A probe's limit.
	probe time.Duration
	// How long a probe waits for one page before it asks the next one too.
	hedge time.Duration
	// How long a round waits for the backup it asked last before it asks the next one beside it.
	step time.Duration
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
	// rounds space what follows. A retry with none of them to ask asks one backup that only failed
	// a probe sooner (round).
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
	// Under a reserve policy: the waits before each check of the way back to an ordinary server
	// (the last repeats), and the wait before the second check that confirms a first that passed.
	returns []time.Duration
	confirm time.Duration
	// After a loss of the path a watcher reported at once (FailoverPathLost), how long the selector
	// waits for the network change it leads to before it checks the path again: the watcher reads
	// the path once it settled.
	moveWait time.Duration
	// Optional overrides for deterministic scheduler and fake-clock tests.
	scheduler    *ProbeScheduler
	memberKeys   map[string][]string
	maxQueueWait time.Duration
	onDialStart  func(memberTag string, dialAt time.Time, queueWait time.Duration)
	onHedgeArmed func()
}

// A reserve policy's group: its ordinary and its reserve servers at most (docs/PROVIDERS.md).
const (
	failoverPrimaries = 3
	failoverReserves  = 2
)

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
	step:       700 * time.Millisecond,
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
	returns:         []time.Duration{30 * time.Second, time.Minute, 3 * time.Minute},
	confirm:         5 * time.Second,
	moveWait:        3 * time.Second,
}

// failoverRoots are the certificates a strict probe's pages verify against; nil for the system's.
var failoverRoots *x509.CertPool

type failoverMember struct {
	tag string
	// Its outbound carries XDNS: a probe of it passes only on a page that answered in full (ask).
	xdns bool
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
	// A provider's metered reserve server.
	reserve bool
	// Its outbound is closed until the host restores it (FailoverSpec.Missing).
	missing bool
	// Under a reserve policy its checks download its transfer pages in turn: the next one first.
	download int
	// The server itself was heard in its last check, whether its page answered in time or not.
	spoke atomic.Bool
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
	// The host saw the network change or the device wake; generation counts those changes.
	changed    atomic.Bool
	generation atomic.Uint64
	// The path losses (failoverLosses) and the core's path generation (socketPathGeneration) the
	// selector took up, and since when, in Unix nanoseconds, a loss waits for its network change.
	losses, socketGeneration atomic.Uint64
	lostAt                   atomic.Int64
	// path holds a network change back while what was checked on the path before it is committed:
	// the loop's moves and verdicts, and restores. A change comes before such a commit, which then
	// commits nothing, or after it. Taken after coreServerMu, before the router's and f.mu.
	path sync.Mutex
	// instance tells this selector from any other, in this process or another one.
	instance string

	mu     sync.Mutex
	status FailoverStatus
	// The tags of the missing servers whose outbounds RestoreFailover has not put in place yet.
	missingTags map[string]bool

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
	// The last check to settle was of an XDNS member, and a reload of the core's routing came since
	// it began (coreGeneration): it says nothing about the member, neither pass nor failure.
	void bool
	// A reserve policy (FailoverSpec.Reserve): pending until the start's first verdict, which
	// qualifying asks for at the next tick.
	policy, pending, qualifying bool
	// epoch changes with each round and each move: a check of the way back from a reserve that
	// began before speaks for nothing.
	epoch uint64
	// The way back from a reserve: the next check's time, the step of its waits, the ordinary
	// server it asks next, the one that passed a first check (or -1), the check under way and
	// its results, and when the traffic last went back.
	backAt     time.Time
	backStep   int
	backNext   int
	backFirst  int
	backCancel context.CancelFunc
	backSerial uint64
	backDone   sync.WaitGroup
	backs      chan failoverBack
	backLeft   time.Time
	// The missing servers: when the host is next asked to look them up, at which step of the
	// waits, and how many times it was asked; and the outbounds RestoreFailover put in place.
	resolveAt   time.Time
	resolveStep int
	resolves    uint64
	restored    chan failoverRestored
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

func startFailover(spec FailoverSpec, timings failoverTimings) (err error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return errors.New("xray is not running")
	}
	if coreFailover != nil {
		return errors.New("failover_running")
	}
	routes, manager := coreServer.Router, coreServer.Outbound
	open, dispatched := coreServer.Dispatcher.(*dispatcher.DefaultDispatcher)
	if !routes.Enabled() || !dispatched {
		return errors.New("failover_unsupported")
	}
	// A reserve policy that does not run leaves no metered reserve in use.
	defer func() {
		if err != nil && len(spec.Reserve) != 0 && !errors.Is(err, ErrFailoverNoServer) {
			err = leaveReserve(routes, manager, spec, err)
		}
	}()
	if _, err := routes.GetOverrideTarget(spec.Balancer); err != nil || len(spec.Members) < 2 || len(spec.Members) > failoverMembers ||
		len(spec.Targets) == 0 || len(spec.Targets) > failoverPages || len(spec.Transfers) > failoverPages {
		return errors.New("failover_invalid")
	}
	if corePolicy != nil && checkPolicyFailoverCompatibility(&spec, corePolicy, nil) != nil {
		return errors.New("failover_invalid")
	}
	for index, target := range append(append([]FailoverTarget{}, spec.Targets...), spec.Transfers...) {
		page, err := url.Parse(target.URL)
		if err != nil || page.Scheme != "http" && page.Scheme != "https" || page.Hostname() == "" ||
			index >= len(spec.Targets) && target.ExpectedStatus != 0 {
			return errors.New("failover_invalid")
		}
		// A reserve policy's servers qualify by the app's own HTTPS pages answering 204, and its
		// moves by a transfer that passed.
		if len(spec.Reserve) != 0 && (page.Scheme != "https" || index < len(spec.Targets) && target.ExpectedStatus != 204) {
			return errors.New("failover_invalid")
		}
	}
	reserve := map[string]bool{}
	for _, tag := range spec.Reserve {
		if reserve[tag] || !slices.Contains(spec.Members, tag) || tag == spec.Members[0] {
			return errors.New("failover_invalid")
		}
		reserve[tag] = true
	}
	// The start's round must fit the hosts' start deadlines (failoverVerdictBudget).
	if len(spec.Reserve) != 0 && (len(spec.Transfers) == 0 || len(spec.Reserve) > failoverReserves ||
		len(spec.Members)-len(spec.Reserve) > failoverPrimaries) {
		return errors.New("failover_invalid")
	}
	missing := map[string]bool{}
	for _, tag := range spec.Missing {
		if missing[tag] || !slices.Contains(spec.Members, tag) || len(spec.Reserve) == 0 {
			return errors.New("failover_invalid")
		}
		missing[tag] = true
	}
	sched := timings.scheduler
	ownsScheduler := false
	if sched == nil {
		if coreProbeScheduler != nil && timings.spacing == coreProbeScheduler.MinKeySpacing() {
			sched = coreProbeScheduler
		} else {
			sched = NewProbeScheduler(ProbeSchedulerOptions{
				SessionID:                coreSessionID,
				MinKeySpacing:            timings.spacing,
				AllowZeroSpacing:         timings.spacing == 0,
				DefaultNetworkTimeout:    timings.probe,
				DefaultMaxQueueWait:      timings.maxQueueWait,
				InitialNetworkGeneration: internet.PathGeneration(),
			})
			sched.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
			ownsScheduler = true
		}
	}
	stopOwnedScheduler := func() {
		if ownsScheduler && sched != nil {
			sched.Stop()
		}
	}
	f := &failover{spec: spec, timings: timings, server: coreServer, routes: routes, open: open, done: make(chan struct{}),
		turn: make(chan struct{}), backFirst: -1, backs: make(chan failoverBack, 1),
		restored: make(chan failoverRestored, failoverMembers), missingTags: missing, instance: randomHex(8),
		scheduler: sched, ownsScheduler: ownsScheduler}
	f.observeFromNow()
	// A missing server's outbound is closed, and only a missing server's is: any other closed one
	// is a server the policy cannot count on, and an open one named missing one it cannot restore.
	closed := closedOutbounds(runningConfig)
	leftOut := slices.ContainsFunc(spec.Members, func(tag string) bool { return closed[tag] != missing[tag] })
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
			leftOut = true
			continue
		}
		desc, _ := sched.OutboundDescriptor(tag)
		keys := desc.Keys
		if override, ok := timings.memberKeys[tag]; ok && len(override) > 0 {
			if norm := normalizeInternalProbeKeys(override); len(norm) > 0 {
				keys = norm
			}
		}
		if len(keys) == 0 {
			keys = []string{"outbound:" + strings.ToLower(tag)}
		}
		f.members = append(f.members, &failoverMember{
			tag: tag, xdns: coreOutbounds[tag].xdns, set: set, health: handler.Health(),
			keys: keys, identity: desc.EffectiveServerIdentity, transport: desc.Transport,
			reserve: reserve[tag], missing: missing[tag],
		})
	}
	// A reserve policy holds only for its whole group: with a server left out, the ordinary ones
	// carry on without the reserve rather than spend metered traffic the provider did not plan.
	f.policy = len(spec.Reserve) != 0
	if f.policy && leftOut {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "Failover: the reserve policy is off; a server was left out."})
		f.policy = false
		// Nor do the servers without an address stay: nothing restores them.
		f.members = slices.DeleteFunc(f.members, func(member *failoverMember) bool { return member.reserve || member.missing })
		f.missingTags = map[string]bool{}
	}
	// A policy with no server whose outbound is open has nothing to start on.
	if len(spec.Reserve) != 0 && !slices.ContainsFunc(f.members, func(member *failoverMember) bool { return !closed[member.tag] }) {
		stopOwnedScheduler()
		return ErrFailoverNoServer
	}
	if len(f.members) < 2 {
		stopOwnedScheduler()
		return errors.New("failover_invalid")
	}
	if len(spec.Reserve) != 0 && !f.policy {
		// Closed outbounds cannot be restored without a policy. Even a blackhole
		// may answer a loose probe, so never try one in a later round.
		f.members = slices.DeleteFunc(f.members, func(member *failoverMember) bool { return closed[member.tag] })
	}
	// A core that started on another server than the first (rule_sets.go) is taken as it is, while
	// nothing has moved it since: the tunnel is on that server, and the first one is where a core
	// before this one left it. Anything else the balancer holds is what an earlier selector of
	// this core left, and the selector begins with the first server.
	// A policy whose first server has no address begins with its first ordinary server that has
	// one, or with its first reserve server when no ordinary one has: the start checks it strictly.
	// Under a reserve policy, on or off, a server whose outbound is closed takes no traffic.
	takes := func(known *failoverMember) bool {
		return !known.missing && (len(spec.Reserve) == 0 || !closed[known.tag])
	}
	if seq, set, balancer, member := routes.Selected(); coreRuleSets != nil && seq != 0 && seq == coreRuleSets.startSeq &&
		balancer == spec.Balancer {
		// A reserve does not outrank the policy's ordinary servers.
		f.active = slices.IndexFunc(f.members, func(known *failoverMember) bool {
			return known.tag == member && known.set == set && takes(known) && !(f.policy && known.reserve)
		})
	} else {
		f.active = -1
	}
	if f.active < 0 {
		f.active = slices.IndexFunc(f.members, func(known *failoverMember) bool { return takes(known) && !known.reserve })
		if f.active < 0 {
			f.active = slices.IndexFunc(f.members, takes)
		}
		if f.active < 0 {
			stopOwnedScheduler()
			return ErrFailoverNoServer
		}
		if _, err := routes.Select(spec.Balancer, f.members[f.active].tag, f.members[f.active].set); err != nil {
			stopOwnedScheduler()
			return errors.New("failover_invalid")
		}
	}
	// The app checked the server it connects with: no probe at the start. A reserve policy's start
	// checks it strictly at once, and the host waits for that verdict (AwaitFailoverVerdictContext).
	f.since = f.now()
	f.transferAt, f.due = f.since.Add(timings.transferDelay), true
	f.pending, f.qualifying = f.policy, f.policy
	if slices.ContainsFunc(f.members, func(member *failoverMember) bool { return member.missing }) {
		f.resolveAt, f.resolveStep = f.since.Add(timings.returns[0]), min(1, len(timings.returns)-1)
	}
	f.publish()
	ctx, cancel := context.WithCancel(context.Background())
	// The host tells the core's sockets of a network change or a wake, on every platform.
	forget := internet.OnSocketPathChange(func() {
		f.pathMoved()
		if f.ownsScheduler && f.scheduler != nil {
			f.scheduler.NotifyNetworkChanged()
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

// holdsXDNS reports whether one of tags is an XDNS member of the selector, which may be nil. The
// members are set at the start; the caller holds coreServerMu.
func (f *failover) holdsXDNS(tags []string) bool {
	if f == nil {
		return false
	}
	for _, member := range f.members {
		if member.xdns && slices.Contains(tags, member.tag) {
			return true
		}
	}
	return false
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

// pathMoved is internet.SocketPathChanged's news: the core's path generation moved.
func (f *failover) pathMoved() {
	f.path.Lock()
	defer f.path.Unlock()
	f.observe()
}

// failoverLosses counts the losses of the network path that watchers reported at once.
var failoverLosses atomic.Uint64

// FailoverPathLost tells the selector at once that a watcher saw the network path lose a default
// route or an address, before its network change comes, which the watcher makes once the path
// settled: what was checked on the path before speaks for nothing from now on, and the selector
// checks again after that change, or moveWait after the loss.
func FailoverPathLost() { failoverLosses.Add(1) }

// socketPathGeneration is the core's path generation; tests move it.
var socketPathGeneration = internet.PathGeneration

// observe takes up a loss of the path reported since (FailoverPathLost) and a move of the core's
// path generation, which comes before its listeners hear of it (internet.SocketPathChanged): either
// is a network change. Holds f.path.
func (f *failover) observe() {
	losses, generation := failoverLosses.Load(), socketPathGeneration()
	lost := f.losses.Swap(losses) != losses
	moved := f.socketGeneration.Swap(generation) != generation
	switch {
	case moved:
		f.lostAt.Store(0)
	case lost:
		f.lostAt.Store(time.Now().UnixNano())
	default:
		return
	}
	f.generation.Add(1)
	f.changed.Store(true)
}

// observeFromNow takes the path losses and the core's path generation so far as the selector's
// start: observe takes up those that come after.
func (f *failover) observeFromNow() {
	f.losses.Store(failoverLosses.Load())
	f.socketGeneration.Store(socketPathGeneration())
}

// awaitsMove reports whether a loss of the path waits for the network change it leads to.
func (f *failover) awaitsMove(now time.Time) bool {
	lost := f.lostAt.Load()
	return lost != 0 && now.Sub(time.Unix(0, lost)) < f.timings.moveWait
}

// failoverCommitting, when set, runs as a commit holds the path, after its check; tests change
// the path in it.
var failoverCommitting func()

// settled holds a network change back for a commit of what the loop checked since it last took
// one up: false, holding nothing, when one came meanwhile. The caller unlocks f.path.
func (f *failover) settled() bool {
	f.path.Lock()
	f.observe()
	if f.changed.Load() {
		f.path.Unlock()
		return false
	}
	if failoverCommitting != nil {
		failoverCommitting()
	}
	return true
}

// leaveReserve is what a reserve policy's start that does not run (refused) leaves: a core that
// started on a reserve (rule_sets.go) moves to the first ordinary server whose outbound the core
// has and is open, and with none it fails, as a start without any server does
// (ErrFailoverNoServer). Holds coreServerMu.
func leaveReserve(routes *router.Router, manager outbound.Manager, spec FailoverSpec, refused error) error {
	if _, _, balancer, member := routes.Selected(); balancer != spec.Balancer || !slices.Contains(spec.Reserve, member) {
		return refused
	}
	closed := closedOutbounds(runningConfig)
	for _, tag := range spec.Members {
		// The router takes any tag: the dispatcher drops what goes to one the core has no outbound for.
		handler, held := manager.GetHandler(tag).(*proxyman.Handler)
		if slices.Contains(spec.Reserve, tag) || closed[tag] || !held {
			continue
		}
		if blocksAll(handler) {
			continue
		}
		if set, held := coreRuleSets.setOf(tag); held {
			if _, err := routes.Select(spec.Balancer, tag, set); err == nil {
				return refused
			}
		}
	}
	return ErrFailoverNoServer
}

// token is the restore token of the path the selector is on now.
func (f *failover) token() string {
	return f.instance + "." + strconv.FormatUint(f.generation.Load(), 10)
}

// failoverVerdictBudget bounds how long a start waits for a reserve policy's first verdict. It
// holds a whole start round (failoverStartBound), and the hosts' start deadlines hold it after the
// core's own start.
var failoverVerdictBudget = 62 * time.Second

// FailoverVerdictBudget is how long a host's start may wait for a reserve policy's first verdict.
func FailoverVerdictBudget() time.Duration { return failoverVerdictBudget }

// failoverStartBound is the longest a policy's start round takes: the first server's strict probe,
// then each other one (failoverPrimaries and failoverReserves at most) probed strictly and, when
// it passed, the time of one download, in which it may ask another page too (qualifies). A first
// server that is a reserve, which only a start without any ordinary server's address has, leaves
// one reserve to ask after it, so it takes less.
func failoverStartBound(timings failoverTimings) time.Duration {
	download := timings.probe + timings.transfer.Total
	return timings.probe + (failoverPrimaries+failoverReserves-1)*(timings.probe+download)
}

// FailoverStartWorks waits for a reserve policy's first verdict and reports false when no server
// works, or when none qualified within the budget: the start is never reported as working before
// a server qualified. Without a policy it reports true at once.
func FailoverStartWorks() bool {
	return FailoverStartWorksContext(context.Background())
}

// FailoverStartWorksContext is FailoverStartWorks bounded by ctx; cancelling ctx returns false
// promptly so callers can shut down cleanly during a pending start verdict.
func FailoverStartWorksContext(ctx context.Context) bool {
	status, running := AwaitFailoverVerdictContext(ctx, failoverVerdictBudget)
	if ctx.Err() != nil {
		return false
	}
	return !running || (!status.Pending && !status.Exhausted)
}

// AwaitFailoverVerdictContext waits, at most budget and bounded by ctx, for the first verdict of a
// reserve policy's start: the status then, still pending when the budget ran out, and running false
// without a selector. A selector without a policy has its verdict at once.
func AwaitFailoverVerdictContext(ctx context.Context, budget time.Duration) (FailoverStatus, bool) {
	deadline := time.Now().Add(budget)
	for {
		status, running := ReadFailover()
		if !running || !status.Pending || ctx.Err() != nil || !time.Now().Before(deadline) {
			return status, running
		}
		select {
		case <-ctx.Done():
			return ReadFailover()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// publish writes the status; the selector's own loop is its only caller after the start.
func (f *failover) publish() {
	members := make([]FailoverMember, len(f.members))
	for i, member := range f.members {
		members[i] = FailoverMember{Tag: member.tag, Set: member.set, State: "standby", Reason: member.reason, Reserve: member.reserve}
		if member.missing {
			members[i].State = "missing"
		} else if !member.failedAt.IsZero() {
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
	told := f.status.Seq != 0 && (f.status.Active != f.members[f.active].tag || f.status.Exhausted != f.exhausted ||
		f.status.Pending != f.pending || f.status.Resolve != f.resolves)
	f.status = FailoverStatus{Seq: f.status.Seq + 1, Active: f.members[f.active].tag, Since: f.since.UnixMilli(),
		Switches: f.switches, Checks: f.checks, Transfers: f.transfers, Exhausted: f.exhausted, Members: members, Pending: f.pending,
		Resolve: f.resolves}
	if len(f.missingTags) != 0 {
		f.status.RestoreToken = f.token()
	}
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

// coreCheckClient fetches through server, a new connection for each request, for a check that ends
// with check. heard, when set, is told of any byte that comes back; decorate says in a dial's
// context where the dial goes and whose it is.
func coreCheckClient(check context.Context, server *core.Instance, heard *atomic.Bool, decorate func(context.Context) (context.Context, error)) *http.Client {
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
			decorated, err := decorate(dialCtx)
			if err != nil {
				dialCancel()
				return nil, err
			}
			connection, err := core.Dial(decorated, server, destination)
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

// transferRun is what a transfer check says as a probe's result.
func transferRun(result nodep.TransferResult) ProbeRunResult {
	switch result.Verdict {
	case nodep.TransferOK:
		return ProbeRunResult{Outcome: ProbeOutcomeSuccess, TransferVerdict: result.Verdict}
	case nodep.TransferStalled:
		return ProbeRunResult{Outcome: ProbeOutcomeStalled, TransferVerdict: result.Verdict}
	default:
		return ProbeRunResult{Outcome: ProbeOutcomeInconclusive, TransferVerdict: result.Verdict, Err: result.Err}
	}
}

func (f *failover) clock() ProbeClock {
	return f.scheduler.Clock()
}

func (f *failover) now() time.Time {
	return f.clock().Now()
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
	client := coreCheckClient(check, f.server, heard, func(dialCtx context.Context) (context.Context, error) {
		// The server resolves the name, no rule may send the fetch elsewhere, and the
		// server's account takes it for what it is.
		dialCtx = session.ContextWithContent(dialCtx, &session.Content{SkipDNSResolve: true})
		dialCtx = session.SetForcedOutboundTagToContext(dialCtx, member.tag)
		// It goes as the server's traffic would, by that server's rules and DNS, whichever
		// server is in use: the DNS in use may not know where a backup's server is.
		dialCtx, err := f.routes.PinTo(dialCtx, f.spec.Balancer, member.tag, member.set)
		if err != nil {
			return nil, err
		}
		dialCtx = routing.ContextWithFlowOwner(dialCtx, f.owner())
		if dialObs != nil {
			dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
		}
		return session.ContextWithProbeHeard(session.ContextWithProbe(dialCtx), &member.spoke), nil
	})
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: failoverRoots}
	return client
}

// probe fetches the targets through a member via the shared ProbeScheduler and reports a
// classified ProbeOutcome. Queue wait is separated from the 3 s network timeout (which begins
// only at admission), and a queue timeout, rate-limit refusal, or cancellation NEVER counts as
// server failure evidence. A strict probe, which qualifies a server under a reserve policy, passes
// only on the status the page expects, over a certificate that verifies, and without a redirect.
//
// An XDNS member passes only on a target that answered in full with a 2xx status (or, strict, the
// status the page expects), its body to the end: bytes that came back, another status or a
// certificate that does not verify prove no tunnel. Its next target is asked only when the one
// before it failed: each fetch is a new tunnel client, and few may run.
//
// The probe notes nothing: what it showed counts once it settles (noteProbe).
func (f *failover) probe(parent context.Context, member *failoverMember, priority ProbePriority, strict bool) ProbeOutcome {
	return f.probePages(parent, member, f.spec.Targets, priority, priority, strict)
}

// probePages is probe with the targets in the order they are asked, and with a priority of its own
// for those after the first.
func (f *failover) probePages(parent context.Context, member *failoverMember, targets []FailoverTarget, priority, later ProbePriority, strict bool) ProbeOutcome {
	if len(targets) == 0 {
		return ProbeOutcomeInconclusive
	}
	probeCtx, probeCancel := context.WithCancel(parent)
	defer probeCancel()
	// The network time an XDNS member's targets, asked one at a time, still have between them.
	left := f.timings.probe

	runAttempt := func(target FailoverTarget, priority ProbePriority, admittedCh chan<- struct{}) ProbeOutcome {
		eval := func(dialCtx context.Context, dialObs session.ProbeDialObserver) ProbeRunResult {
			if member.xdns {
				began := f.now()
				defer func() {
					if left -= f.now().Sub(began); dialCtx.Err() != nil {
						left = 0
					}
				}()
			}
			var heard atomic.Bool
			listen := &heard
			if strict || member.xdns {
				listen = nil
			}
			client := f.client(dialCtx, member, listen, dialObs)
			request, err := http.NewRequestWithContext(dialCtx, http.MethodGet, target.URL, nil)
			if err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeInconclusive, Err: err}
			}
			response, err := client.Do(request)
			passed := err == nil
			if err == nil {
				switch {
				case strict:
					passed = response.StatusCode == target.ExpectedStatus
				case member.xdns:
					passed = response.StatusCode >= 200 && response.StatusCode < 300
				}
				// An XDNS member's page must answer to the end of its body within the probe: its head
				// alone, or a body cut short, proves no tunnel.
				if passed && member.xdns {
					_, err = io.Copy(io.Discard, response.Body)
					passed = err == nil
				}
				_ = response.Body.Close()
			}
			if passed || heard.Load() {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			}
			if mapped, nonFailure := ClassifyProbeSchedulerError(err); nonFailure {
				return ProbeRunResult{Outcome: mapped, Err: err}
			}
			if probeCtx.Err() != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: probeCtx.Err()}
			}
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: err}
		}
		res := f.scheduler.Run(probeCtx, ProbeRequest{
			Keys:           member.keys,
			OutboundTag:    member.tag,
			Priority:       priority,
			NetworkTimeout: left,
			MaxQueueWait:   f.timings.maxQueueWait,
			TrackDialStart: true,
			Compat: ProbeCompatibility{
				EffectiveServerIdentity: member.identity,
				DNSView:                 member.set,
				Transport:               member.transport,
				ProbeTarget:             target.URL,
				ProbeType:               ProbeTypeOrdinary,
			},
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			admittedCh <- struct{}{}
			dialObs := adm.DialObserver()
			if f.timings.onDialStart != nil {
				dialObs = func(ctx context.Context, network, address string) error {
					err := adm.DialObserver()(ctx, network, address)
					if err == nil {
						f.timings.onDialStart(member.tag, f.now(), adm.QueueWait)
					}
					return err
				}
			}
			return eval(dialCtx, dialObs)
		})
		return res.Outcome
	}

	answers := make(chan ProbeOutcome, len(targets))
	var wg sync.WaitGroup
	launch := func(page int) chan struct{} {
		priority := priority
		if page > 0 {
			priority = later
		}
		admittedCh := make(chan struct{}, 1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers <- runAttempt(targets[page], priority, admittedCh)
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
			if launched == len(targets) || probeCtx.Err() != nil || f.changed.Load() || left <= 0 {
				break
			}
			stopHedge()
			admittedCh = launch(launched)
			launched++
		}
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
			if launched < len(targets) && f.timings.hedge > 0 && !member.xdns {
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
			admittedCh = launch(launched)
			launched++
		case <-parent.Done():
			break probeLoop
		}
	}
	stopHedge()
	probeCancel()
	wg.Wait()

	if passed {
		return ProbeOutcomeSuccess
	}
	if parent.Err() != nil || f.changed.Load() {
		return ProbeOutcomeCancelled
	}
	if sawFailure {
		return ProbeOutcomeFailed
	}
	if lastNonFailure != "" {
		return lastNonFailure
	}
	return ProbeOutcomeInconclusive
}

// downloads are the transfer pages a check of member asks, in order: all of them, or under a reserve
// policy the member's next one first, a page further for each check of that member: a page that is
// down for one server misses none of them for good. The loop's own.
func (f *failover) downloads(member *failoverMember) []FailoverTarget {
	if !f.policy || len(f.spec.Transfers) == 0 {
		return f.spec.Transfers
	}
	next := member.download % len(f.spec.Transfers)
	member.download++
	return append(slices.Clone(f.spec.Transfers[next:]), f.spec.Transfers[:next]...)
}

// qualifies is the transfer check of a move: under a reserve policy, whose start must fit the
// hosts' deadlines (failoverStartBound), the member's next page and, when that says nothing, the
// others, all within the time of one download. A page that takes the connection and does not
// answer within a probe's time leaves the pages after it the rest of that time.
func (f *failover) qualifies(ctx context.Context, member *failoverMember, priority ProbePriority) string {
	if !f.policy {
		return f.transfer(ctx, member, priority, f.spec.Transfers)
	}
	within, cancel := context.WithTimeout(ctx, f.timings.probe+f.timings.transfer.Total)
	defer cancel()
	return f.transfer(within, member, priority, f.downloads(member))
}

// transfer downloads through a member via ProbeScheduler, one target after another: ok when one
// passed, stalled when none did and one hung after its answer began, and else inconclusive, which
// says nothing about the server (including queue timeouts or cancellations). answer, when above 0,
// is how long a target with another after it may take to begin its answer. Like a probe, it counts
// once it settles.
func (f *failover) transfer(parent context.Context, member *failoverMember, priority ProbePriority, targets []FailoverTarget) string {
	verdict := nodep.TransferInconclusive
	for _, target := range targets {
		if parent.Err() != nil || f.changed.Load() {
			break
		}
		res := f.scheduler.Run(parent, ProbeRequest{
			Keys:           member.keys,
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
			return transferRun(nodep.TransferHTTPRequestWithHeaderTimeout(dialCtx, f.client(dialCtx, member, nil, adm.DialObserver()), target.URL, f.timings.probe, f.timings.transfer))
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
	}
	return verdict
}

// check probes the server in use: loosely, as its own traffic is the first evidence, unless
// strict, which qualifies it.
func (f *failover) check(ctx context.Context, priority ProbePriority, strict bool) ProbeOutcome {
	f.members[f.active].spoke.Store(false)
	outcome := f.probe(ctx, f.members[f.active], priority, strict)
	if outcome == ProbeOutcomeSuccess || outcome.IsFailureEvidence() {
		f.checks++
	}
	return outcome
}

// confirm probes the server in use because its traffic waits. A server that is gone says nothing at all; one that was
// heard while the probe's page came too late, as over a slow line that loses packets, is asked once more: a round
// would leave it for a backup on the same line, and end what waits on it.
func (f *failover) confirm(ctx context.Context) ProbeOutcome {
	outcome := f.check(ctx, ProbePriorityOutage, false)
	if outcome.IsFailureEvidence() && f.members[f.active].spoke.Load() {
		outcome = f.check(ctx, ProbePriorityOutage, false)
	}
	return outcome
}

// transferActive checks a transfer through the server in use; it counts once it settles
// (countTransfer).
func (f *failover) transferActive(ctx context.Context, priority ProbePriority) string {
	return f.transfer(ctx, f.members[f.active], priority, f.spec.Transfers)
}

// outlived says that member carries XDNS and that a reload of the core's routing came since
// generation: a check of it that began then cannot settle.
func outlived(member *failoverMember, generation uint64) bool {
	return member.xdns && coreGeneration.Load() != generation
}

// commit begins to apply a check of member that began under generation: true when it counts,
// holding routingCommitMu and then f.path (release ends both), false holding neither. A reload
// holds routingCommitMu from its new rules to its new generation, so what the check applies and
// publishes comes wholly before or after a reload. It does not count once the selector is ending
// or the device's network changed (settled), nor when a reload outlived an XDNS member's check
// (void). Neither lock is held for a check, a round or a wait.
func (f *failover) commit(ctx context.Context, member *failoverMember, generation uint64) bool {
	routingCommitMu.Lock()
	f.void = outlived(member, generation)
	if f.void || ctx.Err() != nil || !f.settled() {
		routingCommitMu.Unlock()
		return false
	}
	return true
}

// release ends what commit began.
func (f *failover) release() {
	f.path.Unlock()
	routingCommitMu.Unlock()
}

// noteProbe notes a probe of member that began at began and settled.
func (f *failover) noteProbe(member *failoverMember, began time.Time, passed bool) {
	member.probed = f.now()
	if passed {
		member.cleared = began
	}
}

// countTransfer counts a transfer check of the server in use that settled with verdict; the next
// one is transferEvery away unless the caller says otherwise.
func (f *failover) countTransfer(verdict string) {
	f.transfers++
	f.transferred = f.now()
	f.transferAt = f.transferred.Add(f.timings.transferEvery)
	f.due, f.suspected = false, false
	if verdict == nodep.TransferOK {
		f.stalls = 0
	}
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
	return evaluatePolicyHealthEvidence(view, member.cleared, now, f.timings.stall)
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

// backupAnswer is what the probe of a backup came to: the backup's turn in the round and its place
// among the members, when its probe began, and the routing it began under.
type backupAnswer struct {
	turn, place int

	outcome    ProbeOutcome
	began      time.Time
	generation uint64
}

func (a backupAnswer) passed() bool { return a.outcome == ProbeOutcomeSuccess }

// backupProbes asks the backups of one round in turn. The next one is asked when the one before it
// failed or has not answered for step: a dead server is told from a slow one only by its probe's
// limit, and with several of them in a row a round took that long for each. The probes under way go on
// and may still answer first. How many run at once, and how far apart those to one name start, is the
// scheduler's.
type backupProbes struct {
	f       *failover
	parent  context.Context
	places  []int // of the backups among the members, by turn
	late    int   // the turn of the first of those that failed lately: they wait until all the others failed
	rest    []int // the turns to come
	last    int   // the turn that was taken last
	running int
	alone   bool            // nothing starts beside the probe under way
	ctx     context.Context // of the probes under way
	cancel  context.CancelFunc
	answers chan backupAnswer
	ready   []backupAnswer // in, but not returned yet
	step    ProbeTimer     // runs since the last turn was taken; nil when the next one may be
}

func (f *failover) askBackups(parent context.Context, candidates, late []int) *backupProbes {
	b := &backupProbes{f: f, parent: parent, places: slices.Concat(candidates, late), late: len(candidates),
		answers: make(chan backupAnswer, len(f.members))}
	for turn := range b.places {
		b.rest = append(b.rest, turn)
	}
	b.ctx, b.cancel = context.WithCancel(parent)
	return b
}

// next returns the next answer, false when every backup has given one. For one that passed it ends
// the other probes: the transfer check that follows needs their place in the scheduler. Whoever had
// not answered gets another turn when that check fails.
func (b *backupProbes) next() (backupAnswer, bool) {
	for len(b.ready) == 0 {
		b.ask()
		if b.running == 0 {
			return backupAnswer{}, false
		}
		var due <-chan time.Time
		if b.step != nil {
			due = b.step.C()
		}
		select {
		case answer := <-b.answers:
			b.take(answer)
		case <-due:
			b.step = nil
		}
	}
	for len(b.answers) != 0 {
		b.take(<-b.answers)
	}
	// Of two that passed the user's first; the failures before them, so that they count.
	slices.SortFunc(b.ready, func(x, y backupAnswer) int {
		if x.passed() != y.passed() {
			if x.passed() {
				return 1
			}
			return -1
		}
		return cmp.Compare(x.turn, y.turn)
	})
	answer := b.ready[0]
	b.ready = b.ready[1:]
	if answer.passed() {
		b.pause()
	}
	return answer, true
}

// ask starts the probe whose turn it is, if it is due. The traffic of a reserve server is metered and
// each probe of an XDNS server is a tunnel of its own: they too wait for all before them, and nothing
// starts beside them.
func (b *backupProbes) ask() {
	if len(b.rest) == 0 || b.step != nil {
		return
	}
	turn := b.rest[0]
	place := b.places[turn]
	member := b.f.members[place]
	alone := member.reserve || member.xdns
	if b.running != 0 && (alone || b.alone || turn == b.late) {
		return
	}
	b.alone = alone
	b.rest, b.last = b.rest[1:], turn
	b.running++
	b.step = b.f.clock().NewTimer(b.f.timings.step)
	// Where few probes may run at once, the servers' first pages go before anyone's second one. Every
	// other server begins with another page: one that no server reaches then holds up only half of them.
	// Not a reserve server, which is to answer one metered request, nor an XDNS server.
	pages, later := b.f.spec.Targets, ProbePriorityOutage
	if len(b.rest) != 0 {
		later = ProbePriorityNormal
	}
	if first := turn % len(pages); !alone {
		pages = slices.Concat(pages[first:], pages[:first])
	}
	ctx, answer := b.ctx, backupAnswer{turn: turn, place: place, began: b.f.now(), generation: coreGeneration.Load()}
	go func() {
		answer.outcome = b.f.probePages(ctx, member, pages, ProbePriorityOutage, later, b.f.policy)
		b.answers <- answer
	}()
}

func (b *backupProbes) take(answer backupAnswer) {
	b.running--
	b.ready = append(b.ready, answer)
	if answer.turn == b.last {
		b.dueNow()
	}
}

func (b *backupProbes) dueNow() {
	if b.step != nil {
		b.step.Stop()
		b.step = nil
	}
}

// pause ends the probes under way and gives those that had not answered their turns back.
func (b *backupProbes) pause() {
	b.cancel()
	for b.running != 0 {
		b.take(<-b.answers)
	}
	b.ready = slices.DeleteFunc(b.ready, func(answer backupAnswer) bool {
		cancelled := answer.outcome == ProbeOutcomeCancelled
		if cancelled {
			b.rest = append(b.rest, answer.turn)
		}
		return cancelled
	})
	slices.Sort(b.rest)
	b.dueNow()
	b.ctx, b.cancel = context.WithCancel(b.parent)
}

// stop ends the probes under way.
func (b *backupProbes) stop() {
	b.pause()
	b.cancel()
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
	// A check of the way back from a reserve that is under way speaks for nothing now, nor does a
	// first one that passed.
	f.stopBack()
	f.epoch, f.backFirst = f.epoch+1, -1
	now := f.now()
	failed := f.members[f.active]
	failed.fail(reason, doubted, now)
	failed.carried = true
	// First the servers that did not fail lately, in the user's order; with none of them to take
	// the traffic, those that failed at least revisit ago. One that failed in this round waits.
	// Under a reserve policy every ordinary server is asked, in the provider's order, before the
	// reserve servers are: the reserve's traffic is metered.
	// A retry while no server answers that has none of them to ask asks one backup that only failed
	// a probe, however lately, the one asked longest ago: it may have been down for that moment
	// only, and a retry adds one backup's probe at most.
	early := -1
	var candidates, cooling []int
	for i, member := range f.members {
		switch age := now.Sub(member.failedAt); {
		case i == f.active || member.missing:
		case f.policy && !member.reserve:
			candidates = append(candidates, i)
		case f.policy:
			cooling = append(cooling, i)
		case member.failedAt.IsZero() || age >= f.timings.cooldown:
			candidates = append(candidates, i)
		case age >= f.timings.revisit:
			cooling = append(cooling, i)
		case f.exhausted && member.reason == "probe" && !member.carried && (early < 0 || member.probed.Before(f.members[early].probed)):
			early = i
		}
	}
	if early >= 0 && len(candidates)+len(cooling) == 0 {
		cooling = append(cooling, early)
	}
	backups := f.askBackups(ctx, candidates, cooling)
	defer backups.stop()
	for {
		if ctx.Err() != nil || f.changed.Load() {
			return
		}
		answer, asked := backups.next()
		if !asked {
			break
		}
		i, outcome, generation, began, verdict := answer.place, answer.outcome, answer.generation, answer.began, ""
		member := f.members[i]
		if outcome == ProbeOutcomeCancelled {
			return
		}
		passed := outcome == ProbeOutcomeSuccess
		if !passed && !outcome.IsFailureEvidence() {
			continue
		}
		if passed && len(f.spec.Transfers) != 0 && !outlived(member, generation) {
			verdict = f.qualifies(ctx, member, ProbePriorityOutage)
		}
		// The move is the server, its rules and its DNS in one step, made when the checks that
		// allowed it still speak for the network the device is on and, for an XDNS member, for the
		// routing in place: a reload's new rules and generation come wholly before or after the
		// move (commit). One that cannot be made changes nothing.
		if !f.commit(ctx, member, generation) {
			// A check that a reload made void passes the member over in this round, unfailed.
			if f.void {
				continue
			}
			return
		}
		f.noteProbe(member, began, passed)
		if !passed || verdict == nodep.TransferStalled {
			failure := "probe"
			if passed {
				failure = "stalled"
			}
			// One asked early whose probe failed keeps the time of its failure, and so its revisit.
			if passed || i != early {
				member.fail(failure, time.Time{}, f.now())
				member.carried = false
			}
			f.release()
			continue
		}
		// A move to a reserve or back from one takes a transfer that passed; one that says nothing
		// leaves the server as it was.
		if f.policy && len(f.spec.Transfers) != 0 && (member.reserve || failed.reserve) && verdict != nodep.TransferOK {
			f.release()
			continue
		}
		if _, err := f.routes.Select(f.spec.Balancer, member.tag, member.set); err != nil {
			f.release()
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
				"Failover: server [%s] could not be selected (%v); skipping it.", member.tag, err)})
			member.fail("select", time.Time{}, f.now())
			member.carried = false
			continue
		}
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
			"Failover: server [%s] failed (%s); new connections go through [%s].", failed.tag, reason, member.tag)})
		member.recovered()
		f.active, f.since, f.switches, f.epoch = i, f.now(), f.switches+1, f.epoch+1
		f.exhausted, f.rounds, f.failures, f.passes, f.unchecked, f.pending = false, 0, 0, 0, false, false
		if member.reserve && !failed.reserve {
			f.enterReserve(f.since)
		}
		// It passed a transfer check just now.
		f.transferred, f.transferAt = f.since, f.since.Add(f.timings.transferEvery)
		f.stalls, f.due, f.suspected, f.doubts = 0, false, false, 0
		f.publish()
		f.release()
		f.reap(f.since)
		// After the reap: what a lookup left on the failed server is closed before it is made again,
		// and it must not wait for a query that the core's DNS client sent through that server.
		f.notifyMove()
		return
	}
	if !f.settled() {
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
	f.exhausted, f.pending = true, false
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
	f.path.Unlock()
	// No move is coming that a failed lookup could wait for.
	f.doubt(false)
}

func (f *failover) run(ctx context.Context) {
	defer func() {
		// The check of the way back ends before the selector does.
		f.stopBack()
		f.backDone.Wait()
		close(f.done)
	}()
	ticker := time.NewTicker(f.timings.tick)
	defer ticker.Stop()
	transfers := len(f.spec.Transfers) != 0
	for {
		select {
		case <-ctx.Done():
			return
		case back := <-f.backs:
			f.cameBack(ctx, back)
			continue
		case restored := <-f.restored:
			f.restore(restored, time.Now())
			continue
		case <-ticker.C:
		}
		if !f.server.IsHealthy() {
			return
		}
		now := f.now()
		member := f.members[f.active]
		// A commit under way takes up what changed itself.
		if f.path.TryLock() {
			f.observe()
			f.path.Unlock()
		}
		// Nothing is checked on a path that is settling after a loss.
		if f.changed.Load() && f.awaitsMove(now) {
			continue
		}
		if f.changed.Swap(false) {
			for _, other := range f.members {
				other.recovered()
			}
			// The server in use is probed now, however lately it was on the old path. Under a reserve
			// policy no server works until one qualifies on the new path: the retry is now.
			member.probed = time.Time{}
			f.exhausted, f.rounds, f.failures, f.passes, f.unchecked = f.exhausted && f.policy, 0, 0, 0, true
			f.retryAt = now
			f.transferAt, f.stalls, f.due, f.suspected, f.doubts = now.Add(f.timings.transferDelay), 0, true, false, 0
			// A way back that was being checked starts over on the new path, at once, and so do the
			// lookups of the missing servers' names.
			f.stopBack()
			f.backFirst, f.backAt = -1, now
			f.resolveAt, f.resolveStep = now, 0
			f.publish()
		}
		f.askLookups(now)
		if f.qualifying {
			// A reserve policy's start: the server it begins with is checked strictly at once, and
			// a round finds another when it fails.
			// A reserve qualifies with a transfer that passed too, and a check made on the path
			// before a network change qualifies nothing.
			f.qualifying, f.unchecked = false, false
			generation, began := coreGeneration.Load(), f.now()
			outcome := f.check(ctx, ProbePriorityOutage, true)
			probed := outcome == ProbeOutcomeSuccess
			passed := probed && (!member.reserve || !outlived(member, generation) && f.qualifies(ctx, member, ProbePriorityOutage) == nodep.TransferOK)
			// One that does not settle is made again at the next tick.
			if !f.commit(ctx, member, generation) {
				f.qualifying = true
				continue
			}
			f.noteProbe(member, began, probed)
			if passed {
				f.pending = false
				if member.reserve {
					f.enterReserve(now)
				}
				f.publish()
				f.release()
				continue
			}
			f.release()
			f.round(ctx, "probe", now)
			// A round the network changed under has no verdict: the next tick asks again.
			f.qualifying = f.pending
			continue
		}
		if f.exhausted {
			if now.Before(f.retryAt) {
				continue
			}
			reason, generation, began := member.reason, coreGeneration.Load(), f.now()
			// Under a reserve policy the server the traffic stays with qualifies as any other does.
			outcome := f.check(ctx, ProbePriorityOutage, f.policy)
			if !outcome.IsFailureEvidence() && outcome != ProbeOutcomeSuccess {
				continue
			}
			recovered := outcome == ProbeOutcomeSuccess
			passed, verdict := recovered, ""
			// Its small probes passed all along: only a transfer that passes says the stall is
			// over, and a check that says nothing leaves it as it was. A reserve qualifies with
			// one that passed too.
			if recovered && (reason == "stalled" && transfers || f.policy && member.reserve) && !outlived(member, generation) {
				verdict = f.transferActive(ctx, ProbePriorityOutage)
				recovered = verdict == nodep.TransferOK
			}
			// A check made on the path before a network change, or that a reload outlived, speaks
			// for nothing: it is made again at the next tick.
			if !f.commit(ctx, member, generation) {
				continue
			}
			f.noteProbe(member, began, passed)
			if verdict != "" {
				f.countTransfer(verdict)
			}
			if recovered {
				member.recovered()
				f.exhausted, f.rounds, f.failures, f.stalls = false, 0, 0, 0
				if member.reserve {
					f.enterReserve(now)
				}
				f.publish()
				f.release()
				continue
			}
			f.release()
			f.round(ctx, reason, member.doubted)
			continue
		}
		f.goBack(ctx, now)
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
			generation, probed := coreGeneration.Load(), f.now()
			outcome := f.confirm(ctx)
			if !outcome.IsFailureEvidence() && outcome != ProbeOutcomeSuccess {
				continue
			}
			passed := outcome == ProbeOutcomeSuccess
			// Something waits for a server that answers small probes: a path that drops each
			// connection past its first packets looks like that, and so does a slow site.
			suspect, wait, verdict := passed && transfers && reason == "silent", doubled(f.timings.suspect, f.doubts, f.timings.transferEvery), ""
			if suspect && (f.transferred.IsZero() || f.now().Sub(f.transferred) >= wait) && !outlived(member, generation) {
				verdict = f.transferActive(ctx, ProbePriorityOutage)
			}
			if !f.commit(ctx, member, generation) {
				continue
			}
			f.noteProbe(member, probed, passed)
			member.asked = member.probed
			if !passed {
				f.release()
				// A server that takes no new connections may carry the ones it has: nothing
				// is held against those.
				if reason == "dial" {
					began = time.Time{}
				}
				f.round(ctx, reason, began)
				continue
			}
			f.failures, f.passes, f.unchecked = 0, f.passes+1, false
			if verdict != "" {
				f.countTransfer(verdict)
				if verdict == nodep.TransferStalled {
					f.release()
					f.round(ctx, "stalled", time.Time{})
					continue
				}
				if verdict == nodep.TransferOK {
					f.doubts++
				}
			} else if suspect {
				if f.suspected = true; f.transferred.Add(wait).Before(f.transferAt) {
					f.transferAt = f.transferred.Add(wait)
				}
			}
			f.publish()
			f.release()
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
				suspected, generation, priority := f.suspected, coreGeneration.Load(), ProbePriorityBackground
				if suspected || f.stalls > 0 {
					priority = ProbePriorityOutage
				}
				verdict := f.transferActive(ctx, priority)
				if !f.commit(ctx, member, generation) {
					continue
				}
				f.countTransfer(verdict)
				switch verdict {
				case nodep.TransferStalled:
					if f.stalls++; suspected || f.stalls >= 2 {
						f.release()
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
				f.release()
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
		generation, priority := coreGeneration.Load(), ProbePriorityBackground
		if f.unchecked || f.failures > 0 {
			priority = ProbePriorityOutage
		}
		began = f.now()
		outcome := f.check(ctx, priority, false)
		passed := outcome == ProbeOutcomeSuccess
		if !passed && !outcome.IsFailureEvidence() || !f.commit(ctx, member, generation) {
			continue
		}
		f.noteProbe(member, began, passed)
		if passed {
			f.failures, f.unchecked = 0, false
		} else if f.failures++; f.failures == 1 {
			f.failedAt = began
		} else {
			f.release()
			f.round(ctx, "probe", f.failedAt)
			continue
		}
		f.publish()
		f.release()
	}
}

// restoring is a missing server's outbound on its way back: its tag, as built, and the outbounds
// it leads through.
type restoring struct {
	tag    string
	config *core.OutboundHandlerConfig
	leads  []string
}

// outboundLeads are the outbounds an outbound's connections go through.
func outboundLeads(raw json.RawMessage) ([]string, error) {
	var leads struct {
		ProxySettings *struct {
			Tag string `json:"tag"`
		} `json:"proxySettings"`
		StreamSettings *struct {
			Sockopt *struct {
				DialerProxy string `json:"dialerProxy"`
			} `json:"sockopt"`
		} `json:"streamSettings"`
	}
	if err := json.Unmarshal(raw, &leads); err != nil {
		return nil, err
	}
	var tags []string
	if leads.ProxySettings != nil && leads.ProxySettings.Tag != "" {
		tags = append(tags, leads.ProxySettings.Tag)
	}
	if leads.StreamSettings != nil && leads.StreamSettings.Sockopt != nil && leads.StreamSettings.Sockopt.DialerProxy != "" {
		tags = append(tags, leads.StreamSettings.Sockopt.DialerProxy)
	}
	return tags, nil
}

// RestoreFailover gives the running selector the outbounds of missing servers (FailoverSpec.Missing)
// whose names have an address now, each prepared by the host as it prepares a start, its address
// pinned as there: each takes the place of its closed outbound, and the server stands by as any
// other. The core does not restart and the server in use stays in use; on a reserve the way back
// checks the restored server as it checks any other ordinary one before new connections move.
// token is the status's RestoreToken the host's lookups were made under: on another path, or for
// another selector, nothing changes (ErrRestoreStale). Nothing changes either when one of them
// is not a missing server's, is closed itself, does not build or start, or leads through an
// outbound that is closed too: all of them are restored, or none. A tunnel the desktop helpers
// run takes the same through ReloadRoutingRestoring, which frames the outbounds as the tunnel's
// start did.
func RestoreFailover(token string, outbounds []json.RawMessage) error {
	var all []restoring
	raws := map[string]json.RawMessage{}
	for _, raw := range outbounds {
		var detour conf.OutboundDetourConfig
		leads, err := outboundLeads(raw)
		if err != nil || json.Unmarshal(raw, &detour) != nil || detour.Tag == "" || raws[detour.Tag] != nil ||
			closedOutbound(raw) {
			return errors.New("failover_invalid")
		}
		raws[detour.Tag] = raw
		wrapped, err := json.Marshal(map[string]any{"outbounds": []json.RawMessage{raw}})
		if err != nil {
			return errors.New("failover_invalid")
		}
		if err := share.ValidateClientFileAccess(wrapped); err != nil {
			return coreFailure("xray_config_invalid", err)
		}
		config, err := detour.Build()
		if err != nil {
			return coreFailure("xray_config_invalid", err)
		}
		all = append(all, restoring{tag: detour.Tag, config: config, leads: leads})
	}
	if len(all) == 0 {
		return errors.New("failover_invalid")
	}
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return errors.New("xray is not running")
	}
	f, err := restorable(all, token)
	if err != nil {
		return err
	}
	swap, err := stageRestore(all)
	if err != nil {
		return err
	}
	// The outbounds go in place only on the path the lookups were made on, and the path does not
	// change until the selector has them.
	if !f.restoring(token) {
		swap.discard()
		return ErrRestoreStale
	}
	defer f.path.Unlock()
	swap.commit()
	swap.closeReplaced()
	next := runningConfig
	for _, item := range all {
		next = withOutbound(next, item.tag, raws[item.tag])
	}
	if corePolicy != nil {
		corePolicy = corePolicy.withConfigDigest(configDigestHex(next))
	}
	// The restored servers' outbounds lead to servers now: tagged checks may name them.
	noteRunningConfig(next)
	f.restoredAll(swap.done)
	return nil
}

// restoring holds a network change back for a restore made under token: false, holding nothing,
// when the path is another one now. The caller unlocks f.path.
func (f *failover) restoring(token string) bool {
	f.path.Lock()
	f.observe()
	if f.token() != token {
		f.path.Unlock()
		return false
	}
	if failoverCommitting != nil {
		failoverCommitting()
	}
	return true
}

// restorable is the selector the outbounds are restored to, when each is a missing server's, leads
// through no closed outbound, and token is the selector's on the path it is on. Holds coreServerMu.
func restorable(all []restoring, token string) (*failover, error) {
	f := coreFailover
	if f == nil {
		return nil, errors.New("failover_not_running")
	}
	closed := closedOutbounds(runningConfig)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, item := range all {
		if !f.missingTags[item.tag] || !closed[item.tag] ||
			slices.ContainsFunc(item.leads, func(tag string) bool { return closed[tag] || f.missingTags[tag] }) {
			return nil, errors.New("failover_invalid")
		}
	}
	if token != f.token() {
		return nil, ErrRestoreStale
	}
	return f, nil
}

// newOutbound builds an outbound of server, not yet in it.
func newOutbound(server *core.Instance, config *core.OutboundHandlerConfig) (outbound.Handler, error) {
	return proxyman.NewHandler(server.Ctx, config, server.Policy, server.Stats, core.NewOutboundProxy)
}

// createRestoredOutbound builds a restored outbound, not yet in the core; tests make it fail.
var createRestoredOutbound = newOutbound

// restoreSwap is outbounds staged for the core: built and not in it yet, the restored servers'
// (stageRestore) and those a reload adds, which commit puts in place in one step, in the place of
// the closed ones they restore, and discard closes.
type restoreSwap struct {
	removed []string
	manager *proxyman.Manager
	done    []failoverRestored
	staged  []outbound.Handler
	// The closed outbounds commit took out, which closeReplaced closes.
	replaced []outbound.Handler
}

func (s *restoreSwap) discard() {
	for _, handler := range s.staged {
		_ = common.Close(handler)
	}
	s.done, s.staged = nil, nil
}

// replaceOutbounds puts handlers in place in one step of the core's outbound manager; tests watch it.
var replaceOutbounds = func(manager *proxyman.Manager, handlers []outbound.Handler, removed ...string) ([]outbound.Handler, error) {
	return manager.ReplaceHandlers(handlers, removed...)
}

// commit puts every staged outbound in place in one step: a connection routed meanwhile finds all
// of them or none. It does not fail for the core's own handlers, which have tags and start at
// once. Holds coreServerMu.
func (s *restoreSwap) commit() {
	s.replaced, _ = replaceOutbounds(s.manager, s.staged, s.removed...)
}

// closeReplaced closes the outbounds commit took out, once they are out of the core.
func (s *restoreSwap) closeReplaced() {
	for _, old := range s.replaced {
		_ = common.Close(old)
	}
	s.replaced = nil
}

// stageRestore builds the outbound of each server it restores, none of them in the core, so that
// nothing is routed through one before the whole restore is committed: all of them, or, when one
// does not build or is closed itself, none. Holds coreServerMu.
func stageRestore(all []restoring) (*restoreSwap, error) {
	swap := &restoreSwap{manager: coreServer.Outbound}
	for _, item := range all {
		built, err := createRestoredOutbound(coreServer, item.config)
		handler, watched := built.(*proxyman.Handler)
		if err != nil || !watched {
			if built != nil {
				_ = common.Close(built)
			}
			swap.discard()
			if err == nil {
				err = errors.New("not a watched outbound handler")
			}
			return nil, coreFailure("xray_reload_failed", err)
		}
		swap.staged = append(swap.staged, handler)
		swap.done = append(swap.done, failoverRestored{tag: item.tag, health: handler.Health()})
		// A blackhole by any of its names takes no connection: nothing is restored to one.
		if blocksAll(handler) {
			swap.discard()
			return nil, errors.New("failover_invalid")
		}
	}
	return swap, nil
}

// restoredAll hands the restored servers to the loop, whose channel holds one for each member.
func (f *failover) restoredAll(done []failoverRestored) {
	f.mu.Lock()
	for _, restored := range done {
		delete(f.missingTags, restored.tag)
	}
	f.mu.Unlock()
	for _, restored := range done {
		f.restored <- restored
	}
}

// closedProtocol reports whether an outbound's protocol is closed: a blackhole, by either of the
// names Xray gives it, in any case (infra/conf/xray.go), takes no connection anywhere.
func closedProtocol(protocol string) bool {
	protocol = strings.ToLower(protocol)
	return protocol == "blackhole" || protocol == "block"
}

// closedOutbound reports whether an outbound is closed.
func closedOutbound(raw json.RawMessage) bool {
	var named struct {
		Protocol string `json:"protocol"`
	}
	return json.Unmarshal(raw, &named) != nil || closedProtocol(named.Protocol)
}

// closedOutbounds are the tags of the closed outbounds of a configuration.
func closedOutbounds(configJSON string) map[string]bool {
	var config struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	closed := map[string]bool{}
	if json.Unmarshal([]byte(configJSON), &config) == nil {
		for _, item := range config.Outbounds {
			if closedProtocol(item.Protocol) {
				closed[item.Tag] = true
			}
		}
	}
	return closed
}

// withOutbound is a configuration with its outbound tag replaced by raw; one it cannot read is
// left as it is, which a later reload takes for another configuration.
func withOutbound(configJSON, tag string, raw json.RawMessage) string {
	var config map[string]json.RawMessage
	var outbounds []json.RawMessage
	if json.Unmarshal([]byte(configJSON), &config) != nil || json.Unmarshal(config["outbounds"], &outbounds) != nil {
		return configJSON
	}
	for i, item := range outbounds {
		var named struct {
			Tag string `json:"tag"`
		}
		if json.Unmarshal(item, &named) == nil && named.Tag == tag {
			outbounds[i] = raw
		}
	}
	list, err := json.Marshal(outbounds)
	if err != nil {
		return configJSON
	}
	config["outbounds"] = list
	text, err := json.Marshal(config)
	if err != nil {
		return configJSON
	}
	return string(text)
}

// askLookups asks the host, when it is time, to look up the missing servers' names again: 30 s
// after the start, then 60 s and 180 s apart, and at once after a network change or a wake.
func (f *failover) askLookups(now time.Time) {
	if !f.policy || now.Before(f.resolveAt) || !slices.ContainsFunc(f.members, func(member *failoverMember) bool { return member.missing }) {
		return
	}
	f.resolves++
	f.resolveAt = now.Add(f.timings.returns[f.resolveStep])
	f.resolveStep = min(f.resolveStep+1, len(f.timings.returns)-1)
	f.publish()
}

// failoverRestored is a missing server's outbound RestoreFailover put in place, by its tag.
type failoverRestored struct {
	tag    string
	health *proxyman.Health
}

// restore takes a missing server back on the loop: it stands by as any other. On a reserve, the
// way back asks it next, at once, and with no server that answers the next retry is now.
func (f *failover) restore(restored failoverRestored, now time.Time) {
	i := slices.IndexFunc(f.members, func(member *failoverMember) bool { return member.tag == restored.tag && member.missing })
	if i < 0 {
		return
	}
	member := f.members[i]
	member.missing, member.health = false, restored.health
	desc, _ := f.scheduler.OutboundDescriptor(member.tag)
	if len(desc.Keys) > 0 {
		member.keys = desc.Keys
	}
	member.identity, member.transport = desc.EffectiveServerIdentity, desc.Transport
	member.recovered()
	member.probed, member.cleared = time.Time{}, time.Time{}
	log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
		"Failover: server [%s] has an address again and stands by.", member.tag)})
	switch {
	case f.exhausted:
		f.retryAt = now
	case f.policy && f.members[f.active].reserve && !member.reserve && f.backCancel == nil:
		f.backFirst, f.backAt = -1, now
		f.backNext = slices.Index(f.ordinary(), i)
	}
	f.publish()
}

// failoverBack is what a check of the way back from a reserve found, and what it began under: the
// network path, the epoch, and the ordinary server it asked. transferred says it checked a
// transfer too, with verdict.
type failoverBack struct {
	// routing is the core's routing generation (coreGeneration) the check began under.
	serial, generation, routing, epoch uint64
	candidate                          int
	passed                             bool
	transferred                        bool
	verdict                            string
}

// enterReserve schedules the way back after the traffic went to a reserve: soon, unless it came
// back from one lately, which is flapping, and waits longer each time.
func (f *failover) enterReserve(now time.Time) {
	if !f.backLeft.IsZero() && now.Sub(f.backLeft) < f.timings.returns[len(f.timings.returns)-1] {
		f.backStep = min(f.backStep+1, len(f.timings.returns)-1)
	} else {
		f.backStep = 0
	}
	f.backFirst, f.backAt = -1, now.Add(f.timings.returns[f.backStep])
}

// stopBack cancels the check of the way back under way; its result, if any, is stale.
func (f *failover) stopBack() {
	if f.backCancel != nil {
		f.backCancel()
		f.backCancel = nil
	}
}

// ordinary are the places of the ordinary servers, in the provider's order.
func (f *failover) ordinary() []int {
	var places []int
	for i, member := range f.members {
		if !member.reserve && !member.missing {
			places = append(places, i)
		}
	}
	return places
}

// goBack starts the next check of the way back from a reserve when it is due: one ordinary server
// at a time, strictly, through its own outbound and DNS, apart from the loop. A server that passed
// once is asked again, and then a transfer through it must pass.
func (f *failover) goBack(ctx context.Context, now time.Time) {
	if !f.policy || !f.members[f.active].reserve || f.exhausted || f.pending || f.backCancel != nil || now.Before(f.backAt) {
		return
	}
	places := f.ordinary()
	// With no ordinary server that has an address, the way back waits for one to be restored.
	if len(places) == 0 {
		return
	}
	candidate := f.backFirst
	if candidate < 0 {
		candidate = places[f.backNext%len(places)]
	}
	member := f.members[candidate]
	transfer := f.backFirst >= 0
	var downloads []FailoverTarget
	if transfer {
		// One download for each check of the way back.
		downloads = f.downloads(member)[:1]
	}
	f.backSerial++
	back := failoverBack{serial: f.backSerial, generation: f.generation.Load(), routing: coreGeneration.Load(), epoch: f.epoch, candidate: candidate}
	work, cancel := context.WithCancel(ctx)
	f.backCancel = cancel
	f.backDone.Add(1)
	go func() {
		defer f.backDone.Done()
		defer cancel()
		back.passed = f.probe(work, member, ProbePriorityBackground, true) == ProbeOutcomeSuccess
		if back.passed && transfer {
			back.transferred, back.verdict = true, f.transfer(work, member, ProbePriorityBackground, downloads)
		}
		if work.Err() != nil {
			return
		}
		select {
		case f.backs <- back:
		case <-work.Done():
		}
	}()
}

// cameBack takes a check of the way back on the loop: a stale one changes nothing; one that failed
// asks the next ordinary server after a longer wait; a first that passed is confirmed soon; and a
// second that passed with a transfer that passed moves new connections back. The reserve keeps
// the flows it has, and nothing is held against it. A check of an XDNS server that a reload of the
// core's routing outlived speaks for nothing either: the next one is asked when it is due.
func (f *failover) cameBack(ctx context.Context, back failoverBack) {
	// Only the check under way speaks; one that was stopped before it ended does not.
	if back.serial != f.backSerial || f.backCancel == nil {
		return
	}
	f.stopBack()
	now := time.Now()
	if !f.commit(ctx, f.members[back.candidate], back.routing) {
		return
	}
	if back.generation != f.generation.Load() || back.epoch != f.epoch || !f.policy || !f.members[f.active].reserve || f.exhausted {
		f.release()
		return
	}
	failed := func() {
		places := f.ordinary()
		f.backNext = (slices.Index(places, back.candidate) + 1) % len(places)
		f.backFirst = -1
		f.backStep = min(f.backStep+1, len(f.timings.returns)-1)
		f.backAt = now.Add(f.timings.returns[f.backStep])
	}
	switch {
	case !back.passed || back.transferred && back.verdict != nodep.TransferOK:
		failed()
		f.release()
		return
	case !back.transferred:
		f.backFirst, f.backAt = back.candidate, now.Add(f.timings.confirm)
		f.release()
		return
	}
	member, left := f.members[back.candidate], f.members[f.active]
	if _, err := f.routes.Select(f.spec.Balancer, member.tag, member.set); err != nil {
		failed()
		f.release()
		return
	}
	log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: fmt.Sprintf(
		"Failover: server [%s] answers again; new connections go through it instead of the reserve [%s].", member.tag, left.tag)})
	member.recovered()
	f.active, f.since, f.switches, f.epoch = back.candidate, now, f.switches+1, f.epoch+1
	f.failures, f.passes, f.unchecked = 0, 0, false
	// It passed a transfer check just now.
	f.transferred, f.transferAt = now, now.Add(f.timings.transferEvery)
	f.stalls, f.due, f.suspected, f.doubts = 0, false, false, 0
	f.backFirst, f.backLeft = -1, now
	f.publish()
	f.release()
	// Existing reserve flows stay open, while pending/failed DNS lookups retry through the returned server.
	f.notifyMove()
}

func (f *failover) notifyMove() {
	appdns.AskAnew()
	f.mu.Lock()
	f.movedAt, f.doubted = time.Now(), false
	close(f.turn)
	f.turn = make(chan struct{})
	f.mu.Unlock()
}
