package xray

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/xtls/libxray/nodep"
	"github.com/xtls/xray-core/app/router"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: a check of the running core followed its routing rules, so an answer that came direct
// or through another server passed for the server it was meant for. A check may now name the
// outbound it goes through (outboundTag), and one of a core with an XDNS outbound must.

// errStaleCore: the core was reloaded, stopped or started again while a tagged check ran.
var errStaleCore = errors.New("stale_core")

const maxRunningCoreRouteRetries = 4

var errRunningCoreRouteChanged = errors.New("running core route changed while queued")

// runningCoreCheck is what a check of the running core goes by: the outbound its target is routed to or,
// with a tag, that outbound, whatever the rules say.
type runningCoreCheck struct {
	server     *core.Instance
	sched      *ProbeScheduler
	url, tag   string
	route      runningCoreRouteInfo
	staticKeys []string // of the outbound as it was then, for verify
	keys       []string
	generation uint64
}

type runningCoreRouteInfo struct {
	outboundTag    string
	defaultHandler outbound.Handler
	owner          routing.FlowOwnerKey
}

// PingRunningCore checks a target through the running core and its shared ProbeScheduler without a
// listener login or a second core: by its routing, the way app traffic goes, or with outboundTag
// through that outbound alone, whatever the rules say. With samples it times that
// many requests over one connection, as nodep.MeasureContext does; delays are then the
// samples in order. Admission wait is strictly separated from the per-request network timeout.
func PingRunningCore(ctx context.Context, outboundTag string, timeout int, rawURL, method string, samples int, expected *nodep.ExpectedResponse) (int64, []int64, error) {
	perReqTimeout := time.Duration(timeout) * time.Second
	if perReqTimeout <= 0 {
		perReqTimeout = DefaultProbeNetworkTimeout
	}
	netTimeout := perReqTimeout
	if samples > 0 {
		netTimeout = nodep.ProbeLimit(timeout, samples)
		if netTimeout <= 0 {
			netTimeout = DefaultProbeNetworkTimeout * time.Duration(samples+1)
		}
	}

	for attempt := 0; attempt < maxRunningCoreRouteRetries; attempt++ {
		check, err := newRunningCoreCheck(rawURL, outboundTag)
		if err != nil {
			return nodep.PingDelayError, nil, err
		}
		// Only the expected answer says the named outbound carried the check.
		if outboundTag != "" && expected == nil {
			return nodep.PingDelayError, nil, errors.New("invalid_response_contract")
		}
		var (
			delay   int64 = nodep.PingDelayError
			delays  []int64
			pingErr error
			ran     bool
			expired bool
		)
		res := check.sched.Run(ctx, ProbeRequest{
			Keys:           check.keys,
			OutboundTag:    check.route.outboundTag,
			Priority:       ProbePriorityNormal,
			NetworkTimeout: netTimeout,
			TrackDialStart: true,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			if err := check.verify(); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: err}
			}
			ran = true
			client := check.client(dialCtx, perReqTimeout, samples > 0, adm.DialObserver())
			if samples > 0 {
				defer client.CloseIdleConnections()
				delay, delays, pingErr = nodep.PingHTTPSamplesContext(dialCtx, client, rawURL, timeout, method, samples, expected)
			} else {
				delay, pingErr = nodep.PingHTTPRequestContext(dialCtx, client, rawURL, timeout, method, expected)
			}
			expired = errors.Is(dialCtx.Err(), context.DeadlineExceeded)
			if pingErr == nil {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			}
			if mapped, nonFailure := ClassifyProbeSchedulerError(pingErr); nonFailure {
				return ProbeRunResult{Outcome: mapped, Err: pingErr}
			}
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: pingErr}
		})
		if check.stale() {
			return nodep.PingDelayError, nil, errStaleCore
		}
		if errors.Is(res.Err, errRunningCoreRouteChanged) {
			continue
		}
		if !ran {
			return nodep.PingDelayError, nil, res.Err
		}
		if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Err != nil {
			return nodep.PingDelayError, nil, res.Err
		}
		// The end of its time closes its connection, and the request may see that first.
		if pingErr != nil && expired {
			pingErr = context.DeadlineExceeded
		}
		if outboundTag != "" {
			pingErr = checkFailure(pingErr)
		}
		return delay, delays, pingErr
	}
	return nodep.PingDelayError, nil, ErrProbeCancelled
}

// checkFailure is what a tagged check reports of err, which reaches the apps: a code of the response
// contract or of a transfer check (nodep) as it is, anything else by its kind (probe.Code). Go's HTTP
// client names the check's URL in its errors and quotes a header it could not read, a Location or a
// Content-Length.
func checkFailure(err error) error {
	if err == nil {
		return nil
	}
	switch err.Error() {
	case "unexpected_response_status", "unexpected_response_body", "short_response_body":
		return err
	}
	return errors.New(probe.Code(err))
}

// TransferRunningCore runs a transfer check through the running core and its shared ProbeScheduler
// over one connection, by its routing or with outboundTag through that outbound alone. Transfer limits start strictly after admission.
func TransferRunningCore(ctx context.Context, outboundTag string, rawURL string, limits nodep.TransferLimits) (nodep.TransferResult, error) {
	if limits.Pass <= 0 || limits.Total <= 0 || limits.Idle <= 0 {
		limits = nodep.DefaultTransferLimits
	}
	headerTimeout := DefaultProbeNetworkTimeout
	if limits.Total < headerTimeout {
		headerTimeout = limits.Total
	}
	netTimeout := headerTimeout + limits.Total

	for attempt := 0; attempt < maxRunningCoreRouteRetries; attempt++ {
		check, err := newRunningCoreCheck(rawURL, outboundTag)
		if err != nil {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: err}, err
		}
		var (
			transferResult nodep.TransferResult
			ran            bool
		)
		res := check.sched.Run(ctx, ProbeRequest{
			Keys:           check.keys,
			OutboundTag:    check.route.outboundTag,
			Priority:       ProbePriorityNormal,
			NetworkTimeout: netTimeout,
			TrackDialStart: true,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			if err := check.verify(); err != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: err}
			}
			ran = true
			client := check.client(dialCtx, 0, false, adm.DialObserver())
			transferResult = nodep.TransferHTTPRequestWithHeaderTimeout(dialCtx, client, rawURL, headerTimeout, limits)
			switch transferResult.Verdict {
			case nodep.TransferOK:
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess, TransferVerdict: transferResult.Verdict, TransferBytes: transferResult.Bytes}
			case nodep.TransferStalled:
				return ProbeRunResult{Outcome: ProbeOutcomeStalled, TransferVerdict: transferResult.Verdict, TransferBytes: transferResult.Bytes}
			default:
				return ProbeRunResult{Outcome: ProbeOutcomeInconclusive, TransferVerdict: transferResult.Verdict, TransferBytes: transferResult.Bytes, Err: transferResult.Err}
			}
		})
		if check.stale() {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: errStaleCore}, errStaleCore
		}
		if errors.Is(res.Err, errRunningCoreRouteChanged) {
			continue
		}
		if !ran {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
		}
		if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Outcome != ProbeOutcomeInconclusive && res.Err != nil {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
		}
		// Its verdict stays; its error, as a ping's.
		if outboundTag != "" {
			transferResult.Err = checkFailure(transferResult.Err)
		}
		return transferResult, nil
	}
	return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: ErrProbeCancelled}, ErrProbeCancelled
}

// newRunningCoreCheck is a check of the running core. Without a tag the routing rules place it, which
// a core with an XDNS outbound refuses: its rules may send the check direct. A tag must name an
// outbound that leads to a server.
func newRunningCoreCheck(rawURL, tag string) (*runningCoreCheck, error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() || coreProbeScheduler == nil {
		return nil, errors.New("not_connected")
	}
	check := &runningCoreCheck{server: coreServer, sched: coreProbeScheduler, url: rawURL, tag: tag, generation: coreGeneration.Load()}
	if tag == "" {
		for _, outbound := range coreOutbounds {
			if outbound.xdns {
				return nil, errors.New("outbound_tag_required")
			}
		}
	} else if outbound, known := coreOutbounds[tag]; !known {
		return nil, errors.New("unknown_outbound")
	} else if !outbound.server {
		return nil, errors.New("outbound_not_a_server")
	}
	check.route = check.resolve()
	staticKeys, desc, _ := check.sched.OutboundDescriptorSnapshot(check.route.outboundTag)
	check.staticKeys, check.keys = staticKeys, desc.Keys
	// When the routed outbound is direct/freedom (no remote server host/SNI/IP keys of its own),
	// include the target URL's normalized hostname so direct probes still share spacing and caps.
	if !slices.ContainsFunc(check.keys, func(k string) bool { return !strings.HasPrefix(k, "outbound:") }) {
		if parsed, err := url.Parse(rawURL); err == nil {
			if normHost, ok := NormalizeProbeKey(parsed.Hostname()); ok {
				check.keys = append(slices.Clone(check.keys), normHost)
			}
		}
	}
	return check, nil
}

// resolve is the check's route now. A tagged one takes the health account of the route the rules give
// its target only when that leads through the same outbound.
func (c *runningCoreCheck) resolve() runningCoreRouteInfo {
	route := resolveRunningCoreRouteWithFallback(c.server, c.sched, c.url)
	if c.tag != "" && route.outboundTag != c.tag {
		return runningCoreRouteInfo{outboundTag: c.tag}
	}
	return route
}

// verify says, once the check may run, whether its route is still the one it was admitted for.
func (c *runningCoreCheck) verify() error {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer != c.server || !c.server.IsHealthy() || coreProbeScheduler != c.sched {
		return ErrPolicySessionChanged
	}
	if c.resolve() != c.route || !slices.Equal(c.sched.staticDescriptorKeys(c.route.outboundTag), c.staticKeys) {
		return errRunningCoreRouteChanged
	}
	return nil
}

// stale reports, after a tagged check, that the core is no longer the one the check began under.
func (c *runningCoreCheck) stale() bool {
	if c.tag == "" {
		return false
	}
	// A start, stop or reload under way holds the lock and replaces the core's state before its
	// generation grows: the comparison waits for its end. Never over a request.
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return coreGeneration.Load() != c.generation
}

func resolveRunningCoreRouteWithFallback(server *core.Instance, sched *ProbeScheduler, rawURL string) runningCoreRouteInfo {
	routeInfo := resolveRunningCoreRoutedOutbound(server, rawURL)
	if routeInfo.outboundTag == "" && server != nil {
		if manager, ok := server.GetFeature(outbound.ManagerType()).(outbound.Manager); ok && manager != nil {
			if def := manager.GetDefaultHandler(); def != nil {
				routeInfo.outboundTag = def.Tag()
				routeInfo.defaultHandler = def
				return routeInfo
			}
		}
	}
	if routeInfo.outboundTag == "" && sched != nil {
		routeInfo.outboundTag = sched.PrimaryOutboundTag()
	}
	return routeInfo
}

// resolveRunningCoreRoutedOutbound asks the active router which outbound handler core.Dial will
// route rawURL to (resolving fixed rules, policy balancers, and Recovery balancers without firing
// rule webhooks), so running-core probes charge the actual target outbound's hostname/SNI/IP keys
// and preserve exact passive health ownership when pinning the verified outbound tag on dispatch.
func resolveRunningCoreRoutedOutbound(server *core.Instance, rawURL string) runningCoreRouteInfo {
	if server == nil {
		return runningCoreRouteInfo{}
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return runningCoreRouteInfo{}
	}
	host := parsed.Hostname()
	if host == "" {
		return runningCoreRouteInfo{}
	}
	portStr := parsed.Port()
	if portStr == "" {
		if strings.EqualFold(parsed.Scheme, "https") {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	dest, err := xnet.ParseDestination("tcp:" + net.JoinHostPort(host, portStr))
	if err != nil || !dest.IsValid() {
		return runningCoreRouteInfo{}
	}
	routes, ok := server.GetFeature(routing.RouterType()).(*router.Router)
	if !ok || routes == nil {
		return runningCoreRouteInfo{}
	}
	pinnedCtx := routes.Pin(context.Background())
	routeCtx := session.ContextWithOutbounds(pinnedCtx, []*session.Outbound{{
		Target:         dest,
		OriginalTarget: dest,
	}})
	routeCtx = session.ContextWithContent(routeCtx, new(session.Content))
	route, err := routes.MatchPinnedRoute(routing_session.AsRoutingContext(routeCtx))
	if err != nil || route == nil {
		return runningCoreRouteInfo{}
	}
	var recoveryBalancer string
	if pinned := routing.PolicyPinnedFromContext(pinnedCtx); pinned != nil {
		recoveryBalancer = pinned.RecoveryBalancer()
	}
	var owner routing.FlowOwnerKey
	if pr, ok := route.(routing.PolicyRoute); ok && pr != nil {
		if pr.PolicyGroup() != "" {
			owner = routing.FlowOwnerKey{
				Role:        routing.FlowOwnerPolicyGroup,
				PolicyGroup: pr.PolicyGroup(),
				Balancer:    pr.BalancerTag(),
			}
		} else if pr.BalancerTag() != "" && (recoveryBalancer == "" || pr.BalancerTag() == recoveryBalancer) {
			owner = routing.FlowOwnerKey{
				Role:     routing.FlowOwnerRecovery,
				Balancer: pr.BalancerTag(),
			}
		}
	}
	return runningCoreRouteInfo{
		outboundTag: route.GetOutboundTag(),
		owner:       owner,
	}
}

// client dials through the running core with probe isolation and physical
// dial-start observation, a new connection for each request unless keepAlive keeps one between them.
func (c *runningCoreCheck) client(check context.Context, timeout time.Duration, keepAlive bool, dialObs session.ProbeDialObserver) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{DisableKeepAlives: !keepAlive, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			destination, err := xnet.ParseDestination(network + ":" + address)
			if err != nil {
				return nil, err
			}
			dialCtx, dialCancel := context.WithCancel(check)
			stopTransport := context.AfterFunc(ctx, dialCancel)
			defer stopTransport()
			if c.tag != "" {
				// The server resolves the target.
				dialCtx = session.ContextWithContent(dialCtx, &session.Content{SkipDNSResolve: true})
			}
			if c.route.outboundTag != "" {
				dialCtx = session.SetForcedOutboundTagToContext(dialCtx, c.route.outboundTag)
			}
			if c.route.owner.Role != routing.FlowOwnerUnknown {
				dialCtx = routing.ContextWithFlowOwner(dialCtx, c.route.owner)
			}
			if dialObs != nil {
				dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
			}
			// Run through the running core's verified routed outbound without proxyman.ContextWithProbe
			// so passive health still observes a dead active server, while DialObserver enforces
			// single-attempt dial semantics and 500 ms actual-dial-start spacing on coreProbeScheduler.
			connection, err := core.Dial(dialCtx, c.server, destination)
			if err != nil {
				dialCancel()
				return nil, err
			}
			return &checkConnection{
				Conn:   connection,
				cancel: dialCancel,
				release: context.AfterFunc(check, func() {
					dialCancel()
					_ = connection.Close()
				}),
			}, nil
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
