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
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

const maxRunningCoreRouteRetries = 4

var errRunningCoreRouteChanged = errors.New("running core route changed while queued")

type runningCoreRouteInfo struct {
	outboundTag    string
	defaultHandler outbound.Handler
	owner          routing.FlowOwnerKey
}

// PingRunningCore checks a target through the running core's routing and shared ProbeScheduler,
// the way app traffic goes, without a listener login or a second core. With samples it times that
// many requests over one connection, as nodep.MeasureContext does; delays are then the
// samples in order. Admission wait is strictly separated from the per-request network timeout.
func PingRunningCore(ctx context.Context, timeout int, rawURL, method string, samples int, expected *nodep.ExpectedResponse) (int64, []int64, error) {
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
		server, sched, routeInfo, staticKeys, keys, err := runningCoreProbeContext(rawURL)
		if err != nil {
			return nodep.PingDelayError, nil, err
		}
		var (
			delay   int64 = nodep.PingDelayError
			delays  []int64
			pingErr error
			ran     bool
		)
		res := sched.Run(ctx, ProbeRequest{
			Keys:           keys,
			OutboundTag:    routeInfo.outboundTag,
			Priority:       ProbePriorityNormal,
			NetworkTimeout: netTimeout,
			TrackDialStart: true,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			curRoute, routeErr := verifyRunningCoreAdmittedRoute(server, sched, rawURL, routeInfo, staticKeys)
			if routeErr != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: routeErr}
			}
			ran = true
			client := runningCoreScheduledClient(dialCtx, server, curRoute, perReqTimeout, samples > 0, adm.DialObserver())
			if samples > 0 {
				defer client.CloseIdleConnections()
				delay, delays, pingErr = nodep.PingHTTPSamplesContext(dialCtx, client, rawURL, timeout, method, samples, expected)
			} else {
				delay, pingErr = nodep.PingHTTPRequestContext(dialCtx, client, rawURL, timeout, method, expected)
			}
			if pingErr == nil {
				return ProbeRunResult{Outcome: ProbeOutcomeSuccess}
			}
			if mapped, nonFailure := ClassifyProbeSchedulerError(pingErr); nonFailure {
				return ProbeRunResult{Outcome: mapped, Err: pingErr}
			}
			return ProbeRunResult{Outcome: ProbeOutcomeFailed, Err: pingErr}
		})
		if errors.Is(res.Err, errRunningCoreRouteChanged) {
			continue
		}
		if !ran {
			return nodep.PingDelayError, nil, res.Err
		}
		if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Err != nil {
			return nodep.PingDelayError, nil, res.Err
		}
		return delay, delays, pingErr
	}
	return nodep.PingDelayError, nil, ErrProbeCancelled
}

// TransferRunningCore runs a transfer check through the running core's routing and shared
// ProbeScheduler, over one connection. Transfer limits start strictly after admission.
func TransferRunningCore(ctx context.Context, rawURL string, limits nodep.TransferLimits) (nodep.TransferResult, error) {
	if limits.Pass <= 0 || limits.Total <= 0 || limits.Idle <= 0 {
		limits = nodep.DefaultTransferLimits
	}
	headerTimeout := DefaultProbeNetworkTimeout
	if limits.Total < headerTimeout {
		headerTimeout = limits.Total
	}
	netTimeout := headerTimeout + limits.Total

	for attempt := 0; attempt < maxRunningCoreRouteRetries; attempt++ {
		server, sched, routeInfo, staticKeys, keys, err := runningCoreProbeContext(rawURL)
		if err != nil {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: err}, err
		}
		var (
			transferResult nodep.TransferResult
			ran            bool
		)
		res := sched.Run(ctx, ProbeRequest{
			Keys:           keys,
			OutboundTag:    routeInfo.outboundTag,
			Priority:       ProbePriorityNormal,
			NetworkTimeout: netTimeout,
			TrackDialStart: true,
			BypassCache:    true,
			BypassCoalesce: true,
		}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
			curRoute, routeErr := verifyRunningCoreAdmittedRoute(server, sched, rawURL, routeInfo, staticKeys)
			if routeErr != nil {
				return ProbeRunResult{Outcome: ProbeOutcomeCancelled, Err: routeErr}
			}
			ran = true
			client := runningCoreScheduledClient(dialCtx, server, curRoute, 0, false, adm.DialObserver())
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
		if errors.Is(res.Err, errRunningCoreRouteChanged) {
			continue
		}
		if !ran {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
		}
		if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Outcome != ProbeOutcomeInconclusive && res.Err != nil {
			return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
		}
		return transferResult, nil
	}
	return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: ErrProbeCancelled}, ErrProbeCancelled
}

func runningCoreProbeContext(rawURL string) (*core.Instance, *ProbeScheduler, runningCoreRouteInfo, []string, []string, error) {
	coreServerMu.Lock()
	server := coreServer
	sched := coreProbeScheduler
	cfg := runningConfig
	if server == nil || !server.IsHealthy() || sched == nil {
		coreServerMu.Unlock()
		return nil, nil, runningCoreRouteInfo{}, nil, nil, errors.New("not_connected")
	}
	if cfg != "" {
		sched.UpdateConfigDescriptorsVersioned(cfg, coreConfigSeq)
	}
	routeInfo := resolveRunningCoreRouteWithFallback(server, sched, rawURL)
	var (
		staticKeys []string
		desc       OutboundProbeDescriptor
		hasDesc    bool
	)
	if routeInfo.outboundTag != "" {
		staticKeys, desc, hasDesc = sched.OutboundDescriptorSnapshot(routeInfo.outboundTag)
	} else if routeInfo.defaultHandler != nil {
		staticKeys, desc, hasDesc = sched.defaultOutboundDescriptorSnapshot()
	}
	coreServerMu.Unlock()

	var keys []string
	hasRemoteServerKeys := false
	if hasDesc {
		keys = slices.Clone(desc.Keys)
		for _, k := range keys {
			if !strings.HasPrefix(k, "outbound:") {
				hasRemoteServerKeys = true
				break
			}
		}
	}
	// When the routed outbound is direct/freedom (no remote server host/SNI/IP keys of its own),
	// include the target URL's normalized hostname so direct probes still share spacing and caps.
	if !hasRemoteServerKeys {
		if parsed, err := url.Parse(rawURL); err == nil {
			if normHost, ok := NormalizeProbeKey(parsed.Hostname()); ok {
				keys = append(keys, normHost)
			}
		}
	}
	return server, sched, routeInfo, staticKeys, keys, nil
}

func verifyRunningCoreAdmittedRoute(server *core.Instance, sched *ProbeScheduler, rawURL string, expected runningCoreRouteInfo, expectedStaticKeys []string) (runningCoreRouteInfo, error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer != server || server == nil || !server.IsHealthy() || coreProbeScheduler != sched {
		return runningCoreRouteInfo{}, ErrPolicySessionChanged
	}
	if runningConfig != "" {
		sched.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
	}
	curRoute := resolveRunningCoreRouteWithFallback(server, sched, rawURL)
	if curRoute.outboundTag != expected.outboundTag || curRoute.defaultHandler != expected.defaultHandler || curRoute.owner != expected.owner {
		return runningCoreRouteInfo{}, errRunningCoreRouteChanged
	}
	if expected.outboundTag != "" {
		curStatic := sched.staticDescriptorKeys(expected.outboundTag)
		if !slices.Equal(curStatic, expectedStaticKeys) {
			return runningCoreRouteInfo{}, errRunningCoreRouteChanged
		}
	} else if expected.defaultHandler != nil {
		curStatic := sched.defaultStaticDescriptorKeys()
		if !slices.Equal(curStatic, expectedStaticKeys) {
			return runningCoreRouteInfo{}, errRunningCoreRouteChanged
		}
	}
	return curRoute, nil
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

// runningCoreScheduledClient dials through the running core with probe isolation and physical
// dial-start observation, a new connection for each request unless keepAlive keeps one between them.
func runningCoreScheduledClient(check context.Context, server *core.Instance, routeInfo runningCoreRouteInfo, timeout time.Duration, keepAlive bool, dialObs session.ProbeDialObserver) *http.Client {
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
			if routeInfo.outboundTag != "" {
				dialCtx = session.SetForcedOutboundTagToContext(dialCtx, routeInfo.outboundTag)
			}
			if routeInfo.owner.Role != routing.FlowOwnerUnknown {
				dialCtx = routing.ContextWithFlowOwner(dialCtx, routeInfo.owner)
			}
			if dialObs != nil {
				dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
			}
			// Run through the running core's verified routed outbound without proxyman.ContextWithProbe
			// so passive health still observes a dead active server, while DialObserver enforces
			// single-attempt dial semantics and 500 ms actual-dial-start spacing on coreProbeScheduler.
			connection, err := core.Dial(dialCtx, server, destination)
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
