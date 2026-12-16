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
	"github.com/xtls/xray-core/features/routing"
)

// PingRunningCore checks a target through the running core's routing and shared ProbeScheduler,
// the way app traffic goes, without a listener login or a second core. With samples it times that
// many requests over one connection, as nodep.MeasureContext does; delays are then the
// samples in order. Admission wait is strictly separated from the per-request network timeout.
func PingRunningCore(ctx context.Context, timeout int, rawURL, method string, samples int, expected *nodep.ExpectedResponse) (int64, []int64, error) {
	server, sched, outboundTag, keys, err := runningCoreProbeContext(rawURL)
	if err != nil {
		return nodep.PingDelayError, nil, err
	}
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

	var (
		delay   int64 = nodep.PingDelayError
		delays  []int64
		pingErr error
		ran     bool
	)
	res := sched.Run(ctx, ProbeRequest{
		Keys:           keys,
		OutboundTag:    outboundTag,
		Priority:       ProbePriorityNormal,
		NetworkTimeout: netTimeout,
		TrackDialStart: true,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
		ran = true
		client := runningCoreScheduledClient(dialCtx, server, perReqTimeout, samples > 0, adm.DialObserver())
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
	if !ran {
		return nodep.PingDelayError, nil, res.Err
	}
	if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Err != nil {
		return nodep.PingDelayError, nil, res.Err
	}
	return delay, delays, pingErr
}

// TransferRunningCore runs a transfer check through the running core's routing and shared
// ProbeScheduler, over one connection. Transfer limits start strictly after admission.
func TransferRunningCore(ctx context.Context, rawURL string, limits nodep.TransferLimits) (nodep.TransferResult, error) {
	server, sched, outboundTag, keys, err := runningCoreProbeContext(rawURL)
	if err != nil {
		return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: err}, err
	}
	if limits.Pass <= 0 || limits.Total <= 0 || limits.Idle <= 0 {
		limits = nodep.DefaultTransferLimits
	}
	headerTimeout := DefaultProbeNetworkTimeout
	if limits.Total < headerTimeout {
		headerTimeout = limits.Total
	}
	netTimeout := headerTimeout + limits.Total

	var (
		transferResult nodep.TransferResult
		ran            bool
	)
	res := sched.Run(ctx, ProbeRequest{
		Keys:           keys,
		OutboundTag:    outboundTag,
		Priority:       ProbePriorityNormal,
		NetworkTimeout: netTimeout,
		TrackDialStart: true,
		BypassCache:    true,
		BypassCoalesce: true,
	}, func(dialCtx context.Context, adm ProbeAdmission) ProbeRunResult {
		ran = true
		client := runningCoreScheduledClient(dialCtx, server, 0, false, adm.DialObserver())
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
	if !ran {
		return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
	}
	if !res.Outcome.IsFailureEvidence() && res.Outcome != ProbeOutcomeSuccess && res.Outcome != ProbeOutcomeInconclusive && res.Err != nil {
		return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: res.Err}, res.Err
	}
	return transferResult, nil
}

func runningCoreProbeContext(rawURL string) (*core.Instance, *ProbeScheduler, string, []string, error) {
	coreServerMu.Lock()
	server := coreServer
	sched := coreProbeScheduler
	cfg := runningConfig
	f := coreFailover
	if server == nil || !server.IsHealthy() || sched == nil {
		coreServerMu.Unlock()
		return nil, nil, "", nil, errors.New("not_connected")
	}
	outboundTag := ""
	if routes, ok := server.GetFeature(routing.RouterType()).(*router.Router); ok && routes != nil {
		if _, _, _, memberTag := routes.Selected(); memberTag != "" {
			outboundTag = memberTag
		}
	}
	if outboundTag == "" && f != nil && len(f.spec.Members) > 0 {
		outboundTag = f.spec.Members[0]
	}
	coreServerMu.Unlock()

	if cfg != "" {
		sched.UpdateConfigDescriptors(cfg)
	}
	if outboundTag == "" {
		outboundTag = sched.PrimaryOutboundTag()
	}

	var keys []string
	hasRemoteServerKeys := false
	if outboundTag != "" {
		if desc, ok := sched.OutboundDescriptor(outboundTag); ok {
			keys = slices.Clone(desc.Keys)
			for _, k := range keys {
				if !strings.HasPrefix(k, "outbound:") {
					hasRemoteServerKeys = true
					break
				}
			}
		}
	}
	// When the active outbound is direct/freedom (no remote server host/SNI/IP keys of its own),
	// include the target URL's normalized hostname so direct probes still share spacing and caps.
	if !hasRemoteServerKeys {
		if parsed, err := url.Parse(rawURL); err == nil {
			if normHost, ok := NormalizeProbeKey(parsed.Hostname()); ok {
				keys = append(keys, normHost)
			}
		}
	}
	return server, sched, outboundTag, keys, nil
}

// runningCoreScheduledClient dials through the running core with probe isolation and physical
// dial-start observation, a new connection for each request unless keepAlive keeps one between them.
func runningCoreScheduledClient(check context.Context, server *core.Instance, timeout time.Duration, keepAlive bool, dialObs session.ProbeDialObserver) *http.Client {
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
			if dialObs != nil {
				dialCtx = session.ContextWithProbeDialObserver(dialCtx, dialObs)
			}
			// Run through the running core's routing the way app traffic goes so passive health
			// still observes a dead active server, while DialObserver enforces single-attempt
			// dial semantics and 500 ms actual-dial-start spacing on coreProbeScheduler.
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
