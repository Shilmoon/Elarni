package xray

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/xtls/libxray/nodep"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// Elarni: a check of the running core followed its routing rules, so an answer that came direct
// or through another server passed for the server it was meant for. A check may now name the
// outbound it goes through (outboundTag), and one of a core with an XDNS outbound must.

// errStaleCore: the core was reloaded, stopped or started again while a tagged check ran.
var errStaleCore = errors.New("stale_core")

// PingRunningCore checks a target through the running core without a listener login or a second
// core: by its routing, the way app traffic goes, or with outboundTag through that outbound
// alone, whatever the rules say. With samples it times that many requests over one connection,
// as nodep.MeasureContext does; delays are then the samples in order.
func PingRunningCore(ctx context.Context, outboundTag string, timeout int, url, method string, samples int, expected *nodep.ExpectedResponse) (int64, []int64, error) {
	client, stale, err := runningCoreClient(time.Duration(timeout)*time.Second, samples > 0, outboundTag)
	if err != nil {
		return nodep.PingDelayError, nil, err
	}
	// Only the expected answer says the named outbound carried the check.
	if outboundTag != "" && expected == nil {
		return nodep.PingDelayError, nil, errors.New("invalid_response_contract")
	}
	var (
		delay  int64
		delays []int64
	)
	if samples > 0 {
		delay, delays, err = nodep.PingHTTPSamplesContext(ctx, client, url, timeout, method, samples, expected)
		client.CloseIdleConnections()
	} else {
		delay, err = nodep.PingHTTPRequestContext(ctx, client, url, timeout, method, expected)
	}
	if stale() {
		return nodep.PingDelayError, nil, errStaleCore
	}
	if outboundTag != "" {
		err = checkFailure(err)
	}
	return delay, delays, err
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

// TransferRunningCore runs a transfer check through the running core over one connection, by its
// routing or with outboundTag through that outbound alone.
func TransferRunningCore(ctx context.Context, outboundTag string, url string, limits nodep.TransferLimits) (nodep.TransferResult, error) {
	client, stale, err := runningCoreClient(0, false, outboundTag)
	if err != nil {
		return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: err}, err
	}
	result := nodep.TransferHTTPRequestContext(ctx, client, url, limits)
	if stale() {
		return nodep.TransferResult{Verdict: nodep.TransferInconclusive, Err: errStaleCore}, errStaleCore
	}
	// Its verdict stays; its error, as a ping's.
	if outboundTag != "" {
		result.Err = checkFailure(result.Err)
	}
	return result, nil
}

// runningCoreClient dials through the running core, a new connection for each request unless
// keepAlive keeps one between them. Without a tag the routing rules place each connection, which
// a core with an XDNS outbound refuses: its rules may send the check direct. With a tag every
// connection is forced through that outbound, which must lead to a server, and the server
// resolves the target; stale then reports, after the check, that the core is no longer the one
// the check began under. A tag the core has dropped meanwhile ends the connection in the
// dispatcher.
func runningCoreClient(timeout time.Duration, keepAlive bool, tag string) (client *http.Client, stale func() bool, err error) {
	coreServerMu.Lock()
	server, generation, outbounds := coreServer, coreGeneration.Load(), coreOutbounds
	coreServerMu.Unlock()
	if server == nil {
		return nil, nil, errors.New("not_connected")
	}
	stale = func() bool { return false }
	if tag == "" {
		for _, outbound := range outbounds {
			if outbound.xdns {
				return nil, nil, errors.New("outbound_tag_required")
			}
		}
	} else if outbound, known := outbounds[tag]; !known {
		return nil, nil, errors.New("unknown_outbound")
	} else if !outbound.server {
		return nil, nil, errors.New("outbound_not_a_server")
	} else {
		stale = func() bool {
			// A start, stop or reload under way holds the lock and replaces the core's state before
			// its generation grows: the comparison waits for its end. Never over a request.
			coreServerMu.Lock()
			defer coreServerMu.Unlock()
			return coreGeneration.Load() != generation
		}
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{DisableKeepAlives: !keepAlive, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			destination, err := xnet.ParseDestination(network + ":" + address)
			if err != nil {
				return nil, err
			}
			if tag != "" {
				ctx = session.ContextWithContent(ctx, &session.Content{SkipDNSResolve: true})
				ctx = session.SetForcedOutboundTagToContext(ctx, tag)
			}
			return core.Dial(ctx, server, destination)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, stale, nil
}
