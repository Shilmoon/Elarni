package nodep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/probe"
)

type ExpectedResponse struct {
	Status int
	Body   string
	// Trace, when set, takes Cloudflare's /cdn-cgi/trace body instead of comparing it.
	Trace *Exit
}

// Exit is where a request through a server reached the internet: Cloudflare's ip= and loc=.
type Exit struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
}

func (exit *Exit) read(body string) bool {
	for line := range strings.SplitSeq(body, "\n") {
		key, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch key {
		case "ip":
			if net.ParseIP(value) == nil {
				return false
			}
			exit.IP = value
		case "loc":
			// ISO 3166 codes, and Cloudflare's XX (unknown) and T1 (Tor).
			if len(value) != 2 || strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
				return false
			}
			exit.Country = value
		}
	}
	return exit.IP != "" && exit.Country != ""
}

const (
	PingDelayTimeout int64 = 11000
	PingDelayError   int64 = 10000
)

// doubleModeGap is how long double mode waits before its second dial: two handshakes to one
// server within a few milliseconds are a burst a censor's rule counts.
var doubleModeGap = 500 * time.Millisecond

// MeasureDelayContext gets the delay of a request to url.
// timeout means how long the http request will be cancelled if no response, in units of seconds.
// proxy means the local http/socks5 proxy, like "socks5://[::1]:1080". If proxy is empty, it means no proxy.
func MeasureDelayContext(ctx context.Context, timeout int, url string, proxy string, method string, mode string, expected ...*ExpectedResponse) (int64, error) {
	if method == "" {
		method = "HEAD"
	}
	if mode == "" {
		mode = "default"
	}
	if mode != "default" && mode != "double" && mode != "keepalive" {
		return PingDelayError, fmt.Errorf("unsupported ping mode")
	}
	httpTimeout := time.Second * time.Duration(timeout)
	keepAlive := mode == "keepalive"
	c, err := coreHTTPClient(httpTimeout, proxy, keepAlive)
	if err != nil {
		return PingDelayError, err
	}
	defer c.CloseIdleConnections()
	request := func(reuse bool) (int64, error) {
		return pingHTTPRequestContext(ctx, c, url, timeout, method, reuse, expected...)
	}
	if mode == "keepalive" {
		if _, err := request(true); err != nil {
			return PingDelayError, err
		}
		return request(false)
	}
	first, err := request(false)
	if mode != "double" || err != nil {
		return first, err
	}
	gap := time.NewTimer(doubleModeGap)
	select {
	case <-gap.C:
	case <-ctx.Done():
		gap.Stop()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return first, nil
		}
		return PingDelayError, ctx.Err()
	}
	gap.Stop()
	second, secondErr := MeasureDelayContext(ctx, timeout, url, proxy, method, "default", expected...)
	if secondErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return first, nil
		}
		return second, secondErr
	}
	if second < first {
		return second, nil
	}
	return first, nil
}

// ProbeLimit is how long a probe of samples requests may take in all: a warm-up and each sample
// keep timeout seconds each, as separate probes did. Without samples it is timeout, plus the
// inter-dial gap when mode is "double".
func ProbeLimit(timeout, samples int, mode ...string) time.Duration {
	limit := time.Duration(timeout) * time.Second * time.Duration(max(samples, 0)+1)
	if samples <= 0 && len(mode) > 0 && mode[0] == "double" {
		limit += doubleModeGap
	}
	return limit
}

// MeasureContext measures url as MeasureDelayContext does in mode when samples is 0. Otherwise
// it times samples requests over one kept connection after a warm-up request, so the server
// sees one handshake, and returns their delays in order with their median as the delay.
func MeasureContext(ctx context.Context, timeout int, url string, proxy string, method string, mode string, samples int, expected ...*ExpectedResponse) (int64, []int64, error) {
	if samples == 0 {
		delay, err := MeasureDelayContext(ctx, timeout, url, proxy, method, mode, expected...)
		return delay, nil, err
	}
	if method == "" {
		method = "HEAD"
	}
	if mode != "" && mode != "default" && mode != "double" && mode != "keepalive" {
		return PingDelayError, nil, fmt.Errorf("unsupported ping mode")
	}
	c, err := coreHTTPClient(time.Second*time.Duration(timeout), proxy, true)
	if err != nil {
		return PingDelayError, nil, err
	}
	defer c.CloseIdleConnections()
	return PingHTTPSamplesContext(ctx, c, url, timeout, method, samples, expected...)
}

var errSampleRedial = errors.New("latency sample would require a new connection")

// drainLimit bounds how much of a body is read past what the check needs.
const drainLimit = 64 << 10

// PingHTTPSamplesContext takes a fresh client and transport. It connects once,
// warms up, and returns the timed requests and their median. If the connection
// closes, use the measurements it carried (or the warm-up if it carried only that).
// Each request keeps the client's timeout; ctx bounds them all (see ProbeLimit).
func PingHTTPSamplesContext(ctx context.Context, c *http.Client, url string, timeout int, method string, samples int, expected ...*ExpectedResponse) (int64, []int64, error) {
	if samples < 1 {
		return PingDelayError, nil, fmt.Errorf("unsupported sample count")
	}
	transport, ok := c.Transport.(*http.Transport)
	if !ok {
		return PingDelayError, nil, fmt.Errorf("unsupported sample transport")
	}
	dial := transport.DialContext
	if dial == nil {
		// Go offers HTTP/2 only to a transport with its own dialer when asked: the guard below must
		// not turn a probe of an HTTP/2 target into an HTTP/1.1 one.
		transport.ForceAttemptHTTP2 = true
		dial = (&net.Dialer{}).DialContext
	}
	var dialed atomic.Bool
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if !dialed.CompareAndSwap(false, true) {
			return nil, errSampleRedial
		}
		return dial(ctx, network, address)
	}
	warmup, err := pingHTTPRequestContext(ctx, c, url, timeout, method, true, expected...)
	if err != nil {
		return warmup, nil, err
	}
	delays := make([]int64, 0, samples)
	for sample := range samples {
		delay, err := pingHTTPRequestContext(ctx, c, url, timeout, method, sample < samples-1, expected...)
		if errors.Is(err, errSampleRedial) {
			break
		}
		if err != nil {
			return delay, nil, err
		}
		delays = append(delays, delay)
	}
	if len(delays) == 0 {
		// Warm-up includes connection and proxy handshakes, so it is not comparable to post-warm-up
		// request samples; omit delays so callers do not mix it into persistent-connection scores.
		return warmup, nil, nil
	}
	sorted := slices.Clone(delays)
	slices.Sort(sorted)
	return sorted[(len(sorted)-1)/2], delays, nil
}

func coreHTTPClient(timeout time.Duration, proxy string, keepAlive bool) (*http.Client, error) {
	tr := &http.Transport{
		DisableKeepAlives: !keepAlive,
		// What Go offers a plain transport, kept when a caller sets its dialer or TLS.
		ForceAttemptHTTP2: true,
	}

	if len(proxy) > 0 {
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			return url.Parse(proxy)
		}
	}

	c := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	return c, nil
}

// PingHTTPRequestContext checks one request with the caller's client, such as one that dials through a running core.
func PingHTTPRequestContext(ctx context.Context, c *http.Client, url string, timeout int, method string, expected ...*ExpectedResponse) (int64, error) {
	return pingHTTPRequestContext(ctx, c, url, timeout, method, false, expected...)
}

// pingHTTPRequestContext checks one request. reuse says the connection carries another request
// after this one: a passed answer's body is then read to its end, up to drainLimit, so the
// connection can be kept; otherwise the body is closed at once.
func pingHTTPRequestContext(ctx context.Context, c *http.Client, url string, timeout int, method string, reuse bool, expected ...*ExpectedResponse) (int64, error) {
	if method != "GET" && method != "HEAD" {
		return PingDelayError, fmt.Errorf("unsupported HTTP method")
	}
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return PingDelayError, err
	}
	response, err := c.Do(req)
	status := 0
	if response != nil {
		status = response.StatusCode
	}
	// A sample that would need a new connection is not sent; it is no answer of the target.
	if !errors.Is(err, errSampleRedial) {
		probe.Emit(ctx, "target_response", err, status)
	}
	delay := time.Since(start).Milliseconds()
	if err != nil {
		precision := delay - int64(timeout)*1000
		if math.Abs(float64(precision)) < 50 {
			return PingDelayTimeout, err
		}
		return PingDelayError, err
	}
	// The delay does not include reading the rest of a passed body.
	passed := false
	defer func() {
		if reuse && passed {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, drainLimit))
		}
		response.Body.Close()
	}()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return PingDelayError, fmt.Errorf("unexpected_response_status")
	}
	if len(expected) > 0 && expected[0] != nil {
		contract := expected[0]
		if response.StatusCode != contract.Status {
			return PingDelayError, fmt.Errorf("unexpected_response_status")
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 4097))
		if err != nil {
			return PingDelayError, err
		}
		if contract.Trace != nil {
			// Each answer names its own exit; one without it fails, whatever an earlier one said.
			var exit Exit
			if len(body) > 4096 || !exit.read(string(body)) {
				return PingDelayError, fmt.Errorf("unexpected_response_body")
			}
			*contract.Trace = exit
		} else if len(body) > 4096 || string(body) != contract.Body {
			return PingDelayError, fmt.Errorf("unexpected_response_body")
		}
	}
	passed = true
	return time.Since(start).Milliseconds(), nil
}
