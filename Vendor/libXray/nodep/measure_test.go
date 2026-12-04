package nodep

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingTarget answers 204 to every request after the request's entry in hold, counts the
// requests, and records when each connection was accepted. fail, when set, is the request
// number (from 1) that gets a 500.
type countingTarget struct {
	*httptest.Server
	hold     []time.Duration
	fail     atomic.Int32
	requests atomic.Int32
	mu       sync.Mutex
	accepted []time.Time
}

func newCountingTarget(t *testing.T, hold ...time.Duration) *countingTarget {
	target := &countingTarget{hold: hold}
	target.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := target.requests.Add(1)
		if int(n) <= len(target.hold) {
			time.Sleep(target.hold[n-1])
		}
		if n == target.fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			target.mu.Lock()
			target.accepted = append(target.accepted, time.Now())
			target.mu.Unlock()
		}
	}
	target.Start()
	t.Cleanup(target.Close)
	return target
}

func (target *countingTarget) connections() []time.Time {
	target.mu.Lock()
	defer target.mu.Unlock()
	return slices.Clone(target.accepted)
}

var noContent = &ExpectedResponse{Status: http.StatusNoContent}

// The two requests of double mode were two handshakes to the server within a few milliseconds,
// a burst a censor's rule counts; the second waits before it dials.
func TestDoubleModeWaitsBeforeItsSecondDial(t *testing.T) {
	defer func(d time.Duration) { doubleModeGap = d }(doubleModeGap)
	doubleModeGap = 150 * time.Millisecond
	target := newCountingTarget(t)
	if _, err := MeasureDelayContext(context.Background(), 5, target.URL, "", "GET", "double", noContent); err != nil {
		t.Fatal(err)
	}
	accepted := target.connections()
	if len(accepted) != 2 {
		t.Fatalf("double mode opened %d connections, want 2", len(accepted))
	}
	if gap := accepted[1].Sub(accepted[0]); gap < doubleModeGap {
		t.Errorf("the second dial came %v after the first, want at least %v", gap, doubleModeGap)
	}
}

// Double mode adds doubleModeGap to ProbeLimit so two requests that fit within timeout still pass,
// and returns the first result if a tight caller context expires before the second request fits.
func TestDoubleModeBudgetAndTightDeadlineFallback(t *testing.T) {
	defer func(d time.Duration) { doubleModeGap = d }(doubleModeGap)
	doubleModeGap = 150 * time.Millisecond
	if got, want := ProbeLimit(1, 0, "double"), time.Second+doubleModeGap; got != want {
		t.Fatalf("ProbeLimit(1, 0, double) = %v, want %v", got, want)
	}
	if got, want := ProbeLimit(1, 0, "default"), time.Second; got != want {
		t.Fatalf("ProbeLimit(1, 0, default) = %v, want %v", got, want)
	}
	if got, want := ProbeLimit(1, 3, "double"), 4*time.Second; got != want {
		t.Fatalf("ProbeLimit(1, 3, double) = %v, want %v", got, want)
	}
	// Two 460 ms requests plus a 150 ms gap take ~1.07 s: passes inside ProbeLimit(1, 0, "double").
	target := newCountingTarget(t, 460*time.Millisecond, 460*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), ProbeLimit(1, 0, "double"))
	defer cancel()
	delay, err := MeasureDelayContext(ctx, 1, target.URL, "", "GET", "double", noContent)
	if err != nil || delay < 400 {
		t.Fatalf("double mode within ProbeLimit failed: delay=%d err=%v", delay, err)
	}
	if n := target.requests.Load(); n != 2 {
		t.Fatalf("double mode within ProbeLimit sent %d requests, want 2", n)
	}
	// A tight context that expires during the second request returns the first measurement.
	tightTarget := newCountingTarget(t, 50*time.Millisecond, 500*time.Millisecond)
	tightCtx, tightCancel := context.WithTimeout(context.Background(), 280*time.Millisecond)
	defer tightCancel()
	firstOnly, err := MeasureDelayContext(tightCtx, 1, tightTarget.URL, "", "GET", "double", noContent)
	if err != nil || firstOnly < 40 {
		t.Fatalf("double mode with tight deadline failed instead of returning first result: delay=%d err=%v", firstOnly, err)
	}
	// Explicit cancellation during the gap still cancels the measurement.
	cancelTarget := newCountingTarget(t)
	cancelCtx, stop := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		stop()
	}()
	if _, err := MeasureDelayContext(cancelCtx, 5, cancelTarget.URL, "", "GET", "double", noContent); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled double mode returned %v, want context.Canceled", err)
	}
}

// Samples are timed over one connection after a warm-up request, in order, and the delay is
// their median: the lower middle one for an even count.
func TestSamplesShareOneConnectionAndGiveTheirMedian(t *testing.T) {
	hold := []time.Duration{0, 60 * time.Millisecond, 10 * time.Millisecond, 110 * time.Millisecond, 35 * time.Millisecond}
	target := newCountingTarget(t, hold...)
	delay, delays, err := MeasureContext(context.Background(), 5, target.URL, "", "GET", "default", 4, noContent)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(target.connections()); n != 1 {
		t.Errorf("4 samples opened %d connections, want 1", n)
	}
	if n := target.requests.Load(); n != 5 {
		t.Errorf("4 samples sent %d requests, want a warm-up and 4", n)
	}
	if len(delays) != 4 {
		t.Fatalf("4 samples gave delays %v", delays)
	}
	for i, d := range delays {
		if d < hold[i+1].Milliseconds() {
			t.Errorf("sample %d took %d ms, its request was held %v: delays %v out of order", i+1, d, hold[i+1], delays)
		}
	}
	sorted := slices.Clone(delays)
	slices.Sort(sorted)
	if delay != sorted[1] {
		t.Errorf("delay %d of samples %v, want the lower middle %d", delay, delays, sorted[1])
	}
}

// A failed warm-up or timed request fails the measurement as one request does.
func TestFailedSampleFailsTheMeasurement(t *testing.T) {
	for _, fail := range []int32{1, 3} {
		target := newCountingTarget(t)
		target.fail.Store(fail)
		delay, delays, err := MeasureContext(context.Background(), 5, target.URL, "", "GET", "default", 3, noContent)
		if err == nil || delay != PingDelayError || delays != nil {
			t.Errorf("request %d failed, the measurement gave %d %v %v", fail, delay, delays, err)
		}
		if n := target.requests.Load(); n != fail {
			t.Errorf("request %d failed, %d were sent", fail, n)
		}
	}
}

func TestSamplesKeepTheFirstResultWhenTheServerClosesTheConnection(t *testing.T) {
	target := newCountingTarget(t)
	target.Config.SetKeepAlivesEnabled(false)
	delay, delays, err := MeasureContext(context.Background(), 5, target.URL, "", "GET", "default", 3, noContent)
	if err != nil || delay < 0 || delays != nil {
		t.Fatalf("nonpersistent target gave %d, %v, %v; want warm-up delay with nil delays", delay, delays, err)
	}
	if connections, requests := len(target.connections()), target.requests.Load(); connections != 1 || requests != 1 {
		t.Fatalf("nonpersistent target saw %d connections and %d requests, want 1 of each", connections, requests)
	}
}

// A body left unread closes the connection, so the next sample needed a new one and the probe
// fell back to the warm-up alone, handshake included. The body is read to its end.
func TestSamplesReuseTheConnectionAfterABody(t *testing.T) {
	body := strings.Repeat("x", 10000)
	var requests, connections atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, body)
	}))
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	target.Start()
	defer target.Close()
	_, delays, err := MeasureContext(context.Background(), 5, target.URL, "", "GET", "default", 3)
	if err != nil || len(delays) != 3 {
		t.Fatalf("a %d-byte body gave delays %v, %v", len(body), delays, err)
	}
	if n, m := connections.Load(), requests.Load(); n != 1 || m != 4 {
		t.Errorf("a %d-byte body: %d connections and %d requests, want 1 and 4", len(body), n, m)
	}
}

// h2Target serves 204 over HTTP/2 only (ALPN h2, no http/1.1), counts its connections and records
// the protocols each client offered.
func h2Target(t *testing.T) (*httptest.Server, *atomic.Int32, func() [][]string) {
	var connections atomic.Int32
	var mu sync.Mutex
	var offered [][]string
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			w.WriteHeader(http.StatusHTTPVersionNotSupported)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	target.EnableHTTP2 = true
	target.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		mu.Lock()
		offered = append(offered, slices.Clone(hello.SupportedProtos))
		mu.Unlock()
		return nil, nil
	}}
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	target.StartTLS()
	target.TLS.NextProtos = []string{"h2"}
	t.Cleanup(target.Close)
	return target, &connections, func() [][]string { mu.Lock(); defer mu.Unlock(); return slices.Clone(offered) }
}

// The one-dial guard of a sampled probe replaced the transport's dialer, and Go then stopped
// offering HTTP/2: a target that speaks only HTTP/2 passed one probe and failed a sampled one.
func TestSamplesOfferTheSameProtocolsAsOneRequest(t *testing.T) {
	target, _, offered := h2Target(t)
	// The test target's certificate is not trusted here: only the client's hello counts.
	_, _ = MeasureDelayContext(context.Background(), 2, target.URL, "", "GET", "default", noContent)
	_, _, _ = MeasureContext(context.Background(), 2, target.URL, "", "GET", "default", 3, noContent)
	hellos := offered()
	if len(hellos) != 2 || !slices.Contains(hellos[0], "h2") || !slices.Equal(hellos[0], hellos[1]) {
		t.Fatalf("one request and a sampled probe offered %v, want the same protocols with h2", hellos)
	}
}

// With the target's certificate trusted, an HTTP/2-only target passes one request and a sampled
// probe, and the samples share one connection.
func TestSamplesReachAnHTTP2OnlyTarget(t *testing.T) {
	target, connections, _ := h2Target(t)
	trusted := func(keepAlive bool) *http.Client {
		c, err := coreHTTPClient(2*time.Second, "", keepAlive)
		if err != nil {
			t.Fatal(err)
		}
		c.Transport.(*http.Transport).TLSClientConfig = target.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		return c
	}
	if _, err := pingHTTPRequestContext(context.Background(), trusted(false), target.URL, 2, "GET", false, noContent); err != nil {
		t.Errorf("one request to an HTTP/2-only target failed: %v", err)
	}
	connections.Store(0)
	sampled := trusted(true)
	defer sampled.CloseIdleConnections()
	_, delays, err := PingHTTPSamplesContext(context.Background(), sampled, target.URL, 2, "GET", 3, noContent)
	if err != nil || len(delays) != 3 {
		t.Fatalf("a sampled probe of an HTTP/2-only target gave %v, %v", delays, err)
	}
	if n := connections.Load(); n != 1 {
		t.Errorf("three samples over HTTP/2 opened %d connections, want 1", n)
	}
}

// A failed answer was read to its end before the probe returned: a target that answered 503 and
// held its body back kept a single probe until its timeout.
func TestFailedAnswerReturnsWithoutReadingItsBody(t *testing.T) {
	release := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusServiceUnavailable)
		w.(http.Flusher).Flush()
		<-release
	}))
	defer target.Close()
	defer close(release)
	for _, samples := range []int{0, 3} {
		started := time.Now()
		_, _, err := MeasureContext(context.Background(), 1, target.URL, "", "GET", "default", samples, noContent)
		if elapsed := time.Since(started); err == nil || elapsed > 500*time.Millisecond {
			t.Errorf("samples %d: a 503 with a held body returned after %v with %v, want a failure at once", samples, elapsed, err)
		}
	}
}

// Each sample's trace body is read into its own exit: a later sample whose body carries no trace
// fails the probe instead of passing on the warm-up's exit.
func TestEverySampleMustCarryTheTrace(t *testing.T) {
	var requests atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			_, _ = io.WriteString(w, "fl=1\nip=192.0.2.7\nloc=NL\n")
			return
		}
		_, _ = io.WriteString(w, "unrelated text")
	}))
	defer target.Close()
	exit := &Exit{}
	_, delays, err := MeasureContext(context.Background(), 2, target.URL, "", "GET", "default", 3, &ExpectedResponse{Status: 200, Trace: exit})
	if err == nil {
		t.Errorf("samples without a trace passed with delays %v and exit %+v", delays, *exit)
	}
	requests.Store(0)
	exit = &Exit{}
	if _, err := MeasureDelayContext(context.Background(), 2, target.URL, "", "GET", "default", &ExpectedResponse{Status: 200, Trace: exit}); err != nil || *exit != (Exit{IP: "192.0.2.7", Country: "NL"}) {
		t.Errorf("one traced request gave %+v, %v", *exit, err)
	}
}
