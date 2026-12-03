package nodep

import (
	"context"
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
	if err != nil || !slices.Equal(delays, []int64{delay}) {
		t.Fatalf("nonpersistent target gave %d, %v, %v", delay, delays, err)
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
