package xray

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/probe"
)

// One failed close must not refuse every later server test.
func TestProbeCleanupHoldsNewProbesOnlyWhileItRuns(t *testing.T) {
	complete, _, pending := awaitProbeCleanup(context.Background(), func() error { return errors.New("close failed") }, func(context.Context) bool { return false })
	holdProbesUntilCleanup(complete, pending)
	if probeQuarantine.Load() != 0 {
		t.Fatal("a finished cleanup kept later probes out")
	}

	release := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	complete, _, pending = awaitProbeCleanup(ctx, func() error { <-release; return errors.New("late failure") }, func(context.Context) bool { return true })
	holdProbesUntilCleanup(complete, pending)
	if complete || probeQuarantine.Load() != 1 {
		t.Fatal("a running cleanup admitted new probes")
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); probeQuarantine.Load() != 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a cleanup that ended with an error never released its hold")
		}
	}
}

func TestBusyProbeReportsItsOwnCode(t *testing.T) {
	probeQuarantine.Add(1)
	defer probeQuarantine.Add(-1)
	_, _, diagnostic, err := PingJSONWithPreparation(context.Background(), "{}", 1, "https://example.com/", "", "GET", "default", 0, nil)
	if err == nil || err.Error() != "probe_busy" || diagnostic.Code != "probe_busy" {
		t.Fatalf("busy probe reported %v / %q", err, diagnostic.Code)
	}
}

// The end of a check closes the core's connections, and the request may see that before the end itself:
// an app took a test the user cancelled for one the server failed.
func TestAnEndedProbeReportsWhyItEnded(t *testing.T) {
	for name, tc := range map[string]struct {
		limit time.Duration
		check func(ctx context.Context, cancel func()) error
		code  string
	}{
		"cancelled": {time.Minute, func(_ context.Context, cancel func()) error {
			cancel()
			return io.EOF
		}, "canceled"},
		"cancelled in the target's lookup": {time.Minute, func(ctx context.Context, cancel func()) error {
			cancel()
			probe.Emit(ctx, "target_dns_done", ctx.Err(), 0)
			return io.EOF
		}, "canceled"},
		"out of time": {200 * time.Millisecond, func(ctx context.Context, _ func()) error {
			<-ctx.Done()
			return io.EOF
		}, "timeout"},
		// The test's address was not found in its time: that says nothing about the server.
		"out of time in the target's lookup": {200 * time.Millisecond, func(ctx context.Context, _ func()) error {
			<-ctx.Done()
			probe.Emit(ctx, "target_dns_done", ctx.Err(), 0)
			return io.EOF
		}, "target_dns_failed"},
		"failed": {time.Minute, func(context.Context, func()) error { return io.EOF }, "eof"},
		"failed lookup": {time.Minute, func(ctx context.Context, _ func()) error {
			probe.Emit(ctx, "target_dns_done", errors.New("no such host"), 0)
			return io.EOF
		}, "target_dns_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			parent, cancel := context.WithCancel(context.Background())
			defer cancel()
			diagnostic, err := runProbeCore(parent, `{"outbounds":[{"protocol":"freedom"}]}`, tc.limit, "https://example.com/", nil,
				func(ctx context.Context) error { return tc.check(ctx, cancel) })
			if err == nil || diagnostic.Code != tc.code {
				t.Fatalf("reported %q (%v), want %q", diagnostic.Code, err, tc.code)
			}
		})
	}
}
