package burst

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestHealthPingSamplingAndIntervalOverflowClamped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hp := NewHealthPing(ctx, nil, &HealthPingConfig{
		Destination:   "https://example.com/generate_204",
		Interval:      math.MaxInt64,
		SamplingCount: 1_000_000,
		Timeout:       int64(time.Second),
		HttpMethod:    "HEAD",
	})
	if hp.Settings.SamplingCount > maxSamplingCount {
		t.Fatalf("SamplingCount not clamped: got %d", hp.Settings.SamplingCount)
	}
	period := hp.samplingPeriod()
	if period <= 0 {
		t.Fatalf("samplingPeriod overflowed to non-positive duration: %v", period)
	}

	// StartScheduler and StopScheduler must not panic on extreme values.
	hp.StartScheduler(func() ([]string, error) { return nil, nil })
	hp.StopScheduler()
}
