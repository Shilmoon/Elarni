package burst

import (
	"context"
	"fmt"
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

func TestHealthPingRotatesTagsPastCapWithoutStarvation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hp := NewHealthPing(ctx, nil, nil)

	// Build 1500 tags (> maxScheduledChecks=1024): two rounds must cover every single tag.
	tags := make([]string, 1500)
	for i := range tags {
		tags[i] = fmt.Sprintf("tag-%04d", i)
	}
	seen := map[string]bool{}
	round1 := hp.selectTagsForCheck(tags, maxScheduledChecks)
	if len(round1) != maxScheduledChecks {
		t.Fatalf("round1 len = %d, want %d", len(round1), maxScheduledChecks)
	}
	for _, tag := range round1 {
		seen[tag] = true
	}
	round2 := hp.selectTagsForCheck(tags, maxScheduledChecks)
	if len(round2) != maxScheduledChecks {
		t.Fatalf("round2 len = %d, want %d", len(round2), maxScheduledChecks)
	}
	if round2[0] != "tag-1024" {
		t.Fatalf("round2[0] = %q, want tag-1024", round2[0])
	}
	for _, tag := range round2 {
		seen[tag] = true
	}
	if len(seen) != len(tags) {
		t.Fatalf("covered %d/%d tags across two rounds", len(seen), len(tags))
	}

	// Small-cap wrap-around check.
	smallHP := NewHealthPing(ctx, nil, nil)
	small := []string{"a", "b", "c", "d", "e"}
	b1 := smallHP.selectTagsForCheck(small, 3)
	b2 := smallHP.selectTagsForCheck(small, 3)
	if fmt.Sprint(b1) != "[a b c]" || fmt.Sprint(b2) != "[d e a]" {
		t.Fatalf("unexpected rotation batches: %v, %v", b1, b2)
	}
}
