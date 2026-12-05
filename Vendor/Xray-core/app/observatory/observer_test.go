package observatory

import (
	"context"
	"testing"
	"time"
)

func TestObserverProbeInvalidURLDoesNotPanic(t *testing.T) {
	obs := &Observer{
		config: &Config{
			ProbeUrl:      "://invalid-url",
			ProbeInterval: int64(time.Millisecond),
		},
		ctx: context.Background(),
	}
	res := obs.probe("proxy")
	if res.Alive {
		t.Fatal("expected probe with invalid URL to fail, not report alive")
	}
	if res.LastErrorReason == "" {
		t.Fatal("expected error reason on invalid probe URL")
	}
}
