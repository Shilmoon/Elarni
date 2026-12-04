package internet

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A caller that gave up must not go on to dial: Wait reported the end of a step, or that no
// step ran, as leave to dial even when the caller's context had ended.
func TestRedialWaitReportsAnEndedContext(t *testing.T) {
	t.Cleanup(SetRedialSteps(50 * time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var b RedialBackoff
	if err := b.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("with no step running, Wait for an ended context gave %v", err)
	}
	b.Failed()
	if err := b.Wait(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.Wait(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("after the step ended, Wait for an ended context gave %v", err)
	}
}
