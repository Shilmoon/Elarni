package internet

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Elarni: a censor's rule cuts an address off after a burst of handshakes to it (several within
// 0.4 to 60 s). A QUIC client whose server did not answer dialed again for each new flow at once,
// so an unreachable server got a handshake per flow. RedialBackoff spaces those dials.

// redialSteps are how long a client waits after one, two, ... failed dials in a row before it
// dials again; the last step repeats.
var redialSteps atomic.Pointer[[]time.Duration]

func init() {
	redialSteps.Store(&[]time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second})
}

// SetRedialSteps replaces the waits after failed dials, for tests that cannot wait seconds.
// The result restores the previous steps.
func SetRedialSteps(steps ...time.Duration) (restore func()) {
	previous := redialSteps.Swap(&steps)
	return func() { redialSteps.Store(previous) }
}

// RedialBackoff spaces the dials of one client to its server after failed ones: after a failure
// a step runs, and no dial starts before it ends. The zero value runs no step. The client's
// callers wait for the step's end (Step) and then share the one dial after it; a step whose
// callers all gave up ends without a dial.
type RedialBackoff struct {
	mu       sync.Mutex
	failures int         // failed dials in a row
	failedAt time.Time   // when the failure the step runs after was recorded
	step     *redialStep // the latest step; it may have ended
}

type redialStep struct {
	over  chan struct{} // closed when the step ends
	once  sync.Once
	timer *time.Timer
}

func (s *redialStep) end() { s.once.Do(func() { close(s.over) }) }

// Step returns the step that runs now, as the channel closed when it ends (at its time, or
// earlier at a Reset); running is false when none runs.
func (b *RedialBackoff) Step() (over <-chan struct{}, running bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.step == nil {
		return nil, false
	}
	select {
	case <-b.step.over:
		return nil, false
	default:
		return b.step.over, true
	}
}

// Wait returns once no step runs, or at ctx's end. It returns ctx.Err() whenever ctx has ended,
// so a caller that gave up never takes the end of a step as leave to dial.
func (b *RedialBackoff) Wait(ctx context.Context) error {
	if over, running := b.Step(); running {
		select {
		case <-over:
		case <-ctx.Done():
		}
	}
	return ctx.Err()
}

// Failed starts the step for the failures so far in a row, counted from now.
func (b *RedialBackoff) Failed() {
	steps := *redialSteps.Load()
	if len(steps) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.endLocked()
	s := &redialStep{over: make(chan struct{})}
	b.failedAt = time.Now()
	s.timer = time.AfterFunc(steps[min(b.failures, len(steps)-1)], s.end)
	b.step = s
	b.failures = min(b.failures+1, len(steps))
}

// Reset ends the step that runs, if any, and the failures in a row: after a dial that
// succeeded, or when the socket path changed and the server may answer on the new one.
func (b *RedialBackoff) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.endLocked()
	b.failures, b.failedAt = 0, time.Time{}
}

func (b *RedialBackoff) endLocked() {
	if b.step != nil {
		b.step.timer.Stop()
		b.step.end()
	}
}

// LastFailure is when the failure the latest step ran after was recorded; zero after a Reset.
func (b *RedialBackoff) LastFailure() time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.failedAt
}

// ContextUntil is ctx, cancelled also once done closes: a caller's wait for something else (an
// old connection's verdict) that must not outlast the step.
func ContextUntil(ctx context.Context, done <-chan struct{}) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
