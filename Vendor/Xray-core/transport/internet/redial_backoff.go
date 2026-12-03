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

// RedialBackoff spaces the dials of one client to its server after failed ones. The zero value
// lets a dial start at once. The callers wait (Wait) and start the dial themselves: a dial whose
// callers all gave up during the wait is never started.
type RedialBackoff struct {
	mu       sync.Mutex
	failures int           // failed dials in a row
	next     time.Time     // when the next dial may start
	reset    chan struct{} // closed by Reset, which ends every wait
}

// Waiting reports whether a dial started now would come before the step after the last failure.
func (b *RedialBackoff) Waiting() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return time.Now().Before(b.next)
}

// Wait returns when a dial may start: at once unless the last dial failed, else at the step
// after that failure, or earlier at a Reset. It returns ctx.Err() if ctx ends first.
func (b *RedialBackoff) Wait(ctx context.Context) error {
	for {
		b.mu.Lock()
		wait := time.Until(b.next)
		if wait <= 0 {
			b.mu.Unlock()
			return nil
		}
		if b.reset == nil {
			b.reset = make(chan struct{})
		}
		reset := b.reset
		b.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-reset:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
		timer.Stop()
	}
}

// Failed holds the next dial back by the step for the failures so far in a row, counted from now.
func (b *RedialBackoff) Failed() {
	steps := *redialSteps.Load()
	if len(steps) == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.next = time.Now().Add(steps[min(b.failures, len(steps)-1)])
	b.failures = min(b.failures+1, len(steps))
}

// Reset lets the next dial, and every one waiting, start at once: after a dial that succeeded,
// or when the socket path changed and the server may answer on the new one.
func (b *RedialBackoff) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures, b.next = 0, time.Time{}
	if b.reset != nil {
		close(b.reset)
		b.reset = nil
	}
}
