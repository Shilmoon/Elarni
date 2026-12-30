package signal

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

type ActivityUpdater interface {
	Update()
}

type ActivityTimer struct {
	mu         sync.Mutex
	timer      *time.Timer
	updatedAt  time.Time
	timeout    time.Duration
	generation uint64
	onTimeout  func()
	consumed   bool
	ending     bool // Elarni: set by EndWithin
}

func (t *ActivityTimer) Update() {
	t.mu.Lock()
	if !t.consumed {
		t.updatedAt = time.Now()
	}
	t.mu.Unlock()
}

func (t *ActivityTimer) check(generation uint64) {
	t.mu.Lock()
	if t.consumed || generation != t.generation {
		t.mu.Unlock()
		return
	}
	// Record activity without resetting the OS timer for every packet. At the
	// previous deadline, schedule only the remainder of the actual idle interval.
	if remaining := t.timeout - time.Since(t.updatedAt); remaining > 0 {
		t.timer = time.AfterFunc(remaining, func() { t.check(generation) })
		t.mu.Unlock()
		return
	}
	onTimeout := t.consume()
	t.mu.Unlock()
	onTimeout()
}

func (t *ActivityTimer) finish() {
	t.mu.Lock()
	if t.consumed {
		t.mu.Unlock()
		return
	}
	onTimeout := t.consume()
	if t.timer != nil {
		t.timer.Stop()
	}
	t.mu.Unlock()
	onTimeout()
}

// consume marks t done and hands over its callback. A stopped runtime timer
// stays in its P's timer heap, closure and t included, until its old deadline
// (up to the idle timeout) or a zombie sweep, so t must not keep the callback:
// it reaches the session context and, through it, the stopped core.
func (t *ActivityTimer) consume() func() {
	t.consumed = true
	onTimeout := t.onTimeout
	t.onTimeout = nil
	return onTimeout
}

func (t *ActivityTimer) SetTimeout(timeout time.Duration) {
	if timeout <= 0 {
		t.finish()
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.replace(timeout)
}

// EndWithin is SetTimeout for a flow that is ending: a later Relax does not lift this limit (Elarni).
func (t *ActivityTimer) EndWithin(timeout time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ending = true
	t.replace(timeout)
}

// Relax is SetTimeout for a flow whose activity t no longer sees, a splice. It does nothing once the flow is
// ending (Elarni).
func (t *ActivityTimer) Relax(timeout time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.ending {
		t.replace(timeout)
	}
}

// replace sets the timeout. The caller holds t.mu.
func (t *ActivityTimer) replace(timeout time.Duration) {
	if t.consumed {
		return
	}
	if t.timer != nil {
		t.timer.Stop()
	}
	t.generation++
	generation := t.generation
	t.timeout = timeout
	t.updatedAt = time.Now()
	t.timer = time.AfterFunc(timeout, func() { t.check(generation) })
}

// Activity tells when a connection last had traffic: by the ActivityTimer that its outbound made last (Elarni).
type Activity struct {
	timer atomic.Pointer[ActivityTimer]
}

type activityKey struct{}

// ContextWithActivity returns the context of a connection whose traffic a is to know.
func ContextWithActivity(ctx context.Context, a *Activity) context.Context {
	return context.WithValue(ctx, activityKey{}, a)
}

// Last returns the time of the last traffic. It is not known before the outbound has a timer.
func (a *Activity) Last() (last time.Time, known bool) {
	timer := a.timer.Load()
	if timer == nil {
		return time.Time{}, false
	}
	timer.mu.Lock()
	defer timer.mu.Unlock()
	return timer.updatedAt, true
}

func CancelAfterInactivity(ctx context.Context, cancel context.CancelFunc, timeout time.Duration) *ActivityTimer {
	timer := &ActivityTimer{
		onTimeout: cancel,
	}
	if a, _ := ctx.Value(activityKey{}).(*Activity); a != nil {
		a.timer.Store(timer)
	}
	timer.SetTimeout(timeout)
	return timer
}
