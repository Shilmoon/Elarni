package memory

import (
	"context"
	"sync"
	"time"
)

const (
	// openingBytes is what a connection may take until it is open and garbage is collected: what it holds then
	// (connectionBytes), and the buffers of its handshakes.
	openingBytes = 96 << 10
	// openingTime is how long that memory counts as still to come, beside what Available shows.
	openingTime = 500 * time.Millisecond
	// openingGap is between two connections when there is no room for more at once: 200 a second.
	openingGap = 5 * time.Millisecond
)

// Openings slows new connections down while there may be no memory for all of them. After a change of server, hundreds
// come back in the same moment. Together they took up to 14 MB more, faster than Pressure could end any (Elarni).
type Openings struct {
	// Available is how many bytes the process may still take.
	Available func() uint64

	mu     sync.Mutex
	recent []time.Time // the connections of the last openingTime
	next   time.Time   // when the next one may open that has no room
}

// Wait returns when a connection may open, or when ctx ends, and reports whether it had to wait.
func (o *Openings) Wait(ctx context.Context) bool {
	wait := time.Until(o.turn())
	if wait <= 0 {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	return true
}

func (o *Openings) turn() time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	for len(o.recent) > 0 && now.Sub(o.recent[0]) >= openingTime {
		o.recent = o.recent[1:]
	}
	at := now
	if o.Available() < reserve/2+spare+uint64(len(o.recent)+1)*openingBytes {
		if o.next.Before(now) {
			o.next = now
		}
		o.next = o.next.Add(openingGap)
		at = o.next
	}
	o.recent = append(o.recent, at)
	return at
}
