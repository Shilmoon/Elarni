package main

import (
	"context"
	"errors"
	"sync"

	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/log"
)

// Elarni: the core moves new connections to a backup server by itself (xray/failover.go). The app
// names the servers in the request that starts the core ("failover"), and learns what the selector
// does from "failover" events: its status, each time it changes.

// relayedFailover is the selector's status as a tunnel's elevated owner last sent it; none while
// the selector runs in this process's own core, or nowhere.
var relayedFailover struct {
	sync.Mutex
	status *xray.FailoverStatus
}

// relayFailover keeps a tunnel owner's status; nil forgets it, with the tunnel.
func relayFailover(status *xray.FailoverStatus) {
	relayedFailover.Lock()
	relayedFailover.status = status
	relayedFailover.Unlock()
}

// startFailover starts the selector in the core this process runs. One the core cannot take costs
// the tunnel nothing but the failover: a line says why, and the app, which then gets no status,
// changes servers as it did before. It reports false when a provider's reserve policy has no
// server whose outbound is open (xray.ErrFailoverNoServer), was cancelled via ctx, or found none
// that works as it started (xray.FailoverStartWorksContext): the tunnel does not start on none.
func startFailover(ctx context.Context, spec *xray.FailoverSpec) bool {
	if ctx.Err() != nil {
		return false
	}
	if spec == nil {
		return true
	}
	if err := xray.StartFailover(*spec); errors.Is(err, xray.ErrFailoverNoServer) {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "No server of the reserve policy has an address."})
		return false
	} else if err != nil {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
			Content: "The core does not change servers by itself: " + err.Error()})
		return ctx.Err() == nil
	}
	if !xray.FailoverStartWorksContext(ctx) {
		xray.StopFailover()
		return false
	}
	return true
}

// startFailoverUntil runs startFailover with a context that cancels as soon as parent ends or
// closed is closed, so a cancelled VPN startup exits cleanly instead of blocking until the
// reserve verdict budget expires.
func startFailoverUntil(parent context.Context, closed <-chan struct{}, spec *xray.FailoverSpec) (ok, cancelled bool) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if closed != nil {
		select {
		case <-closed:
			cancel()
		default:
			go func() {
				select {
				case <-closed:
					cancel()
				case <-ctx.Done():
				}
			}()
		}
	}
	ok = startFailover(ctx, spec)
	return ok, ctx.Err() != nil
}

// failoverCursor tells a status its reader has from a new one. Each selector counts from one, and
// two of them did not start in the same millisecond.
type failoverCursor struct {
	seq   uint64
	since int64
}

// read returns the status of this process's selector when it changed since the last read, or nil.
func (c *failoverCursor) read() *xray.FailoverStatus {
	status, running := xray.ReadFailover()
	if !running || !c.news(status) {
		return nil
	}
	return &status
}

func (c *failoverCursor) news(status xray.FailoverStatus) bool {
	if status.Seq == c.seq && status.Since == c.since {
		return false
	}
	c.seq, c.since = status.Seq, status.Since
	return true
}

// failoverEvent carries a status the app has not seen: the tunnel owner's, or this core's.
func failoverEvent(cursor *failoverCursor) any {
	relayedFailover.Lock()
	status := relayedFailover.status
	relayedFailover.Unlock()
	if status == nil {
		status = cursor.read()
	} else if !cursor.news(*status) {
		status = nil
	}
	if status == nil {
		return nil
	}
	return map[string]any{"event": "failover", "data": status}
}
