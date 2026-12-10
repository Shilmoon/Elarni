package tun

import "sync"

// dnsCacheFlusher runs Windows' DNS resolver cache flush off the TUN startup
// path while keeping disconnect flushes synchronous (Elarni).
//
// At most one background flush runs at a time, with at most one pending
// follow-up coalesced behind it so rapid reconnects do not pile up OS threads
// waiting on the DNS Client service. A synchronous flush (on Close) clears any
// queued-but-not-yet-started follow-up before flushing itself, so FakeDNS
// answers are never left cached when Close returns.
type dnsCacheFlusher struct {
	mu      sync.Mutex
	running bool
	pending bool
	flush   func() error
	onError func(error)
}

func (f *dnsCacheFlusher) trigger() {
	f.mu.Lock()
	if f.running {
		f.pending = true
		f.mu.Unlock()
		return
	}
	f.running = true
	f.mu.Unlock()

	go f.run()
}

func (f *dnsCacheFlusher) run() {
	for {
		if err := f.flush(); err != nil && f.onError != nil {
			f.onError(err)
		}
		f.mu.Lock()
		if !f.pending {
			f.running = false
			f.mu.Unlock()
			return
		}
		f.pending = false
		f.mu.Unlock()
	}
}

func (f *dnsCacheFlusher) flushSync() error {
	f.mu.Lock()
	f.pending = false
	f.mu.Unlock()
	return f.flush()
}
