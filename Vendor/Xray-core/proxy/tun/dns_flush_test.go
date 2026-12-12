package tun

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func waitFlusherIdle(t *testing.T, f *dnsCacheFlusher) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.mu.Lock()
		idle := !f.running && !f.pending
		f.mu.Unlock()
		if idle {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("background DNS cache flusher did not become idle")
		}
		runtime.Gosched()
	}
}

func TestDNSCacheFlusherTriggerIsAsyncAndReportsError(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	gotErr := make(chan error, 1)
	wantErr := errors.New("flush failed")

	f := &dnsCacheFlusher{
		flush: func() error {
			close(started)
			<-release
			return wantErr
		},
		onError: func(err error) {
			gotErr <- err
		},
	}

	f.trigger()
	<-started

	select {
	case err := <-gotErr:
		t.Fatalf("error reported before flush returned: %v", err)
	default:
	}

	close(release)
	if err := <-gotErr; !errors.Is(err, wantErr) {
		t.Fatalf("onError got %v, want %v", err, wantErr)
	}
	waitFlusherIdle(t, f)
}

func TestDNSCacheFlusherCoalescesPendingTriggers(t *testing.T) {
	var calls atomic.Int32
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondStarted := make(chan struct{})
	releaseSecond := make(chan struct{})
	thirdDone := make(chan struct{})

	f := &dnsCacheFlusher{
		flush: func() error {
			cur := inFlight.Add(1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer inFlight.Add(-1)

			switch calls.Add(1) {
			case 1:
				close(firstStarted)
				<-releaseFirst
			case 2:
				close(secondStarted)
				<-releaseSecond
			case 3:
				close(thirdDone)
			}
			return nil
		},
	}

	f.trigger()
	<-firstStarted

	// Multiple triggers while the first flush is in flight coalesce into one follow-up.
	f.trigger()
	f.trigger()
	f.trigger()

	if got := calls.Load(); got != 1 {
		t.Fatalf("calls while first flush blocked = %d, want 1", got)
	}

	close(releaseFirst)
	<-secondStarted
	close(releaseSecond)
	waitFlusherIdle(t, f)

	if got := calls.Load(); got != 2 {
		t.Fatalf("coalesced calls = %d, want 2", got)
	}
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent background flushes = %d, want 1", got)
	}

	// Once idle, a fresh trigger runs again.
	f.trigger()
	<-thirdDone
	waitFlusherIdle(t, f)
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls after fresh trigger = %d, want 3", got)
	}
}

func TestDNSCacheFlusherSyncBlocksAndClearsPending(t *testing.T) {
	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	syncStarted := make(chan struct{})
	releaseSync := make(chan struct{})
	wantErr := errors.New("sync flush failed")

	var calls atomic.Int32
	f := &dnsCacheFlusher{
		flush: func() error {
			switch calls.Add(1) {
			case 1:
				close(firstStarted)
				<-releaseFirst
				return nil
			case 2:
				close(syncStarted)
				<-releaseSync
				return wantErr
			default:
				return nil
			}
		},
	}

	// Start one background flush and queue a pending follow-up behind it.
	f.trigger()
	<-firstStarted
	f.trigger()

	// flushSync must run synchronously without waiting on the blocked background flush,
	// block until its own flush completes, and clear the queued pending follow-up.
	syncDone := make(chan error, 1)
	go func() { syncDone <- f.flushSync() }()

	select {
	case <-syncStarted:
	case err := <-syncDone:
		t.Fatalf("flushSync returned without running flush (err=%v)", err)
	}
	select {
	case err := <-syncDone:
		t.Fatalf("flushSync returned before flush finished (err=%v)", err)
	case <-time.After(20 * time.Millisecond):
	}

	close(releaseSync)
	if err := <-syncDone; !errors.Is(err, wantErr) {
		t.Fatalf("flushSync = %v, want %v", err, wantErr)
	}

	close(releaseFirst)
	waitFlusherIdle(t, f)

	if got := calls.Load(); got != 2 {
		t.Fatalf("total flush calls = %d, want 2 (pending follow-up was not cleared by flushSync)", got)
	}
}

func TestDNSCacheFlusherConcurrentTriggerAndSync(t *testing.T) {
	var total atomic.Int64
	f := &dnsCacheFlusher{
		flush: func() error {
			total.Add(1)
			runtime.Gosched()
			return nil
		},
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				f.trigger()
				_ = f.flushSync()
			}
		}()
	}
	wg.Wait()
	waitFlusherIdle(t, f)

	if total.Load() < 200 {
		t.Fatalf("total flushes = %d, want at least 200 (one per flushSync)", total.Load())
	}
}
