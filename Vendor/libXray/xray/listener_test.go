package xray

import (
	"sync/atomic"
	"testing"
	"time"
)

// listenCore counts what the core tells its host until the test ends.
func listenCore(t *testing.T) *atomic.Int32 {
	t.Helper()
	told := &atomic.Int32{}
	SetCoreListener(func() { told.Add(1) })
	t.Cleanup(func() { SetCoreListener(nil) })
	return told
}

func waitTold(t *testing.T, what string, told *atomic.Int32, least int32) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); told.Load() < least; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the host was told %d times, expected %d", what, told.Load(), least)
		}
	}
}

// The apps asked every 2 s whether the core still ran. A core whose tun is gone tells them, once,
// and a start or a stop they made themselves tells them nothing.
func TestCoreTellsItsHostThatItsInboundFailed(t *testing.T) {
	told := listenCore(t)
	const config = `{"routing":{"rules":[]},"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	coreServerMu.Lock()
	first := coreServer
	coreServerMu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if told.Load() != 0 {
		t.Fatal("the start told the host of a change")
	}
	first.ReportInboundFailure()
	waitTold(t, "after the inbound failed", told, 1)
	if GetXrayState() {
		t.Fatal("the host was told of a core that still reads as running")
	}
	first.ReportInboundFailure()
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if told.Load() != 1 {
		t.Fatalf("one failure and the host's own stop told it %d times", told.Load())
	}
	SetCoreListener(nil)
	if err := RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	coreServerMu.Lock()
	coreServer.ReportInboundFailure()
	coreServerMu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if told.Load() != 1 {
		t.Fatal("a removed listener was told")
	}
}

// The apps asked every 2 s where the selector was. It tells them when it moved to another server,
// ran out of servers or found one again, and not of the start or of checks that changed nothing.
func TestFailoverTellsItsHostWhenTheServerInUseChanges(t *testing.T) {
	told := listenCore(t)
	c := startFailoverCore(t, testFailoverTimings())
	if answer := c.fetch("site.test", "/", 5*time.Second); answer != "a" {
		t.Fatalf("before the fault: %q", answer)
	}
	time.Sleep(50 * time.Millisecond)
	if told.Load() != 0 {
		t.Fatal("the selector's start told the host of a change")
	}
	c.a.silent.Store(true)
	c.b.silent.Store(true)
	go c.fetch("site.test", "/", time.Second)
	waitFailover(t, "with no server left", func(status FailoverStatus) bool { return status.Exhausted })
	waitTold(t, "with no server left", told, 1)
	c.b.silent.Store(false)
	waitFailover(t, "after the second server came back", func(status FailoverStatus) bool {
		return status.Active == "b" && !status.Exhausted
	})
	waitTold(t, "after the move", told, 2)
}
