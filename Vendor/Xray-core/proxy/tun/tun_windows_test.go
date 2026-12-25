//go:build windows

package tun

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// An adapter whose process was ended stays as a device that is gone, and creating one over it
// fails on Windows 10 after 15 s; open waits for Wintun's removal of it. Only such a leftover
// counts: no device at all, and a device that is there, do not hold a start up.
func TestOrphanedIsOnlyADeviceThatIsGone(t *testing.T) {
	for _, instance := range []string{
		`SWD\WINTUN\{00000000-0000-0000-0000-000000000000}`, // no such device
		`HTREE\ROOT\0`, // the root of the device tree, always present
		"",
	} {
		if orphaned(instance) {
			t.Errorf("%q counts as a leftover device", instance)
		}
	}
	if got, want := adapterInstance("elarni-tun-1"), `SWD\WINTUN\{B1FC6508-D4D3-2523-4B87-F70E40703D17}`; got != want {
		t.Errorf("the adapter's device is %s, want %s as Windows lists it", got, want)
	}
}

// Ending a session that the driver has ended closes another handle of the process. The driver takes the
// adapter down before it marks the ring, and a session that just began has an adapter that is not up yet.
func TestSessionLostWaitsForTheDriversMarkWhileTheAdapterIsDown(t *testing.T) {
	const up, down, notPresent = winipcfg.IfOperStatusUp, winipcfg.IfOperStatusDown, winipcfg.IfOperStatusNotPresent
	for _, test := range []struct {
		name     string
		mark     int // the round with the mark, 0 for none
		statuses []winipcfg.IfOperStatus
		gone     bool // Windows no longer lists the adapter
		want     bool
	}{
		{name: "ordinary close", statuses: []winipcfg.IfOperStatus{up}},
		{name: "marked", mark: 1, statuses: []winipcfg.IfOperStatus{up}, want: true},
		{name: "down before the mark", mark: 4, statuses: []winipcfg.IfOperStatus{down}, want: true},
		{name: "gone before the mark", mark: 4, gone: true, want: true},
		{name: "just begun", statuses: []winipcfg.IfOperStatus{down, down, up}},
		{name: "down and never marked", statuses: []winipcfg.IfOperStatus{down}},
		{name: "not present and never marked", statuses: []winipcfg.IfOperStatus{notPresent}, want: true},
		{name: "gone and never marked", gone: true, want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			wait := 50 * time.Millisecond
			if test.mark > 0 {
				wait = time.Minute
			}
			rounds := 0
			got := sessionLost(func() error {
				if rounds++; rounds == test.mark {
					return windows.ERROR_HANDLE_EOF
				}
				return windows.ERROR_NO_MORE_ITEMS
			}, func() (winipcfg.IfOperStatus, error) {
				if test.gone {
					return 0, windows.ERROR_FILE_NOT_FOUND
				}
				return test.statuses[min(rounds, len(test.statuses))-1], nil
			}, wait)
			if got != test.want || test.mark > 0 && rounds != test.mark {
				t.Errorf("got %v after %d rounds, want %v", got, rounds, test.want)
			}
		})
	}
}

func TestAwaitRemovalWaitsForTheLeftoverAndGivesUp(t *testing.T) {
	asked := 0
	if !awaitRemoval(func() bool { asked++; return asked <= 3 }, time.Minute) || asked != 4 {
		t.Fatalf("asked %d times, want a return as soon as the leftover is gone", asked)
	}
	started := time.Now()
	if awaitRemoval(func() bool { return true }, 50*time.Millisecond) {
		t.Fatal("a leftover that stays counts as removed")
	}
	if waited := time.Since(started); waited < 50*time.Millisecond || waited > 5*time.Second {
		t.Fatalf("gave up after %v, want about the limit", waited)
	}
}

// A reconnect in the same helper must take the parked adapter, not create one.
func TestWindowsTunUnparkReusesTheParkedAdapter(t *testing.T) {
	kept := &wintun.Adapter{}
	parked.name, parked.adapter = "elarni-test", kept
	t.Cleanup(func() { parked.name, parked.adapter = "", nil })
	adapter, reused, err := unpark("elarni-test", "Elarni")
	if err != nil || adapter != kept || !reused {
		t.Fatalf("unpark = %p, %v, %v; want the parked adapter %p", adapter, reused, err, kept)
	}
	if parked.adapter != nil {
		t.Fatal("the adapter stayed parked while in use")
	}
}

func TestWindowsTunClosedOperationsDoNotUseNativeSession(t *testing.T) {
	device := &WindowsTun{closed: true}
	// the stack reads on after an error that does not say the tun is closed
	if _, err := device.ReadPacket(make([]byte, 1500)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed read: %v, want os.ErrClosed", err)
	}
	if err := device.WritePacket(nil, nil); err == nil {
		t.Fatal("closed write accepted")
	}
	if err := device.WritePacketParts(nil, nil); err == nil {
		t.Fatal("closed multi-part write accepted")
	}
	if got := device.Window(); got != wintunTCPWindow {
		t.Fatalf("Window() = %d, want %d", got, wintunTCPWindow)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsTunCloseFlushesDNSCacheSynchronously(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options *Config
		want    bool
	}{
		{name: "dns", options: &Config{DNS: []string{"198.51.100.1"}}, want: true},
		{name: "routes", options: &Config{AutoSystemRoutingTable: []string{"0.0.0.0/0"}}, want: true},
		{name: "none", options: &Config{}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var called atomic.Bool
			var finished atomic.Bool

			saved := windowsDNSFlusher
			windowsDNSFlusher = &dnsCacheFlusher{
				flush: func() error {
					called.Store(true)
					close(started)
					<-release
					finished.Store(true)
					return nil
				},
			}
			t.Cleanup(func() { windowsDNSFlusher = saved })

			device := &WindowsTun{options: tc.options}
			if !tc.want {
				if err := device.Close(); err != nil {
					t.Fatal(err)
				}
				if called.Load() {
					t.Fatal("Close flushed DNS cache without DNS or routes configured")
				}
				return
			}

			done := make(chan error, 1)
			go func() { done <- device.Close() }()

			select {
			case <-started:
			case err := <-done:
				t.Fatalf("Close returned without flushing DNS cache (err=%v)", err)
			}
			select {
			case err := <-done:
				t.Fatalf("Close returned before DNS cache flush finished (err=%v)", err)
			case <-time.After(20 * time.Millisecond):
			}

			close(release)
			if err := <-done; err != nil {
				t.Fatalf("Close: %v", err)
			}
			if !finished.Load() {
				t.Fatal("Close returned before flush completed")
			}
		})
	}
}

func TestWindowsTunBeforeStartHook(t *testing.T) {
	t.Cleanup(func() { SetBeforeStart(nil) })
	const wantLUID = 42
	wantErr := errors.New("wfp failed")

	// Failing hook propagates before routes, addresses, DNS, or cache flush,
	// and Close() after a hook rejection skips flushing the resolver cache.
	flushes := 0
	prevFlusher := windowsDNSFlusher
	windowsDNSFlusher = &dnsCacheFlusher{flush: func() error { flushes++; return nil }}
	t.Cleanup(func() { windowsDNSFlusher = prevFlusher })
	var gotLUID uint64
	SetBeforeStart(func(luid uint64) error { gotLUID = luid; return wantErr })
	device := &WindowsTun{options: &Config{Gateway: []string{"10.0.0.1/24"}, DNS: []string{"10.0.0.2"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}}, luid: wantLUID}
	if err := device.Start(); !errors.Is(err, wantErr) || gotLUID != wantLUID || device.started || device.beforeStartDone || !device.beforeStartFailed {
		t.Fatalf("failing hook: err=%v luid=%d started=%v done=%v failed=%v", err, gotLUID, device.started, device.beforeStartDone, device.beforeStartFailed)
	}
	if err := device.Close(); err != nil || flushes != 0 {
		t.Fatalf("close after rejected beforeStart: err=%v flushes=%d, want nil/0", err, flushes)
	}

	// Succeeding hook runs once before interface configuration and does not re-run on retry.
	calls := 0
	SetBeforeStart(func(luid uint64) error { calls++; gotLUID = luid; return nil })
	retry := &WindowsTun{options: &Config{}, luid: wantLUID}
	if retry.Start() == nil || retry.Start() == nil {
		t.Fatal("start with synthetic LUID unexpectedly succeeded")
	}
	if calls != 1 || gotLUID != wantLUID || !retry.beforeStartDone || retry.beforeStartFailed {
		t.Fatalf("retry hook: calls=%d luid=%d done=%v failed=%v, want 1/%d/true/false", calls, gotLUID, retry.beforeStartDone, retry.beforeStartFailed, wantLUID)
	}
	if SetBeforeStart(nil); BeforeStart() != nil {
		t.Fatal("SetBeforeStart(nil) did not clear the hook")
	}
}
