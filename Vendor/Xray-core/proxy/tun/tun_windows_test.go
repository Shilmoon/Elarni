//go:build windows

package tun

import (
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wintun"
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
