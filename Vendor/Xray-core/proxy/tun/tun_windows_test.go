//go:build windows

package tun

import (
	"context"
	"crypto/md5"
	go_errors "errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/transport/internet"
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
	if got, want := adapterInstance(AdapterGUID("elarni-tun-1")), `SWD\WINTUN\{B1FC6508-D4D3-2523-4B87-F70E40703D17}`; got != want {
		t.Errorf("the adapter's device is %s, want %s as Windows lists it", got, want)
	}
}

// Ending a session that the driver has ended closes another handle of the process. The driver takes the
// adapter down before it marks the ring, and a session that just began has an adapter that is not up yet.
func TestOnlyTheSessionOfAnAdapterThatIsUpIsEnded(t *testing.T) {
	const up, down = winipcfg.IfOperStatusUp, winipcfg.IfOperStatusDown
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
		{name: "down and never marked", statuses: []winipcfg.IfOperStatus{down}, want: true},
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
	adapter, reused, err := unpark("elarni-test", "Elarni", "")
	if err != nil || adapter != kept || !reused {
		t.Fatalf("unpark = %p, %v, %v; want the parked adapter %p", adapter, reused, err, kept)
	}
	if parked.adapter != nil {
		t.Fatal("the adapter stayed parked while in use")
	}
}

// The first start waits for the adapter that is being prepared: it neither opens a second one nor
// goes on without it. A failure is that start's, and the next one tries again.
func TestWindowsTunTakesThePreparedAdapter(t *testing.T) {
	made := &wintun.Adapter{}
	refused := go_errors.New("refused")
	for _, test := range []struct {
		name    string
		adapter *wintun.Adapter
		err     error
	}{{"opened", made, nil}, {"refused", nil, refused}} {
		t.Run(test.name, func(t *testing.T) {
			var opened atomic.Int32
			release := make(chan struct{})
			openAdapter = func(name, desc, id string) (*wintun.Adapter, error) {
				if opened.Add(1) == 1 {
					<-release
					return test.adapter, test.err
				}
				return made, nil
			}
			t.Cleanup(func() { openAdapter, parked.name, parked.adapter, parked.err = open, "", nil, nil })
			PrepareAdapter("elarni-test", "Elarni")
			type result struct {
				adapter *wintun.Adapter
				err     error
			}
			taken := make(chan result, 1)
			go func() {
				adapter, _, err := unpark("elarni-test", "Elarni", "")
				taken <- result{adapter, err}
			}()
			select {
			case got := <-taken:
				t.Fatalf("unpark = %v before the adapter was ready", got)
			case <-time.After(50 * time.Millisecond):
			}
			close(release)
			if got := <-taken; got.adapter != test.adapter || got.err != test.err || opened.Load() != 1 {
				t.Fatalf("unpark = %v after %d opens, want %v, %v after 1", got, opened.Load(), test.adapter, test.err)
			}
			if adapter, _, err := unpark("elarni-test", "Elarni", ""); adapter != made || err != nil || opened.Load() != 2 {
				t.Fatalf("the next unpark = %p, %v after %d opens, want a new adapter", adapter, err, opened.Load())
			}
		})
	}
}

// A start that ends before its core took the adapter leaves none behind, also when Wintun is still
// creating it. An adapter that a runtime used, now or before, stays parked for the next one.
func TestWindowsTunTakesBackOnlyAnUnusedPreparedAdapter(t *testing.T) {
	made, kept := &wintun.Adapter{}, &wintun.Adapter{}
	for _, test := range []struct {
		name         string
		parkedBefore *wintun.Adapter
		used         bool
		want         *wintun.Adapter // still parked at the end
	}{{"never used", nil, false, nil}, {"used and parked", nil, true, made}, {"parked before", kept, false, kept}} {
		t.Run(test.name, func(t *testing.T) {
			release := make(chan struct{})
			var closed atomic.Pointer[wintun.Adapter]
			openAdapter = func(string, string, string) (*wintun.Adapter, error) { <-release; return made, nil }
			closeAdapter = func(adapter *wintun.Adapter) error { closed.Store(adapter); return nil }
			t.Cleanup(func() {
				openAdapter, closeAdapter = open, (*wintun.Adapter).Close
				parked.name, parked.adapter, parked.err, parked.unused = "", nil, nil, false
			})
			parked.name, parked.adapter = "elarni-test", test.parkedBefore
			takeBack := PrepareAdapter("elarni-test", "Elarni")
			if test.used {
				close(release)
				adapter, _, err := unpark("elarni-test", "Elarni", "")
				if err != nil {
					t.Fatal(err)
				}
				device := &WindowsTun{options: &Config{Name: "elarni-test"}, adapter: adapter}
				if err := device.park(); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan struct{})
			go func() { takeBack(); close(done) }()
			if test.want == nil {
				select {
				case <-done:
					t.Fatal("it did not wait for the adapter that is being created")
				case <-time.After(50 * time.Millisecond):
				}
				close(release)
			}
			<-done
			if parked.adapter != test.want {
				t.Fatalf("parked %p, want %p", parked.adapter, test.want)
			}
			if got := closed.Load(); (got == made) != (test.want == nil) || got == kept {
				t.Fatalf("closed %p", got)
			}
		})
	}
}

// An adapter parked by the last runtime is kept: nothing is opened for a reconnect.
func TestWindowsTunPreparesNothingOverAParkedAdapter(t *testing.T) {
	kept := &wintun.Adapter{}
	parked.name, parked.adapter = "elarni-test", kept
	openAdapter = func(string, string, string) (*wintun.Adapter, error) {
		t.Error("an adapter was opened")
		return nil, windows.ERROR_ALREADY_EXISTS
	}
	t.Cleanup(func() { openAdapter, parked.name, parked.adapter, parked.err = open, "", nil, nil })
	PrepareAdapter("elarni-test", "Elarni")
	if adapter, reused, err := unpark("elarni-test", "Elarni", ""); adapter != kept || !reused || err != nil {
		t.Fatalf("unpark = %p, %v, %v; want the parked adapter", adapter, reused, err)
	}
}

func TestWindowsTunClosedOperationsDoNotUseNativeSession(t *testing.T) {
	device := &WindowsTun{closed: true}
	// the stack reads on after an error that does not say the tun is closed
	if _, err := device.ReadPacket(make([]byte, 1500)); !go_errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed read: %v, want os.ErrClosed", err)
	}
	if err := device.WritePacket(nil, nil); err == nil {
		t.Fatal("closed write accepted")
	}
	if err := device.WritePacketParts(nil, nil); err == nil {
		t.Fatal("closed multi-part write accepted")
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
	wantErr := go_errors.New("wfp failed")

	// Failing hook propagates before routes, addresses, DNS, or cache flush,
	// and Close() after a hook rejection skips flushing the resolver cache.
	flushes := 0
	prevFlusher := windowsDNSFlusher
	windowsDNSFlusher = &dnsCacheFlusher{flush: func() error { flushes++; return nil }}
	t.Cleanup(func() { windowsDNSFlusher = prevFlusher })
	var gotLUID uint64
	SetBeforeStart(func(luid uint64) error { gotLUID = luid; return wantErr })
	device := &WindowsTun{options: &Config{Gateway: []string{"10.0.0.1/24"}, DNS: []string{"10.0.0.2"}, AutoSystemRoutingTable: []string{"0.0.0.0/0"}}, luid: wantLUID}
	if err := device.Start(); !go_errors.Is(err, wantErr) || gotLUID != wantLUID || device.started || device.beforeStartDone || !device.beforeStartFailed {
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

// The WFP structures are handed to fwpuclnt.dll as they are, so their layout
// has to match what MSVC produces for 64-bit and for 32-bit Windows.
func TestWFPStructLayout(t *testing.T) {
	check := func(name string, got, want64, want32 []uintptr) {
		t.Helper()
		want := want32
		if unsafe.Sizeof(uintptr(0)) == 8 {
			want = want64
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: size and offsets are %v, want %v", name, got, want)
		}
	}

	var blob fwpByteBlob
	check("FWP_BYTE_BLOB",
		[]uintptr{unsafe.Sizeof(blob), unsafe.Offsetof(blob.data)},
		[]uintptr{16, 8}, []uintptr{8, 4})

	var value fwpValue0
	check("FWP_VALUE0",
		[]uintptr{unsafe.Sizeof(value), unsafe.Offsetof(value.value)},
		[]uintptr{16, 8}, []uintptr{8, 4})

	var ports fwpRange0
	check("FWP_RANGE0",
		[]uintptr{unsafe.Sizeof(ports), unsafe.Offsetof(ports.high)},
		[]uintptr{32, 16}, []uintptr{16, 8})

	var v4 fwpV4AddrAndMask
	check("FWP_V4_ADDR_AND_MASK",
		[]uintptr{unsafe.Sizeof(v4), unsafe.Offsetof(v4.mask)},
		[]uintptr{8, 4}, []uintptr{8, 4})

	var v6 fwpV6AddrAndMask
	check("FWP_V6_ADDR_AND_MASK",
		[]uintptr{unsafe.Sizeof(v6), unsafe.Offsetof(v6.prefixLength)},
		[]uintptr{17, 16}, []uintptr{17, 16})

	var display fwpmDisplayData0
	check("FWPM_DISPLAY_DATA0",
		[]uintptr{unsafe.Sizeof(display), unsafe.Offsetof(display.description)},
		[]uintptr{16, 8}, []uintptr{8, 4})

	var action fwpmAction0
	check("FWPM_ACTION0",
		[]uintptr{unsafe.Sizeof(action), unsafe.Offsetof(action.filterType)},
		[]uintptr{20, 4}, []uintptr{20, 4})

	var cond fwpmFilterCondition0
	check("FWPM_FILTER_CONDITION0",
		[]uintptr{unsafe.Sizeof(cond), unsafe.Offsetof(cond.matchType), unsafe.Offsetof(cond.conditionValue)},
		[]uintptr{40, 16, 24}, []uintptr{28, 16, 20})

	var session fwpmSession0
	check("FWPM_SESSION0",
		[]uintptr{
			unsafe.Sizeof(session), unsafe.Offsetof(session.displayData), unsafe.Offsetof(session.flags),
			unsafe.Offsetof(session.txnWaitTimeoutInMSec), unsafe.Offsetof(session.processID), unsafe.Offsetof(session.sid),
			unsafe.Offsetof(session.username), unsafe.Offsetof(session.kernelMode),
		},
		[]uintptr{72, 16, 32, 36, 40, 48, 56, 64},
		[]uintptr{48, 16, 24, 28, 32, 36, 40, 44})

	var sublayer fwpmSublayer0
	check("FWPM_SUBLAYER0",
		[]uintptr{
			unsafe.Sizeof(sublayer), unsafe.Offsetof(sublayer.displayData), unsafe.Offsetof(sublayer.flags),
			unsafe.Offsetof(sublayer.providerKey), unsafe.Offsetof(sublayer.providerData), unsafe.Offsetof(sublayer.weight),
		},
		[]uintptr{72, 16, 32, 40, 48, 64},
		[]uintptr{44, 16, 24, 28, 32, 40})

	var filter fwpmFilter0
	check("FWPM_FILTER0",
		[]uintptr{
			unsafe.Sizeof(filter), unsafe.Offsetof(filter.displayData), unsafe.Offsetof(filter.flags),
			unsafe.Offsetof(filter.providerKey), unsafe.Offsetof(filter.providerData), unsafe.Offsetof(filter.layerKey),
			unsafe.Offsetof(filter.subLayerKey), unsafe.Offsetof(filter.weight), unsafe.Offsetof(filter.numFilterConditions),
			unsafe.Offsetof(filter.filterCondition), unsafe.Offsetof(filter.action), unsafe.Offsetof(filter.providerContextKey),
			unsafe.Offsetof(filter.reserved), unsafe.Offsetof(filter.filterID), unsafe.Offsetof(filter.effectiveWeight),
		},
		[]uintptr{200, 16, 32, 40, 48, 64, 80, 96, 112, 120, 128, 152, 168, 176, 184},
		[]uintptr{152, 16, 24, 28, 32, 40, 56, 72, 80, 84, 88, 112, 128, 136, 144})
}

// TestLeakFiltersAccepted has WFP validate the filters by adding them inside a
// transaction that is then aborted, which leaves the system untouched. Adding
// filters requires an elevated process.
func TestLeakFiltersAccepted(t *testing.T) {
	skipUnlessElevated := func(err error) {
		t.Helper()
		if go_errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skipf("WFP filters can only be added by an elevated process: %v", err)
		}
		t.Fatal(err)
	}

	engine, err := openWFPEngine()
	if err != nil {
		skipUnlessElevated(err)
	}
	defer closeWFPEngine(engine)
	if err := fwpmResult(procFwpmTransactionBegin0.Call(uintptr(engine), 0)); err != nil {
		skipUnlessElevated(err)
	}
	defer procFwpmTransactionAbort0.Call(uintptr(engine))

	// Any interface stands in for the TUN; the loopback one always exists.
	loopback, err := winipcfg.LUIDFromIndex(1)
	if err != nil {
		t.Fatal(err)
	}
	// Each with a sublayer of its own.
	for _, c := range []struct {
		values         []string
		route4, route6 bool
	}{
		{[]string{"dns", "misconfigtun", "all", "tcp/443", "udp/1000-2000", "tcp", "icmp", "10-20", "1-65535"}, false, false},
		// CIDRs, and the local network's addresses.
		{[]string{"1.1.1.0/24:tcp/80", "[2001:db8::/32]:udp/5000-6000", "[::/0]:icmp", "8.8.8.8/32:all", "[2000::/3]:misconfigtun", "9.9.9.9/32:dns"}, true, false},
		{[]string{"allexceptlan", "udp/1000-2000", "icmp", "192.168.1.5/32:all"}, true, false},
		{[]string{"0.0.0.0/0:allexceptlan", "[::/0]:all", "[::/0]:windnsclient", "1.0.0.0/8:windnsclient"}, true, true},
		{[]string{"[::/0]:allexceptlan", "0.0.0.0/0:misconfigtun", "10.0.0.0/8:allexceptlan", "1.0.0.0/8:allexceptlan"}, false, true},
	} {
		leaks, err := ExpandWfpBlockLeak(c.values)
		if err != nil {
			t.Fatal(err)
		}
		if err := addLeakFilters(engine, loopback, newLeakFilters(leaks, c.route4, c.route6)); err != nil {
			skipUnlessElevated(err)
		}
	}
}

// WFP knows a program by its long path, whichever started it, so a permit for this process must
// not be made from the short 8.3 names it may have been started through.
func TestProgramAppIDOfAShortPathIsTheLongPaths(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(folder, "program with a long name.exe")
	if err := os.WriteFile(program, []byte("MZ"), 0o755); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(program)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(name, &buffer[0], uint32(len(buffer)))
	if err != nil {
		t.Fatal(err)
	}
	identity := func(path string) string {
		t.Helper()
		id, err := ProgramAppID(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&id))) }()
		blob := (*fwpByteBlob)(id)
		return string(unsafe.Slice(blob.data, blob.size))
	}
	short := windows.UTF16ToString(buffer[:n])
	if identity(short) != identity(program) {
		t.Errorf("the identity of %s is not that of %s", short, program)
	}
}

func TestNewLeakFilters(t *testing.T) {
	for _, c := range []struct {
		values         []string
		route4, route6 bool
		blocked        string
		systemDNS      bool
	}{
		{[]string{"dns", "misconfigtun"}, true, false, "53, 853, windnsclient, [::/0]:misconfigtun", true},
		{[]string{"tcp/853", "udp/853", "misconfigtun"}, true, true, "tcp/853, udp/853", false},
		{[]string{"all"}, true, true, "all", true},
		{[]string{"all", "misconfigtun"}, true, true, "all", true},
		{[]string{"misconfigtun"}, true, false, "[::/0]:misconfigtun", false},
		{[]string{"misconfigtun"}, false, true, "0.0.0.0/0:misconfigtun", false},
		{[]string{"misconfigtun"}, false, false, "misconfigtun", false},
		{[]string{"tcp/10-20", "udp", "icmp"}, true, true, "tcp/10-20, udp, icmp", true},
		{[]string{"tcp/54-60", "icmp", "54-60"}, true, true, "tcp/54-60, icmp, 54-60", false},
		{[]string{"allexceptlan"}, true, true, "allexceptlan, 53, 853, windnsclient", true},
		{[]string{"allexceptlan", "all"}, true, true, "allexceptlan, 53, 853, windnsclient, all", true},
		{[]string{"misconfigtun", "allexceptlan"}, true, false, "[::/0]:misconfigtun, allexceptlan, 53, 853, windnsclient", true},
		// Limited to the addresses of a CIDR.
		{[]string{"0.0.0.0/0:TCP/10-20", "[::/0]:udp", "0.0.0.0/0:icmp"}, true, true, "0.0.0.0/0:tcp/10-20, [::/0]:udp, 0.0.0.0/0:icmp", true},
		{[]string{"[::/0]:tcp/54-60", "[::/0]:icmp"}, true, true, "[::/0]:tcp/54-60, [::/0]:icmp", false},
		{[]string{"0.0.0.0/0:windnsclient"}, true, true, "0.0.0.0/0:windnsclient", true},
		{[]string{"1.1.1.0/24:53"}, true, true, "1.1.1.0/24:53", true},
		{[]string{"[::/0]:all"}, true, false, "[::/0]:all", true},
		{[]string{"0.0.0.0/0:allexceptlan", "[::/0]:all"}, true, true, "0.0.0.0/0:allexceptlan, 0.0.0.0/0:53, 0.0.0.0/0:853, 0.0.0.0/0:windnsclient, [::/0]:all", true},
		{[]string{"0.0.0.0/0:misconfigtun"}, true, false, "", false},
		{[]string{"[::/0]:misconfigtun"}, true, false, "[::/0]:misconfigtun", false},
		{[]string{"[2000::/3]:misconfigtun", "1.0.0.0/8:misconfigtun"}, true, false, "[2000::/3]:misconfigtun", false},
		{[]string{"misconfigtun", "[::/0]:misconfigtun"}, true, false, "[::/0]:misconfigtun", false},
		{[]string{"0.0.0.0/0:misconfigtun", "[::/0]:allexceptlan"}, false, true, "0.0.0.0/0:misconfigtun, [::/0]:allexceptlan, [::/0]:53, [::/0]:853, [::/0]:windnsclient", true},
	} {
		leaks, err := ExpandWfpBlockLeak(c.values)
		if err != nil {
			t.Fatal(err)
		}
		block := newLeakFilters(leaks, c.route4, c.route6)
		if got := block.String(); got != c.blocked {
			t.Errorf("%v: String() = %q, want %q", c.values, got, c.blocked)
		}
		if got := block.systemDNS(); got != c.systemDNS {
			t.Errorf("%v: systemDNS() = %v", c.values, got)
		}
	}
	// Without the port 53 values "allexceptlan" brings along, a resolver on
	// the local network, like the router's, stays reachable.
	if (leakFilters{{name: "allexceptlan"}}).systemDNS() {
		t.Error("systemDNS() = true with the local network open")
	}
}

func TestLanWithin(t *testing.T) {
	prefixes := func(cidrs ...string) []netip.Prefix {
		var prefixes []netip.Prefix
		for _, cidr := range cidrs {
			prefixes = append(prefixes, netip.MustParsePrefix(cidr))
		}
		return prefixes
	}
	for _, c := range []struct {
		within, lan []netip.Prefix
	}{
		{nil, nil},
		{prefixes("0.0.0.0/0"), prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32")},
		{prefixes("::/0"), prefixes("fc00::/7", "fe80::/10", "ff00::/8")},
		{prefixes("1.0.0.0/8", "10.1.0.0/16"), prefixes("10.1.0.0/16")},
		{prefixes("192.0.0.0/2"), prefixes("192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32")},
		{prefixes("2000::/3", "fe80::/64", "fe80::/10"), prefixes("fe80::/64", "fe80::/10")},
		{prefixes("8.8.8.8/32", "2001:db8::/32"), nil},
	} {
		if got := lanWithin(c.within...); !slices.Equal(got, c.lan) {
			t.Errorf("%v: got %v, want %v", c.within, got, c.lan)
		}
	}
}

func TestDNSClientSID(t *testing.T) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\Dnscache`)
	if err != nil {
		t.Fatal(err)
	}
	if sid.String() != dnsClientSID {
		t.Errorf(`NT SERVICE\Dnscache is %v, not %v`, sid, dnsClientSID)
	}
}

func TestDNSOutsideTUN(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("198.51.100.1/30"), // gateway, not masked
		netip.MustParsePrefix("203.0.113.0/24"),  // route
	}
	servers := []netip.Addr{
		netip.MustParseAddr("198.51.100.2"),
		netip.MustParseAddr("203.0.113.53"),
		netip.MustParseAddr("::ffff:203.0.113.54"),
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2001:db8::53"),
		// Local resolvers, reachable over loopback whatever is blocked.
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("::ffff:127.0.0.53"),
		netip.MustParseAddr("::1"),
	}
	// Only to the addresses of their CIDRs, if any, and "misconfigtun" over
	// an IP version without routes to the TUN blocks DNS as well.
	for _, c := range []struct {
		values         []string
		route4, route6 bool
		want           []string
	}{
		{[]string{"dns"}, true, true, []string{"8.8.8.8", "2001:db8::53"}},
		{[]string{"0.0.0.0/0:53"}, true, true, []string{"8.8.8.8"}},
		{[]string{"8.8.8.0/24:windnsclient", "[2001:db8::/32]:tcp/853"}, true, true, []string{"8.8.8.8"}},
		{[]string{"[2001:db8::53/128]:all", "9.9.9.9/32:53"}, true, true, []string{"2001:db8::53"}},
		{[]string{"misconfigtun"}, true, false, []string{"2001:db8::53"}},
		{[]string{"misconfigtun"}, true, true, nil},
		{[]string{"tcp/853", "udp/5353", "icmp", "10.0.0.0/8:all"}, true, true, nil},
		{[]string{"[::/0]:allexceptlan"}, true, true, []string{"2001:db8::53"}},
	} {
		leaks, err := ExpandWfpBlockLeak(c.values)
		if err != nil {
			t.Fatal(err)
		}
		var want []netip.Addr
		for _, server := range c.want {
			want = append(want, netip.MustParseAddr(server))
		}
		if got := dnsOutsideTUN(servers, prefixes, newLeakFilters(leaks, c.route4, c.route6)); !slices.Equal(got, want) {
			t.Errorf("%v: got %v, want %v", c.values, got, want)
		}
	}
}

func TestResolveOnOwn(t *testing.T) {
	internet.SkipDNSServers([]netip.Addr{netip.MustParseAddr("::ffff:203.0.113.53")})
	t.Cleanup(func() { internet.SkipDNSServers(nil) })
	preferGo, dial := net.DefaultResolver.PreferGo, net.DefaultResolver.Dial
	saved := resolveOnOwn()
	t.Cleanup(saved.restore)
	if !net.DefaultResolver.PreferGo || net.DefaultResolver.Dial == nil {
		t.Fatal("net.DefaultResolver is unchanged")
	}
	if _, err := net.DefaultResolver.Dial(context.Background(), "udp", "203.0.113.53:53"); err == nil {
		t.Error("the TUN's DNS server was not skipped")
	}
	conn, err := net.DefaultResolver.Dial(context.Background(), "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	saved.restore()
	if net.DefaultResolver.PreferGo != preferGo || (net.DefaultResolver.Dial == nil) != (dial == nil) {
		t.Error("net.DefaultResolver is not restored")
	}
}

// TestTunOnlyDNS checks that a DNS server another interface uses as well is
// not skipped, while one of the TUN alone is.
func TestTunOnlyDNS(t *testing.T) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways)
	if err != nil {
		t.Fatal(err)
	}
	var other netip.Addr
	for _, adapter := range adapters {
		if adapter.OperStatus == winipcfg.IfOperStatusUp && adapter.FirstGatewayAddress != nil && adapter.FirstDNSServerAddress != nil {
			other, _ = netip.AddrFromSlice(adapter.FirstDNSServerAddress.Address.IP())
			other = other.Unmap()
			break
		}
	}
	if !other.IsValid() {
		t.Skip("no interface with a gateway and a DNS server")
	}
	tunOnly := netip.MustParseAddr("203.0.113.53")
	// LUID 0 is no interface, so every one counts as another.
	got, err := tunOnlyDNS(0, []netip.Addr{other, tunOnly})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []netip.Addr{tunOnly}) {
		t.Errorf("got %v, want [%v]", got, tunOnly)
	}
}

func TestFlushDNSCache(t *testing.T) {
	if err := flushDNSCache(); err != nil {
		t.Fatal(err)
	}
}

func TestAdapterGUID(t *testing.T) {
	// a configured GUID has to be the adapter GUID the text names: the groups
	// are field values, not the bytes of the text in order
	guid, err := adapterGUID("xray0", "01020304-0506-0708-090a-0b0c0d0e0f10")
	if err != nil {
		t.Fatal(err)
	}
	want := windows.GUID{
		Data1: 0x01020304,
		Data2: 0x0506,
		Data3: 0x0708,
		Data4: [8]byte{0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10},
	}
	if *guid != want {
		t.Errorf("adapterGUID = %+v, want %+v", *guid, want)
	}
	// the same struct Windows builds from that text, and the text Windows shows
	// for it
	if fromText, err := windows.GUIDFromString("{01020304-0506-0708-090A-0B0C0D0E0F10}"); err != nil {
		t.Fatal(err)
	} else if *guid != fromText {
		t.Errorf("adapterGUID = %s, want %s", guid.String(), fromText.String())
	}
	if got, want := guid.String(), "{01020304-0506-0708-090A-0B0C0D0E0F10}"; got != want {
		t.Errorf("adapterGUID = %s, want %s", got, want)
	}

	// without one, the bytes of the MD5 of the name, as they always were; that
	// GUID is never read back as text, so its byte order does not matter
	guid, err = adapterGUID("xray0", "")
	if err != nil {
		t.Fatal(err)
	}
	sum := md5.Sum([]byte("xray0"))
	if got := unsafe.Slice((*byte)(unsafe.Pointer(guid)), 16); string(got) != string(sum[:]) {
		t.Errorf("adapterGUID = %x, want %x", got, sum)
	}

	if _, err := adapterGUID("xray0", "xray0"); err == nil {
		t.Error("an invalid guid was accepted")
	}
}
