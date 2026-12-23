//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	xerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"google.golang.org/protobuf/proto"
)

// Windows NLA keeps a network profile for every adapter GUID it sees, so a
// session's identity must not change between connects or releases.
func TestTunnelAdapterIdentityIsFixedPerSession(t *testing.T) {
	name := tunnelAdapter(1)
	// The physical route and DNS filters skip adapters with this prefix.
	if !strings.HasPrefix(strings.ToLower(name), "elarni-") {
		t.Fatalf("adapter name %q", name)
	}
	if got := tun.AdapterGUID(name).String(); got != "{B1FC6508-D4D3-2523-4B87-F70E40703D17}" {
		t.Fatalf("adapter GUID changed to %s", got)
	}
	// Another user's helper may still hold its adapter.
	if *tun.AdapterGUID(tunnelAdapter(2)) == *tun.AdapterGUID(name) {
		t.Fatal("two Windows sessions share an adapter GUID")
	}
}

// Another program's interface may hold the name; Wintun then renames one of the
// two, so only the requested GUID identifies the adapter.
func TestTunnelInterfaceResolvesByGUIDNotName(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, existing := range interfaces {
		if existing.Flags&net.FlagLoopback == 0 {
			continue
		}
		luid, err := winipcfg.LUIDFromIndex(uint32(existing.Index))
		if err != nil {
			t.Fatal(err)
		}
		guid, err := luid.GUID()
		if err != nil {
			t.Fatal(err)
		}
		if row, err := tunnelInterface(guid); err != nil || row.InterfaceLUID != luid {
			t.Fatalf("GUID %s did not resolve %q: %v", guid, existing.Name, err)
		}
		if row, err := tunnelInterface(tun.AdapterGUID(existing.Name)); err == nil {
			t.Fatalf("interface %q was adopted by its name as %q", existing.Name, row.Alias())
		}
		return
	}
	t.Skip("no loopback interface to resolve")
}

// PR #145 review: the TUN creates its Wintun adapter inside the core's start, and a refused one
// (N6-03: a device installation policy) came back as vpn_core_failed, so the app blamed the
// server and failed over. It is Wintun's failure, as a wintun.dll that did not load is.
func TestCoreStartThatFailedOnTheWintunAdapterIsWintuns(t *testing.T) {
	// Wintun refuses a name with a NUL before it touches a device.
	err := xray.RunXrayFromJSON(`{"inbounds":[{"tag":"elarni-tun","protocol":"tun","settings":{"name":"elarni-test\u0000"}}],"outbounds":[{"protocol":"freedom"}]}`)
	if err == nil {
		_ = xray.StopXray()
		t.Fatal("a TUN whose adapter Wintun refused started")
	}
	var native syscall.Errno
	if !errors.As(err, &native) {
		t.Fatalf("the core's error lost the Windows error: %v", err)
	}
	want := "vpn_wintun_failed_" + strconv.FormatUint(uint64(native), 10)
	if got, _ := vpnFailureCode(coreStage(err), err); got != want {
		t.Fatalf("reply %q, want %q, for %v", got, want, err)
	}
	// Any other failed core start stays the core's.
	for _, other := range []error{
		fmt.Errorf("xray_start_failed: %w", xerrors.New("failed to start proxy").Base(windows.ERROR_ACCESS_DENIED)),
		errors.New("xray_config_invalid"),
	} {
		if got, _ := vpnFailureCode(coreStage(other), other); !strings.HasPrefix(got, "vpn_core_failed") {
			t.Fatalf("%v reported as %q", other, got)
		}
	}
	if got, native := vpnFailureCode("core", windows.ERROR_ACCESS_DENIED); got != "vpn_core_failed_5" || native != 5 {
		t.Fatalf("an access denial is reported as %q (%d)", got, native)
	}
}

// The recording switch crosses the strict pipe to the elevated child.
func TestVPNHandshakeCarriesTheRecordingSwitch(t *testing.T) {
	var pipe bytes.Buffer
	if err := writeFrame(&pipe, vpnHandshake{Version: 1, Config: "{}", RecordDiagnostics: true}); err != nil {
		t.Fatal(err)
	}
	command, err := readVPNCommand(&pipe)
	if err != nil || !command.RecordDiagnostics {
		t.Fatalf("handshake lost the switch: %v", err)
	}
}

// A stop reaches the child with what it asks of the guard: a restart's keeps it, the
// user's Disconnect releases it.
func TestStopVPNCarriesItsGuardFlags(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.replies = write, replies
	vpnBroker.Unlock()
	t.Cleanup(func() {
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies = nil, nil
		vpnBroker.Unlock()
		write.Close()
		read.Close()
	})
	for _, test := range []struct {
		payload       string
		hold, release bool
	}{
		{`{}`, false, false},
		{`{"hold":true}`, true, false},
		{`{"release":true}`, false, true},
	} {
		received := make(chan vpnCommand, 1)
		go func() {
			command, _ := readVPNCommand(read)
			received <- command
			replies <- vpnReply{vpnReplyBase: vpnReplyBase{Ready: true}}
		}()
		if _, err := stopVPN(json.RawMessage(test.payload)); err != nil {
			t.Fatalf("stop %s: %v", test.payload, err)
		}
		if command := <-received; command.Action != "stop" || command.Hold != test.hold || command.Release != test.release {
			t.Fatalf("stop %s reached the child as %+v", test.payload, command.vpnHandshake)
		}
	}
}

// vpnTestChild stands in for the elevated child behind startVPN: it handles each start as
// vpnChild does and reports the geodata bytes that crossed the pipe for it.
type vpnTestChild struct {
	held     heldAssets
	release  chan struct{} // the hold expired
	fail     chan struct{} // the next start fails after its files arrived
	received chan int
	last     atomic.Pointer[vpnHandshake] // what the last command told the child
}

func startVPNTestChild(t testing.TB) *vpnTestChild {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// The broker only waits on and names this handle; it lacks the right to terminate.
	process, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentProcessId())
	if err != nil {
		t.Fatal(err)
	}
	child := &vpnTestChild{release: make(chan struct{}, 1), fail: make(chan struct{}, 1), received: make(chan int, 8)}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.process, vpnBroker.replies, vpnBroker.closed, vpnBroker.assets = write, process, replies, false, ""
	vpnBroker.Unlock()
	reader := filesystem.NewAssetReader
	t.Cleanup(func() {
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.process, vpnBroker.replies, vpnBroker.closed, vpnBroker.assets = nil, 0, nil, false, ""
		vpnBroker.Unlock()
		write.Close()
		read.Close()
		windows.CloseHandle(process)
		filesystem.NewAssetReader = reader
	})
	go func() {
		for {
			command, err := readVPNCommand(read)
			if err != nil {
				return
			}
			select {
			case <-child.release:
				child.held = heldAssets{}
			default:
			}
			child.last.Store(&command.vpnHandshake)
			sent := 0
			for _, data := range command.assets {
				sent += len(data)
			}
			child.received <- sent
			reply := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-test"}}
			select {
			case <-child.fail:
				reply = vpnReply{vpnReplyBase: vpnReplyBase{Error: "vpn_core_failed"}}
			default:
				if command.ReuseAssets && !child.held.holds(command.AssetRevision) {
					reply = vpnReply{vpnReplyBase: vpnReplyBase{Error: errAssetsReleased.Error()}}
				} else if child.held.load(command) != nil {
					reply = vpnReply{vpnReplyBase: vpnReplyBase{Error: "vpn_assets_failed"}}
				}
			}
			replies <- reply
		}
	}()
	return child
}

// transfers lists the geodata bytes each handshake of the last start carried.
func (child *vpnTestChild) transfers() []int {
	var sent []int
	for {
		select {
		case n := <-child.received:
			sent = append(sent, n)
		default:
			return sent
		}
	}
}

func writeTestRevision(t testing.TB, root, revision string, geoip []byte) {
	if err := os.MkdirAll(filepath.Join(root, revision), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, revision, "geoip.dat"), geoip, 0600); err != nil {
		t.Fatal(err)
	}
}

const testVPNConfig = `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"protocol":"freedom","tag":"direct"}]}`

func testVPNStart(revision string) error {
	payload, _ := json.Marshal(map[string]any{"assetRevision": revision, "configJSON": testVPNConfig})
	_, err := startVPN(payload)
	return err
}

func servedGeoIP(t testing.TB) []byte {
	reader, err := filesystem.NewAssetReader("geoip.dat")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := io.ReadAll(reader)
	return data
}

// A reconnect used to read, send and check both geofiles again. The long-lived child keeps
// the files it verified, so only a new revision, a failed start or an expired hold sends them.
func TestReconnectSendsGeodataOnlyForANewRevision(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LocalAppData", cache)
	root := filepath.Join(cache, "Elarni", "assets")
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	geoip := map[string][]byte{}
	for revision, ip := range map[string][]byte{first: {192, 0, 2, 0}, second: {198, 51, 100, 0}} {
		geoip[revision], _ = proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: ip, Prefix: 24}}}}})
		writeTestRevision(t, root, revision, geoip[revision])
	}
	child := startVPNTestChild(t)
	expect := func(step string, revision string, want ...int) {
		t.Helper()
		if err := testVPNStart(revision); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		if got := child.transfers(); !slices.Equal(got, want) {
			t.Fatalf("%s: geodata bytes per handshake %v, want %v", step, got, want)
		}
		if !bytes.Equal(servedGeoIP(t), geoip[revision]) {
			t.Fatalf("%s: the core would read another revision's geoip", step)
		}
	}
	expect("first connect", first, len(geoip[first]))
	// Nothing is read from the cache either: the child's verified copy is this revision.
	if err := os.RemoveAll(filepath.Join(root, first)); err != nil {
		t.Fatal(err)
	}
	expect("same revision", first, 0)
	expect("refreshed routing data", second, len(geoip[second]))
	child.release <- struct{}{}
	expect("after the hold", second, 0, len(geoip[second]))
	child.fail <- struct{}{}
	if err := testVPNStart(second); err == nil || !slices.Equal(child.transfers(), []int{0}) {
		t.Fatalf("failed start: %v", err)
	}
	expect("after a failed start", second, len(geoip[second]))
	expect("reconnect", second, 0)
}

// The asset path of a reconnect with full-size geofiles: the same revision against new
// files, which every reconnect sent and checked before.
func BenchmarkVPNReconnectAssets(b *testing.B) {
	cache := b.TempDir()
	b.Setenv("LocalAppData", cache)
	root := filepath.Join(cache, "Elarni", "assets")
	revision := strings.Repeat("c", 64)
	cidrs := make([]*geodata.CIDR, 1<<20)
	domains := make([]*geodata.Domain, 1<<18)
	for i := range cidrs {
		cidrs[i] = &geodata.CIDR{Ip: []byte{10, byte(i >> 16), byte(i >> 8), byte(i)}, Prefix: 32}
	}
	for i := range domains {
		domains[i] = &geodata.Domain{Value: "d" + strings.Repeat("x", 16) + string(rune('a'+i%26)) + ".example", Type: geodata.Domain_Full}
	}
	geoip, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: cidrs}}})
	geosite, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "TEST", Domain: domains}}})
	writeTestRevision(b, root, revision, geoip)
	if err := os.WriteFile(filepath.Join(root, revision, "geosite.dat"), geosite, 0600); err != nil {
		b.Fatal(err)
	}
	for _, name := range []string{"same revision", "new files"} {
		b.Run(name, func(b *testing.B) {
			child := startVPNTestChild(b)
			if err := testVPNStart(revision); err != nil {
				b.Fatal(err)
			}
			child.transfers()
			sent := 0
			b.ResetTimer()
			for range b.N {
				if name == "new files" {
					vpnBroker.Lock()
					vpnBroker.assets = ""
					vpnBroker.Unlock()
				}
				if err := testVPNStart(revision); err != nil {
					b.Fatal(err)
				}
				for _, n := range child.transfers() {
					sent += n
				}
			}
			b.ReportMetric(float64(sent)/float64(b.N), "geodata-B/op")
		})
	}
}

// The child checks every file it receives; a reuse names only files it holds.
func TestVPNChildReusesOnlyTheRevisionItVerified(t *testing.T) {
	reader := filesystem.NewAssetReader
	defer func() { filesystem.NewAssetReader = reader }()
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	data, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}})
	var held heldAssets
	start := func(revision string, reuse bool, files map[string][]byte) vpnCommand {
		return vpnCommand{vpnHandshake: vpnHandshake{AssetRevision: revision, ReuseAssets: reuse}, assets: files}
	}
	if held.load(start(first, false, map[string][]byte{"geoip.dat": []byte("invalid")})) == nil || held.holds(first) {
		t.Fatal("unverified files were kept")
	}
	if held.load(start(first, false, map[string][]byte{"geoip.dat": data})) != nil || !held.holds(first) {
		t.Fatal("verified files were not kept")
	}
	if held.load(start(second, true, nil)) == nil {
		t.Fatal("another revision reused this one's files")
	}
	if held.load(start(second, false, map[string][]byte{"geoip.dat": []byte("invalid")})) == nil || held.holds(first) {
		t.Fatal("a failed load left the previous files to reuse")
	}
	// A reuse that also sends files is refused: every received file is checked.
	var pipe bytes.Buffer
	if err := writeFrame(&pipe, vpnHandshake{Version: 1, AssetRevision: first, ReuseAssets: true, Assets: map[string]int{"geoip.dat": 1}}); err != nil {
		t.Fatal(err)
	}
	pipe.WriteByte(0)
	if _, err := readVPNCommand(&pipe); err == nil {
		t.Fatal("a reuse with files was accepted")
	}
}

// Regression: with Block traffic without VPN, each restart the app made (another server,
// a settings change, failover) lifted the guard with the old tunnel, and traffic left
// outside until the next tunnel had its own.
func TestChildGuardStaysForARestart(t *testing.T) {
	for _, test := range []struct {
		name              string
		code              int
		hold, block, keep bool
	}{
		{"a disconnect", 0, false, true, false},
		{"a restart stop", 0, true, true, true},
		{"a restart stop without the block setting", 0, true, false, false},
		{"a lost tunnel", 1, false, true, true},
		{"a lost tunnel without the block setting", 1, false, false, false},
	} {
		guard := childGuard{installed: true, hold: test.hold}
		guard.ended(test.code, test.block)
		if guard.keep != test.keep || guard.hold {
			t.Errorf("after %s the guard is %+v, want keep %v", test.name, guard, test.keep)
		}
	}
	// A disconnect during a restart lifts what the restart kept; another restart stop does not.
	guard := childGuard{installed: true, hold: true}
	guard.ended(0, true)
	guard.idleStop(true, false)
	if !guard.keep {
		t.Fatal("a repeated restart stop lifted the guard")
	}
	guard.idleStop(false, false)
	if guard.keep {
		t.Fatal("a disconnect during a restart kept traffic blocked")
	}
	// The plain stop that follows a lost tunnel (the app's failure cleanup) keeps it: only the
	// next tunnel, a releasing stop or Repair lifts it.
	guard = childGuard{installed: true}
	guard.ended(1, true)
	guard.idleStop(false, false)
	if !guard.keep {
		t.Fatal("a stop lifted a lost tunnel's guard")
	}
	// A restart stop keeps it whatever else it says.
	guard.idleStop(true, true)
	if !guard.keep {
		t.Fatal("a restart stop lifted a lost tunnel's guard")
	}
	// Regression: the user's Disconnect left it too, and the device offline with Elarni
	// disconnected. A stop that releases lifts it: the user wants no VPN.
	guard.idleStop(false, true)
	if guard.keep || guard.held {
		t.Fatal("a releasing stop kept a lost tunnel's guard")
	}
	// A start that fails after a restart stop is a lost tunnel under the new request's setting.
	guard = childGuard{installed: true, hold: true}
	guard.ended(0, true)
	guard.ended(1, false)
	if guard.keep {
		t.Fatal("a failed start without the block setting kept traffic blocked")
	}
}

func testFailoverSpec(members ...string) *xray.FailoverSpec {
	return &xray.FailoverSpec{Balancer: "elarni-failover", Members: members, Targets: []xray.FailoverTarget{{URL: "http://probe.test/"}}}
}

// The servers the core changes between by itself cross the strict pipe to the elevated child,
// which runs the core: a start that lost them ran a tunnel that never changes servers.
func TestVPNStartCarriesTheFailoverServersToTheChild(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LocalAppData", cache)
	revision := strings.Repeat("d", 64)
	geoip, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}})
	writeTestRevision(t, filepath.Join(cache, "Elarni", "assets"), revision, geoip)
	child := startVPNTestChild(t)
	payload, _ := json.Marshal(map[string]any{"assetRevision": revision, "configJSON": testVPNConfig, "failover": testFailoverSpec("a", "b")})
	if _, err := startVPN(payload); err != nil {
		t.Fatalf("a start that names failover servers: %v", err)
	}
	told := child.last.Load()
	if told == nil || told.Failover == nil || told.Failover.Balancer != "elarni-failover" || !slices.Equal(told.Failover.Members, []string{"a", "b"}) ||
		len(told.Failover.Targets) != 1 || told.Failover.Targets[0].URL != "http://probe.test/" {
		t.Fatalf("the child was told %+v", told)
	}
	// One that names none tells the child of none.
	if err := testVPNStart(revision); err != nil {
		t.Fatal(err)
	}
	if told := child.last.Load(); told == nil || told.Failover != nil {
		t.Fatalf("a start without failover servers told the child %+v", told)
	}
}

// The child's selector reports through the pipe; the broker hands its status to the app's session
// as an event, not as the answer to a command, and forgets it with the tunnel.
func TestVPNBrokerRelaysTheChildsFailoverStatus(t *testing.T) {
	relayFailover(nil)
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed = read, replies, false
	vpnBroker.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		readVPNReplies(read, replies)
	}()
	t.Cleanup(func() {
		write.Close()
		<-done
		read.Close()
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up = nil, nil, false, false
		vpnBroker.Unlock()
		relayFailover(nil)
	})
	relayed := func() *xray.FailoverStatus {
		relayedFailover.Lock()
		defer relayedFailover.Unlock()
		return relayedFailover.status
	}
	wait := func(what string, reached func() bool) {
		t.Helper()
		for limit := time.Now().Add(5 * time.Second); !reached(); time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("the broker never %s", what)
			}
		}
	}
	status := xray.FailoverStatus{Seq: 2, Active: "b", Since: 2000, Switches: 1,
		Members: []xray.FailoverMember{{Tag: "a", State: "failed", Reason: "silent", FailedAt: 1900}, {Tag: "b", State: "active"}}}
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Failover: &status}}); err != nil {
		t.Fatal(err)
	}
	wait("kept the child's status", func() bool { return relayed() != nil })
	var cursor failoverCursor
	event, _ := json.Marshal(failoverEvent(&cursor))
	if !strings.Contains(string(event), `"event":"failover"`) || !strings.Contains(string(event), `"active":"b"`) || !strings.Contains(string(event), `"reason":"silent"`) {
		t.Fatalf("the app's session would be sent %s", event)
	}
	select {
	case reply := <-replies:
		t.Fatalf("a status was taken for a command's answer: %+v", reply)
	default:
	}
	// A reply still is one, and says the tunnel is up.
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-test"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-replies:
		if !reply.Ready || reply.Adapter != "elarni-test" {
			t.Fatalf("the reply came as %+v", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a reply after a status was not delivered")
	}
	if relayed() == nil {
		t.Fatal("a reply forgot the status")
	}
	// A tunnel that ended by itself took its selector with it.
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Lost: true}}); err != nil {
		t.Fatal(err)
	}
	wait("forgot the status of a lost tunnel", func() bool { return relayed() == nil })
}

// The child says by itself whether System DNS is available; the broker keeps it for the app's
// session as an event, not as the answer to a command, and forgets it with the tunnel.
func TestVPNBrokerKeepsWhySystemDNSIsUnavailable(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed = read, replies, false
	vpnBroker.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		readVPNReplies(read, replies)
	}()
	t.Cleanup(func() {
		write.Close()
		<-done
		read.Close()
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up, vpnBroker.systemDNS = nil, nil, false, false, nil
		vpnBroker.Unlock()
	})
	wait := func(what string, reached func() bool) {
		t.Helper()
		for limit := time.Now().Add(5 * time.Second); !reached(); time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("the broker never %s", what)
			}
		}
	}
	reason := systemDNSEncryptedProtected
	if err := writeFrame(write, vpnReply{SystemDNS: &reason}); err != nil {
		t.Fatal(err)
	}
	wait("kept why System DNS is unavailable", func() bool {
		got, known := platformSystemDNS()
		return known && got == systemDNSEncryptedProtected
	})
	select {
	case reply := <-replies:
		t.Fatalf("a System DNS state was taken for a command's answer: %+v", reply)
	default:
	}
	available := ""
	if err := writeFrame(write, vpnReply{SystemDNS: &available}); err != nil {
		t.Fatal(err)
	}
	wait("heard System DNS became available", func() bool {
		got, known := platformSystemDNS()
		return known && got == ""
	})
	// A reply still is one.
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-test"}}); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-replies:
		if !reply.Ready || reply.Adapter != "elarni-test" {
			t.Fatalf("the reply came as %+v", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a reply after a System DNS state was not delivered")
	}
	if _, known := platformSystemDNS(); !known {
		t.Fatal("a reply forgot the System DNS state")
	}
	// A tunnel that ended by itself took its resolver with it.
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Lost: true}}); err != nil {
		t.Fatal(err)
	}
	wait("forgot the System DNS state of a lost tunnel", func() bool {
		_, known := platformSystemDNS()
		return !known
	})
}

// The next start runs another selector: the last one's status is not this tunnel's.
func TestVPNStartForgetsTheLastTunnelsFailoverStatus(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LocalAppData", cache)
	revision := strings.Repeat("e", 64)
	geoip, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "TEST", Cidr: []*geodata.CIDR{{Ip: []byte{192, 0, 2, 0}, Prefix: 24}}}}})
	writeTestRevision(t, filepath.Join(cache, "Elarni", "assets"), revision, geoip)
	startVPNTestChild(t)
	relayFailover(&xray.FailoverStatus{Seq: 3, Active: "b"})
	t.Cleanup(func() { relayFailover(nil) })
	if err := testVPNStart(revision); err != nil {
		t.Fatal(err)
	}
	relayedFailover.Lock()
	left := relayedFailover.status
	relayedFailover.Unlock()
	if left != nil {
		t.Fatalf("the new tunnel's session would report the last one's servers: %+v", left)
	}
}

// A running tunnel keeps the servers it was started with: another list of them needs a start,
// which the app is told by the code it restarts on.
func TestReloadWithOtherFailoverServersNeedsARestart(t *testing.T) {
	for name, next := range map[string]*xray.FailoverSpec{"another list": testFailoverSpec("a", "c"), "none": nil} {
		running := vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Config: testVPNConfig, Failover: testFailoverSpec("a", "b")}}
		_, err := reloadVPNTunnel(&running, vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Action: "reload", Config: testVPNConfig, Failover: next}}, "elarni-test")
		if !errors.Is(err, xray.ErrRestartNeeded) || reloadCode(err) != "vpn_reload_restart" {
			t.Errorf("a reload with %s: %v", name, err)
		}
	}
}

type blockingDeadlineWriter struct {
	unblock  chan struct{}
	deadline atomic.Int64
}

func (w *blockingDeadlineWriter) SetWriteDeadline(t time.Time) error {
	w.deadline.Store(t.UnixNano())
	return nil
}

func (w *blockingDeadlineWriter) Write(p []byte) (int, error) {
	<-w.unblock
	return 0, errors.New("closed")
}

// Regression (4.7): sendVPNStart must bound both the pipe write and the child's reply wait.
func TestSendVPNStartBoundsWriteAndReplyWaits(t *testing.T) {
	prevWrite, prevReply := vpnStartWriteWait, vpnStartWait
	vpnStartWriteWait = 30 * time.Millisecond
	vpnStartWait = 30 * time.Millisecond
	t.Cleanup(func() {
		vpnStartWriteWait = prevWrite
		vpnStartWait = prevReply
	})

	t.Run("reply timeout", func(t *testing.T) {
		var pipe bytes.Buffer
		replies := make(chan vpnReply)
		_, ok, err := sendVPNStart(&pipe, replies, vpnHandshake{Version: 1}, nil)
		if ok || err == nil || err.Error() != "vpn_timeout" {
			t.Fatalf("sendVPNStart reply timeout: ok=%t err=%v, want vpn_timeout", ok, err)
		}
	})

	t.Run("write timeout", func(t *testing.T) {
		writer := &blockingDeadlineWriter{unblock: make(chan struct{})}
		defer close(writer.unblock)
		replies := make(chan vpnReply, 1)
		_, ok, err := sendVPNStart(writer, replies, vpnHandshake{Version: 1}, nil)
		if ok || err == nil || err.Error() != "vpn_timeout" {
			t.Fatalf("sendVPNStart write timeout: ok=%t err=%v, want vpn_timeout", ok, err)
		}
		if writer.deadline.Load() == 0 {
			t.Fatal("sendVPNStart did not apply a write deadline")
		}
	})
}

func TestPreStartGuardOrderingAndFailureLifecycle(t *testing.T) {
	prevLUID, prevDirty := activeTunnelLUID.Load(), physicalNetwork.dirty.Load()
	t.Cleanup(func() {
		activeTunnelLUID.Store(prevLUID)
		physicalNetwork.dirty.Store(prevDirty)
		tun.SetBeforeStart(nil)
	})
	const wantLUID = 0x10000000000002a
	protected := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	named := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}

	t.Run("guard runs before routes and dns flush", func(t *testing.T) {
		activeTunnelLUID.Store(0)
		physicalNetwork.dirty.Store(false)
		var events []string
		guard := &childGuard{installed: true, keep: true, failed: true}
		pre := &preStartGuard{guard: guard, protected: protected, named: named, protect: func(luid uint64, others []uint64, prot, nmd []netip.Prefix) error {
			if luid != wantLUID || others != nil || !slices.Equal(prot, protected) || !slices.Equal(nmd, named) || activeTunnelLUID.Load() != wantLUID || !physicalNetwork.dirty.Load() {
				t.Errorf("protectDNS state: luid=%d active=%d dirty=%v others=%v", luid, activeTunnelLUID.Load(), physicalNetwork.dirty.Load(), others)
			}
			events = append(events, "protectDNS")
			return nil
		}}
		if err := pre.beforeStart(wantLUID); err != nil {
			t.Fatalf("beforeStart: %v", err)
		}
		events = append(events, "routes_and_dns")
		installed, dnsErr := pre.finish()
		if !installed || dnsErr != nil || !guard.installed || guard.keep || guard.failed || !slices.Equal(events, []string{"protectDNS", "routes_and_dns"}) {
			t.Fatalf("installed=%v dnsErr=%v guard=%+v events=%v", installed, dnsErr, guard, events)
		}
	})

	t.Run("protectDNS error stays dns failure", func(t *testing.T) {
		guard := &childGuard{}
		pre := &preStartGuard{guard: guard, protect: func(uint64, []uint64, []netip.Prefix, []netip.Prefix) error { return windows.ERROR_ACCESS_DENIED }}
		hookErr := pre.beforeStart(wantLUID)
		installed, dnsErr := pre.finish()
		stage, cause := startFailure(fmt.Errorf("xray_start_failed: %w", hookErr), dnsErr)
		if code, _ := vpnFailureCode(stage, cause); installed || guard.installed || code != "vpn_dns_failed_5" {
			t.Fatalf("installed=%v guard=%+v code=%q, want vpn_dns_failed_5", installed, guard, code)
		}
	})

	for _, block := range []bool{false, true} {
		t.Run(fmt.Sprintf("post-guard failure block=%v", block), func(t *testing.T) {
			released := 0
			guard := &childGuard{release: func() error { released++; return nil }}
			pre := &preStartGuard{guard: guard, protect: func(uint64, []uint64, []netip.Prefix, []netip.Prefix) error { return nil }}
			if err := pre.beforeStart(wantLUID); err != nil {
				t.Fatal(err)
			}
			installed, dnsErr := pre.finish()
			if stage, _ := startFailure(errors.New("xray_start_failed: routes"), dnsErr); !installed || stage != "core" || !guard.installed {
				t.Fatalf("installed=%v stage=%q guard=%+v", installed, stage, guard)
			}
			guard.ended(1, block)
			guard.settle()
			if want := map[bool]int{false: 1, true: 0}[block]; released != want || guard.installed != block || guard.keep != block {
				t.Fatalf("block=%v: released=%d guard=%+v", block, released, guard)
			}
		})
	}

	t.Run("abandoned start keeps hook registered and rejects late lookup", func(t *testing.T) {
		called := 0
		pre := &preStartGuard{guard: &childGuard{}, protect: func(uint64, []uint64, []netip.Prefix, []netip.Prefix) error { called++; return nil }}
		tun.SetBeforeStart(pre.beforeStart)
		pre.finish()
		cb := tun.BeforeStart()
		if cb == nil {
			t.Fatal("finish cleared hook before startup goroutine exited")
		}
		if err := cb(wantLUID); err == nil || err.Error() != "vpn_start_cancelled" || called != 0 || pre.guard.installed {
			t.Fatalf("abandoned registered hook: err=%v called=%d installed=%v", err, called, pre.guard.installed)
		}
	})
}

// testXDNSConfig is testVPNConfig's tunnel with an XDNS carrier: a profile the provider grammar
// accepts, which the app does not admit yet.
const testXDNSConfig = `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],` +
	`"outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":53,"users":[{"id":"00000000-0000-4000-8000-000000000001","encryption":"none"}]}]},` +
	`"streamSettings":{"network":"kcp","security":"tls","tlsSettings":{"serverName":"vpn.example.com"},"kcpSettings":{"mtu":1350,"tti":200},` +
	`"finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],` +
	`"resolvers":[{"addrs":["udp://192.0.2.53:53","udp://[2001:db8::53]:53"]}]}}]}}},{"protocol":"freedom","tag":"direct"}]}`

// The broker refuses an XDNS tunnel before it asks for consent, and a running child refuses a
// reload into one and keeps the tunnel it runs: a request forged past the broker meets the same
// check in the elevated child, which a start runs before it claims the guard.
func TestVPNBrokerAndChildRefuseAnXDNSTunnel(t *testing.T) {
	// The control: only the mask makes the request invalid.
	withoutMask := strings.Replace(testXDNSConfig, `,"finalmask":{"udp":[{"type":"xdns","settings":{"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],"resolvers":[{"addrs":["udp://192.0.2.53:53","udp://[2001:db8::53]:53"]}]}}]}`, "", 1)
	if withoutMask == testXDNSConfig {
		t.Fatal("the test config has no mask to take out")
	}
	control, _ := json.Marshal(map[string]any{"configJSON": withoutMask})
	if _, err := readVPNRequest(control); err != nil {
		t.Fatalf("the request without the mask: %v", err)
	}
	payload, _ := json.Marshal(map[string]any{"configJSON": testXDNSConfig})
	if _, err := readVPNRequest(payload); err == nil || err.Error() != "invalid_vpn_config" {
		t.Errorf("the broker read an XDNS request with %v, want invalid_vpn_config", err)
	}
	running := vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Config: testVPNConfig}}
	_, err := reloadVPNTunnel(&running, vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Action: "reload", Config: testXDNSConfig}}, "elarni-test")
	if err == nil || err.Error() != "invalid_vpn_config" || errors.Is(err, xray.ErrRestartNeeded) {
		t.Errorf("a reload into an XDNS tunnel: %v, want invalid_vpn_config", err)
	}
	if running.Config != testVPNConfig {
		t.Error("the refused reload replaced the running tunnel's configuration")
	}
}

func TestWindowsFramingErrorMappingAndReloadStream(t *testing.T) {
	for _, raw := range []string{`{"ready":true,"extra":true}`, `{"ready":true} {"ready":false}`} {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(raw)))
		buf.WriteString(raw)
		var reply vpnReply
		if err := readFrame(&buf, &reply); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("ambiguous frame %q: got %v, want invalid_vpn_request", raw, err)
		}
	}
	for _, length := range []uint32{0, maxMessage + 1, 0xffffffff} {
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, length)
		var reply vpnReply
		if err := readFrame(&buf, &reply); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("invalid frame size %#x: got %v, want invalid_vpn_request", length, err)
		}
	}
	for name, data := range map[string][]byte{
		"eof":              nil,
		"truncated header": {1, 2},
		"truncated body":   makeRawFrame(t, 32, []byte(`{"ready":t`)),
	} {
		var reply vpnReply
		if err := readFrame(bytes.NewReader(data), &reply); err == nil || err.Error() != "invalid_vpn_request" {
			t.Fatalf("%s: got %v, want invalid_vpn_request", name, err)
		}
	}
	var oversizedDst bytes.Buffer
	if err := writeFrame(&oversizedDst, vpnReply{vpnReplyBase: vpnReplyBase{Adapter: strings.Repeat("a", maxMessage)}}); err == nil || err.Error() != "invalid_vpn_request" || oversizedDst.Len() != 0 {
		t.Fatalf("oversized write: err=%v written=%d", err, oversizedDst.Len())
	}
	// Reload failure reply keeps exact pre-refactor Windows JSON field order and leaves subsequent frames intact.
	reloadFailureBytes, err := json.Marshal(vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1", Error: "vpn_reload_restart"}})
	if err != nil {
		t.Fatal(err)
	}
	const wantReloadFailure = `{"ready":true,"adapter":"elarni-tun-1","error":"vpn_reload_restart"}`
	if string(reloadFailureBytes) != wantReloadFailure {
		t.Fatalf("windows reload reply bytes = %s, want %s", reloadFailureBytes, wantReloadFailure)
	}
	lostFailoverBytes, err := json.Marshal(vpnReply{vpnReplyBase: vpnReplyBase{Lost: true, Failover: &xray.FailoverStatus{Seq: 1, Active: "backup"}}})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Index(lostFailoverBytes, []byte(`"lost":true`)) > bytes.Index(lostFailoverBytes, []byte(`"failover":`)) {
		t.Fatalf("windows lost/failover field order drifted: %s", lostFailoverBytes)
	}
	var stream bytes.Buffer
	reason := ""
	failedReload := vpnReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: "vpn_reload_failed"}}
	followUp := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-tun-1"}, SystemDNS: &reason}
	if err := writeFrame(&stream, failedReload); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(&stream, followUp); err != nil {
		t.Fatal(err)
	}
	var gotReload, gotFollow vpnReply
	if err := readFrame(&stream, &gotReload); err != nil || gotReload.Ready || gotReload.Error != "vpn_reload_failed" {
		t.Fatalf("reload failure reply: %+v (%v)", gotReload, err)
	}
	if err := readFrame(&stream, &gotFollow); err != nil || !gotFollow.Ready || gotFollow.Adapter != "elarni-tun-1" || gotFollow.SystemDNS == nil || *gotFollow.SystemDNS != "" {
		t.Fatalf("follow-up reply after reload failure: %+v (%v)", gotFollow, err)
	}
	// Absent and explicit-null failover both decode cleanly in readVPNRequest and omit failover on handshake.
	for name, payload := range map[string]string{
		"absent": `{"configJSON":` + strconv.Quote(testVPNConfig) + `}`,
		"null":   `{"configJSON":` + strconv.Quote(testVPNConfig) + `,"failover":null}`,
	} {
		req, err := readVPNRequest(json.RawMessage(payload))
		if err != nil || req.Failover != nil {
			t.Fatalf("readVPNRequest(%s): req=%+v err=%v", name, req, err)
		}
		encoded, err := json.Marshal(req.handshake(""))
		if err != nil || bytes.Contains(encoded, []byte(`"failover"`)) {
			t.Fatalf("handshake(%s): %s (%v)", name, encoded, err)
		}
	}
}

// A reload that restores missing servers carries the failover status's restoreToken to the
// tunnel, which takes it as the same session.
func TestReloadCarriesTheRestoreToken(t *testing.T) {
	request := vpnRequest{Config: testVPNConfig, Failover: testFailoverSpec("a", "b"), RestoreToken: "token"}
	next := request.handshake("reload")
	if next.RestoreToken != "token" {
		t.Fatalf("handshake %+v", next)
	}
	running := vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Config: testVPNConfig, Failover: testFailoverSpec("a", "b")}}
	if _, err := reloadVPNTunnel(&running, vpnCommand{vpnHandshake: next}, "elarni-test"); errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("the token made another session: %v", err)
	}
}

// A start with a reserve policy has room for the core's start and the selector's first verdict,
// and the app's 120 s still holds the whole start.
func TestPolicyStartWaitHoldsTheVerdict(t *testing.T) {
	if vpnPolicyStartWait < 30*time.Second+xray.FailoverVerdictBudget()+5*time.Second ||
		vpnStartWriteWait+vpnPolicyStartWait >= 120*time.Second {
		t.Fatalf("start wait %s, verdict budget %s", vpnPolicyStartWait, xray.FailoverVerdictBudget())
	}
}

// Closing the broker pipe while a Windows VPN child waits on reserve qualification cancels
// startFailoverUntil promptly and lets childGuard release the DNS guard when kill switch is off.
func TestClosingPipeCancelsPendingFailoverAndReleasesDNSGuard(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			conn, err := silent.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
		}
	}()
	host, port, err := net.SplitHostPort(silent.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(
		`{"log":{"loglevel":"warning"},"outbounds":[{"tag":"a","protocol":"socks","settings":{"servers":[{"address":%q,"port":%s}]}},`+
			`{"tag":"r","protocol":"socks","settings":{"servers":[{"address":%q,"port":%s}]}}],`+
			`"routing":{"balancers":[{"tag":"elarni-failover","selector":["elarni-exact:a"]}],`+
			`"rules":[{"type":"field","network":"tcp,udp","balancerTag":"elarni-failover"}]}}`,
		host, port, host, port,
	)
	if err := xray.RunXrayFromJSON(config); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = xray.StopXray() }()

	spec := &xray.FailoverSpec{
		Balancer:  "elarni-failover",
		Members:   []string{"a", "r"},
		Reserve:   []string{"r"},
		Targets:   []xray.FailoverTarget{{URL: "https://127.0.0.1:" + port + "/204", ExpectedStatus: 204}},
		Transfers: []xray.FailoverTarget{{URL: "https://127.0.0.1:" + port + "/big"}},
	}
	closed := make(chan struct{})
	time.AfterFunc(40*time.Millisecond, func() { close(closed) })
	began := time.Now()
	ok, cancelled := startFailoverUntil(context.Background(), closed, spec)
	if ok || !cancelled {
		t.Fatalf("startFailoverUntil returned ok=%v cancelled=%v, want false/true", ok, cancelled)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Fatalf("startFailoverUntil waited %v after pipe closure", took)
	}
	if _, running := xray.ReadFailover(); running {
		t.Fatal("selector still running after cancelled startup")
	}
	released := 0
	guard := childGuard{installed: true, release: func() error { released++; return nil }}
	guard.ended(1, false)
	guard.settle()
	if released != 1 || guard.installed {
		t.Fatalf("DNS guard not released on cancelled start with kill switch off: released=%d installed=%v", released, guard.installed)
	}
}

// A quit sends a stop that releases and closes the pipe without waiting, so the child can end on the closed pipe
// with that stop unread: it lifts the kill switch it kept. A pipe that just closes keeps it, and so do a stop that
// holds, one of another version and one from before the last start.
func TestQuitReleasesTheChildsGuard(t *testing.T) {
	start, stop := vpnHandshake{Version: 1}, vpnHandshake{Version: 1, Action: "stop", Release: true}
	held, other := stop, stop
	held.Hold, other.Version = true, 2
	for name, test := range map[string]struct {
		frames []vpnHandshake
		lifts  bool
	}{
		"during a start":        {[]vpnHandshake{start, stop}, true},
		"between two tunnels":   {[]vpnHandshake{stop}, true},
		"lost app":              {nil, false},
		"lost app, start":       {[]vpnHandshake{start}, false},
		"lost app, later start": {[]vpnHandshake{stop, start}, false},
		"held":                  {[]vpnHandshake{held}, false},
		"of another version":    {[]vpnHandshake{other}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var pipe bytes.Buffer
			valid := 0
			for _, frame := range test.frames {
				if err := writeFrame(&pipe, frame); err != nil {
					t.Fatal(err)
				}
				if frame.Version == 1 {
					valid++
				}
			}
			commands, closed := make(chan vpnCommand, 2), make(chan struct{})
			var released atomic.Bool
			readVPNCommands(&pipe, commands, closed, &released)
			<-closed
			if len(commands) != valid || released.Load() != test.lifts {
				t.Fatalf("%d commands, released %v, want %d and %v", len(commands), released.Load(), valid, test.lifts)
			}
			lifted := 0
			guard := childGuard{installed: true, keep: true, release: func() error { lifted++; return nil }}
			guard.finish(released.Load())
			if guard.installed == test.lifts || (lifted == 1) != test.lifts {
				t.Fatalf("lifted %d times, still installed %v, want lifted %v", lifted, guard.installed, test.lifts)
			}
		})
	}
}

// A quit's stop does not land between a start and its geofiles, where the child would read it as part of a file.
func TestQuitLeavesAStartWhole(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	vpnBroker.Lock()
	vpnBroker.pipe = write
	vpnBroker.Unlock()
	t.Cleanup(func() {
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.quit = nil, false
		vpnBroker.Unlock()
		write.Close()
		read.Close()
	})
	received := make(chan vpnCommand, 2)
	go func() {
		defer close(received)
		for range 2 {
			command, err := readVPNCommand(read)
			if err != nil {
				return
			}
			received <- command
		}
	}()
	assets := map[string][]byte{"geoip.dat": bytes.Repeat([]byte{7}, 4096), "geosite.dat": {8, 9}}
	replies := make(chan vpnReply, 1)
	replies <- vpnReply{vpnReplyBase: vpnReplyBase{Ready: true}}
	input, answered := newPausedWriter(write), make(chan error, 1)
	go func() {
		_, _, err := sendVPNStart(input, replies, vpnHandshake{Version: 1}, assets)
		answered <- err
	}()
	released := input.quitBetween()
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if start := <-received; start.Action != "" || !bytes.Equal(start.assets["geoip.dat"], assets["geoip.dat"]) || !bytes.Equal(start.assets["geosite.dat"], assets["geosite.dat"]) {
		t.Fatalf("the start came as %q with other geofiles", start.Action)
	}
	if quit := <-received; quit.Action != "stop" || !quit.Release {
		t.Fatalf("the quit came as %+v", quit.vpnHandshake)
	}
	<-released
	// Nor does a start follow it: the end of the pipe would keep that one's kill switch.
	replies <- vpnReply{vpnReplyBase: vpnReplyBase{Ready: true}}
	if _, _, err := sendVPNStart(write, replies, vpnHandshake{Version: 1}, nil); err == nil || err.Error() != "cancelled" {
		t.Fatalf("a start after the quit: %v", err)
	}
}

func TestWindowsVPNPolicyCommandAndRequestValidation(t *testing.T) {
	// Valid control command passes readVPNCommand; disallowed method, assets, or config fail closed.
	var goodBuf bytes.Buffer
	if err := writeFrame(&goodBuf, vpnHandshake{Version: 1, Action: "control", Method: "readPolicyGroups", Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if cmd, err := readVPNCommand(&goodBuf); err != nil || cmd.Action != "control" || cmd.Method != "readPolicyGroups" {
		t.Fatalf("valid control readVPNCommand = %+v, %v", cmd, err)
	}
	for name, bad := range map[string]vpnHandshake{
		"disallowed method":   {Version: 1, Action: "control", Method: "importClientProfiles", Payload: json.RawMessage(`{}`)},
		"control with config": {Version: 1, Action: "control", Method: "readPolicyGroups", Config: testVPNConfig},
		"control with assets": {Version: 1, Action: "control", Method: "readPolicyGroups", Assets: map[string]int{"geoip.dat": 1}},
		"oversized payload":   {Version: 1, Action: "control", Method: "selectPolicyMember", Payload: json.RawMessage(`"` + strings.Repeat("a", maxControlPayloadBytes+1) + `"`)},
		"start with method":   {Version: 1, Action: "", Method: "readPolicyGroups", Config: testVPNConfig},
	} {
		var buf bytes.Buffer
		_ = writeFrame(&buf, bad)
		if _, err := readVPNCommand(&buf); err == nil {
			t.Errorf("%s: accepted invalid VPN control command", name)
		}
	}
	// Policy-marked VPN start without manifest fails closed before elevation.
	markedCfg, _ := json.Marshal(map[string]any{
		"inbounds":     []any{map[string]any{"protocol": "tun"}, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
		"outbounds":    []any{map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole"}},
		"elarniPolicy": map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"},
	})
	payload, _ := json.Marshal(map[string]any{"configJSON": string(markedCfg)})
	if _, err := readVPNRequest(payload); err == nil || err.Error() != "policy_invalid" {
		t.Fatalf("readVPNRequest without policyManifest = %v, want policy_invalid", err)
	}
}

// The broker forgets the old core's metrics and selector status when the reply of a switch arrives,
// before the new core's first event that the child wrote right behind it; the child reads a switch.
func TestVPNBrokerSwitchKeepsTheNewCoresFirstStatus(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan vpnReply, 1)
	old := xray.RuntimeMetrics{UplinkBytes: 7}
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.metrics = read, replies, false, &old
	vpnBroker.Unlock()
	relayFailover(&xray.FailoverStatus{Seq: 7, Since: 1, Active: "a"})
	done := make(chan struct{})
	go func() {
		defer close(done)
		readVPNReplies(read, replies)
	}()
	t.Cleanup(func() {
		write.Close()
		<-done
		read.Close()
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up, vpnBroker.metrics = nil, nil, false, false, nil
		vpnBroker.Unlock()
		relayFailover(nil)
	})
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-test", Switched: true}}); err != nil {
		t.Fatal(err)
	}
	if err := writeFrame(write, vpnReply{vpnReplyBase: vpnReplyBase{Failover: &xray.FailoverStatus{Seq: 1, Since: 2, Active: "b"}}}); err != nil {
		t.Fatal(err)
	}
	select {
	case reply := <-replies:
		if !reply.Switched || !reply.Ready {
			t.Fatalf("the reply came as %+v", reply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the switch's reply was not delivered")
	}
	for limit := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		relayedFailover.Lock()
		status := relayedFailover.status
		relayedFailover.Unlock()
		if status != nil && status.Active == "b" {
			break
		}
		if time.Now().After(limit) {
			t.Fatalf("the new core's status was dropped: %+v", status)
		}
	}
	if _, err := platformMetrics(); err == nil || !platformTunnelUp() {
		t.Fatal("the old core's metrics outlived the switch, or the tunnel was taken for gone")
	}
	var handshake bytes.Buffer
	if writeFrame(&handshake, vpnRequest{Config: testVPNConfig}.handshake("switch")) != nil {
		t.Fatal("write failed")
	}
	if command, err := readVPNCommand(&handshake); err != nil || command.Action != "switch" {
		t.Fatalf("the child read a switch as %+v (%v)", command.vpnHandshake, err)
	}
}

// The broker's answer to a switch names the session of the new core, which the app's checks go by.
func TestVPNSwitchAnswersTheNewCoresSession(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up, vpnBroker.assets = write, replies, false, true, ""
	vpnBroker.Unlock()
	t.Cleanup(func() {
		write.Close()
		read.Close()
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up = nil, nil, false, false
		vpnBroker.Unlock()
	})
	go func() {
		if command, err := readVPNCommand(read); err == nil && command.Action == "switch" {
			replies <- vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "elarni-test", Session: "switched-session", Switched: true}}
		} else {
			close(replies)
		}
	}()
	payload, _ := json.Marshal(map[string]any{"configJSON": testVPNConfig})
	data, err := switchVPN(payload)
	if err != nil || data.(map[string]any)["session"] != "switched-session" {
		t.Fatalf("the switch answered %v, %v", data, err)
	}
}

// The child's switch ends the mover's pass, then runs the other server's core over the adapter; the
// running request becomes the new one, so that later reloads compare with it. A request the tunnel
// cannot take is refused before either. A switch that hangs returns at once when the broker's pipe
// closes, so that the guard is settled long before the broker kills the child after 5 s.
func TestVPNChildSwitchTakesTheNewServer(t *testing.T) {
	core := switchCore
	t.Cleanup(func() { switchCore = core })
	var steps []string
	var answer error
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	switchCore = func(config string, started func()) error {
		steps = append(steps, "switch")
		if answer == errSwitchHangs {
			<-hang
		}
		if answer == nil {
			started()
		}
		return answer
	}
	stopMoves := func() { steps = append(steps, "moves") }
	running := vpnCommand{vpnHandshake: vpnHandshake{Version: 1, Config: testVPNConfig, Failover: testFailoverSpec("a", "b")}}
	const other = `{"inbounds":[{"protocol":"tun","settings":{}},{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"protocol":"freedom","tag":"proxy"},{"protocol":"freedom","tag":"direct"}]}`
	next := vpnCommand{vpnHandshake: vpnRequest{Config: other}.handshake("switch")}
	for name, asked := range map[string]vpnCommand{
		"Kill switch":           {vpnHandshake: vpnRequest{Config: other, RoutePolicy: &share.WindowsRoutePolicy{BlockWithoutVPN: true}}.handshake("switch")},
		"invalid configuration": {vpnHandshake: vpnRequest{Config: `{}`}.handshake("switch")},
	} {
		if got := switchVPNTunnel(&running, asked, "elarni-test", nil, stopMoves); got != switchRefused || len(steps) != 0 {
			t.Fatalf("%s: %v after %v", name, got, steps)
		}
	}
	for _, test := range []struct {
		answer error
		want   switchOutcome
	}{
		{fmt.Errorf("%w: xray_config_invalid", xray.ErrRestartNeeded), switchRefused},
		{errors.New("xray_start_failed"), switchFailed},
		{nil, switched},
	} {
		steps, answer = nil, test.answer
		if got := switchVPNTunnel(&running, next, "elarni-test", nil, stopMoves); got != test.want || fmt.Sprint(steps) != "[moves switch]" {
			t.Fatalf("%v: %v after %v", test.answer, got, steps)
		}
		if moved := running.Config == other && running.Failover == nil; moved != (test.want == switched) {
			t.Fatalf("%v: the running request is %+v", test.answer, running.vpnHandshake)
		}
	}
	reload := vpnCommand{vpnHandshake: vpnRequest{Config: other, RestoreToken: "token"}.handshake("reload")}
	if _, err := reloadVPNTunnel(&running, reload, "elarni-test"); errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("a reload after the switch: %v", err)
	}
	reload.Failover = testFailoverSpec("a", "b")
	if _, err := reloadVPNTunnel(&running, reload, "elarni-test"); !errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("a reload with the old server's failover: %v", err)
	}
	answer = errSwitchHangs
	closed := make(chan struct{})
	time.AfterFunc(50*time.Millisecond, func() { close(closed) })
	began := time.Now()
	if got := switchVPNTunnel(&running, next, "elarni-test", closed, func() {}); got != switchCut {
		t.Fatalf("a hung switch: %v", got)
	}
	if took := time.Since(began); took > time.Second {
		t.Fatalf("a hung switch returned after %v", took)
	}
}

var errSwitchHangs = errors.New("hangs")

// A switch whose frame was not written, or whose write stalls past the start's wait, ends the
// tunnel before it answers vpn_failed: the app takes the tunnel for ended, so the child must not
// keep running it. A configuration under the request's limits can grow past the frame's in JSON.
func TestVPNSwitchWithAnUnwrittenFrameEndsTheTunnel(t *testing.T) {
	prevWrite, prevReply := vpnStartWriteWait, vpnStartWait
	vpnStartWriteWait, vpnStartWait = 30*time.Millisecond, 30*time.Millisecond
	t.Cleanup(func() { vpnStartWriteWait, vpnStartWait = prevWrite, prevReply })
	for name, size := range map[string]int{"over the frame limit": maxMessage / 5, "stalled": 1 << 20} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		vpnBroker.Lock()
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up, vpnBroker.assets = write, make(chan vpnReply, 1), false, true, ""
		vpnBroker.Unlock()
		// Nothing reads the pipe until long after the write's wait, and a close may wait for the write.
		var stoppedFirst atomic.Bool
		noted := make(chan struct{})
		drained := time.AfterFunc(time.Second, func() {
			vpnBroker.Lock()
			stoppedFirst.Store(vpnBroker.closed)
			vpnBroker.Unlock()
			close(noted)
			_, _ = io.Copy(io.Discard, read)
		})
		config := strings.Replace(testVPNConfig, `"tag":"direct"}`, `"tag":"direct"},{"protocol":"freedom","tag":"`+strings.Repeat("<", size)+`"}`, 1)
		payload, _ := json.Marshal(map[string]any{"configJSON": config})
		_, err = switchVPN(payload)
		if !drained.Stop() {
			<-noted
			if !stoppedFirst.Load() {
				t.Errorf("%s: the write was not bounded", name)
			}
		}
		vpnBroker.Lock()
		closed, pipe := vpnBroker.closed, vpnBroker.pipe
		vpnBroker.pipe, vpnBroker.replies, vpnBroker.closed, vpnBroker.up = nil, nil, false, false
		vpnBroker.Unlock()
		read.Close()
		if err == nil || err.Error() != "vpn_failed" || !closed || pipe != nil {
			t.Fatalf("%s: %v, transport closed %v", name, err, closed && pipe == nil)
		}
	}
}
