//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// An encryption entry counts when its key holds something: netsh dns delete encryption leaves the
// server's key empty, and Windows no longer lists the server (measured on Windows 11 26200).
func TestEncryptionEntriesAreKeysWithContent(t *testing.T) {
	path := `Software\ElarniTest-` + strconv.FormatInt(time.Now().UnixNano(), 36)
	t.Cleanup(func() { deleteTestKey(t, path) })
	create := func(name string) registry.Key {
		t.Helper()
		key, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\`+name, registry.ALL_ACCESS)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	doh := create("192.0.2.1")
	doh.SetStringValue("Template", "https://dns.example/dns-query")
	doh.Close()
	create("192.0.2.2").Close() // left by netsh dns delete encryption
	dot := create("2001:db8::3")
	dot.SetDWordValue("DotPort", 853)
	dot.Close()
	nested := create(`192.0.2.4\Unknown`)
	nested.Close()
	servers, known := readEncryptionEntriesAt(registry.CURRENT_USER, path)
	want := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("192.0.2.4")}
	slices.SortFunc(servers, netip.Addr.Compare)
	slices.SortFunc(want, netip.Addr.Compare)
	if !known || !slices.Equal(servers, want) {
		t.Fatalf("entries %v (known %v), want %v", servers, known, want)
	}
	// A name this code cannot read as an address makes the entries unknown, so nothing counts as
	// plaintext.
	odd := create("dns.example")
	odd.SetStringValue("Template", "https://dns.example/dns-query")
	odd.Close()
	if _, known := readEncryptionEntriesAt(registry.CURRENT_USER, path); known {
		t.Fatal("an entry that is not an address was taken as read")
	}
	if servers, known := readEncryptionEntriesAt(registry.CURRENT_USER, path+`\absent`); !known || len(servers) != 0 {
		t.Fatalf("no entries read as %v (known %v)", servers, known)
	}
}

// Each Windows build reads the DNS settings of its own interfaces: one without the DoH and DoT
// server properties (DNS_INTERFACE_SETTINGS3, from build 19645) has none to report, which is not
// a failed read. A failed read would treat every network as encrypted (measured on Windows 10 19045).
func TestInterfaceDNSPropertiesAreReadOnThisWindows(t *testing.T) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, adapter := range adapters {
		if adapter.OperStatus != winipcfg.IfOperStatusUp || adapter.IfType == winipcfg.IfTypeSoftwareLoopback {
			continue
		}
		guid, err := windows.GUIDFromString(adapter.AdapterName())
		if err != nil {
			t.Fatal(err)
		}
		if _, known := interfaceDNSProperties(guid); !known {
			t.Errorf("the DNS settings of %s (build %d) were not read", adapter.FriendlyName(), windows.RtlGetVersion().BuildNumber)
		}
		read++
	}
	if read == 0 {
		t.Skip("no interface is up")
	}
}

// A build with DoH and DoT server properties whose settings API cannot be found has not shown that P
// has none: the network counts as encrypted. Below that build there are none to read.
func TestAMissingInterfaceSettingsAPIIsNoRead(t *testing.T) {
	below := windows.RtlGetVersion().BuildNumber < dnsInterfaceSettings3Build
	for _, proc := range []**windows.LazyProc{&procGetInterfaceDnsSettings, &procFreeInterfaceDnsSettings} {
		saved := *proc
		*proc = iphlpapi.NewProc("ElarniNoSuchProcedure")
		found, known := interfaceDNSProperties(windows.GUID{})
		*proc = saved
		if found || known != below {
			t.Errorf("build %d without %s: found %v, read %v; want read only below build %d",
				windows.RtlGetVersion().BuildNumber, saved.Name, found, known, dnsInterfaceSettings3Build)
		}
	}
}

// P's servers are asked on P alone: a more specific route to a server on another adapter does not
// carry the question, so it never leaves by a network whose DNS settings were not read.
func TestPhysicalServerSocketsStayOnTheNetwork(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var p, other uint32
	for _, iface := range interfaces {
		addresses, _ := iface.Addrs()
		switch {
		case iface.Flags&net.FlagLoopback != 0:
			other = uint32(iface.Index)
		case p == 0 && iface.Flags&net.FlagUp != 0 && len(addresses) > 0:
			p = uint32(iface.Index)
		}
	}
	if p == 0 || other == 0 {
		t.Skip("no physical or loopback interface")
	}
	luid := func(index uint32) winipcfg.LUID {
		value, err := winipcfg.LUIDFromIndex(index)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	saved := physicalNetwork.snapshot.Load()
	t.Cleanup(func() {
		physicalNetwork.snapshot.Store(saved)
		physicalNetwork.dirty.Store(true)
	})
	physicalNetwork.dirty.Store(false)
	physicalNetwork.snapshot.Store(&physicalNetworkSnapshot{captured: time.Now(), routes: []physicalRoute{
		{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: p, metric: 25, luid: luid(p)},
		{prefix: netip.MustParsePrefix("192.0.2.0/24"), index: other, metric: 1, luid: luid(other)},
	}})
	for _, server := range []string{"192.0.2.7:53", "198.51.100.7:53"} {
		conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := conn.(*net.UDPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if err := physicalServerControl(p, func() error { return nil })("udp", server, raw); err != nil {
			t.Fatalf("%s: %v", server, err)
		}
		bound, ok := boundInterface(raw, false)
		conn.Close()
		if !ok || bound != p {
			t.Errorf("a question to %s leaves by interface %d, not P (%d)", server, bound, p)
		}
	}
}

// A socket is used only while the facts are still those read: once P's adapter is gone, down or
// replaced (its index would then name no network, or another), the socket is refused unbound.
func TestAPhysicalServerSocketIsRefusedOnceTheFactsChanged(t *testing.T) {
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*net.UDPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	control := physicalServerControl(1, func() error { return errSystemDNSChanged })
	for _, server := range []string{"192.0.2.7:53", "127.0.0.1:53"} {
		if err := control("udp", server, raw); !errors.Is(err, errSystemDNSChanged) {
			t.Errorf("%s: the socket was prepared: %v", server, err)
		}
	}
	if bound, ok := boundInterface(raw, false); ok && bound != 0 {
		t.Errorf("the refused socket was bound to interface %d", bound)
	}
}

// The facts name P's adapter by its GUID, and an index that names no adapter that is up is not
// read: both change the signature a plaintext socket is checked against.
func TestWindowsDNSFactsNameTheAdapterThatIsUp(t *testing.T) {
	facts := readWindowsDNSFacts(nil)
	if facts.index == 0 {
		t.Skip("no physical default route")
	}
	if facts.adapter == "" {
		t.Errorf("the facts of interface %d name no adapter", facts.index)
	}
	if luid, err := adapterLUID(facts.index, facts.adapter); err != nil || luid == 0 {
		t.Errorf("the guard finds LUID %d for the adapter of the facts: %v", luid, err)
	}
	if _, err := adapterLUID(facts.index, windows.GUID{Data1: 1}.String()); !errors.Is(err, errSystemDNSChanged) {
		t.Errorf("the index of another adapter passed: %v", err)
	}
	if guid, servers, err := physicalDNSServers(0x7ffffff0); err == nil {
		t.Errorf("an index no adapter has was read: %v %v", guid, servers)
	}
}

func deleteTestKey(t *testing.T, path string) {
	key, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return
	}
	names, _ := key.ReadSubKeyNames(-1)
	key.Close()
	for _, name := range names {
		deleteTestKey(t, path+`\`+name)
	}
	if err := registry.DeleteKey(registry.CURRENT_USER, path); err != nil {
		t.Errorf("leaving test key %s: %v", path, err)
	}
}

// The DnsQueryRaw structures as windns.h lays them out on x64 and arm64.
func TestDnsQueryRawStructuresMatchWindows(t *testing.T) {
	var request dnsQueryRawRequest
	var result dnsQueryRawResult
	sizes := []struct {
		name      string
		got, want uintptr
	}{
		{"DNS_QUERY_RAW_REQUEST", unsafe.Sizeof(request), 136},
		{"request.queryOptions", unsafe.Offsetof(request.queryOptions), 40},
		{"request.interfaceIndex", unsafe.Offsetof(request.interfaceIndex), 48},
		{"request.queryCompletionCallback", unsafe.Offsetof(request.completion), 56},
		{"request.protocol", unsafe.Offsetof(request.protocol), 96},
		{"request.maxSa", unsafe.Offsetof(request.sourceAddress), 100},
		{"DNS_QUERY_RAW_RESULT", unsafe.Sizeof(result), 96},
		{"result.queryRawResponseSize", unsafe.Offsetof(result.responseSize), 32},
		{"result.queryRawResponse", unsafe.Offsetof(result.response), 40},
		{"result.protocol", unsafe.Offsetof(result.protocol), 56},
		{"DNS_QUERY_RAW_CANCEL", unsafe.Sizeof(dnsQueryRawCancel{}), 32},
	}
	for _, size := range sizes {
		if size.got != size.want {
			t.Errorf("%s: %d, want %d", size.name, size.got, size.want)
		}
	}
}

func localhostQuery(t *testing.T) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x6262, RecursionDesired: true})
	b.StartQuestions()
	if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("localhost."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatal(err)
	}
	query, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// Windows answers localhost itself, without a network: the whole path through DnsQueryRaw, its
// callback and the TCP framing, under the query's ID.
func TestDnsQueryRawAsksWindows(t *testing.T) {
	if !dnsQueryRawAvailable() {
		t.Skip("DnsQueryRaw is not on this Windows build")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply, err := dnsQueryRaw(ctx, localhostQuery(t), physicalNetwork.defaults()[0])
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || header.ID != 0x6262 || header.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("reply %+v: %v", header, err)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		t.Fatal(err)
	}
	answer, err := parser.AnswerHeader()
	if err != nil || answer.Type != dnsmessage.TypeA {
		t.Fatalf("no A answer: %v", err)
	}
	if a, err := parser.AResource(); err != nil || a.A != [4]byte{127, 0, 0, 1} {
		t.Fatalf("got %v: %v", a.A, err)
	}
}

// A question whose time ran out while the guard was opened for it is not put to Windows any more.
func TestDnsQueryRawIsNotAskedAfterItsTime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	closed := false
	guard := &tunnelDNSGuard{placed: true,
		luid: func(uint32, string) (uint64, error) { return 1, nil },
		open: func(uint64) (func(), error) { cancel(); return func() { closed = true }, nil }}
	asked := dnsQueryRawNextID.Load()
	if _, err := newWindowsSystemDNS(nil, guard).native(ctx, localhostQuery(t), physicalNetwork.defaults()[0], ""); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	if dnsQueryRawNextID.Load() != asked || !closed {
		t.Errorf("Windows was asked %d times, the guard closed again: %v", dnsQueryRawNextID.Load()-asked, closed)
	}
}

// A query whose caller gave up returns at once, and Windows' callback for it still releases it.
func TestDnsQueryRawEndsWithTheCaller(t *testing.T) {
	if !dnsQueryRawAvailable() {
		t.Skip("DnsQueryRaw is not on this Windows build")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	if _, err := dnsQueryRaw(ctx, localhostQuery(t), physicalNetwork.defaults()[0]); err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("took %v", elapsed)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		open := 0
		dnsQueryRawCalls.Range(func(any, any) bool { open++; return true })
		if open == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d queries were never released", open)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
