//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/flightrecorder"
	features_dns "github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Elarni: the Windows calls behind System DNS in the VPN worker (windows_system_dns.go): reading
// the physical network's servers and Windows' encrypted DNS settings, and DnsQueryRaw.

// newWindowsSystemDNS is System DNS for a tunnel; protected are the routes the guard blocks every
// connection to off the tunnel. guard lets Windows' own resolver out for each of its questions.
func newWindowsSystemDNS(protected []netip.Prefix, guard *tunnelDNSGuard) *windowsSystemDNS {
	return &windowsSystemDNS{
		read: func() windowsDNSFacts { return readWindowsDNSFacts(protected) },
		native: func(ctx context.Context, query []byte, index uint32, adapter string) ([]byte, error) {
			done, err := guard.ask(index, adapter)
			if err != nil {
				return nil, err
			}
			defer done()
			if err := ctx.Err(); err != nil { // Windows can take longer over the guard than a question may.
				return nil, err
			}
			return dnsQueryRaw(ctx, query, index)
		},
		servers:  physicalServerResolver,
		register: features_dns.SetSystemResolver,
		now:      time.Now,
		// No longer than the physical snapshot's own.
		ttl: 5 * time.Second,
	}
}

// physicalServerResolver asks P's servers over the worker's sockets, bound to P; the guard lets
// them out. check is asked before each socket is used.
func physicalServerResolver(index uint32, servers []netip.Addr, check func() error) (features_dns.SystemResolver, func(), error) {
	list := make([]string, len(servers))
	for i, server := range servers {
		list[i] = netip.AddrPortFrom(server, 53).String()
	}
	return libdns.NewServerSystemResolver(strings.Join(list, ","), physicalServerControl(index, check))
}

// physicalServerControl binds a socket to one of P's servers to P, the interface index, whatever
// route another adapter has to the server: the question leaves only by the network whose DNS
// settings were read. A socket that cannot be bound there is not used. A loopback server (a local
// resolver Windows sends P's DNS to) is asked unbound, as physicalNetwork.bind leaves it.
//
// check comes first and a socket it fails is not used: IP_UNICAST_IF takes an index that names no
// adapter any more, or another one, and the question would leave by some other network. The facts
// check reads again name P's adapter (up, by its GUID) and Windows' DNS settings for it.
func physicalServerControl(index uint32, check func() error) func(network, address string, conn syscall.RawConn) error {
	return func(_, address string, conn syscall.RawConn) error {
		if err := check(); err != nil {
			return err
		}
		target, err := netip.ParseAddrPort(address)
		if err != nil {
			return err
		}
		ip := target.Addr().Unmap()
		if ip.IsLoopback() {
			return nil
		}
		var socketError error
		if err := conn.Control(func(fd uintptr) {
			// IPV6_UNICAST_IF takes the index in host byte order, IP_UNICAST_IF in network byte order.
			if ip.Is6() {
				socketError = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, 31, int(index))
			} else {
				socketError = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, index))))
			}
		}); err != nil {
			return err
		}
		return socketError
	}
}

// Where Windows keeps its encrypted DNS settings; each was found on Windows 11 26200 by changing
// it with netsh and reading the registry before and after (TASK record, W0 probe results).
const (
	dnsClientParameters  = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`
	dnsClientInterfaces  = `SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters`
	dnsClientPolicy      = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`
	dnsEncryptionEntries = dnsClientParameters + `\DohWellKnownServers`
	dnsZeroTrust         = dnsClientParameters + `\ZTDNS`
)

func readWindowsDNSFacts(protected []netip.Prefix) windowsDNSFacts {
	// The generation first: a move while the rest is read leaves these facts on the older one.
	facts := windowsDNSFacts{protected: protected, native: dnsQueryRawAvailable(), path: internet.PathGeneration()}
	indexes := physicalNetwork.defaults()
	facts.index = indexes[0]
	if facts.index == 0 {
		facts.index = indexes[1]
	}
	if facts.index == 0 {
		return facts
	}
	guid, servers, err := physicalDNSServers(facts.index)
	facts.servers = servers
	if guid != nil {
		facts.adapter = guid.String()
	}
	unread := err != nil
	var known bool
	if facts.policy, known = readPolicy(); !known {
		unread = true
	}
	if facts.encryptedServers, known = readEncryptionEntries(); !known {
		unread = true
	}
	if facts.discovery, known = readDiscovery(); !known {
		unread = true
	}
	if facts.interfaceEncryption, known = readInterfaceEncryption(guid); !known {
		unread = true
	}
	if facts.rules, known = readNameRules(); !known {
		unread = true
	}
	facts.unread = unread
	if flightrecorder.Enabled() {
		route, reason := facts.route("")
		flightrecorder.Record(flightrecorder.Event{Name: "windows_system_dns", Code: route.String() + reason, Values: map[string]int64{
			"interface_index": int64(facts.index), "servers": int64(len(facts.servers)), "unread": boolValue(unread), "rules": int64(len(facts.rules))}})
	}
	return facts
}

func boolValue(value bool) int64 {
	if value {
		return 1
	}
	return 0
}

// physicalDNSServers are the DNS servers of the interface with index, as readPhysicalDNSServers
// filters them, and the interface's GUID.
func physicalDNSServers(index uint32) (*windows.GUID, []netip.Addr, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil, nil, err
	}
	for _, adapter := range adapters {
		// An adapter that is not up carries nothing: its index is as good as gone.
		if adapter.IfIndex != index && adapter.IPv6IfIndex != index || adapter.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		guid, err := windows.GUIDFromString(adapter.AdapterName())
		if err != nil {
			return nil, nil, err
		}
		var servers []netip.Addr
		for dns := adapter.FirstDNSServerAddress; dns != nil; dns = dns.Next {
			address, ok := netip.AddrFromSlice(dns.Address.IP())
			if !ok {
				continue
			}
			address = address.Unmap()
			if address.IsUnspecified() || address.IsMulticast() || siteLocal.Contains(address) || address.String() == share.TunDNS4 || address.String() == share.TunDNS6 {
				continue
			}
			if address.Is6() && address.IsLinkLocalUnicast() {
				address = address.WithZone(strconv.Itoa(int(adapter.IPv6IfIndex)))
			}
			servers = append(servers, address)
		}
		return &guid, servers, nil
	}
	return nil, nil, errors.New("physical interface not found")
}

// readDWORD reads a DWORD value; absent (key or value) reads as 0. known is false on any other
// failure or another value type.
func readDWORD(path, name string) (value uint32, known bool) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, true
	}
	if err != nil {
		return 0, false
	}
	defer key.Close()
	number, kind, err := key.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, true
	}
	if err != nil || kind != registry.DWORD {
		return 0, false
	}
	return uint32(number), true
}

// readPolicy is DoHPolicy of the DNS Client policy (DnsClient.admx): 1 prohibit, 2 allow,
// 3 require encryption.
func readPolicy() (uint32, bool) {
	policy, known := readDWORD(dnsClientPolicy, "DoHPolicy")
	return policy, known && policy <= 3
}

// readEncryptionEntries are the servers with a DoH template or a DoT host: netsh dns add
// encryption and Add-DnsClientDohServerAddress write them, and Windows ships some. An entry counts
// whatever its flags say.
func readEncryptionEntries() ([]netip.Addr, bool) {
	return readEncryptionEntriesAt(registry.LOCAL_MACHINE, dnsEncryptionEntries)
}

// readEncryptionEntriesAt reads the entries under root\path: each server's key that holds a value
// or a key. netsh dns delete encryption leaves the server's key empty, and Windows then no longer
// lists it.
func readEncryptionEntriesAt(root registry.Key, path string) ([]netip.Addr, bool) {
	key, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	defer key.Close()
	names, err := key.ReadSubKeyNames(-1)
	if err != nil {
		return nil, false
	}
	servers := make([]netip.Addr, 0, len(names))
	for _, name := range names {
		content, known := keyHasContentAt(root, path+`\`+name, nil)
		if !known {
			return nil, false
		}
		if !content {
			continue
		}
		address, err := netip.ParseAddr(name)
		if err != nil {
			return nil, false
		}
		servers = append(servers, address.Unmap().WithZone(""))
	}
	return servers, true
}

// readDiscovery: Windows may find an encrypted resolver for a plaintext server through DDR
// (EnableDdr, netsh dns set global ddr=yes) or DNR (EnableDnr), or apply Zero Trust DNS.
func readDiscovery() (bool, bool) {
	ddr, ddrKnown := readDWORD(dnsClientParameters, "EnableDdr")
	dnr, dnrKnown := readDWORD(dnsClientParameters, "EnableDnr")
	zeroTrust, zeroTrustKnown := keyHasContent(dnsZeroTrust, nil)
	return ddr != 0 || dnr != 0 || zeroTrust, ddrKnown && dnrKnown && zeroTrustKnown
}

// keyHasContent reports whether a key under HKLM has a subkey or a value other than the allowed
// ones.
func keyHasContent(path string, allowed func(name string, key registry.Key) bool) (bool, bool) {
	return keyHasContentAt(registry.LOCAL_MACHINE, path, allowed)
}

func keyHasContentAt(root registry.Key, path string, allowed func(name string, key registry.Key) bool) (bool, bool) {
	key, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return false, true
	}
	if err != nil {
		return false, false
	}
	defer key.Close()
	info, err := key.Stat()
	if err != nil {
		return false, false
	}
	if info.SubKeyCount > 0 {
		return true, true
	}
	names, err := key.ReadValueNames(-1)
	if err != nil {
		return false, false
	}
	for _, name := range names {
		if allowed == nil || !allowed(name, key) {
			return true, true
		}
	}
	return false, true
}

// readInterfaceEncryption: P has an encrypted DNS setting of its own. DDR on the interface is
// EncryptedDnsAdapterFlags (netsh dns set interface ddr=yes); its 0 is the only value accepted, and
// anything else under the interface's DNS Client parameters counts (the Settings app's DoH
// choices). GetInterfaceDnsSettings shows DoH and DoT server properties.
func readInterfaceEncryption(guid *windows.GUID) (bool, bool) {
	if guid == nil {
		return false, false
	}
	content, known := keyHasContent(dnsClientInterfaces+`\`+guid.String(), func(name string, key registry.Key) bool {
		if !strings.EqualFold(name, "EncryptedDnsAdapterFlags") {
			return false
		}
		value, kind, err := key.GetIntegerValue(name)
		return err == nil && kind == registry.DWORD && value == 0
	})
	if !known || content {
		return content, known
	}
	return interfaceDNSProperties(*guid)
}

// DNS_INTERFACE_SETTINGS3 (netioapi.h).
type dnsInterfaceSettings3 struct {
	version                     uint32
	flags                       uint64
	domain                      *uint16
	nameServer                  *uint16
	searchList                  *uint16
	registrationEnabled         uint32
	registerAdapterName         uint32
	enableLLMNR                 uint32
	queryAdapterName            uint32
	profileNameServer           *uint16
	disableUnconstrainedQueries uint32
	supplementalSearchList      *uint16
	serverProperties            uint32
	serverPropertyList          uintptr
	profileServerProperties     uint32
	profileServerPropertyList   uintptr
}

const (
	dnsInterfaceSettingsVersion3 = 3
	// The first build with DNS_INTERFACE_SETTINGS3 (its Microsoft Learn page); before it Windows
	// has no DoH or DoT server properties, and Windows 10 19045 refuses the version.
	dnsInterfaceSettings3Build = 19645
	dnsSettingIPv6             = 0x0001
	dnsSettingDoH              = 0x1000
	dnsSettingDoHProfile       = 0x2000
)

var (
	iphlpapi                     = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetInterfaceDnsSettings  = iphlpapi.NewProc("GetInterfaceDnsSettings")
	procFreeInterfaceDnsSettings = iphlpapi.NewProc("FreeInterfaceDnsSettings")
)

// interfaceDNSProperties reports DoH or DoT server properties on P (IPv4 and IPv6).
func interfaceDNSProperties(guid windows.GUID) (bool, bool) {
	if windows.RtlGetVersion().BuildNumber < dnsInterfaceSettings3Build {
		// No DoH or DoT server properties on this build; its encryption entries were read.
		return false, true
	}
	if procGetInterfaceDnsSettings.Find() != nil || procFreeInterfaceDnsSettings.Find() != nil {
		// The build has them, but they cannot be read here.
		return false, false
	}
	for _, flags := range []uint64{0, dnsSettingIPv6} {
		settings := &dnsInterfaceSettings3{version: dnsInterfaceSettingsVersion3, flags: flags}
		var status uintptr
		// The GUID is passed by value: by reference on amd64, in two registers on arm64.
		switch runtime.GOARCH {
		case "amd64":
			status, _, _ = procGetInterfaceDnsSettings.Call(uintptr(unsafe.Pointer(&guid)), uintptr(unsafe.Pointer(settings)))
		case "arm64":
			words := (*[2]uintptr)(unsafe.Pointer(&guid))
			status, _, _ = procGetInterfaceDnsSettings.Call(words[0], words[1], uintptr(unsafe.Pointer(settings)))
		default:
			return false, false
		}
		if status != 0 {
			return false, false
		}
		found := settings.serverProperties > 0 || settings.profileServerProperties > 0 || settings.flags&(dnsSettingDoH|dnsSettingDoHProfile) != 0
		procFreeInterfaceDnsSettings.Call(uintptr(unsafe.Pointer(settings)))
		if found {
			return true, true
		}
	}
	return false, true
}

// readNameRules are the namespaces of every name rule (NRPT), whatever the rule does: a rule that
// cannot be read covers every name.
func readNameRules() ([]string, bool) {
	var namespaces []string
	for _, path := range nameRuleKeys {
		root, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.ENUMERATE_SUB_KEYS)
		if errors.Is(err, registry.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, false
		}
		rules, err := root.ReadSubKeyNames(-1)
		if err != nil {
			root.Close()
			return nil, false
		}
		for _, rule := range rules {
			key, err := registry.OpenKey(root, rule, registry.QUERY_VALUE)
			if err != nil {
				namespaces = append(namespaces, ".")
				continue
			}
			names, _, err := key.GetStringsValue("Name")
			key.Close()
			if err != nil || len(names) == 0 {
				names = []string{"."}
			}
			namespaces = append(namespaces, names...)
		}
		root.Close()
	}
	return namespaces, true
}

// DnsQueryRaw (windns.h). The layouts are the x64 and arm64 ones (sizes pinned by a test).
type dnsQueryRawRequest struct {
	version           uint32
	resultsVersion    uint32
	queryRawSize      uint32
	queryRaw          *byte
	queryName         *uint16
	queryType         uint16
	queryOptions      uint64
	interfaceIndex    uint32
	completion        uintptr
	context           uintptr
	queryRawOptions   uint64
	customServersSize uint32
	customServers     uintptr
	protocol          uint32
	sourceAddress     [32]byte
}

type dnsQueryRawResult struct {
	version         uint32
	queryStatus     uint32
	queryOptions    uint64
	queryRawOptions uint64
	responseFlags   uint64
	responseSize    uint32
	response        *byte
	records         uintptr
	protocol        uint32
	sourceAddress   [32]byte
}

type dnsQueryRawCancel struct{ reserved [4]uint64 }

const (
	dnsQueryRawVersion1        = 1
	dnsQueryRawResultsVersion1 = 1
	dnsProtocolTCP             = 2
	// DNS_QUERY_BYPASS_CACHE | DNS_QUERY_NO_MULTICAST, as measured in W0.
	dnsQueryRawOptions = 0x8 | 0x800
)

var (
	dnsapi                = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsQueryRaw       = dnsapi.NewProc("DnsQueryRaw")
	procDnsCancelQueryRaw = dnsapi.NewProc("DnsCancelQueryRaw")
	procDnsQueryRawFree   = dnsapi.NewProc("DnsQueryRawResultFree")
	dnsQueryRawCallback   = sync.OnceValue(func() uintptr { return windows.NewCallback(dnsQueryRawCompleted) })
	dnsQueryRawCalls      sync.Map // id -> *dnsQueryRawCall
	dnsQueryRawNextID     atomic.Uintptr
	errNoNativeReply      = errors.New("DnsQueryRaw gave no answer")
)

// dnsQueryRawAvailable: DnsQueryRaw and its companions exist, on a layout the structures match.
func dnsQueryRawAvailable() bool {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		return false
	}
	return procDnsQueryRaw.Find() == nil && procDnsCancelQueryRaw.Find() == nil && procDnsQueryRawFree.Find() == nil
}

// dnsQueryRawCall is one query; Windows writes to request, cancel and query until the callback
// ran, so they stay reachable from dnsQueryRawCalls until then.
type dnsQueryRawCall struct {
	request dnsQueryRawRequest
	cancel  dnsQueryRawCancel
	query   []byte
	done    chan dnsQueryRawOutcome
}

type dnsQueryRawOutcome struct {
	status   uint32
	protocol uint32
	reply    []byte
}

func dnsQueryRawCompleted(context uintptr, result *dnsQueryRawResult) uintptr {
	var outcome dnsQueryRawOutcome
	if result != nil {
		outcome.status, outcome.protocol = result.queryStatus, result.protocol
		if result.response != nil && result.responseSize > 0 {
			outcome.reply = append([]byte(nil), unsafe.Slice(result.response, result.responseSize)...)
		}
		procDnsQueryRawFree.Call(uintptr(unsafe.Pointer(result)))
	}
	if call, ok := dnsQueryRawCalls.LoadAndDelete(context); ok {
		call.(*dnsQueryRawCall).done <- outcome
	}
	return 0
}

// dnsQueryRaw asks Windows' own resolver for query on the interface index: the DNS Client
// service applies its DoH and DoT settings and name rules. TCP framing, so Windows returns a whole
// answer whatever the transport it chose. It returns when ctx ends at the latest; the query is then
// cancelled.
func dnsQueryRaw(ctx context.Context, query []byte, index uint32) ([]byte, error) {
	if !dnsQueryRawAvailable() {
		return nil, errSystemDNSUnavailable
	}
	if len(query) > 0xffff {
		return nil, errors.New("DNS query too long")
	}
	call := &dnsQueryRawCall{done: make(chan dnsQueryRawOutcome, 1)}
	call.query = binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(query)), uint16(len(query)))
	call.query = append(call.query, query...)
	id := dnsQueryRawNextID.Add(1)
	call.request = dnsQueryRawRequest{
		version: dnsQueryRawVersion1, resultsVersion: dnsQueryRawResultsVersion1,
		queryRawSize: uint32(len(call.query)), queryRaw: &call.query[0],
		queryOptions: dnsQueryRawOptions, interfaceIndex: index,
		completion: dnsQueryRawCallback(), context: id, protocol: dnsProtocolTCP,
	}
	dnsQueryRawCalls.Store(id, call)
	status, _, _ := procDnsQueryRaw.Call(uintptr(unsafe.Pointer(&call.request)), uintptr(unsafe.Pointer(&call.cancel)))
	if status != uintptr(windows.DNS_REQUEST_PENDING) {
		// Without a pending query there is no callback to wait for.
		dnsQueryRawCalls.Delete(id)
		return nil, syscall.Errno(status)
	}
	var outcome dnsQueryRawOutcome
	select {
	case outcome = <-call.done:
	case <-ctx.Done():
		// The callback still comes (with ERROR_CANCELLED) and releases the call.
		procDnsCancelQueryRaw.Call(uintptr(unsafe.Pointer(&call.cancel)))
		return nil, ctx.Err()
	}
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{Name: "windows_system_dns_native", Values: map[string]int64{"status": int64(outcome.status), "protocol": int64(outcome.protocol)}})
	}
	// A negative answer comes with its status and the reply; the core reads the reply's rcode.
	if len(outcome.reply) < 2 {
		if outcome.status != 0 {
			return nil, syscall.Errno(outcome.status)
		}
		return nil, errNoNativeReply
	}
	size := int(binary.BigEndian.Uint16(outcome.reply))
	if size != len(outcome.reply)-2 {
		return nil, errNoNativeReply
	}
	return outcome.reply[2:], nil
}
