//go:build windows

package main

// WFP ABI declarations follow fwpmtypes.h and WireGuard's MIT-licensed Windows
// bindings (Copyright 2019-2026 WireGuard LLC).
import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/proxy/tun"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

var siteLocal = netip.MustParsePrefix("fec0::/10")

// adapterDNSServers are the adapter's own DNS servers: without the tunnel's, and a link-local one with its zone.
func adapterDNSServers(adapter *winipcfg.IPAdapterAddresses) (servers []netip.Addr) {
	for dns := adapter.FirstDNSServerAddress; dns != nil; dns = dns.Next {
		address, ok := netip.AddrFromSlice(dns.Address.IP())
		if !ok {
			continue
		}
		address = address.Unmap()
		// Windows lists deprecated site-local placeholders on interfaces without IPv6
		// DNS; Go's own resolver skips fec0::/10 too.
		if address.IsUnspecified() || address.IsMulticast() || siteLocal.Contains(address) || address.String() == share.TunDNS4 || address.String() == share.TunDNS6 {
			continue
		}
		if address.Is6() && address.IsLinkLocalUnicast() {
			address = address.WithZone(strconv.Itoa(int(adapter.IPv6IfIndex)))
		}
		servers = append(servers, address)
	}
	return servers
}

// Only the helper's system resolver changes. Windows applications still query
// the TUN, and explicit profile DNS servers keep their configured routing.
func readPhysicalDNSServers() ([]string, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagDefault)
	if err != nil {
		if flightrecorder.Enabled() {
			flightrecorder.Record(flightrecorder.Event{Name: "windows_dns_servers", Code: "enumeration_failed"})
		}
		return nil, errors.New("dns_unavailable")
	}
	servers := []string{}
	seen := map[string]bool{}
	for _, adapter := range adapters {
		if adapter.OperStatus != winipcfg.IfOperStatusUp || isTunnelInterface(adapter.LUID, adapter.FriendlyName()) {
			continue
		}
		for _, address := range adapterDNSServers(adapter) {
			server := net.JoinHostPort(address.String(), "53")
			if !seen[server] {
				servers = append(servers, server)
				seen[server] = true
			}
		}
	}
	if flightrecorder.Enabled() {
		code := "ok"
		if len(servers) == 0 {
			code = "physical_dns_unavailable"
		}
		flightrecorder.Record(flightrecorder.Event{Name: "windows_dns_servers", Code: code, Values: map[string]int64{"servers": int64(len(servers))}})
	}
	return servers, nil
}

func physicalResolver(servers []string, control func(string, string, syscall.RawConn) error) *net.Resolver {
	var next atomic.Uint64
	dialer := &net.Dialer{Timeout: 5 * time.Second, Control: control}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (_ net.Conn, dialErr error) {
		if flightrecorder.Enabled() {
			started := time.Now()
			defer func() {
				flightrecorder.Record(flightrecorder.Event{Name: "windows_dns_dial", Code: probe.Code(dialErr), Values: map[string]int64{"elapsed_ms": time.Since(started).Milliseconds(), "servers": int64(len(servers))}})
			}()
		}
		if len(servers) == 0 {
			return nil, errors.New("physical_dns_unavailable")
		}
		for _, server := range servers {
			if server == address {
				return dialer.DialContext(ctx, network, server)
			}
		}
		// An OS-selected synthetic server must never feed the lookup into the TUN.
		return dialer.DialContext(ctx, network, servers[(next.Add(1)-1)%uint64(len(servers))])
	}}
}

type wfpBlob struct {
	Size uint32
	Data *byte
}
type wfpValue struct {
	Type  uint32
	Value uintptr
}
type wfpDisplay struct{ Name, Description *uint16 }
type wfpCondition struct {
	Field windows.GUID
	Match uint32
	Value wfpValue
}
type wfpAction struct {
	Type   uint32
	Filter windows.GUID
}
type wfpSession struct {
	Key                       windows.GUID
	Display                   wfpDisplay
	Flags, Timeout, ProcessID uint32
	SID                       *windows.SID
	Username                  *uint16
	KernelMode                int32
}
type wfpSublayer struct {
	Key      windows.GUID
	Display  wfpDisplay
	Flags    uint32
	Provider *windows.GUID
	Data     wfpBlob
	Weight   uint16
}
type wfpFilter struct {
	Key             windows.GUID
	Display         wfpDisplay
	Flags           uint32
	Provider        *windows.GUID
	Data            wfpBlob
	Layer, Sublayer windows.GUID
	Weight          wfpValue
	Count           uint32
	Conditions      *wfpCondition
	Action          wfpAction
	_               [4]byte // Native union containing uint64/GUID has 8-byte alignment.
	Context         windows.GUID
	Reserved        *windows.GUID
	ID              uint64
	EffectiveWeight wfpValue
}

var wfpDLL = windows.NewLazySystemDLL("fwpuclnt.dll")
var wfpOpen = wfpDLL.NewProc("FwpmEngineOpen0")
var wfpClose = wfpDLL.NewProc("FwpmEngineClose0")
var wfpBegin = wfpDLL.NewProc("FwpmTransactionBegin0")
var wfpCommit = wfpDLL.NewProc("FwpmTransactionCommit0")
var wfpAbort = wfpDLL.NewProc("FwpmTransactionAbort0")
var wfpAddSublayer = wfpDLL.NewProc("FwpmSubLayerAdd0")
var wfpAddFilter = wfpDLL.NewProc("FwpmFilterAdd0")
var wfpFree = wfpDLL.NewProc("FwpmFreeMemory0")
var wfpDeleteFilter = wfpDLL.NewProc("FwpmFilterDeleteByKey0")
var wfpDeleteSublayer = wfpDLL.NewProc("FwpmSubLayerDeleteByKey0")

func wfpGUID(text string) windows.GUID {
	guid, err := windows.GUIDFromString("{" + text + "}")
	if err != nil {
		panic(err)
	}
	return guid
}

// Fixed keys let any later helper find a guard whose helper crashed.
var guardSublayer = wfpGUID("871f497c-30a8-4ff1-9f6e-d7a01719bd34")

// Only a live helper holds this name, which separates a running guard from a crashed one.
var guardOwnerName = `Global\Elarni-VPN-DNS-Guard`

// guardOwnerDir is the admin-only-writable helper root under which the
// admin-only .guard coordination folder lives; tests override it.
var guardOwnerDir = windowsHelperRoot

// guardLockTimeout bounds waiting on .guard\.dns-guard-lock so a stalled
// process cannot hang Connect or Repair indefinitely; tests shorten it.
var guardLockTimeout = 5 * time.Second

var errGuardLockTimeout = errors.New("dns_guard_busy")

func guardOwnerFile() (string, error) {
	root, err := guardOwnerDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, windowsGuardFolder, ".dns-guard-owner"), nil
}

// guardOwnerHintFile is a non-authoritative, user-readable mirror of the
// fallback event name under helperRoot (which grants BUILTIN\Users read-only
// access) so unelevated liveGuard() can verify fallback event liveness without
// opening the admin-only .guard folder. claimGuard() and releaseGuard() never
// rely on or fail on this file.
func guardOwnerHintFile() (string, error) {
	root, err := guardOwnerDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, ".dns-guard-owner-hint"), nil
}

// prepareGuardRoot creates or tightens the admin-only .guard coordination
// directory under helperRoot with a protected SY/BA-only DACL (no BUILTIN\Users
// read access, preventing non-admin LockFileEx DoS locks even after upgrade).
func prepareGuardRoot(helperRoot string) (string, error) {
	descriptor, err := windows.SecurityDescriptorFromString(windowsAdminOnlyACL)
	if err != nil {
		return "", err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return "", err
	}
	guardDir := filepath.Join(helperRoot, windowsGuardFolder)
	pathPtr, err := windows.UTF16PtrFromString(guardDir)
	if err != nil {
		return "", err
	}
	attrs := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	if err := windows.CreateDirectory(pathPtr, &attrs); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", err
	}
	handle, err := windows.CreateFile(pathPtr,
		windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY|windows.FILE_TRAVERSE|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(handle)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", errors.New("dns_guard_invalid")
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return "", err
	}
	return guardDir, nil
}

func guardFilterKey(index uint32) windows.GUID {
	key := wfpGUID("32c5e95a-a632-4a10-9a9a-48d600000000")
	binary.BigEndian.PutUint32(key.Data4[4:], index)
	return key
}

// guardMarker tells the unelevated broker that this boot may hold a guard.
func guardMarker() string {
	root, err := windowsHelperRoot()
	if err != nil {
		return ""
	}
	return filepath.Join(root, ".dns-guard")
}

// currentGuardMarker is the marker with the fallback routes it names.
func currentGuardMarker() guardMarkerFile {
	return guardMarkerFile{path: guardMarker()}
}

// A static session: its objects outlive this process until they are deleted,
// BFE stops or Windows restarts.
func openWFP() (uintptr, error) { return openWFPSession(0) }

// fwpmSessionFlagDynamic: what the session adds goes with it.
const fwpmSessionFlagDynamic = 1

func openWFPSession(flags uint32) (uintptr, error) {
	name, _ := windows.UTF16PtrFromString("Elarni DNS")
	session := wfpSession{Display: wfpDisplay{Name: name, Description: name}, Flags: flags, Timeout: 5000}
	var engine uintptr
	code, _, _ := wfpOpen.Call(0, 10, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine)))
	if code != 0 {
		return 0, syscall.Errno(code)
	}
	return engine, nil
}

// clearGuard deletes a guard inside the caller's transaction.
func clearGuard(engine uintptr) error {
	if err := clearFilters(engine, guardFilterKey); err != nil {
		return err
	}
	return clearSublayer(engine, &guardSublayer)
}

// clearFilters deletes the filters with the keys inside the caller's transaction. They are
// committed as one contiguous key range, so the first missing key ends it.
func clearFilters(engine uintptr, key func(uint32) windows.GUID) error {
	for index := uint32(0); ; index++ {
		key := key(index)
		code, _, _ := wfpDeleteFilter.Call(engine, uintptr(unsafe.Pointer(&key)))
		if uint32(code) == uint32(windows.FWP_E_FILTER_NOT_FOUND) {
			return nil
		}
		if code != 0 {
			return syscall.Errno(code)
		}
	}
}

func clearSublayer(engine uintptr, sublayer *windows.GUID) error {
	code, _, _ := wfpDeleteSublayer.Call(engine, uintptr(unsafe.Pointer(sublayer)))
	if code != 0 && uint32(code) != uint32(windows.FWP_E_SUBLAYER_NOT_FOUND) {
		return syscall.Errno(code)
	}
	return nil
}

func releaseGuard() error {
	return releaseGuardWith(func() error {
		engine, err := openWFP()
		if err != nil {
			return err
		}
		defer wfpClose.Call(engine)
		if code, _, _ := wfpBegin.Call(engine, 0); code != 0 {
			return syscall.Errno(code)
		}
		if err := clearGuard(engine); err != nil {
			wfpAbort.Call(engine)
			return err
		}
		if code, _, _ := wfpCommit.Call(engine); code != 0 {
			return syscall.Errno(code)
		}
		return nil
	}, func() error {
		// The fallback routes of Block traffic without VPN go with it, then the marker that names them.
		return clearFallbackRoutes(helperFallbackRoutes, currentGuardMarker())
	})
}

func releaseGuardWith(clearWFP, clearRoutes func() error) error {
	if err := clearWFP(); err != nil {
		return err
	}
	if err := clearRoutes(); err != nil {
		// Retain fallback owner metadata while cleanup is incomplete so another
		// session or Repair does not treat this helper's claim as gone.
		return err
	}
	guardDir, unlock, err := lockGuardOwner()
	if err != nil {
		// Never delete fallback owner metadata without holding the owner lock:
		// a concurrent claimGuard may have just written a live helper's marker.
		return err
	}
	defer unlock()
	_ = os.Remove(filepath.Join(guardDir, ".dns-guard-owner"))
	if hint, hintErr := guardOwnerHintFile(); hintErr == nil {
		_ = os.Remove(hint)
	}
	return nil
}

// Only an elevated helper can give the event this owner; any user may wait on
// it and read the owner, which tells a helper's event from a squatter's.
const guardOwnerSDDL = "O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x120000;;;WD)"

// WFP program permit filters match only elevated Administrators or SYSTEM tokens,
// so an unelevated process running the installed helper binary cannot bypass WFP.
const (
	guardPermitUserSDDL = "D:(A;;CC;;;SY)(A;;CC;;;BA)"
	// The DNS Client service's own SID (NT SERVICE\Dnscache), the same on every Windows: it is made
	// from the service's name. The service's process has it in its token.
	guardDNSClientSDDL        = "D:(A;;CC;;;S-1-5-80-859482183-879914841-863379149-1145462774-2388618682)"
	fwpMatchEqual             = 0
	fwpSecurityDescriptorType = 14
)

type wfpV6AddrMask struct {
	Address [16]byte
	Bits    uint8
}

var (
	wfpCondRemotePort     = wfpGUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
	wfpCondProtocol       = wfpGUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
	wfpCondLocalInterface = wfpGUID("4cd62a49-59c3-4969-b7f3-bda5d32890a4")
	wfpCondApplication    = wfpGUID("d78e1e87-8644-4ea5-9437-d809ecefc971")
	wfpCondUserID         = wfpGUID("af043a0a-b34d-4f86-979c-c90371af6e66")
	wfpCondRemoteAddress  = wfpGUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
)

func guardUserBlob(sddl string) (*windows.SECURITY_DESCRIPTOR, wfpBlob, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, wfpBlob{}, err
	}
	return sd, wfpBlob{Size: sd.Length(), Data: (*byte)(unsafe.Pointer(sd))}, nil
}

func guardFilterConditions(filter guardFilter, luid *uint64, others []uint64, outside []*wfpBlob, userBlob, serviceBlob *wfpBlob, v4 *[2]uint32, v6 *wfpV6AddrMask, pin *runtime.Pinner) []wfpCondition {
	var conditions []wfpCondition
	if filter.dns != 0 {
		conditions = append(conditions, wfpCondition{Field: wfpCondRemotePort, Value: wfpValue{Type: 2, Value: 53}},
			wfpCondition{Field: wfpCondProtocol, Value: wfpValue{Type: 1, Value: filter.dns}})
	}
	if filter.service {
		conditions = append(conditions, wfpCondition{Field: wfpCondProtocol, Value: wfpValue{Type: 1, Value: windows.IPPROTO_TCP}},
			wfpCondition{Field: wfpCondUserID, Match: fwpMatchEqual, Value: wfpValue{Type: fwpSecurityDescriptorType, Value: uintptr(unsafe.Pointer(serviceBlob))}})
	}
	if filter.program > 0 {
		conditions = append(conditions,
			wfpCondition{Field: wfpCondApplication, Value: wfpValue{Type: 12, Value: uintptr(unsafe.Pointer(outside[filter.program-1]))}},
			wfpCondition{Field: wfpCondUserID, Match: fwpMatchEqual, Value: wfpValue{Type: fwpSecurityDescriptorType, Value: uintptr(unsafe.Pointer(userBlob))}})
	}
	if prefix := filter.remote; prefix.IsValid() {
		value := wfpValue{Type: 0x100} // FWP_V4_ADDR_MASK
		if prefix.Addr().Is4() {
			address := prefix.Addr().As4()
			*v4 = [2]uint32{binary.BigEndian.Uint32(address[:]), ^uint32(0) << (32 - prefix.Bits())}
			pin.Pin(v4)
			value.Value = uintptr(unsafe.Pointer(v4))
		} else {
			v6.Address, v6.Bits = prefix.Addr().As16(), uint8(prefix.Bits())
			pin.Pin(v6)
			value.Type, value.Value = 0x101 /* FWP_V6_ADDR_MASK */, uintptr(unsafe.Pointer(v6))
		}
		conditions = append(conditions, wfpCondition{Field: wfpCondRemoteAddress, Value: value})
	}
	if filter.offLink {
		conditions = append(conditions, wfpCondition{Field: wfpCondLocalInterface, Match: 10 /* FWP_MATCH_NOT_EQUAL */, Value: wfpValue{Type: 4, Value: uintptr(unsafe.Pointer(luid))}})
	}
	if filter.adapter > 0 {
		conditions = append(conditions, wfpCondition{Field: wfpCondLocalInterface, Value: wfpValue{Type: 4, Value: uintptr(unsafe.Pointer(&others[filter.adapter-1]))}})
	}
	return conditions
}

func helperOwnsGuard(event windows.Handle) bool {
	info, err := windows.GetSecurityInfo(event, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := info.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) || owner.IsWellKnown(windows.WinLocalSystemSid))
}

func openLiveGuardEvent(eventName string) bool {
	name, err := windows.UTF16PtrFromString(eventName)
	if err != nil {
		return false
	}
	owner, err := windows.OpenEvent(windows.SYNCHRONIZE|windows.READ_CONTROL, false, name)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(owner)
	return helperOwnsGuard(owner)
}

func isGuardFallbackName(name string) bool {
	prefix := guardOwnerName + "-"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(name, prefix)
	if len(suffix) != 32 {
		return false
	}
	for index := 0; index < len(suffix); index++ {
		ch := suffix[index]
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

func readGuardOwnerMarker(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return "", nil
		}
		return "", err
	}
	if len(data) > 512 {
		return "", errors.New("dns_guard_owner_invalid")
	}
	name := strings.TrimSpace(string(data))
	if !isGuardFallbackName(name) {
		return "", errors.New("dns_guard_owner_invalid")
	}
	return name, nil
}

// readGuardOwnerFallback returns ("", nil) only when the fallback owner marker
// is genuinely absent. Any read error, sharing violation, or malformed content
// returns a non-nil error so callers treat ownership as indeterminate.
func readGuardOwnerFallback() (string, error) {
	path, err := guardOwnerFile()
	if err != nil {
		return "", err
	}
	return readGuardOwnerMarker(path)
}

// moveFile renames a file durably (os.Rename does not write through).
func moveFile(from, to string, flags uint32) error {
	source, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	target, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(source, target, flags|windows.MOVEFILE_WRITE_THROUGH)
}

func writeGuardOwnerFile(target, eventName string) error {
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, []byte(eventName+"\n"), 0o600); err != nil {
		return err
	}
	if err := moveFile(tmp, target, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func writeGuardOwnerHint(eventName string) {
	target, err := guardOwnerHintFile()
	if err != nil {
		return
	}
	_ = writeGuardOwnerFile(target, eventName)
}

func lockGuardOwner() (string, func(), error) {
	root, err := guardOwnerDir()
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", nil, err
	}
	guardDir, err := prepareGuardRoot(root)
	if err != nil {
		return "", nil, err
	}
	descriptor, err := windows.SecurityDescriptorFromString(windowsAdminOnlyFileACL)
	if err != nil {
		return "", nil, err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return "", nil, err
	}
	lockPath, err := windows.UTF16PtrFromString(filepath.Join(guardDir, ".dns-guard-lock"))
	if err != nil {
		return "", nil, err
	}
	attrs := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	handle, err := windows.CreateFile(lockPath, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL|windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, &attrs, windows.OPEN_ALWAYS,
		windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		windows.CloseHandle(handle)
		return "", nil, errors.New("dns_guard_invalid")
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		windows.CloseHandle(handle)
		return "", nil, err
	}
	deadline := time.Now().Add(guardLockTimeout)
	for {
		var overlapped windows.Overlapped
		err := windows.LockFileEx(handle, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			windows.CloseHandle(handle)
			return "", nil, err
		}
		if time.Now().After(deadline) {
			windows.CloseHandle(handle)
			return "", nil, errGuardLockTimeout
		}
		time.Sleep(15 * time.Millisecond)
	}
	return guardDir, func() {
		var unlock windows.Overlapped
		_ = windows.UnlockFileEx(handle, 0, 1, 0, &unlock)
		windows.CloseHandle(handle)
	}, nil
}

// claimGuard fails with ERROR_ALREADY_EXISTS while another live helper (another
// Windows user's connection) owns the machine-wide guard. Any program can create
// the primary name, so a squatter causes claimGuard to establish a fresh random
// admin-owned event recorded under the admin-only .guard folder instead of
// losing ownership.
func claimGuard() (windows.Handle, error) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return 0, windows.ERROR_INVALID_OWNER
	}
	guardDir, unlock, err := lockGuardOwner()
	if err != nil {
		return 0, err
	}
	defer unlock()
	if openLiveGuardEvent(guardOwnerName) {
		return 0, windows.ERROR_ALREADY_EXISTS
	}
	fallback, err := readGuardOwnerFallback()
	if err != nil {
		// Indeterminate ownership (e.g., unreadable or corrupt marker): refuse
		// to grant a second claim or permit stale cleanup.
		return 0, err
	}
	if fallback != "" && openLiveGuardEvent(fallback) {
		return 0, windows.ERROR_ALREADY_EXISTS
	}
	name, err := windows.UTF16PtrFromString(guardOwnerName)
	if err != nil {
		return 0, err
	}
	sd, err := windows.SecurityDescriptorFromString(guardOwnerSDDL)
	if err != nil {
		return 0, err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	owner, err := windows.CreateEvent(&attributes, 1, 0, name)
	switch {
	case err == nil:
		_ = os.Remove(filepath.Join(guardDir, ".dns-guard-owner"))
		if hint, hintErr := guardOwnerHintFile(); hintErr == nil {
			_ = os.Remove(hint)
		}
		return owner, nil
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS) && helperOwnsGuard(owner):
		windows.CloseHandle(owner)
		return 0, windows.ERROR_ALREADY_EXISTS
	case errors.Is(err, windows.ERROR_ALREADY_EXISTS), errors.Is(err, windows.ERROR_ACCESS_DENIED), errors.Is(err, windows.ERROR_INVALID_HANDLE):
		if owner != 0 {
			windows.CloseHandle(owner)
		}
		var random [16]byte
		if _, randErr := rand.Read(random[:]); randErr != nil {
			return 0, randErr
		}
		fallback := guardOwnerName + "-" + hex.EncodeToString(random[:])
		fallbackPtr, ptrErr := windows.UTF16PtrFromString(fallback)
		if ptrErr != nil {
			return 0, ptrErr
		}
		fallbackOwner, fbErr := windows.CreateEvent(&attributes, 1, 0, fallbackPtr)
		if fbErr != nil {
			if fallbackOwner != 0 {
				windows.CloseHandle(fallbackOwner)
			}
			return 0, fbErr
		}
		if writeErr := writeGuardOwnerFile(filepath.Join(guardDir, ".dns-guard-owner"), fallback); writeErr != nil {
			windows.CloseHandle(fallbackOwner)
			return 0, writeErr
		}
		// Best-effort non-authoritative hint for unelevated liveGuard().
		writeGuardOwnerHint(fallback)
		return fallbackOwner, nil
	}
	return 0, err
}

// clearStaleGuard runs elevated for Repair; a live helper's guard is left alone.
func clearStaleGuard(release func() error) error {
	owner, err := claimGuard()
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return nil
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(owner)
	return release()
}

// staleGuard reports, without elevation, whether a helper that ended during
// this boot may have left its guard behind.
func staleGuard() bool {
	info, err := os.Stat(guardMarker())
	if err != nil || time.Since(info.ModTime()) > windows.DurationSinceBoot() {
		return false
	}
	return !liveGuard()
}

// liveGuard needs no elevation. Elevated callers read the authoritative
// admin-only .guard\.dns-guard-owner (treating read errors conservatively as
// live). Unelevated callers cannot open .guard, so they fall back to the
// read-only .dns-guard-owner-hint in helperRoot and verify Administrators or
// SYSTEM ownership directly on the named kernel event.
func liveGuard() bool {
	return liveGuardWith(processElevated())
}

func liveGuardWith(elevated bool) bool {
	if openLiveGuardEvent(guardOwnerName) {
		return true
	}
	fallback, err := readGuardOwnerFallback()
	if err == nil {
		return fallback != "" && openLiveGuardEvent(fallback)
	}
	if elevated {
		return true
	}
	hintPath, hintErr := guardOwnerHintFile()
	if hintErr != nil {
		return false
	}
	hint, hintErr := readGuardOwnerMarker(hintPath)
	if hintErr != nil {
		return false
	}
	return hint != "" && openLiveGuardEvent(hint)
}

// guardOwnerEnds reports whether a quit may still have a guard to clear: a helper that ends owns
// it, and only the VPN service clears it without an approval.
func guardOwnerEnds() bool {
	return liveGuard() && vpnServiceEnabled()
}

// clearVPNGuard backs Repair and the first connect after a helper crash, and asks
// for consent only when a guard may remain (unless nonInteractive is requested,
// as during app quit, where only the non-interactive VPN service clears it). With bootBlock it
// lifts Block internet until connected as well.
func clearVPNGuard(payload json.RawMessage) (any, error) {
	var options struct {
		NonInteractive bool `json:"nonInteractive"`
		BootBlock      bool `json:"bootBlock"`
	}
	_ = json.Unmarshal(payload, &options)
	action, arguments := "clearGuard", "--clear-guard"
	if options.BootBlock && bootBlocks() {
		action, arguments = "liftBootBlock", "--boot-block lift"
	} else if !staleGuard() {
		return map[string]any{}, nil
	}
	if _, err := askVPNService(serviceRequest{Action: action}); err == nil {
		return map[string]any{}, nil
	}
	if options.NonInteractive {
		return nil, errors.New("elevation_denied")
	}
	helper, err := windowsHelper()
	if err != nil {
		return nil, err
	}
	if err := runElevated(helper, arguments); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

// The guard outlives a crashed helper, so a crash blocks DNS instead of leaking
// it until a helper removes it or Windows restarts. Physical DNS settings stay intact.
// The caller holds claimGuard's owner handle for as long as the guard may exist, and has put
// the fallback routes of Block traffic without VPN in place. named are the fallback routes the
// marker names (placeFallbackRoutes): those, and without the kill switch an earlier tunnel's that
// could not be removed. others are the adapters of other VPNs (otherVPNAdapters). A later call
// replaces the whole guard in one transaction, so port 53 is never open in between.
func protectDNS(luid uint64, others []uint64, protected, named []netip.Prefix) error {
	failed := errors.New("dns_guard_failed")
	if unsafe.Sizeof(wfpFilter{}) != 200 || unsafe.Sizeof(wfpSession{}) != 72 || unsafe.Sizeof(wfpCondition{}) != 40 {
		return failed
	}
	engine, err := openWFP()
	if err != nil {
		return err
	}
	defer wfpClose.Call(engine)
	name, _ := windows.UTF16PtrFromString("Elarni DNS")
	display := wfpDisplay{Name: name, Description: name}
	executable, err := os.Executable()
	if err != nil {
		return failed
	}
	outside, free, err := outsidePrograms(executable)
	if err != nil {
		return err
	}
	defer free()
	sublayer := wfpSublayer{Key: guardSublayer, Display: display, Weight: 65535}
	code, _, _ := wfpBegin.Call(engine, 0)
	if code != 0 {
		return syscall.Errno(code)
	}
	complete := false
	defer func() {
		if !complete {
			wfpAbort.Call(engine)
		}
	}()
	if err := clearGuard(engine); err != nil { // A crashed helper's leftovers.
		return err
	}
	code, _, _ = wfpAddSublayer.Call(engine, uintptr(unsafe.Pointer(&sublayer)), 0)
	if code != 0 {
		return syscall.Errno(code)
	}
	if err := addGuardFilters(engine, guardFilterKey, guardSublayer, 0, guardFilters(len(outside), len(others), protected), luid, others, outside); err != nil {
		return err
	}
	// Written first, so a crash right after the commit still leaves it for Repair. It keeps
	// naming the fallback routes; without them it is empty, as before them.
	if err := currentGuardMarker().write(named); err != nil {
		return err
	}
	code, _, _ = wfpCommit.Call(engine)
	if code != 0 {
		return syscall.Errno(code)
	}
	complete = true
	return nil
}

// outsidePrograms are the WFP identities of the helper's programs that reach the servers, the
// helper first. free releases them.
func outsidePrograms(executable string) (outside []*wfpBlob, free func(), err error) {
	free = func() {
		for i := range outside {
			wfpFree.Call(uintptr(unsafe.Pointer(&outside[i])))
		}
	}
	programs := []string{executable}
	// The ShadowQUIC client is a program of its own, started from this one's folder. Its
	// QUIC socket leaves on the physical link, like the sockets of the core's other servers.
	if directory := filepath.Dir(executable); helperInstalled(directory, shadowquicProgram) {
		programs = append(programs, filepath.Join(directory, shadowquicProgram))
	}
	for _, program := range programs {
		appID, err := tun.ProgramAppID(program)
		if err != nil {
			free()
			return nil, nil, err
		}
		outside = append(outside, (*wfpBlob)(appID))
	}
	return outside, free, nil
}

// adapterLUID is the LUID of the interface index, unless Windows gave the index to another adapter
// than the one with that GUID.
func adapterLUID(index uint32, adapter string) (uint64, error) {
	luid, err := winipcfg.LUIDFromIndex(index)
	if err != nil {
		return 0, err
	}
	guid, err := luid.GUID()
	if err != nil {
		return 0, err
	}
	if guid.String() != adapter {
		return 0, errSystemDNSChanged
	}
	return uint64(luid), nil
}

// openDNSClient lets the DNS Client service's connections out on one interface past its block in the
// guard in place, until close is called. The filters belong to a dynamic session: Windows removes
// them with it, also when this process is killed.
func openDNSClient(luid uint64) (close func(), err error) {
	engine, err := openWFPSession(fwpmSessionFlagDynamic)
	if err != nil {
		return nil, err
	}
	close = func() { wfpClose.Call(engine) }
	code, _, _ := wfpBegin.Call(engine, 0)
	if code == 0 {
		// Without keys of their own: Windows makes them up.
		if err = addGuardFilters(engine, func(uint32) windows.GUID { return windows.GUID{} }, guardSublayer, 0, askingFilters(), 0, []uint64{luid}, nil); err == nil {
			code, _, _ = wfpCommit.Call(engine)
		}
	}
	if code != 0 {
		err = syscall.Errno(code)
	}
	if err != nil {
		close()
		return nil, err
	}
	return close, nil
}

// addGuardFilters adds filters to the sublayer, each with the flags and under the key of its number,
// inside the caller's transaction. outside are the programs the filters number.
func addGuardFilters(engine uintptr, key func(uint32) windows.GUID, sublayer windows.GUID, flags uint32, filters []guardFilter, luid uint64, others []uint64, outside []*wfpBlob) error {
	name, _ := windows.UTF16PtrFromString("Elarni DNS")
	display := wfpDisplay{Name: name, Description: name}
	userSD, userBlob, err := guardUserBlob(guardPermitUserSDDL)
	if err != nil {
		return err
	}
	serviceSD, serviceBlob, err := guardUserBlob(guardDNSClientSDDL)
	if err != nil {
		return err
	}
	layers := [2]windows.GUID{wfpGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82"), wfpGUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")}
	var pinned runtime.Pinner
	pinned.Pin(&luid)
	pinned.Pin(userSD)
	pinned.Pin(&userBlob)
	pinned.Pin(serviceSD)
	pinned.Pin(&serviceBlob)
	if len(others) > 0 {
		pinned.Pin(&others[0])
	}
	defer pinned.Unpin()
	var next uint32
	add := func(layer windows.GUID, conditions []wfpCondition, action uint32, weight uintptr) error {
		filter := wfpFilter{Key: key(next), Display: display, Flags: flags, Layer: layer, Sublayer: sublayer, Weight: wfpValue{Type: 1, Value: weight},
			Count: uint32(len(conditions)), Action: wfpAction{Type: action}}
		if len(conditions) > 0 { // A filter without any matches everything.
			filter.Conditions = &conditions[0]
		}
		code, _, _ := wfpAddFilter.Call(engine, uintptr(unsafe.Pointer(&filter)), 0, 0)
		runtime.KeepAlive(conditions)
		if code != 0 {
			return syscall.Errno(code)
		}
		next++
		return nil
	}
	for _, filter := range filters {
		layer := layers[0]
		if filter.v6 {
			layer = layers[1]
		}
		var v4 [2]uint32
		var v6 wfpV6AddrMask
		var pin runtime.Pinner
		conditions := guardFilterConditions(filter, &luid, others, outside, &userBlob, &serviceBlob, &v4, &v6, &pin)
		action := uint32(0x1001) // FWP_ACTION_BLOCK
		if filter.permit {
			action = 0x1002 // FWP_ACTION_PERMIT
		}
		err := add(layer, conditions, action, filter.weight)
		pin.Unpin()
		if err != nil {
			return err
		}
	}
	return nil
}
