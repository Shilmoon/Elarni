//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/libxray/share"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/windows"
)

// testGuardName keeps these tests off the name this host's connected VPN holds.
func testGuardName(t *testing.T) *uint16 {
	previous := guardOwnerName
	previousDir := guardOwnerDir
	dir := t.TempDir()
	guardOwnerName = `Global\Elarni-VPN-DNS-Guard-` + t.Name()
	guardOwnerDir = func() (string, error) { return dir, nil }
	t.Cleanup(func() {
		guardOwnerName = previous
		guardOwnerDir = previousDir
	})
	name, _ := windows.UTF16PtrFromString(guardOwnerName)
	return name
}

// Repair and every Windows connect after a crash run --clear-guard. A guard
// whose helper still runs, this user's or another's, must survive it.
func TestStaleGuardClearSparesALiveHelper(t *testing.T) {
	testGuardName(t)
	live, err := claimGuard()
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		t.Skip("only an elevated helper can own the DNS guard")
	}
	if err != nil {
		t.Fatal(err)
	}
	released := 0
	release := func() error { released++; return nil }
	_, second := claimGuard()
	cleared := clearStaleGuard(release)
	found := liveGuard()
	windows.CloseHandle(live)
	if !errors.Is(second, windows.ERROR_ALREADY_EXISTS) || !found {
		t.Fatal("a live helper's DNS guard was not recognized:", second)
	}
	if released != 0 || cleared != nil {
		t.Fatal("a live helper's DNS guard was released:", cleared)
	}
	if clearStaleGuard(release) != nil || released != 1 {
		t.Fatal("a DNS guard without a live helper was kept")
	}
}

// Any unelevated program can create the guard's name; it must not block
// Connect, must not disable liveGuard() or let Repair wipe live WFP filters
// while a helper holds the claim, and must let Repair clear once the helper ends.
func TestSquattedGuardNameBlocksNothing(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	squats := map[string]func(*uint16) (windows.Handle, error){
		"open event": func(name *uint16) (windows.Handle, error) {
			return squatEvent(name, "O:"+user.User.Sid.String()+"D:(A;;GA;;;WD)")
		},
		"denying event": func(name *uint16) (windows.Handle, error) {
			return squatEvent(name, "O:"+user.User.Sid.String()+"D:")
		},
		"mutex": func(name *uint16) (windows.Handle, error) { return windows.CreateMutex(nil, false, name) },
	}
	for kind, squat := range squats {
		t.Run(kind, func(t *testing.T) {
			handle, err := squat(testGuardName(t))
			if err != nil {
				t.Fatal(err)
			}
			closedSquat := false
			defer func() {
				if !closedSquat {
					windows.CloseHandle(handle)
				}
			}()
			if liveGuard() {
				t.Fatal("a squatted name passed for a live helper")
			}
			owner, err := claimGuard()
			if errors.Is(err, windows.ERROR_INVALID_OWNER) {
				t.Skip("only an elevated helper can own the DNS guard")
			}
			if err != nil {
				t.Fatal("a squatted name blocked Connect:", err)
			}
			if owner == 0 {
				t.Fatal("claimGuard returned a zero handle under squat")
			}
			if !liveGuard() {
				windows.CloseHandle(owner)
				t.Fatal("liveGuard was false while elevated claim was held under squat")
			}
			if _, secondErr := claimGuard(); !errors.Is(secondErr, windows.ERROR_ALREADY_EXISTS) {
				windows.CloseHandle(owner)
				t.Fatalf("second claimGuard under squat returned %v, want ERROR_ALREADY_EXISTS", secondErr)
			}
			released := 0
			release := func() error { released++; return nil }
			if err := clearStaleGuard(release); err != nil || released != 0 {
				windows.CloseHandle(owner)
				t.Fatalf("clearStaleGuard wiped a live guard under squat: err=%v released=%d", err, released)
			}
			// Releasing the squatted primary name while the fallback claim is still held
			// must not let clearStaleGuard claim the primary and wipe the live guard.
			windows.CloseHandle(handle)
			closedSquat = true
			if !liveGuard() {
				windows.CloseHandle(owner)
				t.Fatal("liveGuard became false after squatter released primary name")
			}
			if err := clearStaleGuard(release); err != nil || released != 0 {
				windows.CloseHandle(owner)
				t.Fatalf("clearStaleGuard wiped a live guard after squatter released primary: err=%v released=%d", err, released)
			}
			windows.CloseHandle(owner)
			if liveGuard() {
				t.Fatal("liveGuard remained true after closing the guard owner handle")
			}
			if err := clearStaleGuard(release); err != nil || released != 1 {
				t.Fatalf("a crashed helper's guard was not cleared after owner closed: err=%v released=%d", err, released)
			}
		})
	}
}

func TestGuardFilterConditionsRequireElevatedUserForProgramPermits(t *testing.T) {
	sd, userBlob, err := guardUserBlob(guardPermitUserSDDL)
	if err != nil {
		t.Fatal(err)
	}
	_, serviceBlob, err := guardUserBlob(guardDNSClientSDDL)
	if err != nil {
		t.Fatal(err)
	}
	if got := sd.String(); got != guardPermitUserSDDL {
		t.Fatalf("user SD SDDL = %q, want %q", got, guardPermitUserSDDL)
	}
	if userBlob.Size != sd.Length() || userBlob.Data == nil {
		t.Fatalf("invalid userBlob: size=%d sd.Length=%d data=%v", userBlob.Size, sd.Length(), userBlob.Data)
	}
	var app1, app2 wfpBlob
	outside := []*wfpBlob{&app1, &app2}
	luid := uint64(42)
	others := []uint64{99}
	cases := [][]guardFilter{
		append(guardFilters(len(outside), len(others), nil), askingFilters()...),
		guardFilters(len(outside), 0, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}),
	}
	programFilters, serviceFilters := 0, 0
	for _, filters := range cases {
		for _, filter := range filters {
			var v4 [2]uint32
			var v6 wfpV6AddrMask
			var pin runtime.Pinner
			conditions := guardFilterConditions(filter, &luid, others, outside, &userBlob, &serviceBlob, &v4, &v6, &pin)
			var sawApp, sawUser, sawTCP bool
			user := &userBlob
			if filter.service {
				user = &serviceBlob
			}
			for _, cond := range conditions {
				if cond.Field == wfpCondApplication {
					sawApp = true
				}
				if cond.Field == wfpCondProtocol && cond.Value.Value == windows.IPPROTO_TCP {
					sawTCP = true
				}
				if cond.Field == wfpCondUserID {
					sawUser = true
					if cond.Match != fwpMatchEqual || cond.Value.Type != fwpSecurityDescriptorType || cond.Value.Value != uintptr(unsafe.Pointer(user)) {
						pin.Unpin()
						t.Fatalf("unexpected ALE_USER_ID condition %+v for filter %+v", cond, filter)
					}
				}
			}
			pin.Unpin()
			if filter.program > 0 {
				programFilters++
				if !sawApp || !sawUser {
					t.Fatalf("program permit filter %+v missing app (%v) or ALE_USER_ID (%v)", filter, sawApp, sawUser)
				}
			} else if filter.service {
				serviceFilters++
				if sawApp || !sawUser || !sawTCP {
					t.Fatalf("DNS Client filter %+v: app %v, ALE_USER_ID %v, TCP %v", filter, sawApp, sawUser, sawTCP)
				}
			} else if sawUser {
				t.Fatalf("non-program filter %+v unexpectedly carried ALE_USER_ID", filter)
			}
		}
	}
	if programFilters == 0 || serviceFilters == 0 {
		t.Fatalf("%d program permit filters and %d DNS Client filters, want some of each", programFilters, serviceFilters)
	}
}

// The guard names the DNS Client service by the SID Windows gives it.
func TestGuardNamesTheDNSClientService(t *testing.T) {
	sid, _, _, err := windows.LookupSID("", `NT SERVICE\Dnscache`)
	if err != nil {
		t.Fatal(err)
	}
	if want := "D:(A;;CC;;;" + sid.String() + ")"; guardDNSClientSDDL != want {
		t.Fatalf("the guard names %q, Windows %q", guardDNSClientSDDL, want)
	}
}

func TestUnreadableFallbackOwnerBlocksClaimAndRepair(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("locked marker", func(t *testing.T) {
		squat, err := squatEvent(testGuardName(t), "O:"+user.User.Sid.String()+"D:(A;;GA;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		owner, err := claimGuard()
		if errors.Is(err, windows.ERROR_INVALID_OWNER) {
			windows.CloseHandle(squat)
			t.Skip("only an elevated helper can own the DNS guard")
		}
		if err != nil {
			windows.CloseHandle(squat)
			t.Fatal(err)
		}
		// Release the squatted primary so the primary name is free again while the
		// fallback owner event is still held.
		windows.CloseHandle(squat)

		markerPath, err := guardOwnerFile()
		if err != nil {
			windows.CloseHandle(owner)
			t.Fatal(err)
		}
		markerPtr, err := windows.UTF16PtrFromString(markerPath)
		if err != nil {
			windows.CloseHandle(owner)
			t.Fatal(err)
		}
		// Open exclusively (shareMode = 0) and take a mandatory byte-range lock so
		// os.ReadFile hits ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION.
		locked, err := windows.CreateFile(markerPtr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			windows.CloseHandle(owner)
			t.Fatal(err)
		}
		var lockOv windows.Overlapped
		if err := windows.LockFileEx(locked, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, ^uint32(0), ^uint32(0), &lockOv); err != nil {
			windows.CloseHandle(locked)
			windows.CloseHandle(owner)
			t.Fatal(err)
		}
		unlockAndClose := func() {
			var unlockOv windows.Overlapped
			_ = windows.UnlockFileEx(locked, 0, ^uint32(0), ^uint32(0), &unlockOv)
			windows.CloseHandle(locked)
		}
		if got, readErr := readGuardOwnerFallback(); readErr == nil {
			unlockAndClose()
			windows.CloseHandle(owner)
			t.Fatalf("readGuardOwnerFallback unexpectedly succeeded while marker was locked: %q", got)
		}
		released := 0
		release := func() error { released++; return nil }
		if !liveGuard() {
			unlockAndClose()
			windows.CloseHandle(owner)
			t.Fatal("elevated liveGuard returned false for unreadable fallback owner marker")
		}
		if second, claimErr := claimGuard(); claimErr == nil || errors.Is(claimErr, windows.ERROR_ALREADY_EXISTS) {
			if second != 0 {
				windows.CloseHandle(second)
			}
			unlockAndClose()
			windows.CloseHandle(owner)
			t.Fatalf("claimGuard with unreadable fallback owner marker = (%v, %v), want non-ALREADY_EXISTS error", second, claimErr)
		}
		if clearErr := clearStaleGuard(release); clearErr == nil || released != 0 {
			unlockAndClose()
			windows.CloseHandle(owner)
			t.Fatalf("clearStaleGuard with unreadable fallback owner marker: err=%v released=%d", clearErr, released)
		}
		unlockAndClose()
		windows.CloseHandle(owner)
		if clearErr := clearStaleGuard(release); clearErr != nil || released != 1 {
			t.Fatalf("clearStaleGuard failed after fallback owner closed and marker became readable: err=%v released=%d", clearErr, released)
		}
	})

	t.Run("corrupt marker", func(t *testing.T) {
		squat, err := squatEvent(testGuardName(t), "O:"+user.User.Sid.String()+"D:(A;;GA;;;WD)")
		if err != nil {
			t.Fatal(err)
		}
		owner, err := claimGuard()
		if errors.Is(err, windows.ERROR_INVALID_OWNER) {
			windows.CloseHandle(squat)
			t.Skip("only an elevated helper can own the DNS guard")
		}
		if err != nil {
			windows.CloseHandle(squat)
			t.Fatal(err)
		}
		defer windows.CloseHandle(owner)
		windows.CloseHandle(squat)

		markerPath, err := guardOwnerFile()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(markerPath, []byte("corrupt-fallback\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !liveGuard() {
			t.Fatal("elevated liveGuard returned false for corrupt fallback owner marker")
		}
		if second, claimErr := claimGuard(); claimErr == nil || errors.Is(claimErr, windows.ERROR_ALREADY_EXISTS) {
			if second != 0 {
				windows.CloseHandle(second)
			}
			t.Fatalf("claimGuard with corrupt marker = (%v, %v), want non-ALREADY_EXISTS error", second, claimErr)
		}
		released := 0
		if clearErr := clearStaleGuard(func() error { released++; return nil }); clearErr == nil || released != 0 {
			t.Fatalf("clearStaleGuard with corrupt marker: err=%v released=%d", clearErr, released)
		}
	})
}

func TestReleaseGuardDoesNotDeleteFallbackOwnerWhenLockBusy(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("only an elevated helper manages the admin-only .guard folder")
	}
	testGuardName(t)
	prevTimeout := guardLockTimeout
	guardLockTimeout = 80 * time.Millisecond
	t.Cleanup(func() { guardLockTimeout = prevTimeout })

	guardDir, unlock, err := lockGuardOwner()
	if err != nil {
		t.Fatal(err)
	}
	fallback := guardOwnerName + "-" + strings.Repeat("b", 32)
	if err := writeGuardOwnerFallback(guardDir, fallback); err != nil {
		unlock()
		t.Fatal(err)
	}
	markerPath, err := guardOwnerFile()
	if err != nil {
		unlock()
		t.Fatal(err)
	}
	// While another helper holds .dns-guard-lock, releaseGuardWith must fail with
	// errGuardLockTimeout and leave .guard\.dns-guard-owner untouched.
	if err := releaseGuardWith(func() error { return nil }, func() error { return nil }); !errors.Is(err, errGuardLockTimeout) {
		unlock()
		t.Fatalf("releaseGuardWith while lock busy = %v, want %v", err, errGuardLockTimeout)
	}
	if _, statErr := os.Stat(markerPath); statErr != nil {
		unlock()
		t.Fatalf("fallback owner marker was deleted while lock was held: %v", statErr)
	}
	unlock()

	if err := releaseGuardWith(func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatalf("releaseGuardWith failed after lock released: %v", err)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("fallback owner marker remained after locked release: %v", statErr)
	}
}

func TestUnelevatedLiveGuardDetectsLiveAndCrashedFallback(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	squat, err := squatEvent(testGuardName(t), "O:"+user.User.Sid.String()+"D:(A;;GA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := claimGuard()
	if errors.Is(err, windows.ERROR_INVALID_OWNER) {
		windows.CloseHandle(squat)
		t.Skip("only an elevated helper can own the DNS guard")
	}
	if err != nil {
		windows.CloseHandle(squat)
		t.Fatal(err)
	}
	windows.CloseHandle(squat)

	// Make the admin-only .guard\.dns-guard-owner unreadable to simulate an
	// unelevated caller that gets ERROR_ACCESS_DENIED on .guard, while leaving
	// helperRoot\.dns-guard-owner-hint readable.
	markerPath, err := guardOwnerFile()
	if err != nil {
		windows.CloseHandle(owner)
		t.Fatal(err)
	}
	markerPtr, err := windows.UTF16PtrFromString(markerPath)
	if err != nil {
		windows.CloseHandle(owner)
		t.Fatal(err)
	}
	locked, err := windows.CreateFile(markerPtr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		windows.CloseHandle(owner)
		t.Fatal(err)
	}
	var lockOv windows.Overlapped
	if err := windows.LockFileEx(locked, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, ^uint32(0), ^uint32(0), &lockOv); err != nil {
		windows.CloseHandle(locked)
		windows.CloseHandle(owner)
		t.Fatal(err)
	}
	defer func() {
		var unlockOv windows.Overlapped
		_ = windows.UnlockFileEx(locked, 0, ^uint32(0), ^uint32(0), &unlockOv)
		windows.CloseHandle(locked)
	}()

	if !liveGuardWith(false) {
		windows.CloseHandle(owner)
		t.Fatal("unelevated liveGuardWith(false) missed live fallback guard via hint")
	}
	windows.CloseHandle(owner)
	if liveGuardWith(false) {
		t.Fatal("unelevated liveGuardWith(false) reported crashed fallback guard as live")
	}
	// When no fallback hint exists either (normal non-squatted crash), unelevated
	// liveGuardWith(false) must report false so staleGuard triggers cleanup.
	if hint, err := guardOwnerHintFile(); err == nil {
		_ = os.Remove(hint)
	}
	if liveGuardWith(false) {
		t.Fatal("unelevated liveGuardWith(false) reported live with no fallback hint")
	}
}

func TestReleaseGuardKeepsFallbackOwnerOnRouteCleanupFailure(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("only an elevated helper manages the admin-only .guard folder")
	}
	testGuardName(t)
	guardDir, unlock, err := lockGuardOwner()
	if err != nil {
		t.Fatal(err)
	}
	fallback := guardOwnerName + "-" + strings.Repeat("a", 32)
	if err := writeGuardOwnerFallback(guardDir, fallback); err != nil {
		unlock()
		t.Fatal(err)
	}
	unlock()

	markerPath, err := guardOwnerFile()
	if err != nil {
		t.Fatal(err)
	}
	routeErr := errors.New("route_cleanup_failed")
	if err := releaseGuardWith(func() error { return nil }, func() error { return routeErr }); !errors.Is(err, routeErr) {
		t.Fatalf("got %v, want %v", err, routeErr)
	}
	if _, statErr := os.Stat(markerPath); statErr != nil {
		t.Fatalf("fallback owner marker was deleted when route cleanup failed: %v", statErr)
	}
	if err := releaseGuardWith(func() error { return nil }, func() error { return nil }); err != nil {
		t.Fatalf("releaseGuardWith failed on retry: %v", err)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("fallback owner marker remained after cleanup succeeded: %v", statErr)
	}
}

func TestGuardLockDirectoryUsesAdminOnlyACLAndBoundsWait(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setting a protected SY/BA-only DACL requires elevation")
	}
	testGuardName(t)
	prevTimeout := guardLockTimeout
	guardLockTimeout = 80 * time.Millisecond
	t.Cleanup(func() { guardLockTimeout = prevTimeout })

	guardDir, unlock, err := lockGuardOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	for _, target := range []string{guardDir, filepath.Join(guardDir, ".dns-guard-lock")} {
		sd, err := windows.GetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		sddl := sd.String()
		if strings.Contains(sddl, "BU") || strings.Contains(sddl, "S-1-5-32-545") {
			t.Fatalf("%s DACL grants BUILTIN\\Users access: %s", target, sddl)
		}
		if !strings.Contains(sddl, "SY") || !strings.Contains(sddl, "BA") {
			t.Fatalf("%s DACL missing SY or BA: %s", target, sddl)
		}
	}

	started := time.Now()
	_, _, lockErr := lockGuardOwner()
	if !errors.Is(lockErr, errGuardLockTimeout) {
		t.Fatalf("second lockGuardOwner returned %v, want %v", lockErr, errGuardLockTimeout)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("lockGuardOwner waited %v past bounded timeout", elapsed)
	}
}

var (
	advapi32Test            = windows.NewLazySystemDLL("advapi32.dll")
	procGetEffectiveRights  = advapi32Test.NewProc("GetEffectiveRightsFromAclW")
	procCreateRestrictedTok = advapi32Test.NewProc("CreateRestrictedToken")
	procAccessCheck         = advapi32Test.NewProc("AccessCheck")
)

type genericMapping struct {
	GenericRead    uint32
	GenericWrite   uint32
	GenericExecute uint32
	GenericAll     uint32
}

type privilegeSet struct {
	PrivilegeCount uint32
	Control        uint32
	Privilege      [1]windows.LUIDAndAttributes
}

func makeRestrictedNonAdminToken(t *testing.T) windows.Token {
	t.Helper()
	var current windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY|windows.TOKEN_ASSIGN_PRIMARY|windows.TOKEN_ADJUST_DEFAULT, &current); err != nil {
		t.Fatal(err)
	}
	defer current.Close()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	disable := []windows.SIDAndAttributes{{Sid: admins}}
	const disableMaxPrivilege = 1
	var restricted windows.Token
	ok, _, callErr := procCreateRestrictedTok.Call(
		uintptr(current),
		disableMaxPrivilege,
		uintptr(len(disable)),
		uintptr(unsafe.Pointer(&disable[0])),
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(&restricted)),
	)
	if ok == 0 {
		t.Fatalf("CreateRestrictedToken failed: %v", callErr)
	}
	runtime.KeepAlive(disable)
	runtime.KeepAlive(admins)
	// An elevated token's new objects are open to Administrators and SYSTEM only. A process without
	// the Administrators group could not open its own and would end at its start with
	// STATUS_DLL_INIT_FAILED, so its account gets access too.
	user, err := current.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	defaults := struct{ dacl *windows.ACL }{dacl} // TOKEN_DEFAULT_DACL
	if err := windows.SetTokenInformation(restricted, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&defaults)), uint32(unsafe.Sizeof(defaults))); err != nil {
		t.Fatal(err)
	}
	return restricted
}

func accessCheckFWP(t *testing.T, dacl *windows.ACL, primary windows.Token) bool {
	t.Helper()
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	sy, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.SetOwner(sy, false); err != nil {
		t.Fatal(err)
	}
	if err := sd.SetGroup(sy, false); err != nil {
		t.Fatal(err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		t.Fatal(err)
	}
	var imp windows.Token
	if err := windows.DuplicateTokenEx(primary, windows.TOKEN_QUERY|windows.TOKEN_IMPERSONATE, nil,
		windows.SecurityImpersonation, windows.TokenImpersonation, &imp); err != nil {
		t.Fatal(err)
	}
	defer imp.Close()
	mapping := genericMapping{GenericRead: 1, GenericWrite: 1, GenericExecute: 1, GenericAll: 1}
	var privs privilegeSet
	privLen := uint32(unsafe.Sizeof(privs))
	var granted uint32
	var status int32
	const fwpActrlMatchFilter = 1
	ok, _, callErr := procAccessCheck.Call(
		uintptr(unsafe.Pointer(sd)),
		uintptr(imp),
		fwpActrlMatchFilter,
		uintptr(unsafe.Pointer(&mapping)),
		uintptr(unsafe.Pointer(&privs)),
		uintptr(unsafe.Pointer(&privLen)),
		uintptr(unsafe.Pointer(&granted)),
		uintptr(unsafe.Pointer(&status)),
	)
	if ok == 0 {
		t.Fatalf("AccessCheck failed: %v", callErr)
	}
	return status != 0 && granted&fwpActrlMatchFilter != 0
}

func TestGuardPermitUserSecurityDescriptorEnforcesElevatedAccess(t *testing.T) {
	sd, _, err := guardUserBlob(guardPermitUserSDDL)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, _, err := sd.Control()
	if err != nil || ctrl&windows.SE_SELF_RELATIVE == 0 {
		t.Fatalf("guardPermitUserBlob SD is not self-relative: ctrl=%x err=%v", ctrl, err)
	}
	dacl, defaulted, err := sd.DACL()
	if err != nil || dacl == nil || defaulted {
		t.Fatalf("guardPermitUserBlob DACL invalid: dacl=%v defaulted=%v err=%v", dacl, defaulted, err)
	}
	const fwpActrlMatchFilter = 1
	for _, tc := range []struct {
		name  string
		sid   windows.WELL_KNOWN_SID_TYPE
		allow bool
	}{
		{"SYSTEM", windows.WinLocalSystemSid, true},
		{"Administrators", windows.WinBuiltinAdministratorsSid, true},
		{"Users", windows.WinBuiltinUsersSid, false},
		{"Everyone", windows.WinWorldSid, false},
	} {
		sid, err := windows.CreateWellKnownSid(tc.sid)
		if err != nil {
			t.Fatal(err)
		}
		trustee := windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		}
		var mask uint32
		ret, _, _ := procGetEffectiveRights.Call(uintptr(unsafe.Pointer(dacl)), uintptr(unsafe.Pointer(&trustee)), uintptr(unsafe.Pointer(&mask)))
		if ret != 0 {
			t.Fatalf("GetEffectiveRightsFromAclW(%s) failed: %v", tc.name, syscall.Errno(ret))
		}
		allowed := mask&fwpActrlMatchFilter != 0
		if allowed != tc.allow {
			t.Fatalf("%s effective FWP_ACTRL_MATCH_FILTER = %v (mask=0x%x), want %v", tc.name, allowed, mask, tc.allow)
		}
	}

	restricted := makeRestrictedNonAdminToken(t)
	defer restricted.Close()
	if accessCheckFWP(t, dacl, restricted) {
		t.Fatal("restricted non-admin token was permitted by guardPermitUserBlob DACL")
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		var current windows.Token
		if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &current); err != nil {
			t.Fatal(err)
		}
		defer current.Close()
		if !accessCheckFWP(t, dacl, current) {
			t.Fatal("elevated token was denied by guardPermitUserBlob DACL")
		}
	}
}

func TestWFPFilterAddAndEnforcementWithALEUserID(t *testing.T) {
	if target := os.Getenv("ELARNI_WFP_DIAL_TARGET"); target != "" {
		conn, err := net.DialTimeout("tcp4", target, 2*time.Second)
		if err != nil {
			os.Exit(2)
		}
		_ = conn.Close()
		os.Exit(0)
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("WFP filter submission requires elevation")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	port := uint16(listener.Addr().(*net.TCPAddr).Port)

	// Use a dynamic WFP session so Windows removes the test sublayer and filters
	// automatically when the session handle closes.
	namePtr, _ := windows.UTF16PtrFromString("Elarni WFP ALE_USER_ID Test")
	session := wfpSession{Display: wfpDisplay{Name: namePtr, Description: namePtr}, Flags: 1, Timeout: 5000}
	var engine uintptr
	if code, _, _ := wfpOpen.Call(0, 10, 0, uintptr(unsafe.Pointer(&session)), uintptr(unsafe.Pointer(&engine))); code != 0 {
		t.Fatalf("FwpmEngineOpen0 failed: %v", syscall.Errno(code))
	}
	defer wfpClose.Call(engine)

	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	exePtr, _ := windows.UTF16PtrFromString(executable)
	// The guard's own identity of a program: this one may run from a short 8.3 path (hosted CI).
	appID, err := tun.ProgramAppID(executable)
	if err != nil {
		t.Fatal(err)
	}
	defer wfpFree.Call(uintptr(unsafe.Pointer(&appID)))

	userSD, userBlob, err := guardUserBlob(guardPermitUserSDDL)
	if err != nil {
		t.Fatal(err)
	}
	testSublayerKey := wfpGUID("9e714f6e-6b4d-48c5-9f88-58c2a6b81c41")
	display := wfpDisplay{Name: namePtr, Description: namePtr}
	sublayer := wfpSublayer{Key: testSublayerKey, Display: display, Weight: 65534}
	layerV4 := wfpGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")

	if code, _, _ := wfpBegin.Call(engine, 0); code != 0 {
		t.Fatalf("FwpmTransactionBegin0 failed: %v", syscall.Errno(code))
	}
	if code, _, _ := wfpAddSublayer.Call(engine, uintptr(unsafe.Pointer(&sublayer)), 0); code != 0 {
		wfpAbort.Call(engine)
		t.Fatalf("FwpmSubLayerAdd0 failed: %v", syscall.Errno(code))
	}

	var pin runtime.Pinner
	pin.Pin(userSD)
	pin.Pin(&userBlob)
	defer pin.Unpin()

	loopbackPrefix := netip.MustParsePrefix("127.0.0.1/32")
	var blockV4 [2]uint32
	var blockV6 wfpV6AddrMask
	blockConds := guardFilterConditions(guardFilter{remote: loopbackPrefix}, new(uint64), nil, nil, &userBlob, nil, &blockV4, &blockV6, &pin)
	blockConds = append(blockConds,
		wfpCondition{Field: wfpCondRemotePort, Value: wfpValue{Type: 2, Value: uintptr(port)}},
		wfpCondition{Field: wfpCondProtocol, Value: wfpValue{Type: 1, Value: 6}},
	)
	blockFilter := wfpFilter{
		Key: wfpGUID("9e714f6e-6b4d-48c5-9f88-58c2a6b81c42"), Display: display,
		Layer: layerV4, Sublayer: testSublayerKey, Weight: wfpValue{Type: 1, Value: 1},
		Count: uint32(len(blockConds)), Conditions: &blockConds[0], Action: wfpAction{Type: 0x1001},
	}
	if code, _, _ := wfpAddFilter.Call(engine, uintptr(unsafe.Pointer(&blockFilter)), 0, 0); code != 0 {
		wfpAbort.Call(engine)
		t.Fatalf("FwpmFilterAdd0(block) failed: %v", syscall.Errno(code))
	}
	runtime.KeepAlive(blockConds)

	var permitV4 [2]uint32
	var permitV6 wfpV6AddrMask
	permitConds := guardFilterConditions(guardFilter{program: 1, remote: loopbackPrefix}, new(uint64), nil, []*wfpBlob{(*wfpBlob)(appID)}, &userBlob, nil, &permitV4, &permitV6, &pin)
	permitConds = append(permitConds,
		wfpCondition{Field: wfpCondRemotePort, Value: wfpValue{Type: 2, Value: uintptr(port)}},
		wfpCondition{Field: wfpCondProtocol, Value: wfpValue{Type: 1, Value: 6}},
	)
	permitFilter := wfpFilter{
		Key: wfpGUID("9e714f6e-6b4d-48c5-9f88-58c2a6b81c43"), Display: display,
		Layer: layerV4, Sublayer: testSublayerKey, Weight: wfpValue{Type: 1, Value: 2},
		Count: uint32(len(permitConds)), Conditions: &permitConds[0], Action: wfpAction{Type: 0x1002},
	}
	if code, _, _ := wfpAddFilter.Call(engine, uintptr(unsafe.Pointer(&permitFilter)), 0, 0); code != 0 {
		wfpAbort.Call(engine)
		t.Fatalf("FwpmFilterAdd0(permit with ALE_USER_ID) failed: %v", syscall.Errno(code))
	}
	runtime.KeepAlive(permitConds)

	if code, _, _ := wfpCommit.Call(engine); code != 0 {
		wfpAbort.Call(engine)
		t.Fatalf("FwpmTransactionCommit0 failed: %v", syscall.Errno(code))
	}

	// Elevated helper process must match the ALE_APP_ID + ALE_USER_ID permit filter.
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 2*time.Second)
	runtime.KeepAlive(appID)
	runtime.KeepAlive(userSD)
	if err != nil {
		t.Fatalf("elevated helper was blocked by ALE_USER_ID permit filter: %v", err)
	}
	_ = conn.Close()

	// Restricted non-admin child running the exact same binary must be blocked.
	restricted := makeRestrictedNonAdminToken(t)
	defer restricted.Close()
	envEntries := append(os.Environ(), "ELARNI_WFP_DIAL_TARGET="+listener.Addr().String())
	var envUTF16 []uint16
	for _, entry := range envEntries {
		encoded, err := windows.UTF16FromString(entry)
		if err != nil {
			t.Fatal(err)
		}
		envUTF16 = append(envUTF16, encoded...)
	}
	envUTF16 = append(envUTF16, 0)
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{executable, "-test.run=^TestWFPFilterAddAndEnforcementWithALEUserID$"}))
	if err != nil {
		t.Fatal(err)
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(executable))
	if err != nil {
		t.Fatal(err)
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(restricted, exePtr, cmdLine, nil, nil, false,
		windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, &envUTF16[0], dirPtr, &startup, &pi); err != nil {
		t.Fatalf("CreateProcessAsUser(restricted) failed: %v", err)
	}
	defer windows.CloseHandle(pi.Process)
	windows.CloseHandle(pi.Thread)
	if state, err := windows.WaitForSingleObject(pi.Process, 10_000); err != nil || state != windows.WAIT_OBJECT_0 {
		_ = windows.TerminateProcess(pi.Process, 1)
		t.Fatalf("restricted child did not exit cleanly: state=%v err=%v", state, err)
	}
	var exitCode uint32
	if err := windows.GetExitCodeProcess(pi.Process, &exitCode); err != nil {
		t.Fatal(err)
	}
	if exitCode != 2 {
		t.Fatalf("unelevated restricted copy of the helper was NOT blocked by WFP (exit=%d, want 2)", exitCode)
	}
}

// WFP knows a program by its long path, whichever started it, so a permit for a short path must hold
// the long one's identity, and still no other program's.
func TestProgramAppIDOfAShortPathIsTheLongPaths(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder = filepath.Join(folder, "Folder With A Long Name")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	identity := func(path string) string {
		t.Helper()
		id, err := tun.ProgramAppID(path)
		if err != nil {
			t.Fatal(err)
		}
		defer wfpFree.Call(uintptr(unsafe.Pointer(&id)))
		blob := (*wfpBlob)(id)
		return string(unsafe.Slice(blob.Data, blob.Size))
	}
	// Two programs whose short names differ in the number only.
	programs := []string{filepath.Join(folder, "program with a long name.exe"), filepath.Join(folder, "program with another name.exe")}
	for _, program := range programs {
		if err := os.WriteFile(program, []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i, program := range programs {
		short := shortPath(t, program)
		if got := identity(short); got != identity(program) || got == identity(programs[1-i]) {
			t.Errorf("the identity of %s is not that of %s alone", short, program)
		}
	}
}

func squatEvent(name *uint16, sddl string) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return 0, err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return windows.CreateEvent(&attributes, 1, 0, name)
}

// Windows lists the fec0:0:0:ffff::1-3 placeholders on interfaces without IPv6
// DNS, the always-up loopback pseudo-interface included; nothing answers there.
func TestPhysicalDNSSkipsSiteLocalPlaceholders(t *testing.T) {
	servers, err := readPhysicalDNSServers()
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range servers {
		host, _, _ := net.SplitHostPort(server)
		if address, err := netip.ParseAddr(host); err != nil || netip.MustParsePrefix("fec0::/10").Contains(address) {
			t.Fatalf("physical DNS servers %v include %s", servers, server)
		}
	}
}

func TestPhysicalDNSUsesSharedXrayResolver(t *testing.T) {
	previous, previousXray, previousControl, previousMove := net.DefaultResolver, xnet.DefaultResolver, internet.RequiredSocketController, internet.MovePacketSocket
	t.Cleanup(func() {
		net.DefaultResolver, xnet.DefaultResolver = previous, previousXray
		internet.RequiredSocketController, internet.MovePacketSocket = previousControl, previousMove
	})
	if err := bindPhysicalRoutes(); err != nil {
		t.Fatal(err)
	}
	if xnet.DefaultResolver != net.DefaultResolver || !net.DefaultResolver.PreferGo || net.DefaultResolver.Dial == nil {
		t.Fatal("standard and Xray DNS must share the current interface-bound resolver")
	}
}

func TestPhysicalResolverBypassesSystemDNSAndHonorsSocketBinding(t *testing.T) {
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go func() {
		packet := make([]byte, 4096)
		for {
			n, peer, err := server.ReadFrom(packet)
			if err != nil {
				return
			}
			var query dnsmessage.Message
			if query.Unpack(packet[:n]) != nil || len(query.Questions) != 1 {
				continue
			}
			question := query.Questions[0]
			reply := dnsmessage.Message{Header: dnsmessage.Header{ID: query.ID, Response: true, RecursionAvailable: true}, Questions: query.Questions}
			answer := dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 1}}
			switch question.Type {
			case dnsmessage.TypeA:
				answer.Body = &dnsmessage.AResource{A: [4]byte{198, 18, 0, 1}}
			case dnsmessage.TypeAAAA:
				answer.Body = &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}
			default:
				continue
			}
			reply.Answers = []dnsmessage.Resource{answer}
			data, err := reply.Pack()
			if err == nil {
				_, _ = server.WriteTo(data, peer)
			}
		}
	}()
	var bindings atomic.Int32
	resolver := physicalResolver([]string{server.LocalAddr().String()}, func(network, address string, _ syscall.RawConn) error {
		if address != server.LocalAddr().String() {
			return errors.New("lookup escaped captured DNS")
		}
		bindings.Add(1)
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for family, expected := range map[string]string{"ip4": "198.18.0.1", "ip6": "2001:db8::1"} {
		ips, err := resolver.LookupIP(ctx, family, "physical-fixture.elarni.test.")
		if err != nil || len(ips) != 1 || ips[0].String() != expected {
			t.Fatalf("captured DNS failed: %v %v", ips, err)
		}
	}
	if bindings.Load() < 2 {
		t.Fatal("DNS skipped physical socket binding")
	}
	conn, err := resolver.Dial(ctx, "udp", net.JoinHostPort(share.TunDNS4, "53"))
	if err != nil {
		t.Fatal(err)
	}
	if conn.RemoteAddr().String() != server.LocalAddr().String() {
		t.Fatal("synthetic DNS was not replaced")
	}
	conn.Close()
	if _, err := physicalResolver(nil, nil).Dial(ctx, "udp", net.JoinHostPort(share.TunDNS4, "53")); err == nil {
		t.Fatal("missing physical DNS fell back to the TUN")
	}
	denied := physicalResolver([]string{server.LocalAddr().String()}, func(string, string, syscall.RawConn) error { return errors.New("binding denied") })
	if conn, err := denied.Dial(ctx, "udp", net.JoinHostPort(share.TunDNS4, "53")); err == nil {
		conn.Close()
		t.Fatal("binding failure was ignored")
	}
}
