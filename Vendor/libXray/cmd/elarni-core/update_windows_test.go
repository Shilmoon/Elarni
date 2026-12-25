//go:build windows

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/libxray/update"
	"golang.org/x/sys/windows"
)

func TestPrepareUpdateRootUsesAdminOnlyDACL(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setting a protected SY/BA-only DACL requires elevation")
	}
	helperRoot := t.TempDir()
	updateRoot, err := prepareUpdateRoot(helperRoot)
	if err != nil {
		t.Fatal(err)
	}
	if updateRoot != filepath.Join(helperRoot, windowsUpdateFolder) {
		t.Fatalf("unexpected update root %q", updateRoot)
	}
	sd, err := windows.GetNamedSecurityInfo(updateRoot, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sddl := sd.String()
	if strings.Contains(sddl, "BU") || strings.Contains(sddl, "S-1-5-32-545") {
		t.Fatalf("update root DACL grants BUILTIN\\Users access: %s", sddl)
	}
	if !strings.Contains(sddl, "SY") || !strings.Contains(sddl, "BA") {
		t.Fatalf("update root DACL missing SY or BA: %s", sddl)
	}
	// Re-applying prepareUpdateRoot on an existing non-empty directory must also succeed.
	if err := os.WriteFile(filepath.Join(updateRoot, "existing.tmp"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if again, err := prepareUpdateRoot(helperRoot); err != nil || again != updateRoot {
		t.Fatalf("second prepareUpdateRoot = (%q, %v), want (%q, nil)", again, err, updateRoot)
	}
}

func TestApplyUpdatePreservesVerifiedPackageOnElevationDenied(t *testing.T) {
	directory := t.TempDir()
	pkg := filepath.Join(directory, "Elarni-0.7.0-22-windows-x64.msi")
	if err := os.WriteFile(pkg, []byte("verified-msi"), 0o600); err != nil {
		t.Fatal(err)
	}
	readStaged := func(string) (update.Package, error) {
		return update.Package{Name: filepath.Base(pkg), Version: "0.7.0"}, nil
	}

	// Declining UAC must NOT call markFailedUpdate and must preserve the staged MSI.
	err := applyUpdateWith(directory, readStaged, func(string) error { return errElevationDenied })
	if !errors.Is(err, errElevationDenied) {
		t.Fatalf("got %v, want errElevationDenied", err)
	}
	if _, statErr := os.Stat(pkg); statErr != nil {
		t.Fatalf("staged MSI was deleted after elevation_denied: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(directory, failedUpdate)); !os.IsNotExist(statErr) {
		t.Fatalf("failed marker was written after elevation_denied: %v", statErr)
	}

	// Transient vpn_service_busy must also preserve the staged MSI.
	err = applyUpdateWith(directory, readStaged, func(string) error { return errors.New("vpn_service_busy") })
	if err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("got %v, want vpn_service_busy", err)
	}
	if _, statErr := os.Stat(pkg); statErr != nil {
		t.Fatalf("staged MSI was deleted after vpn_service_busy: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(directory, failedUpdate)); !os.IsNotExist(statErr) {
		t.Fatalf("failed marker was written after vpn_service_busy: %v", statErr)
	}

	// So must another installation that was running (msiexec's 1618).
	err = applyUpdateWith(directory, readStaged, func(string) error { return errUpdateBusy })
	if !errors.Is(err, errUpdateBusy) {
		t.Fatalf("got %v, want errUpdateBusy", err)
	}
	if _, statErr := os.Stat(pkg); statErr != nil {
		t.Fatalf("staged MSI was deleted after update_busy: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(directory, failedUpdate)); !os.IsNotExist(statErr) {
		t.Fatalf("failed marker was written after update_busy: %v", statErr)
	}

	// Non-cancellation install failure marks the version failed and removes the package.
	err = applyUpdateWith(directory, readStaged, func(string) error { return errors.New("update_failed") })
	if err == nil || err.Error() != "update_failed" {
		t.Fatalf("got %v, want update_failed", err)
	}
	if _, statErr := os.Stat(pkg); !os.IsNotExist(statErr) {
		t.Fatalf("staged MSI was not cleaned up on install failure: %v", statErr)
	}
	if data, readErr := os.ReadFile(filepath.Join(directory, failedUpdate)); readErr != nil || strings.TrimSpace(string(data)) != "0.7.0" {
		t.Fatalf("failed marker = %q (%v), want 0.7.0", string(data), readErr)
	}
}

func TestUpdateArgumentRejectsUNCDirectoriesAndDevicePaths(t *testing.T) {
	for _, bad := range []string{
		`\\attacker\share`,
		`\\attacker@80\share\update`,
		`\\.\pipe\Elarni`,
		`\\?\C:\Users\test\update`,
		`\??\C:\Users\test\update`,
		`C:\Users\test\..\other`,
		`C:/Users/test/update`,
	} {
		if update.ValidLocalDirectory(bad) {
			t.Errorf("ValidLocalDirectory accepted %q", bad)
		}
	}
}

func TestElevateUpdatePropagatesBusyAndPassesCallerPIDToUAC(t *testing.T) {
	dir := t.TempDir()
	runAsCalls := 0
	var gotCaller uint32
	_, err := elevateUpdateWith(
		dir,
		4242,
		func(serviceRequest) (serviceReply, error) {
			return serviceReply{}, errors.New("vpn_service_busy")
		},
		func(_ string, caller uint32) (windows.Handle, error) {
			runAsCalls++
			gotCaller = caller
			return 1, nil
		},
	)
	if err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("got %v, want vpn_service_busy", err)
	}
	if runAsCalls != 0 {
		t.Fatalf("UAC fallback ran %d times on vpn_service_busy, want 0", runAsCalls)
	}

	// When the service is unavailable, UAC fallback must receive the caller PID.
	handle, err := elevateUpdateWith(
		dir,
		4242,
		func(serviceRequest) (serviceReply, error) {
			return serviceReply{}, errVPNServiceUnavailable
		},
		func(gotDir string, caller uint32) (windows.Handle, error) {
			runAsCalls++
			gotCaller = caller
			if gotDir != dir {
				t.Errorf("got dir %q, want %q", gotDir, dir)
			}
			return 99, nil
		},
	)
	if err != nil || handle != 99 || runAsCalls != 1 || gotCaller != 4242 {
		t.Fatalf("UAC fallback mismatch: handle=%v err=%v calls=%d caller=%d", handle, err, runAsCalls, gotCaller)
	}
}

func TestInstallStagedUpdateRejectsZeroCaller(t *testing.T) {
	if err := installStagedUpdate(t.TempDir(), 0); err == nil || err.Error() != "update_invalid" {
		t.Fatalf("installStagedUpdate with caller=0 returned %v, want update_invalid", err)
	}
}

// An app started through its short 8.3 path (C:\PROGRA~1\Elarni) is still the installed one, and
// a copy anywhere else is not.
func TestRunsFromKnowsAProgramByItsShortPath(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	install, other := filepath.Join(base, "Elarni Install Folder"), filepath.Join(base, "Elarni Install Copy")
	for _, folder := range []string{install, other} {
		if err := os.Mkdir(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "elarni-core.exe"), []byte("MZ"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		program string
		want    bool
	}{
		{filepath.Join(install, "elarni-core.exe"), true},
		{shortPath(t, filepath.Join(install, "elarni-core.exe")), true},
		{filepath.Join(other, "elarni-core.exe"), false},
		{shortPath(t, filepath.Join(other, "elarni-core.exe")), false},
	} {
		if got := runsFrom(test.program, install); got != test.want {
			t.Errorf("%s runs from %s: %v, want %v", test.program, install, got, test.want)
		}
	}
}
