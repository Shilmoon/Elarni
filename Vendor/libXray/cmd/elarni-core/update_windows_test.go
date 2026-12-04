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
		if updateArgument(bad) {
			t.Errorf("updateArgument accepted %q", bad)
		}
	}
}
