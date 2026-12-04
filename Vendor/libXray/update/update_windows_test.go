//go:build windows

package update

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestValidLocalDirectoryRejectsUNCAndDevicePaths(t *testing.T) {
	valid := filepath.Join(t.TempDir(), "update")
	if !ValidLocalDirectory(valid) {
		t.Fatalf("expected %q to be valid", valid)
	}
	for _, bad := range []string{
		"",
		"relative",
		`C:`,
		`C:\`,
		`C:update`,
		`\\attacker\share`,
		`\\attacker\share\update`,
		`\\attacker@80\share\update`,
		`\\.\pipe\Elarni`,
		`\\.\C:\update`,
		`\\?\C:\update`,
		`\\?\UNC\attacker\share`,
		`\??\C:\update`,
		`C:/Users/test/update`,
		valid + `\..\other`,
		valid + `\`,
	} {
		if ValidLocalDirectory(bad) {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestStageWithInvokesCallerHookOnWindows(t *testing.T) {
	private := testKey(t)
	source, _ := release(t, private, "0.7.0", []byte("package"))
	target := filepath.Join(t.TempDir(), "protected")
	calls := 0
	_, _, err := StageWith(source, target, Deb, "0.6.1", func(fn func() error) error {
		calls++
		return fn()
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 4 {
		t.Fatalf("asCaller called %d times, want 4", calls)
	}
}

func TestStageRefusesSymlinkAndChecksDirectChildPathOnWindows(t *testing.T) {
	if !isDirectChildFinalPath(`\\?\C:\`, `\\?\C:\Users`) {
		t.Fatal("expected direct child of volume root to match")
	}
	if !isDirectChildFinalPath(`\\?\C:\Users`, `\\?\C:\Users\runneradmin`) {
		t.Fatal("expected direct child to match")
	}
	if isDirectChildFinalPath(`\\?\C:\Users`, `\\?\C:\Users\a\b`) {
		t.Fatal("nested path must not match direct child check")
	}
	if isDirectChildFinalPath(`\\?\C:\Users`, `\\?\C:\Windows\System32`) {
		t.Fatal("redirected path on same drive must not match direct child check")
	}

	private := testKey(t)
	source, _ := release(t, private, "0.7.0", []byte("package"))
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(source, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	target := filepath.Join(t.TempDir(), "protected")
	if _, _, err := Stage(link, target, Deb, "0.6.1"); errorText(err) != "update_invalid" {
		t.Fatalf("symlinked source directory returned %v, want update_invalid", err)
	}
}

func TestIsLocalDriveTypeAllowsLocalVolumesAndRefusesRemote(t *testing.T) {
	for _, allowed := range []uint32{windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE, windows.DRIVE_RAMDISK} {
		if !isLocalDriveType(allowed) {
			t.Errorf("expected local drive type %d to be allowed", allowed)
		}
	}
	for _, refused := range []uint32{windows.DRIVE_UNKNOWN, windows.DRIVE_NO_ROOT_DIR, windows.DRIVE_REMOTE, windows.DRIVE_CDROM} {
		if isLocalDriveType(refused) {
			t.Errorf("expected drive type %d to be refused", refused)
		}
	}
}
