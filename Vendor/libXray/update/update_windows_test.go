//go:build windows

package update

import (
	"path/filepath"
	"testing"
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
