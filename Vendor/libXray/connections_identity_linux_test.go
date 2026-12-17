//go:build linux && !android

package libXray

import (
	"os"
	"path/filepath"
	"testing"
)

// An AppImage runs from a mount that changes each start, so its rule names the image file. A
// connection from a program in its mount takes that rule, and the connections view offers it.
// dialThroughTheCore is in connections_children_test.go, whose build tag holds this file's.
func TestAppImageRuleRoutesItsProgramsThroughTheCore(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	mount := filepath.Join(dir, ".mount_FixtureXy12")
	program := filepath.Join(mount, "usr", "bin", "fixture")
	image := filepath.Join(dir, "Fixture-1.2.3-x86_64.AppImage")
	if err := os.MkdirAll(filepath.Dir(program), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(program, binary, 0o700); err != nil {
		t.Fatal(err)
	}

	command, entry := dialThroughTheCore(t, "appimage:"+image, program, "APPIMAGE="+image, "APPDIR="+mount)
	if entry.Owner != "found" || entry.PID != command.Process.Pid || entry.Path != program || entry.Kind != "direct" ||
		len(entry.Rules) != 1 || entry.Rules[0] != "elarni-per-app-listed-0" || entry.App != "appimage:"+image {
		t.Fatalf("entry %+v", entry)
	}
}
