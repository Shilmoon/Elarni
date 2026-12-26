//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/xtls/libxray/update"
)

func TestRunningAppImageNeedsTheRuntimesFileAndMount(t *testing.T) {
	directory := t.TempDir()
	image, mount := filepath.Join(directory, "Elarni.AppImage"), filepath.Join(directory, "mount")
	if err := os.WriteFile(image, []byte("image"), 0o755); err != nil {
		t.Fatal(err)
	}
	core := filepath.Join(mount, "elarni-core")
	for name, test := range map[string]struct{ image, mount, executable, want string }{
		"an AppImage":            {image, mount, core, image},
		"a trailing slash":       {image, mount + "/", core, image},
		"launched by another":    {image, mount, "/opt/elarni/elarni-core", ""},
		"no runtime":             {"", "", core, ""},
		"a relative image":       {"Elarni.AppImage", mount, core, ""},
		"an image that is gone":  {image + ".gone", mount, core, ""},
		"a directory for a file": {directory, mount, core, ""},
	} {
		t.Setenv("APPIMAGE", test.image)
		t.Setenv("APPDIR", test.mount)
		if got := runningAppImage(test.executable); got != test.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// Only a lock another process holds leaves the download for the next try.
func TestAHeldPackageLockIsNoFailedInstall(t *testing.T) {
	for _, test := range []struct {
		said string
		code string
		want int
	}{
		// After the wait apt-get 3.2.1 says only this.
		{"E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?", "100", updateBusyExit},
		{"E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?", "100", 1},
		{"E: Could not get lock /var/cache/apt/archives/lock. It is held by process 312 (apt-get)", "100", updateBusyExit},
		{"dpkg: error: dpkg frontend lock is locked by another process", "2", updateBusyExit},
		{"dpkg: error: dpkg database lock was locked by another process with pid 312", "2", updateBusyExit},
		{"E: Unable to correct problems, you have held broken packages.", "100", 1},
		{"W: Waiting for cache lock: Could not get lock /var/lib/dpkg/lock-frontend", "100", 1},
		{"E: Could not get lock /var/lib/dpkg/lock-frontend", "0", 0},
	} {
		command := exec.Command("/bin/sh", "-c", `echo "first line" >&2; echo "$1" >&2; exit "$2"`, "sh", test.said, test.code)
		err := runPackageTool(command, filepath.Join(t.TempDir(), "errors"))
		if got := updateExit(err); got != test.want || errors.Is(err, errUpdateBusy) != (test.want == updateBusyExit) {
			t.Errorf("%s: %v, exit code %d, want %d", test.said, err, got, test.want)
		}
	}
}

func TestReplaceAppImageSwapsTheFileWholeOrNotAtAll(t *testing.T) {
	directory := t.TempDir()
	image, source := filepath.Join(directory, "Elarni-0.6.1-16-x86_64.AppImage"), filepath.Join(t.TempDir(), "download")
	if err := os.WriteFile(image, []byte("old build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(source, []byte("new build"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("new build"))
	staged := update.Package{Name: "Elarni-0.7.0-17-x86_64.AppImage", Version: "0.7.0", SHA256: hex.EncodeToString(sum[:])}
	// A download that changed after its check replaces nothing.
	wrong := staged
	wrong.SHA256 = hex.EncodeToString(make([]byte, 32))
	if err := replaceAppImage(source, image, wrong); err == nil {
		t.Fatal("a changed download replaced the image")
	}
	if data, _ := os.ReadFile(image); string(data) != "old build" {
		t.Fatalf("the image is %q", data)
	}
	if err := replaceAppImage(source, image, staged); err != nil {
		t.Fatal(err)
	}
	// The path every launcher names now holds the new build, and it runs.
	info, err := os.Stat(image)
	if data, _ := os.ReadFile(image); err != nil || string(data) != "new build" || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("the image is %q, %v, %v", data, info.Mode(), err)
	}
	if entries, _ := os.ReadDir(directory); len(entries) != 1 {
		t.Fatalf("left %v", entries)
	}
	if err := replaceAppImage(source, "", staged); err == nil {
		t.Fatal("replaced no image")
	}
}
