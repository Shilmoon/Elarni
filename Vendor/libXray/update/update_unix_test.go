//go:build !windows

package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestStageRefusesFIFOAndDirectorySymlinks(t *testing.T) {
	private := testKey(t)

	t.Run("fifo package fails promptly without blocking", func(t *testing.T) {
		source, name := release(t, private, "0.7.0", []byte("package"))
		pkgPath := filepath.Join(source, name)
		if err := os.Remove(pkgPath); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mkfifo(pkgPath, 0o600); err != nil {
			t.Skipf("mkfifo unavailable: %v", err)
		}
		target := filepath.Join(t.TempDir(), "protected")
		done := make(chan error, 1)
		go func() {
			_, _, err := Stage(source, target, Deb, "0.6.1")
			done <- err
		}()
		select {
		case err := <-done:
			if errorText(err) != "update_invalid" {
				t.Fatalf("got %v, want update_invalid", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Stage blocked on a FIFO")
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("refused target stayed: %v", err)
		}
	})

	t.Run("symlinked source directory is refused", func(t *testing.T) {
		source, _ := release(t, private, "0.7.0", []byte("package"))
		link := filepath.Join(t.TempDir(), "link")
		if err := os.Symlink(source, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		target := filepath.Join(t.TempDir(), "protected")
		if _, _, err := Stage(link, target, Deb, "0.6.1"); errorText(err) != "update_invalid" {
			t.Fatalf("got %v, want update_invalid", err)
		}
	})

	t.Run("user-owned symlinked ancestor directory is refused", func(t *testing.T) {
		parent := t.TempDir()
		realDir := filepath.Join(parent, "real")
		if err := os.MkdirAll(filepath.Join(realDir, "update"), 0o700); err != nil {
			t.Fatal(err)
		}
		source, _ := release(t, private, "0.7.0", []byte("package"))
		// Copy release files into realDir/update
		entries, err := os.ReadDir(source)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(source, entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(realDir, "update", entry.Name()), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Place the symlink in a writable directory (mode&0o022 != 0) so
		// trustedAncestorSymlink refuses it even if the test runner executes as root.
		linkHolder := filepath.Join(parent, "writable")
		if err := os.Mkdir(linkHolder, 0o775); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(linkHolder, 0o775); err != nil {
			t.Fatal(err)
		}
		linkParent := filepath.Join(linkHolder, "link")
		if err := os.Symlink(realDir, linkParent); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		target := filepath.Join(t.TempDir(), "protected")
		if _, _, err := Stage(filepath.Join(linkParent, "update"), target, Deb, "0.6.1"); errorText(err) != "update_invalid" {
			t.Fatalf("got %v, want update_invalid", err)
		}
	})

	t.Run("StageWith runs source opens inside asCaller", func(t *testing.T) {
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
		// 1 source dir open + 3 file opens (SHA256SUMS, SHA256SUMS.sig, package)
		if calls != 4 {
			t.Fatalf("asCaller called %d times, want 4", calls)
		}
	})
}
