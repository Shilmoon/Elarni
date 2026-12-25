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
			_, _, err := StageWith(source, target, Deb, "0.6.1", nil)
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

	t.Run("user-owned symlinked ancestor directory is refused", func(t *testing.T) {
		parent := t.TempDir()
		source, _ := release(t, private, "0.7.0", []byte("package"))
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
		if err := os.Symlink(filepath.Dir(source), linkParent); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		target := filepath.Join(t.TempDir(), "protected")
		if _, _, err := StageWith(filepath.Join(linkParent, filepath.Base(source)), target, Deb, "0.6.1", nil); errorText(err) != "update_invalid" {
			t.Fatalf("got %v, want update_invalid", err)
		}
	})
}
