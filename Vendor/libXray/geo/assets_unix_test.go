//go:build unix

package geo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Replacing root with a symlink after Retire opens it must never delete entries in the symlink target.
func TestRetireRootTOCTOUSymlinkRace(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "assets")
	outside := filepath.Join(base, "outside")
	dropRev := strings.Repeat("e", 64)
	for _, dir := range []string{filepath.Join(root, dropRev), filepath.Join(outside, dropRev)} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := filepath.Join(outside, dropRev, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(base, "assets.moved")
	prevHook := retireAfterOpenRoot
	retireAfterOpenRoot = func() {
		if err := os.Rename(root, moved); err != nil {
			t.Errorf("rename root: %v", err)
			return
		}
		if err := os.Symlink(outside, root); err != nil {
			t.Errorf("symlink root: %v", err)
		}
	}
	t.Cleanup(func() { retireAfterOpenRoot = prevHook })

	if err := Retire(root, nil, false); err != nil {
		t.Fatalf("Retire: %v", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "untouched" {
		t.Fatalf("symlink replacement target was modified: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(moved, dropRev)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original root entry was not removed: %v", err)
	}
}

// A cached FIFO at .source.json or .original.dat must not block openNoFollow past cancellation/timeout.
func TestPrepareDoesNotHangOnCachedFIFO(t *testing.T) {
	root := t.TempDir()
	ipBody := testIP("PRIVATE", []byte{10, 0, 0, 0}, 8)
	req := PrepareRequest{
		Files:     map[string]string{"geoip": "https://example.invalid/geoip.dat"},
		Selectors: []string{"geoip:private"},
		Reduce:    true,
	}
	first, err := Prepare(context.Background(), root, req, func(_ context.Context, _, _ string, _ Validators, dst string) (bool, Validators, error) {
		return true, Validators{ETag: `"v1"`}, os.WriteFile(dst, ipBody, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	// Replace <prev>/geoip.source.json with a FIFO that has no writer.
	sourcePath := filepath.Join(root, first.AssetRevision, "geoip.source.json")
	if err := os.Remove(sourcePath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(sourcePath, 0o600); err != nil {
		t.Fatal(err)
	}
	req.Previous, req.Refresh = first.AssetRevision, true
	var gotValidators Validators
	done := make(chan error, 1)
	go func() {
		_, err := Prepare(context.Background(), root, req, func(_ context.Context, _, _ string, stored Validators, dst string) (bool, Validators, error) {
			gotValidators = stored
			return true, Validators{ETag: `"v2"`}, os.WriteFile(dst, ipBody, 0o600)
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Prepare with FIFO .source.json failed: %v", err)
		}
		if gotValidators != (Validators{}) {
			t.Fatalf("expected empty validators for FIFO .source.json, got %+v", gotValidators)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Prepare hung opening cached FIFO .source.json")
	}

	// A FIFO at <prev>/geoip.original.dat must also be rejected promptly without hanging.
	origPath := filepath.Join(root, first.AssetRevision, "geoip.original.dat")
	if err := os.Remove(origPath); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(origPath, 0o600); err != nil {
		t.Fatal(err)
	}
	req.Refresh = false
	done2 := make(chan error, 1)
	go func() {
		_, err := Prepare(context.Background(), root, req, nil)
		done2 <- err
	}()
	select {
	case err := <-done2:
		if err == nil || err.Error() != "invalid_assets" {
			t.Fatalf("FIFO .original.dat: got %v, want invalid_assets", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Prepare hung on cached FIFO .original.dat")
	}
}

// Replacing root with a symlink during a failing fetch must not make deferred cleanup delete outside root.
func TestPrepareFailedCleanupDoesNotDeleteOutsideReplacedRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "assets")
	outside := filepath.Join(base, "outside")
	rev := strings.Repeat("f", 64)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, rev), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(outside, rev, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(base, "assets.moved")
	req := PrepareRequest{
		Revision:  rev,
		Files:     map[string]string{"geosite": "https://example.invalid/geosite.dat"},
		Selectors: []string{"geosite:test"},
		Reduce:    true,
	}
	_, err := Prepare(context.Background(), root, req, func(_ context.Context, _, _ string, _ Validators, _ string) (bool, Validators, error) {
		if err := os.Rename(root, moved); err != nil {
			t.Errorf("rename root: %v", err)
		}
		if err := os.Symlink(outside, root); err != nil {
			t.Errorf("symlink root: %v", err)
		}
		return false, Validators{}, errors.New("fetch_failed")
	})
	if err == nil || err.Error() != "fetch_failed" {
		t.Fatalf("Prepare: got %v, want fetch_failed", err)
	}
	if data, err := os.ReadFile(sentinel); err != nil || string(data) != "untouched" {
		t.Fatalf("replacement root revision was modified: data=%q err=%v", data, err)
	}
	if _, err := os.Stat(filepath.Join(moved, rev)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("original stage directory was not cleaned up: %v", err)
	}
}

// A revision that cannot be deleted must not keep Retire from deleting the obsolete revisions after it; the
// error still reports that something is left, for the caller's next sweep.
func TestRetireKeepsSweepingPastAnUndeletableRevision(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes read-only directories")
	}
	root := t.TempDir()
	kept, stuck, freed := strings.Repeat("c", 64), strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, name := range []string{kept, stuck, freed} {
		if err := os.MkdirAll(filepath.Join(root, name, "inner"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name, "inner", "geosite.dat"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory without write permission keeps its file, so the revision that holds it cannot be removed.
	locked := filepath.Join(root, stuck, "inner")
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o700) })
	if err := Retire(root, []string{kept}, false); err == nil || err.Error() != "assets_unavailable" {
		t.Fatalf("Retire with an undeletable revision = %v; want assets_unavailable", err)
	}
	if _, err := os.Stat(filepath.Join(root, freed)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("revision after the undeletable one survived: %v", err)
	}
	for _, name := range []string{kept, stuck} {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("%s.. was removed: %v", name[:4], err)
		}
	}
}
