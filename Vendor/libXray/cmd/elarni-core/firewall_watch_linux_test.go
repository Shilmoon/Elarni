//go:build linux

package main

import (
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCountFirewallChanges(t *testing.T) {
	results, step := []error{
		nil,
		unix.ENOBUFS,
		&os.PathError{Op: "read", Path: "nftables", Err: unix.ENOBUFS},
		unix.EINTR,
		nil,
		unix.EBADF,
	}, 0
	var count atomic.Uint64
	var up atomic.Bool
	up.Store(true)
	countFirewallChanges(func() error { err := results[step]; step++; return err }, &count, &up)
	if count.Load() != 4 || up.Load() || step != len(results) {
		t.Fatalf("count %d, up %t, steps %d; want 4, false, %d", count.Load(), up.Load(), step, len(results))
	}
}

func TestLinuxFirewallWatchSeesRulesetChangesInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if _, err := exec.LookPath(linuxTool("nft")); err != nil {
		t.Skip("nftables is not installed")
	}
	changes, closeWatch, err := startFirewallWatch()
	if err != nil {
		t.Fatal(err)
	}
	defer closeWatch()
	for _, script := range []string{"add table inet elarni_watch_test\n", "delete table inet elarni_watch_test\n"} {
		before, up := changes()
		if !up {
			t.Fatal("firewall watch went down")
		}
		if err := nft(script); err != nil {
			t.Fatal(script, err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for count, up := changes(); count <= before; count, up = changes() {
			if !up || time.Now().After(deadline) {
				t.Fatalf("after %q: count %d (before %d), up %t", script, count, before, up)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}
