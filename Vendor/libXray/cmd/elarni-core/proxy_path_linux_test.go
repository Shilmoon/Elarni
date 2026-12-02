package main

import (
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A local proxy has no tunnel worker to watch the network its core dials through. Its own watch
// reports a default route that moved to another link, so the core's failover asks its servers
// anew on the new network. The routes live in a private network namespace, which needs root; the
// host's routes are never touched, and without root the test skips.
func TestLocalProxyHearsThatItsNetworkPathMoved(t *testing.T) {
	// The namespaced thread is never unlocked, so Go discards it with the test.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	namespace, err := unix.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid()), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(namespace)
	link := func(name, address string) int {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		created, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := netlink.ParseAddr(address)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(created, parsed); err != nil {
			t.Fatal(address, err)
		}
		if err := netlink.LinkSetUp(created); err != nil {
			t.Fatal(err)
		}
		return created.Attrs().Index
	}
	lan, wan := link("lan0", "192.168.1.2/24"), link("wan0", "203.0.113.2/24")
	_, everything, _ := net.ParseCIDR("0.0.0.0/0")
	moved, done, ended := make(chan struct{}, 8), make(chan struct{}), make(chan error, 1)
	go func() {
		// The watch reads the routes on its own thread, which joins the namespace.
		runtime.LockOSThread()
		if err := unix.Setns(namespace, unix.CLONE_NEWNET); err != nil {
			ended <- err
			return
		}
		watchProxyPath(done, 10*time.Millisecond, func() { moved <- struct{}{} })
		ended <- nil
	}()
	// The watch may not have read the path it starts from yet: each change here is one from
	// whichever it read.
	deadline := time.Now().Add(10 * time.Second)
	for through := wan; ; through = lan + wan - through {
		if err := netlink.RouteReplace(&netlink.Route{LinkIndex: through, Dst: everything}); err != nil {
			t.Fatal(err)
		}
		reported := false
		select {
		case <-moved:
			reported = true
		case err := <-ended:
			t.Fatal("the watch ended: ", err)
		case <-time.After(300 * time.Millisecond):
		}
		if reported {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a default route that moved to another link was not reported")
		}
	}
	close(done)
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the watch did not end")
	}
}
