//go:build linux && !android

package tun

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A tun whose interface is deleted ends the reading and tells the owner, with and without a virtio_net_hdr,
// whether the stack waits for a packet then or reads only after it: the runtime's poller has taken the tun's
// EPOLLERR by then and answers "not pollable" to every read, without asking the tun. It needs root, to make and
// delete an interface; run it in a network namespace of its own, as a container is.
func TestDeletedInterfaceEndsTheReading(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("making and deleting a tun interface needs root")
	}
	for name, features := range map[string]int{"packets": 0, "segments": unix.IFF_VNET_HDR} {
		for _, waiting := range []bool{true, false} {
			t.Run(name+map[bool]string{true: "/while reading", false: "/between reads"}[waiting], func(t *testing.T) {
				const device = "elarnigone0"
				// exclusive: an interface of that name that is there already is not taken over, and not deleted
				fd, err := open(device, features|unix.IFF_TUN_EXCL)
				if err != nil {
					// a system without a tun device, or a process that may not make one
					for _, missing := range []error{unix.ENOENT, unix.ENODEV, unix.ENXIO, unix.EPERM, unix.EACCES} {
						if errors.Is(err, missing) {
							t.Skip("no tun to make: ", err)
						}
					}
					t.Fatal("making the tun: ", err)
				}
				link, err := setup(device, 1500)
				if err != nil {
					_ = unix.Close(fd)
					t.Fatal(err)
				}
				vnet := 0
				if features != 0 {
					vnet = vnetSize
				}
				tun := &LinuxTun{fdTun: newFdTun(fd, vnet), tunLink: link, options: &Config{}}
				defer tun.Close()
				if err := netlink.LinkSetUp(link); err != nil {
					t.Fatal(err)
				}
				var failures atomic.Int32
				made, _ := NewStack(context.Background(), StackOptions{Tun: tun, MTU: 1500, OnReadFailure: func() { failures.Add(1) }}, nil)
				s := made.(*stack)
				defer s.Close()
				var ended <-chan struct{}
				if waiting {
					ended = reading(s)
					// the read waits in the poller when the interface goes
					time.Sleep(100 * time.Millisecond)
				}
				if err := netlink.LinkDel(link); err != nil {
					t.Fatal(err)
				}
				if !waiting {
					// the runtime polls at least every 10 ms while it has something to wait for
					time.Sleep(100 * time.Millisecond)
					ended = reading(s)
				}
				ends(t, ended, 5*time.Second, "after its interface was deleted")
				if failures.Load() != 1 {
					t.Fatal("the owner was told of ", failures.Load(), " failures, want 1")
				}
			})
		}
	}
}
