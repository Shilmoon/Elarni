//go:build linux && !android

package tun

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A hold ends the reading of a tun by a read deadline, whether the stack reads packets or segments into parts,
// also while packets keep coming; the tun reads again once the hold lifts it, and closes only when it is closed.
func TestHoldInterruptsTheReadsOfALinuxTun(t *testing.T) {
	for name, vnet := range map[string]int{"packets": 0, "segments": vnetSize} {
		t.Run(name, func(t *testing.T) {
			// what a tun is like: one packet for every read, and a file descriptor that does not block
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fds[1])
			device := &LinuxTun{fdTun: newFdTun(fds[0], vnet), options: &Config{}}
			stop := make(chan struct{})
			defer close(stop)
			go func() {
				packet := make([]byte, vnet+40)
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := unix.Write(fds[1], packet); err != nil {
						runtime.Gosched()
					}
				}
			}()
			made, err := NewStack(context.Background(), StackOptions{Tun: device, MTU: 1500}, nil)
			if err != nil {
				t.Fatal(err)
			}
			s := made.(*stack)
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			s.Close()
			if err := device.interruptReads(); err != nil {
				t.Fatal(err)
			}
			ends(t, s.readEnded, 5*time.Second, "past its read deadline")

			if err := device.resumeReads(); err != nil {
				t.Fatal(err)
			}
			read := func() error {
				if vnet == 0 {
					_, err := device.ReadPacket(make([]byte, 1500))
					return err
				}
				_, err := device.ReadParts([][]byte{make([]byte, 1500)})
				return err
			}
			if err := read(); err != nil {
				t.Fatal("no read after the hold lifted the deadline: ", err)
			}
			if err := device.Close(); err != nil {
				t.Fatal(err)
			}
			if err := read(); !errors.Is(err, os.ErrClosed) {
				t.Fatal("read after Close: ", err)
			}
		})
	}
}
