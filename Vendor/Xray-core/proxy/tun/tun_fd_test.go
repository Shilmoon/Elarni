//go:build linux

package tun

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A tun with a virtio_net_hdr reads one packet at a time into parts, without the header, waits for the next one,
// and stops waiting when it is closed.
func TestReadParts(t *testing.T) {
	// what a tun is like: one packet for every read, and a file descriptor that does not block
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	tun := newFdTun(fds[0], vnetSize)
	defer tun.closeFile()

	large := make([]byte, 20000)
	rand.Read(large)
	parts := [][]byte{make([]byte, 8192), make([]byte, 8192), make([]byte, 8192)}
	send := func(packet []byte) {
		if _, err := unix.Write(fds[1], append(bytes.Repeat([]byte{0xee}, vnetSize), packet...)); err != nil {
			t.Error(err)
		}
	}
	send(large)
	send([]byte("small"))
	for _, packet := range [][]byte{large, []byte("small")} {
		n, err := tun.ReadParts(parts)
		if err != nil || n != len(packet) || !bytes.Equal(bytes.Join(parts, nil)[:n], packet) {
			t.Fatal("read ", n, " bytes of ", len(packet), ", error: ", err)
		}
	}

	go func() {
		time.Sleep(50 * time.Millisecond)
		send([]byte("later"))
	}()
	if n, err := tun.ReadParts(parts); err != nil || string(parts[0][:n]) != "later" {
		t.Fatal("read ", parts[0][:n], " after waiting, error: ", err)
	}

	read := make(chan error)
	go func() {
		_, err := tun.ReadParts(parts)
		read <- err
	}()
	time.Sleep(50 * time.Millisecond)
	tun.closeFile()
	select {
	case err := <-read:
		// the stack reads on after any other error
		if !errors.Is(err, os.ErrClosed) {
			t.Fatal("read after the tun was closed: ", err, ", want os.ErrClosed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waits after the tun was closed")
	}
}

// errNotPollable is what Go's poller answers every read of a tun whose interface was deleted between two reads:
// the tun reports EPOLLERR, and the read ends before it reaches the tun's own EBADFD
var errNotPollable = errors.New("not pollable")

// An interface deleted between two reads left the stack reading a tun that only answered "not pollable", for
// ever, while the core said it ran. An error that says nothing of the tun ends the reading when the tun says it
// has no interface any more; while it has one, the error is retried as any other.
func TestAReadErrorOfATunWithoutItsInterfaceIsGone(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	tun := newFdTun(fds[0], 0)
	defer tun.closeFile()

	// a file that is not a tun is not one without its interface: its error is retried
	if got := tun.readError(errNotPollable); tunGone(got) || !errors.Is(got, errNotPollable) {
		t.Fatal("an error of a file that is not a tun ends the reading: ", got)
	}
	for _, detached := range []bool{false, true} {
		tun.detached = func() bool { return detached }
		got := tun.readError(errNotPollable)
		if tunGone(got) != detached || !errors.Is(got, errNotPollable) {
			t.Fatalf("detached %v: read error %v, gone %v", detached, got, tunGone(got))
		}
	}
	// a closed tun is gone without asking it, as its descriptor may already be another file's
	tun.detached = func() bool {
		t.Error("a closed tun was asked whether it has its interface")
		return false
	}
	tun.closeFile()
	if got := tun.readError(errNotPollable); !tunGone(got) {
		t.Fatal("an error of a closed tun does not end the reading: ", got)
	}
}
