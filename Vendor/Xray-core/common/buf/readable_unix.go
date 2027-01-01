//go:build unix && !openbsd

package buf

import (
	"io"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// lazyReads tells that a read tries the socket first and waits for it only then. Windows waits before the
// first read of its own accord.
const lazyReads = true

// Readable waits until a TCP connection has something to read (Elarni). A read that waits holds the memory it
// reads into, and most open connections only wait.
type Readable struct {
	raw syscall.RawConn
	fds [1]unix.PollFd
}

// NewReadable returns nil for anything but a plain TCP connection: a wrapper may hold bytes of its own.
func NewReadable(conn io.Reader) *Readable {
	tcp, ok := conn.(*net.TCPConn)
	if !ok {
		return nil
	}
	raw, err := tcp.SyscallConn()
	if err != nil {
		return nil
	}
	return &Readable{raw: raw}
}

// Wait returns once a read would not wait: there is data, the connection has ended or its deadline has passed.
// The read that follows tells which.
func (r *Readable) Wait() {
	r.raw.Read(r.ready)
}

func (r *Readable) ready(fd uintptr) bool {
	r.fds[0] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	n, err := unix.Poll(r.fds[:], 0)
	return n != 0 || err != nil
}
