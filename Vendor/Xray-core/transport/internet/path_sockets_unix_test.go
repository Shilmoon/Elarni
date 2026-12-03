//go:build linux || darwin

package internet

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// noRouteError is how a probe with no route to its server fails.
var noRouteError error = unix.ENETUNREACH

func socketOption(t *testing.T, conn net.Conn, level, name int) int {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int
	if err := raw.Control(func(fd uintptr) { value, err = unix.GetsockoptInt(int(fd), level, name) }); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// deadPeerLimit is the retransmission limit the check sets.
func deadPeerLimit() int { return retransmitLimitValue() }

func retransmitLimit(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, unix.IPPROTO_TCP, tcpRetransmitLimit)
}

func keepAliveIdle(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, unix.IPPROTO_TCP, tcpKeepIdle)
}

func keepAliveInterval(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, unix.IPPROTO_TCP, unix.TCP_KEEPINTVL)
}

func keepAliveCount(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, unix.IPPROTO_TCP, unix.TCP_KEEPCNT)
}
