package internet

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/windows"
)

// noRouteError is how a probe with no route to its server fails.
var noRouteError error = windows.WSAENETUNREACH

func socketOption(t *testing.T, conn net.Conn, option deadPeerOption) int {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var value int32
	if err := raw.Control(func(fd uintptr) { value, err = getsockopt(fd, option) }); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return int(value)
}

// deadPeerLimit is the retransmission limit the check sets.
func deadPeerLimit() int { return int(deadPeerTimeout.Seconds()) }

func retransmitLimit(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, deadPeerOption{level: windows.IPPROTO_TCP, name: windows.TCP_MAXRT})
}

func keepAliveIdle(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, deadPeerOption{level: windows.IPPROTO_TCP, name: windows.TCP_KEEPIDLE})
}

func keepAliveInterval(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, deadPeerOption{level: windows.IPPROTO_TCP, name: windows.TCP_KEEPINTVL})
}

func keepAliveCount(t *testing.T, conn net.Conn) int {
	return socketOption(t, conn, deadPeerOption{level: windows.IPPROTO_TCP, name: windows.TCP_KEEPCNT})
}
