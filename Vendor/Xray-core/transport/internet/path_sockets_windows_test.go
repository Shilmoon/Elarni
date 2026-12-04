package internet

import (
	"context"
	stdnet "net"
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

// The Windows binder answers a dial for which no physical network has a route with ErrRouteUnavailable,
// not with a system error: the socket is held as offline, with its own settings and no check, as for the
// system's own no-route errors; the next change with a route judges it.
func TestRouteUnavailableMarksSocketOffline(t *testing.T) {
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, nil)
	probeFails(&stdnet.OpError{Op: "dial", Net: "udp", Err: ErrRouteUnavailable})
	pathChanged()
	if got := ownSettings(t, conn); got != own {
		t.Fatalf("settings %+v without a route, want the socket's own %+v", got, own)
	}
	if !alive(t, conn, server) {
		t.Fatal("a socket without a route was ended")
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged() // a route again, from another source
	if got, want := ownSettings(t, conn), (socketSettings{int(deadPeerIdle.Seconds()), int(deadPeerIdle.Seconds()), deadPeerCount, deadPeerLimit()}); got != want {
		t.Fatalf("settings %+v once a route is back from another source, want the dead-peer check's %+v", got, want)
	}
}
