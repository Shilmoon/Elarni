// Package handshaketest has what the tests of the TCP transports' handshakes share (Elarni).
package handshaketest

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// Server accepts one connection, lets answer act on it, then reports when the client releases its socket.
func Server(t *testing.T, answer func(net.Conn)) (xnet.Destination, <-chan struct{}) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	released := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		answer(conn)
		_, _ = io.Copy(io.Discard, conn)
		close(released)
	}()
	return xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port)), released
}

// CheckFailedDial checks that dial, to a Server that fails its handshake, fails within budget and releases the
// socket. With timeout set the error must tell that the time ran out.
func CheckFailedDial(t *testing.T, dial func() (net.Conn, error), budget time.Duration, released <-chan struct{}, timeout bool) {
	t.Helper()
	dialed := make(chan error, 1)
	go func() {
		conn, err := dial()
		if conn != nil {
			conn.Close()
		}
		dialed <- err
	}()
	select {
	case err := <-dialed:
		if err == nil {
			t.Fatal("the handshake failed, yet Dial returned a connection")
		}
		// The outbound retry loop gives up on a timeout instead of waiting it out again.
		if timeout && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(budget + 3*time.Second):
		t.Fatal("Dial outlived the handshake budget")
	}
	select {
	case <-released:
	case <-time.After(2 * time.Second):
		t.Fatal("the failed dial kept its socket open")
	}
}
