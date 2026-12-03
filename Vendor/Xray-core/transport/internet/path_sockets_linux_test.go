package internet

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"
)

// A live server that stops reading keeps its window shut and answers each window probe: the dead-peer check
// must not take it for a dead one. TCP_USER_TIMEOUT would end it since Linux 5.11.
func TestDeadPeerCheckKeepsLivePeerThatStopsReading(t *testing.T) {
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 10*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged()
	if got := keepAliveIdle(t, conn); got != int(deadPeerIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s: the check did not start", got)
	}
	failed := make(chan error, 1)
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := conn.Write(chunk); err != nil {
				failed <- err
				return
			}
		}
	}()
	time.Sleep(6 * deadPeerTimeout) // the server's window stays shut, its probes answered
	select {
	case err := <-failed:
		t.Fatalf("the check ended a live server that stopped reading: %v", err)
	default:
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(server, make([]byte, 1<<20)); err != nil {
		t.Fatalf("the server could not read on: %v", err)
	}
	conn.Close()
}
