//go:build linux || windows

package internet

import (
	"context"
	"io"
	"testing"
	"time"
)

// A live server that stops reading keeps its window shut, on the path it had before the change: the check
// of a socket on the same source must not take it for a dead one (Linux: its window probes are answered;
// Windows: its send window is zero, which no dead path tells).
func TestSameSourceCheckKeepsLivePeerThatStopsReading(t *testing.T) {
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 10*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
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
	time.Sleep(200 * time.Millisecond) // the server's window shuts
	pathChanged()                      // the real routes: the source the socket has
	if got := keepAliveIdle(t, conn); got != int(deadPeerSameSourceIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s: the check did not start (want %v)", got, deadPeerSameSourceIdle)
	}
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
