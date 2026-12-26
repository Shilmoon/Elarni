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
	checkKeepsLivePeerThatStopsReading(t, true, pathChanged, deadPeerSameSourceIdle) // the real routes: the source the socket has
}

// checkKeepsLivePeerThatStopsReading has a server read nothing for longer than the check of a change takes.
// The change comes once its window is shut, or before the client writes; the check sets a keepalive of idle.
func checkKeepsLivePeerThatStopsReading(t *testing.T, windowShut bool, change func(), idle time.Duration) {
	t.Helper()
	shortCheck(t, 500*time.Millisecond, 10*time.Second)
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	startCheck := func() {
		t.Helper()
		change()
		if got := keepAliveIdle(t, conn); got != int(idle.Seconds()) {
			t.Fatalf("keepalive idle %d s: the check did not start (want %v)", got, idle)
		}
	}
	if !windowShut {
		startCheck()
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
	if windowShut {
		time.Sleep(200 * time.Millisecond) // the server's window shuts
		startCheck()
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
