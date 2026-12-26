package splithttp

import (
	"errors"
	"io"
	stdnet "net"
	"sync/atomic"
	"testing"
	"time"
)

// failingWriteConn is one end of a pipe that takes what is written to it, or fails when fail is set.
type failingWriteConn struct {
	stdnet.Conn
	fail atomic.Bool
}

func (c *failingWriteConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

// newFailingWriteConn returns the connection, its peer and a channel that closes with the connection.
func newFailingWriteConn(t *testing.T) (conn *failingWriteConn, peer stdnet.Conn, closed <-chan struct{}) {
	local, peer := stdnet.Pipe()
	t.Cleanup(func() { peer.Close() })
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		io.Copy(io.Discard, peer)
	}()
	return &failingWriteConn{Conn: local}, peer, ended
}

// Elarni (1.12): when H1Conn.post fails on Write with no other pending requests, the underlying
// connection must be closed so readResponses unblocks and exits instead of leaking.
func TestH1ConnClosesUnderlyingConnOnFailedWriteWhenPendingEmpty(t *testing.T) {
	raw, _, closed := newFailingWriteConn(t)
	raw.fail.Store(true)
	h1 := NewH1Conn(raw)

	if _, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n")); err == nil {
		t.Fatal("expected post write to fail")
	}

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("underlying connection was not closed after failed write with empty pending queue")
	}
	if !h1.isClosed() {
		t.Fatal("H1Conn should be marked closed")
	}
}

// Elarni (1.12): when a pipelined second Write fails while the first request's response is still
// pending, H1Conn keeps the connection open until readResponses receives the first answer, then closes.
func TestH1ConnWaitsForPendingResponseBeforeClosingOnSecondWriteFailure(t *testing.T) {
	raw, peer, closed := newFailingWriteConn(t)
	h1 := NewH1Conn(raw)

	firstAns, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n"))
	if err != nil {
		t.Fatalf("first post failed: %v", err)
	}

	raw.fail.Store(true)

	if _, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n")); err != errNotProcessed {
		t.Fatalf("second post err = %v, want errNotProcessed", err)
	}

	select {
	case <-closed:
		t.Fatal("connection closed before pending first response was read")
	case <-time.After(50 * time.Millisecond):
	}

	if _, err := peer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-firstAns:
		if err != nil {
			t.Fatalf("first answer err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive first answer")
	}

	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("connection did not close after pending response drained")
	}
}
