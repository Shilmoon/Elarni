package splithttp

import (
	"errors"
	"io"
	stdnet "net"
	"sync"
	"testing"
	"time"
)

type writeFailConn struct {
	mu        sync.Mutex
	failWrite bool
	closed    bool
	closedCh  chan struct{}
	readCh    chan []byte
	readBuf   []byte
	writeErr  error
	readErr   error
}

func newWriteFailConn() *writeFailConn {
	return &writeFailConn{
		closedCh: make(chan struct{}),
		readCh:   make(chan []byte, 4),
		writeErr: errors.New("broken pipe"),
	}
}

func (c *writeFailConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.readBuf) > 0 {
		n := copy(p, c.readBuf)
		c.readBuf = c.readBuf[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	select {
	case data := <-c.readCh:
		c.mu.Lock()
		n := copy(p, data)
		if n < len(data) {
			c.readBuf = append(c.readBuf, data[n:]...)
		}
		c.mu.Unlock()
		return n, nil
	case <-c.closedCh:
		return 0, io.ErrClosedPipe
	}
}

func (c *writeFailConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	fail := c.failWrite
	err := c.writeErr
	c.mu.Unlock()
	if fail {
		return 0, err
	}
	return len(p), nil
}

func (c *writeFailConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *writeFailConn) LocalAddr() stdnet.Addr             { return &stdnet.TCPAddr{} }
func (c *writeFailConn) RemoteAddr() stdnet.Addr            { return &stdnet.TCPAddr{} }
func (c *writeFailConn) SetDeadline(_ time.Time) error      { return nil }
func (c *writeFailConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *writeFailConn) SetWriteDeadline(_ time.Time) error { return nil }

// Elarni (1.12): when H1Conn.post fails on Write with no other pending requests, the underlying
// connection must be closed so readResponses unblocks and exits instead of leaking.
func TestH1ConnClosesUnderlyingConnOnFailedWriteWhenPendingEmpty(t *testing.T) {
	raw := newWriteFailConn()
	raw.failWrite = true
	h1 := NewH1Conn(raw)

	if _, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n")); err == nil {
		t.Fatal("expected post write to fail")
	}

	select {
	case <-raw.closedCh:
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
	raw := newWriteFailConn()
	h1 := NewH1Conn(raw)

	firstAns, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n"))
	if err != nil {
		t.Fatalf("first post failed: %v", err)
	}

	raw.mu.Lock()
	raw.failWrite = true
	raw.mu.Unlock()

	if _, err := h1.post([]byte("POST /x HTTP/1.1\r\nHost: example.test\r\nContent-Length: 0\r\n\r\n")); err != errNotProcessed {
		t.Fatalf("second post err = %v, want errNotProcessed", err)
	}

	select {
	case <-raw.closedCh:
		t.Fatal("connection closed before pending first response was read")
	case <-time.After(50 * time.Millisecond):
	}

	raw.readCh <- []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	select {
	case err := <-firstAns:
		if err != nil {
			t.Fatalf("first answer err = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("did not receive first answer")
	}

	select {
	case <-raw.closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("connection did not close after pending response drained")
	}
}
