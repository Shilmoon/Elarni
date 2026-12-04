package websocket

import (
	"context"
	goerrors "errors"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type closeSpyConn struct {
	gonet.Conn
	closed atomic.Bool
}

func (c *closeSpyConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func TestDelayDialConnCloseDuringDialClosesReturnedConnWithoutRace(t *testing.T) {
	dialStarted := make(chan struct{})
	allowDialFinish := make(chan struct{})
	a, b := gonet.Pipe()
	defer b.Close()
	spy := &closeSpyConn{Conn: a}

	ctx, cancel := context.WithCancel(context.Background())
	d := &delayDialConn{
		ctx:    ctx,
		cancel: cancel,
		dest:   net.TCPDestination(net.LocalHostIP, 80),
		streamSettings: &internet.MemoryStreamConfig{
			ProtocolSettings: &Config{Ed: 64},
		},
		dialed: make(chan struct{}),
		dial: func(context.Context, net.Destination, *internet.MemoryStreamConfig, []byte) (net.Conn, error) {
			close(dialStarted)
			<-allowDialFinish
			return spy, nil
		},
	}

	var wg sync.WaitGroup
	wg.Add(2)
	writeErrCh := make(chan error, 1)
	go func() {
		defer wg.Done()
		_, err := d.Write([]byte("early-data"))
		writeErrCh <- err
	}()
	readErrCh := make(chan error, 1)
	go func() {
		defer wg.Done()
		var buf [8]byte
		_, err := d.Read(buf[:])
		readErrCh <- err
	}()

	<-dialStarted
	if err := d.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}
	close(allowDialFinish)
	wg.Wait()

	if err := <-writeErrCh; err != io.ErrClosedPipe {
		t.Fatalf("Write err = %v, want io.ErrClosedPipe", err)
	}
	if err := <-readErrCh; err != io.ErrClosedPipe {
		t.Fatalf("Read err = %v, want io.ErrClosedPipe", err)
	}
	if !spy.closed.Load() {
		t.Fatal("newly dialed conn was leaked instead of closed after concurrent Close()")
	}
}

func TestWebSocketConnectionHeartbeatStopsOnClose(t *testing.T) {
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	wsConn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Huge uint32 heartbeatPeriod must be capped safely (no int64 overflow) and exit on Close().
	conn := NewConnection(wsConn, wsConn.RemoteAddr(), nil, 0xFFFFFFFF)
	if err := conn.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	// Closing twice must be idempotent (sync.Once).
	_ = conn.Close()
}

type recordConn struct {
	gonet.Conn
	mu            sync.Mutex
	writes        [][]byte
	readDeadline  time.Time
	writeDeadline time.Time
}

func (c *recordConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.writes = append(c.writes, append([]byte(nil), b...))
	c.mu.Unlock()
	return len(b), nil
}

func (c *recordConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	c.mu.Unlock()
	return c.Conn.SetReadDeadline(t)
}

func (c *recordConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func TestDelayDialConnSingleFlightSerializedWritesNoDuplicateEarlyData(t *testing.T) {
	dialStarted := make(chan struct{})
	allowFinish := make(chan struct{})
	var dialCount atomic.Int32
	var earlyPayloads [][]byte
	var edMu sync.Mutex

	a, b := gonet.Pipe()
	defer a.Close()
	defer b.Close()
	rec := &recordConn{Conn: a}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &delayDialConn{
		ctx:    ctx,
		cancel: cancel,
		dest:   net.TCPDestination(net.LocalHostIP, 80),
		streamSettings: &internet.MemoryStreamConfig{
			ProtocolSettings: &Config{Ed: 64},
		},
		dialed: make(chan struct{}),
		dial: func(_ context.Context, _ net.Destination, _ *internet.MemoryStreamConfig, ed []byte) (net.Conn, error) {
			if dialCount.Add(1) == 1 {
				close(dialStarted)
				<-allowFinish
			}
			edMu.Lock()
			earlyPayloads = append(earlyPayloads, append([]byte(nil), ed...))
			edMu.Unlock()
			return rec, nil
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, err := d.Write([]byte("first"))
		errs <- err
	}()
	<-dialStarted
	go func() {
		defer wg.Done()
		_, err := d.Write([]byte("second"))
		errs <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("concurrent first writes triggered %d dials, want 1", got)
	}
	close(allowFinish)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("Write returned error: %v", err)
		}
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("total dialCount = %d, want 1", got)
	}
	if len(earlyPayloads) != 1 || string(earlyPayloads[0]) != "first" {
		t.Fatalf("earlyPayloads = %q, want [\"first\"]", earlyPayloads)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.writes) != 1 || string(rec.writes[0]) != "second" {
		t.Fatalf("post-dial writes = %q, want [\"second\"] (early data must not be duplicated)", rec.writes)
	}
}

func TestDelayDialConnPreDialReadDeadlineWakesWaitingReadAndRetainsAcrossDial(t *testing.T) {
	// 1. SetReadDeadline while a Read is already waiting on an undialed conn wakes it promptly.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &delayDialConn{
		ctx:    ctx,
		cancel: cancel,
		dest:   net.TCPDestination(net.LocalHostIP, 80),
		streamSettings: &internet.MemoryStreamConfig{
			ProtocolSettings: &Config{Ed: 64},
		},
		dialed: make(chan struct{}),
	}

	readErrCh := make(chan error, 1)
	go func() {
		var buf [8]byte
		_, err := d.Read(buf[:])
		readErrCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if err := d.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
		t.Fatalf("SetReadDeadline: %v", err)
	}
	select {
	case err := <-readErrCh:
		if !goerrors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("waiting Read err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiting Read ignored SetReadDeadline before dial")
	}

	// 2. Deadlines set before dial are retained and applied to the dialed conn.
	a, b := gonet.Pipe()
	defer a.Close()
	defer b.Close()
	rec := &recordConn{Conn: a}

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	d2 := &delayDialConn{
		ctx:    ctx2,
		cancel: cancel2,
		dest:   net.TCPDestination(net.LocalHostIP, 80),
		streamSettings: &internet.MemoryStreamConfig{
			ProtocolSettings: &Config{Ed: 64},
		},
		dialed: make(chan struct{}),
		dial: func(_ context.Context, _ net.Destination, _ *internet.MemoryStreamConfig, _ []byte) (net.Conn, error) {
			return rec, nil
		},
	}
	wantRead := time.Now().Add(5 * time.Second).Truncate(time.Millisecond)
	wantWrite := time.Now().Add(6 * time.Second).Truncate(time.Millisecond)
	if err := d2.SetReadDeadline(wantRead); err != nil {
		t.Fatal(err)
	}
	if err := d2.SetWriteDeadline(wantWrite); err != nil {
		t.Fatal(err)
	}
	if _, err := d2.Write([]byte("hi")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	rec.mu.Lock()
	gotRead, gotWrite := rec.readDeadline, rec.writeDeadline
	rec.mu.Unlock()
	if !gotRead.Equal(wantRead) {
		t.Fatalf("retained read deadline = %v, want %v", gotRead, wantRead)
	}
	if !gotWrite.Equal(wantWrite) {
		t.Fatalf("retained write deadline = %v, want %v", gotWrite, wantWrite)
	}
}
