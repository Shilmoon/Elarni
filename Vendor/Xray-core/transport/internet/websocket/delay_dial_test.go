package websocket

import (
	"context"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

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
