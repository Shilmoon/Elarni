package splithttp

import (
	"bytes"
	"io"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/http2"
)

// The check's answer window starts when its PING is written: deferred to the end of the frame being
// written, the PING is reported once it went out, not when it was asked for.
func TestH2ConnPingReportsWhenItWentOut(t *testing.T) {
	var frames bytes.Buffer
	framer := http2.NewFramer(&frames, nil)
	framer.WriteSettings()
	framer.WriteData(1, false, make([]byte, 100))
	stream := append([]byte(http2.ClientPreface), frames.Bytes()...)
	cut := len(stream) - 50 // inside the DATA frame
	conn := &recordingConn{}
	h2 := &h2Conn{Conn: conn, gone: make(chan struct{})}
	h2.Write(stream[:cut])
	sent := make(chan bool, 1)
	go func() { sent <- h2.ping() }()
	select {
	case <-sent:
		t.Fatal("a PING was reported sent in the middle of a frame")
	case <-time.After(50 * time.Millisecond):
	}
	h2.Write(stream[cut:])
	select {
	case ok := <-sent:
		if !ok {
			t.Fatal("a PING written after its frame was reported not sent")
		}
	case <-time.After(time.Second):
		t.Fatal("a PING written after its frame was not reported")
	}
	if !bytes.HasSuffix(conn.written.Bytes()[:len(conn.written.Bytes())-8], []byte{0, 0, 8, 0x6, 0, 0, 0, 0, 0}) {
		t.Fatal("the PING frame is not the last thing written")
	}
}

// A PING waiting for a frame boundary that never comes ends with the connection.
func TestH2ConnPingEndsWithTheConnection(t *testing.T) {
	conn := &recordingConn{}
	h2 := &h2Conn{Conn: conn, gone: make(chan struct{})}
	h2.Write([]byte(http2.ClientPreface)) // no SETTINGS yet: no PING may go
	sent := make(chan bool, 1)
	go func() { sent <- h2.ping() }()
	time.Sleep(20 * time.Millisecond)
	h2.Close()
	select {
	case ok := <-sent:
		if ok {
			t.Fatal("a PING was reported sent on a closed connection")
		}
	case <-time.After(time.Second):
		t.Fatal("a PING waited past the close of its connection")
	}
}

// stalledConn takes writes until stall is set and then blocks them until it closes, as a socket whose
// peer stops reading does while it still sends; what feed carries arrives to its reads.
type stalledConn struct {
	gonet.Conn
	stall   atomic.Bool
	feed    chan []byte
	pending []byte
	closed  chan struct{}
	once    sync.Once
}

func newStalledConn() *stalledConn {
	return &stalledConn{feed: make(chan []byte), closed: make(chan struct{})}
}

func (c *stalledConn) Write(p []byte) (int, error) {
	if !c.stall.Load() {
		return len(p), nil
	}
	<-c.closed
	return 0, gonet.ErrClosed
}

func (c *stalledConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		select {
		case c.pending = <-c.feed:
		case <-c.closed:
			return 0, io.EOF
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *stalledConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// The server sends a download while it reads nothing more of the client's: the check's PING stays
// stuck in the socket's buffer. The DATA that keeps arriving shows the path works, and a check that
// counted only what came after its PING went out closed the connection and the download on it. Silence
// with the PING stuck still ends the connection within the window.
func TestPathCheckCountsWhatArrivesWhileThePingIsStuck(t *testing.T) {
	const bound = 300 * time.Millisecond
	for _, delivers := range []bool{true, false} {
		conn := newStalledConn()
		h2 := &h2Conn{Conn: conn, gone: make(chan struct{})}
		var frames bytes.Buffer
		http2.NewFramer(&frames, nil).WriteSettings()
		if _, err := h2.Write(append([]byte(http2.ClientPreface), frames.Bytes()...)); err != nil {
			t.Fatal(err)
		}
		conn.stall.Store(true)
		go func() {
			for b := make([]byte, 1<<10); ; {
				if _, err := h2.Read(b); err != nil {
					return
				}
			}
		}()
		if delivers {
			var data bytes.Buffer
			http2.NewFramer(&data, nil).WriteData(1, false, make([]byte, 100))
			go func() {
				for {
					select {
					case conn.feed <- data.Bytes():
					case <-conn.closed:
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
		}
		var w internet.CarrierWatch
		w.Check(h2.carrier(), bound)
		select {
		case <-h2.gone:
			if delivers {
				t.Fatal("a connection that kept delivering a download was closed while its PING was stuck")
			}
		case <-time.After(3 * bound):
			if !delivers {
				t.Fatal("a silent connection with its PING stuck stayed open past the window")
			}
		}
		h2.Close()
	}
}
