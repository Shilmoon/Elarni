package splithttp

import (
	"bytes"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// The check's answer window starts when its PING is written: deferred to the end of the frame being
// written, the PING is reported once it went out, not when it was asked for.
func TestMaxFrameClampPingReportsWhenItWentOut(t *testing.T) {
	var frames bytes.Buffer
	framer := http2.NewFramer(&frames, nil)
	framer.WriteSettings()
	framer.WriteData(1, false, make([]byte, 100))
	stream := append([]byte(http2.ClientPreface), frames.Bytes()...)
	cut := len(stream) - 50 // inside the DATA frame
	conn := &recordingConn{}
	clamp := &maxFrameClamp{Conn: conn, gone: make(chan struct{})}
	clamp.Write(stream[:cut])
	sent := make(chan bool, 1)
	go func() { sent <- clamp.ping() }()
	select {
	case <-sent:
		t.Fatal("a PING was reported sent in the middle of a frame")
	case <-time.After(50 * time.Millisecond):
	}
	clamp.Write(stream[cut:])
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
func TestMaxFrameClampPingEndsWithTheConnection(t *testing.T) {
	conn := &recordingConn{}
	clamp := &maxFrameClamp{Conn: conn, gone: make(chan struct{})}
	clamp.Write([]byte(http2.ClientPreface)) // no SETTINGS yet: no PING may go
	sent := make(chan bool, 1)
	go func() { sent <- clamp.ping() }()
	time.Sleep(20 * time.Millisecond)
	clamp.Close()
	select {
	case ok := <-sent:
		if ok {
			t.Fatal("a PING was reported sent on a closed connection")
		}
	case <-time.After(time.Second):
		t.Fatal("a PING waited past the close of its connection")
	}
}
