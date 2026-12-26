package splithttp

import (
	"bytes"
	"context"
	"io"
	gonet "net"
	"net/http"
	"testing"
	"time"

	http2client "github.com/xtls/xray-core/common/http2"
	"golang.org/x/net/http2"
)

// Go's HTTP/2 server, and so Xray's XHTTP server, advertises 1 MB frames, and Go's own client
// then gives each upload stream a 512 KiB buffer; 35 of them got iOS extensions killed at
// the 50 MB limit (Xray-core #6663). Uploads must use the spec minimum, 16 KiB.
func TestH2UploadsUseTheSpecMinimumFrameSize(t *testing.T) {
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	settled, largest := make(chan struct{}), make(chan int, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := io.ReadFull(conn, make([]byte, len(http2.ClientPreface))); err != nil {
			return
		}
		framer := http2.NewFramer(conn, conn)
		framer.WriteSettings(http2.Setting{ID: http2.SettingMaxFrameSize, Val: 1 << 20},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: 1 << 22})
		framer.WriteWindowUpdate(0, 1<<22)
		biggest, total := 0, 0
		for total < 256<<10 {
			frame, err := framer.ReadFrame()
			if err != nil {
				break
			}
			switch f := frame.(type) {
			case *http2.SettingsFrame:
				if f.IsAck() {
					close(settled)
				} else {
					framer.WriteSettingsAck()
				}
			case *http2.DataFrame:
				biggest, total = max(biggest, len(f.Data())), total+len(f.Data())
			}
		}
		largest <- biggest
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	transport := http2client.ClientConfig{Browser: http2client.Chromium, Dial: h2Dial(func(ctx context.Context) (gonet.Conn, error) {
		var dialer gonet.Dialer
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}, nil, false)}.NewHTTP2Transport()
	conn, err := transport.DialTLSContext(ctx, "tcp", listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := transport.NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// A client that sizes a stream's buffer by the server's settings must have read them when the body starts.
	select {
	case <-settled:
	case <-ctx.Done():
		t.Fatal("the client never acknowledged the server's settings")
	}
	// A stream-up upload: no Content-Length, so nothing but the frame size bounds the buffer.
	request, err := http.NewRequestWithContext(ctx, "POST", "https://"+listener.Addr().String()+"/up",
		io.NopCloser(bytes.NewReader(make([]byte, 256<<10))))
	if err != nil {
		t.Fatal(err)
	}
	go client.RoundTrip(request)
	select {
	case biggest := <-largest:
		if biggest > 16384 {
			t.Fatalf("the client sent %d-byte DATA frames, so each upload stream holds a buffer that large", biggest)
		}
	case <-ctx.Done():
		t.Fatal("the upload never reached the server")
	}
}

type recordingConn struct {
	gonet.Conn
	written bytes.Buffer
}

func (c *recordingConn) Write(p []byte) (int, error) { return c.written.Write(p) }
func (c *recordingConn) Close() error                { return nil }

// The client writes frames in pieces, and a header block spans frames; a PING slipped in
// anywhere else breaks the connection and every stream on it.
func TestH2ConnPingWaitsForFrameBoundaries(t *testing.T) {
	var frames bytes.Buffer
	framer := http2.NewFramer(&frames, nil)
	framer.WriteSettings()
	framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: []byte{0x82, 0x86}})
	framer.WriteContinuation(1, true, []byte{0x84})
	framer.WriteData(1, false, make([]byte, 100))
	stream := append([]byte(http2.ClientPreface), frames.Bytes()...)
	for cut := range len(stream) + 1 {
		conn := &recordingConn{}
		h2 := &h2Conn{Conn: conn}
		h2.Write(stream[:cut])
		h2.requestPing()
		h2.Write(stream[cut:])
		written := conn.written.Bytes()
		if !bytes.HasPrefix(written, []byte(http2.ClientPreface)) {
			t.Fatalf("cut %d: the preface changed", cut)
		}
		reader := http2.NewFramer(io.Discard, bytes.NewReader(written[len(http2.ClientPreface):]))
		var types []http2.FrameType
		for {
			frame, err := reader.ReadFrame()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("cut %d: %v", cut, err)
			}
			types = append(types, frame.Header().Type)
			if ping, ok := frame.(*http2.PingFrame); ok && ping.IsAck() {
				t.Fatalf("cut %d: the PING went out as an acknowledgment", cut)
			}
		}
		pings := 0
		for i, frameType := range types {
			if frameType == http2.FramePing {
				pings++
				if i == 0 {
					t.Fatalf("cut %d: the PING went before the SETTINGS that must follow the preface", cut)
				}
			}
		}
		if pings != 1 || len(types) != 5 {
			t.Fatalf("cut %d: frames %v, want the four written and one PING", cut, types)
		}
	}
}
