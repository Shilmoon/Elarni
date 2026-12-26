package httpupgrade_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/handshaketest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/httpupgrade"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const testHandshakeTimeout = 300 * time.Millisecond

func upgradeSettings(security any) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{ProtocolName: "httpupgrade", ProtocolSettings: &httpupgrade.Config{}, SecuritySettings: security}
}

func readRequest(conn net.Conn) *bufio.Reader {
	reader := bufio.NewReader(conn)
	_, _ = http.ReadRequest(reader)
	return reader
}

// Neither the TLS handshake nor the upgrade reply had a deadline, and a failed upgrade
// kept its socket open.
func TestHTTPUpgradeHandshakeIsBoundedAndFailuresReleaseTheSocket(t *testing.T) {
	previous := tls.HandshakeTimeout
	tls.HandshakeTimeout = testHandshakeTimeout
	t.Cleanup(func() { tls.HandshakeTimeout = previous })
	for _, test := range []struct {
		name     string
		security any
		answer   func(net.Conn)
		timeout  bool
	}{
		{"utls silent", &tls.Config{ServerName: "fixture.invalid", Fingerprint: "chrome"}, func(net.Conn) {}, true},
		{"go tls silent", &tls.Config{ServerName: "fixture.invalid", Fingerprint: "unsafe"}, func(net.Conn) {}, true},
		{"no reply", nil, func(conn net.Conn) { readRequest(conn) }, true},
		{"refused upgrade", nil, func(conn net.Conn) {
			readRequest(conn)
			_, _ = conn.Write([]byte("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
		}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest, released := handshaketest.Server(t, test.answer)
			handshaketest.CheckFailedDial(t, func() (net.Conn, error) {
				return httpupgrade.Dial(context.Background(), dest, upgradeSettings(test.security))
			}, testHandshakeTimeout, released, test.timeout)
		})
	}
}

// The budget covers the upgrade only: an upgraded connection outlives it.
func TestHTTPUpgradeConnectionOutlivesTheHandshakeBudget(t *testing.T) {
	previous := tls.HandshakeTimeout
	tls.HandshakeTimeout = testHandshakeTimeout
	t.Cleanup(func() { tls.HandshakeTimeout = previous })
	dest, _ := handshaketest.Server(t, func(conn net.Conn) {
		reader := readRequest(conn)
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		_, _ = io.Copy(conn, reader)
	})
	conn, err := httpupgrade.Dial(context.Background(), dest, upgradeSettings(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(2 * testHandshakeTimeout)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "ping" {
		t.Fatalf("echo %q, %v after the handshake budget", reply, err)
	}
}

func TestHTTPUpgradeConnRFHandlesZeroAndShortReadsWithPipelinedBytes(t *testing.T) {
	const pipelined = "hello-pipelined-after-101"
	dest, _ := handshaketest.Server(t, func(conn net.Conn) {
		_ = readRequest(conn)
		_, _ = conn.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" + pipelined))
	})
	conn, err := httpupgrade.Dial(context.Background(), dest, upgradeSettings(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	// Zero-length first read must validate 101 without panicking or discarding pipelined bytes.
	if n, err := conn.Read(nil); err != nil || n != 0 {
		t.Fatalf("Read(nil) = (%d, %v), want (0, nil)", n, err)
	}
	if n, err := conn.Read([]byte{}); err != nil || n != 0 {
		t.Fatalf("Read(empty) = (%d, %v), want (0, nil)", n, err)
	}

	// Small 2-byte reads must drain every buffered byte without slicing past len(b).
	var got []byte
	small := make([]byte, 2)
	for len(got) < len(pipelined) {
		n, err := conn.Read(small)
		if n > 0 {
			got = append(got, small[:n]...)
		}
		if err != nil {
			t.Fatalf("short read after %d bytes failed: %v", len(got), err)
		}
	}
	if string(got) != pipelined {
		t.Fatalf("got %q, want %q", string(got), pipelined)
	}
}

func TestHTTPUpgradeConnRFConcurrentReadsAndLatchedHandshakeError(t *testing.T) {
	// 1. Concurrent Read calls with deferred handshake (First: true) and pipelined bytes
	// must serialize validation and buffered draining without data races.
	clientPipe, serverPipe := net.Pipe()
	defer clientPipe.Close()
	defer serverPipe.Close()

	const payload = "0123456789abcdef-concurrent-drain-payload"
	go func() {
		_, _ = serverPipe.Write([]byte(
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n" + payload,
		))
		_ = serverPipe.Close()
	}()

	req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	if err != nil {
		t.Fatal(err)
	}
	connRF := &httpupgrade.ConnRF{
		Conn:  clientPipe,
		Req:   req,
		First: true,
	}

	var mu sync.Mutex
	var totalBytes int
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 3)
			for {
				n, err := connRF.Read(buf)
				if n > 0 {
					mu.Lock()
					totalBytes += n
					mu.Unlock()
				}
				if err == io.EOF {
					return
				}
				if err != nil {
					t.Errorf("unexpected Read error: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if totalBytes != len(payload) {
		t.Fatalf("concurrent readers drained %d bytes, want %d", totalBytes, len(payload))
	}

	// 2. Failed handshake validation must latch its error so later Read calls never fall
	// through to the raw underlying connection.
	badClient, badServer := net.Pipe()
	defer badClient.Close()
	defer badServer.Close()

	go func() {
		_, _ = badServer.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nSECRET-BODY"))
		_, _ = badServer.Write([]byte("MORE-UNVALIDATED-DATA"))
		_ = badServer.Close()
	}()

	badRF := &httpupgrade.ConnRF{
		Conn:  badClient,
		Req:   req,
		First: true,
	}
	buf := make([]byte, 64)
	if _, err := badRF.Read(buf); err == nil {
		t.Fatal("first Read accepted non-101 HTTP response")
	}
	for i := range 3 {
		if n, err := badRF.Read(buf); err == nil || n != 0 {
			t.Fatalf("subsequent Read #%d fell through to raw conn: n=%d data=%q err=%v", i+1, n, buf[:n], err)
		}
	}
}
