package websocket

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/internal/handshaketest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// WSS with a uTLS fingerprint used to ignore gorilla's handshake timeout, and a failed
// handshake kept its socket open.
func TestWSSHandshakeIsBoundedAndFailuresReleaseTheSocket(t *testing.T) {
	previous := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = previous })
	for _, test := range []struct {
		name   string
		answer func(net.Conn)
	}{
		{"silent", func(net.Conn) {}},
		{"garbage", func(conn net.Conn) {
			_, _ = conn.Read(make([]byte, 4096))
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest, released := handshaketest.Server(t, test.answer)
			settings := &internet.MemoryStreamConfig{ProtocolName: "websocket", ProtocolSettings: &Config{}, SecuritySettings: &tls.Config{ServerName: "fixture.invalid", Fingerprint: "chrome"}}
			handshaketest.CheckFailedDial(t, func() (net.Conn, error) {
				return Dial(context.Background(), dest, settings)
			}, handshakeTimeout, released, false)
		})
	}
}
