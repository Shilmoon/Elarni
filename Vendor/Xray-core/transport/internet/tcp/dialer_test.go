package tcp_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	gotls "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/internal/handshaketest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const testHandshakeTimeout = 300 * time.Millisecond

func shortenHandshakeTimeout(t *testing.T) {
	previous := tls.HandshakeTimeout
	tls.HandshakeTimeout = testHandshakeTimeout
	t.Cleanup(func() { tls.HandshakeTimeout = previous })
}

func silent(net.Conn) {}

// garbage answers the ClientHello with bytes no TLS client accepts, and keeps its side open.
func garbage(conn net.Conn) {
	_, _ = conn.Read(make([]byte, 4096))
	_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
}

func realitySettings(publicKey []byte) *reality.Config {
	return &reality.Config{ServerName: "fixture.invalid", Fingerprint: "chrome", PublicKey: publicKey, ShortId: make([]byte, 8), SpiderX: "/", SpiderY: make([]int64, 10)}
}

func rawSettings(security any) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{ProtocolName: "tcp", ProtocolSettings: &tcp.Config{}, SecuritySettings: security}
}

// DPI that swallows the handshake used to hang a RAW dial until the kernel gave up, and a
// handshake that failed kept its socket open.
func TestRawHandshakeIsBoundedAndFailuresReleaseTheSocket(t *testing.T) {
	shortenHandshakeTimeout(t)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	utlsSettings := &tls.Config{ServerName: "fixture.invalid", Fingerprint: "chrome"}
	goTLSSettings := &tls.Config{ServerName: "fixture.invalid", Fingerprint: "unsafe"}
	for _, test := range []struct {
		name     string
		security any
		answer   func(net.Conn)
		timeout  bool
	}{
		{"utls silent", utlsSettings, silent, true},
		{"utls garbage", utlsSettings, garbage, false},
		{"go tls silent", goTLSSettings, silent, true},
		{"go tls garbage", goTLSSettings, garbage, false},
		{"reality silent", realitySettings(key.PublicKey().Bytes()), silent, true},
		{"reality garbage", realitySettings(key.PublicKey().Bytes()), garbage, false},
		// A low-order key fails before the ClientHello is sent.
		{"reality bad key", realitySettings(make([]byte, 32)), silent, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			dest, released := handshaketest.Server(t, test.answer)
			handshaketest.CheckFailedDial(t, func() (net.Conn, error) {
				return tcp.Dial(context.Background(), dest, rawSettings(test.security))
			}, testHandshakeTimeout, released, test.timeout)
		})
	}
}

// The budget covers the handshake only: an established connection outlives it.
func TestRawTLSConnectionOutlivesTheHandshakeBudget(t *testing.T) {
	shortenHandshakeTimeout(t)
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, fingerprint := range []string{"chrome", "unsafe"} {
		dest, _ := handshaketest.Server(t, func(conn net.Conn) {
			server := gotls.Server(conn, &gotls.Config{Certificates: []gotls.Certificate{pair}})
			_, _ = io.Copy(server, server)
		})
		conn, err := tcp.Dial(context.Background(), dest, rawSettings(&tls.Config{ServerName: "localhost", AllowInsecure: true, Fingerprint: fingerprint}))
		if err != nil {
			t.Fatalf("%s: %v", fingerprint, err)
		}
		time.Sleep(2 * testHandshakeTimeout)
		reply := make([]byte, 4)
		_, err = conn.Write([]byte("ping"))
		if err == nil {
			conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, err = io.ReadFull(conn, reply)
		}
		conn.Close()
		if err != nil || string(reply) != "ping" {
			t.Fatalf("%s: echo %q, %v after the handshake budget", fingerprint, reply, err)
		}
	}
}
