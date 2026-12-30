package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"io"
	gonet "net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/cryptobyte"
)

// echKey is a server key for ECH and the configuration list a client needs for it.
func echKey(t *testing.T) (tls.EncryptedClientHelloKey, []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var config cryptobyte.Builder
	config.AddUint16(0xfe0d)
	config.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1)       // config id
		b.AddUint16(0x0020) // DHKEM(X25519, HKDF-SHA256)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(key.PublicKey().Bytes()) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(1); b.AddUint16(1) }) // HKDF-SHA256, AES-128-GCM
		b.AddUint8(32)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("public.test")) })
		b.AddUint16(0)
	})
	raw := config.BytesOrPanic()
	var list cryptobyte.Builder
	list.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(raw) })
	return tls.EncryptedClientHelloKey{Config: raw, PrivateKey: key.Bytes()}, list.BytesOrPanic()
}

// Elarni: uTLS keeps the hello, its extensions and the post-quantum key for as long as the connection is open,
// about a quarter of what an idle connection costs an iPhone. Nothing reads them after a TLS 1.3 handshake. A
// TLS 1.2 server may ask a browser's hello to renegotiate, which without them ends the core with a nil pointer.
func TestUTLSHandshakeStateIsDropped(t *testing.T) {
	_, caPEM, serverCert, _ := generateTestCAAndLeaf(t, "loopback.test")
	key, echList := echKey(t)
	for _, test := range []struct {
		name      string
		hello     *utls.ClientHelloID
		server    func(*tls.Config)
		client    func(*tls.Config)
		websocket bool
		dials     int // the last one is checked
		check     func(tls.ConnectionState) bool
	}{
		{name: "tls13", hello: &utls.HelloChrome_Auto, check: func(s tls.ConnectionState) bool { return s.Version == tls.VersionTLS13 }},
		{name: "tls13 golang", hello: &utls.HelloGolang, check: func(s tls.ConnectionState) bool { return s.Version == tls.VersionTLS13 }},
		{name: "tls12", hello: &utls.HelloFirefox_Auto, server: func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 },
			check: func(s tls.ConnectionState) bool { return s.Version == tls.VersionTLS12 }},
		{name: "hello retry", hello: &utls.HelloChrome_Auto, server: func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} },
			check: func(s tls.ConnectionState) bool { return s.Version == tls.VersionTLS13 }},
		{name: "websocket", hello: &utls.HelloChrome_Auto, websocket: true, check: func(s tls.ConnectionState) bool { return s.NegotiatedProtocol == "http/1.1" }},
		{name: "resumed", hello: &utls.HelloGolang, dials: 2,
			check: func(s tls.ConnectionState) bool { return s.DidResume }},
		{name: "ech", hello: &utls.HelloChrome_Auto, server: func(c *tls.Config) { c.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{key} },
			client: func(c *tls.Config) { c.EncryptedClientHelloConfigList = echList },
			check:  func(s tls.ConnectionState) bool { return s.ECHAccepted && s.ServerName == "loopback.test" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			serverConfig := &tls.Config{Certificates: []tls.Certificate{serverCert}, NextProtos: []string{"h2", "http/1.1"}}
			if test.server != nil {
				test.server(serverConfig)
			}
			listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			go func() {
				for {
					c, err := listener.Accept()
					if err != nil {
						return
					}
					go func() { io.Copy(c, c); c.Close() }()
				}
			}()
			clientConfig := (&Config{ServerName: "loopback.test", DisableSystemRoot: true, EnableSessionResumption: test.name == "resumed",
				Certificate: []*Certificate{{Usage: Certificate_AUTHORITY_VERIFY, Certificate: caPEM}}}).GetTLSConfig()
			clientConfig.NextProtos = []string{"h2", "http/1.1"}
			if test.websocket {
				clientConfig.NextProtos = []string{"http/1.1"}
			}
			if test.client != nil {
				test.client(clientConfig)
			}
			for dial := range max(1, test.dials) {
				raw, err := gonet.Dial("tcp", listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn := UClient(raw, clientConfig, test.hello).(*UConn)
				handshake := conn.HandshakeContext
				if test.websocket {
					handshake = conn.WebsocketHandshakeContext
				}
				// gRPC and Vision ask for the handshake again, and two callers may ask at once.
				var callers sync.WaitGroup
				var failed atomic.Bool
				for range 2 {
					callers.Go(func() {
						if err := handshake(context.Background()); err != nil {
							t.Error(err)
							failed.Store(true)
						}
					})
					if test.websocket { // builds the hello itself: one caller
						break
					}
				}
				callers.Wait()
				if failed.Load() {
					return
				}
				if conn.ConnectionState().Version == tls.VersionTLS12 {
					if conn.Extensions == nil || conn.HandshakeState.Hello == nil {
						t.Error("a renegotiation would read the state that is gone")
					}
				} else if conn.Extensions != nil || conn.HandshakeState.Hello != nil || conn.HandshakeState.ServerHello != nil || conn.HandshakeState.State13.KeyShareKeys != nil {
					t.Error("the finished handshake's state is still held")
				}
				// The session tickets of the server arrive with the echo.
				message, got := []byte("after the handshake"), make([]byte, 19)
				if _, err := conn.Write(message); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, got); err != nil || string(got) != string(message) {
					t.Fatalf("read %q: %v", got, err)
				}
				if dial == test.dials-1 || test.dials == 0 {
					if state := conn.ConnectionState(); !test.check(state) {
						t.Errorf("not the handshake this case is about: %+v", state)
					}
				}
				if conn.HandshakeContextServerName(context.Background()) != "loopback.test" {
					t.Error("the server name is gone")
				}
			}
		})
	}
}
