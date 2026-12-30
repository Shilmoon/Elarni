package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

// Elarni: the client reads the hellos of the handshake to check the server's ML-DSA-65 signature and frees them,
// and everything else uTLS built for the handshake, once the server is verified.
func TestRealityHandshakeStateIsDroppedAfterVerification(t *testing.T) {
	names := []string{"example.com"}
	for i := range 200 { // a server signs with ML-DSA-65 only where the cover's certificate has room for it
		names = append(names, fmt.Sprintf("host-%d.example.com", i))
	}
	leaf, _ := cert.MustGenerate(nil, cert.DNSNames(names...), cert.KeyUsage(x509.KeyUsageDigitalSignature))
	pair, err := gotls.X509KeyPair(leaf.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	cover, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer cover.Close()
	go func() {
		for {
			c, err := cover.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	for _, signed := range []bool{false, true} {
		shortID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
		server := &Config{Dest: cover.Addr().String(), Type: "tcp", ServerNames: []string{"example.com"}, PrivateKey: key.Bytes(), ShortIds: [][]byte{shortID}}
		client := &Config{Fingerprint: "chrome", ServerName: "example.com", PublicKey: key.PublicKey().Bytes(), ShortId: shortID}
		if signed {
			server.Mldsa65Seed, client.Mldsa65Verify = signer.Bytes(), signer.PublicKey().Bytes()
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		config := server.GetREALITYConfig()
		for alpn := range 3 { // known already: looking at the cover's records takes 5 s
			reality.GlobalPostHandshakeRecordsLens.Store(fmt.Sprintf("%s example.com %d", config.Dest, alpn), []int{})
		}
		go func() {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			if c, err := Server(context.Background(), raw, config); err == nil {
				io.CopyN(c, c, 19)
				c.(*Conn).CloseWrite() // close_notify; TCP stays open
				io.Copy(io.Discard, c)
				c.Close()
			}
		}()
		raw, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		c, err := UClient(raw, client, context.Background(), xnet.DestinationFromAddr(listener.Addr()))
		if err != nil {
			t.Fatalf("signed %v: %v", signed, err)
		}
		defer c.Close()
		conn := c.(*UConn)
		if !conn.Verified {
			t.Errorf("signed %v: not verified", signed)
		}
		if conn.Extensions != nil || conn.HandshakeState.Hello != nil || conn.HandshakeState.ServerHello != nil || conn.HandshakeState.State13.KeyShareKeys != nil {
			t.Errorf("signed %v: the finished handshake's state is still held", signed)
		}
		message, got := "after the handshake", make([]byte, 19)
		if _, err := io.WriteString(conn, message); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != message {
			t.Fatalf("signed %v: read %q: %v", signed, got, err)
		}
		// The connection remembers its end, whoever read it.
		if _, err := conn.Read(got); err != io.EOF {
			t.Fatalf("signed %v: the end reads %v", signed, err)
		}
		raw.SetDeadline(time.Now().Add(2 * time.Second))
		start := time.Now()
		mb, err := buf.NewReader(conn).ReadMultiBuffer()
		buf.ReleaseMulti(mb)
		if took := time.Since(start); err != io.EOF || took > time.Second {
			t.Errorf("signed %v: a new reader took %v and returned %v, want EOF at once", signed, took, err)
		}
	}
}
