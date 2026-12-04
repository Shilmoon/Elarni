package proxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	cryptotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	goerrors "errors"
	"io"
	"math/big"
	stdnet "net"
	"syscall"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func testSelfSignedCert(t *testing.T) cryptotls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []stdnet.IP{stdnet.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return cryptotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func isTCPReset(err error) bool {
	return goerrors.Is(err, syscall.ECONNRESET) || goerrors.Is(err, syscall.Errno(10054))
}

func TestReplyWriterInterruptUnwrapsTLSAndResets(t *testing.T) {
	ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cert := testSelfSignedCert(t)
	accepted := make(chan stdnet.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	clientTCP, err := stdnet.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer clientTCP.Close()
	clientTLS := cryptotls.Client(clientTCP, &cryptotls.Config{InsecureSkipVerify: true})
	clientTLS.SetDeadline(time.Now().Add(2 * time.Second))

	serverTCP := <-accepted
	serverWrapped := &stat.CounterConnection{
		Connection: xtls.Server(serverTCP, &cryptotls.Config{Certificates: []cryptotls.Certificate{cert}}),
	}
	defer serverWrapped.Close()

	hsErr := make(chan error, 1)
	go func() {
		w := NewReplyWriter(serverWrapped)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("part"))}); err != nil {
			hsErr <- err
			return
		}
		hsErr <- nil
		// Wait until client reads "part", then interrupt the reply.
		<-accepted
		common.Interrupt(w)
	}()

	part := make([]byte, 4)
	if _, err := io.ReadFull(clientTLS, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want part", part, err)
	}
	if err := <-hsErr; err != nil {
		t.Fatal(err)
	}
	close(accepted)

	_, err = io.ReadAll(clientTLS)
	if err == nil {
		t.Fatal("interrupted TLS reply ended with clean EOF (close_notify/FIN); want reset/unexpected EOF")
	}
	if !isTCPReset(err) && !goerrors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted TLS reply ended with %v; want reset or unexpected EOF", err)
	}
}

func TestReplyWriterInterruptUnwrapsProxyProtoAndResets(t *testing.T) {
	ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan stdnet.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	client, err := stdnet.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))

	serverTCP := <-accepted
	serverPP := proxyproto.NewConn(serverTCP)
	defer serverPP.Close()

	// Send a valid PROXY v1 header so serverPP completes its handshake cleanly.
	if _, err := client.Write([]byte("PROXY TCP4 127.0.0.1 127.0.0.1 12345 80\r\n")); err != nil {
		t.Fatal(err)
	}
	w := NewReplyWriter(serverPP)
	if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("part"))}); err != nil {
		t.Fatal(err)
	}
	part := make([]byte, 4)
	if _, err := io.ReadFull(client, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want part", part, err)
	}
	common.Interrupt(w)

	_, err = io.ReadAll(client)
	if !isTCPReset(err) {
		t.Fatalf("interrupted proxyproto reply ended with %v; want TCP reset", err)
	}
}
