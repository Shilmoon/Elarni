package proxy

import (
	cryptotls "crypto/tls"
	goerrors "errors"
	"io"
	stdnet "net"
	"syscall"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// tcpPair is a loopback connection from both ends, closed with the test.
func tcpPair(t *testing.T) (client, server stdnet.Conn) {
	t.Helper()
	ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if client, err = stdnet.Dial("tcp4", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if server, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server
}

func isTCPReset(err error) bool {
	return goerrors.Is(err, syscall.ECONNRESET) || goerrors.Is(err, syscall.Errno(10054))
}

func TestReplyWriterInterruptUnwrapsTLSAndResets(t *testing.T) {
	certificate, _ := cert.MustGenerate(nil)
	pair, err := cryptotls.X509KeyPair(certificate.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	clientTCP, serverTCP := tcpPair(t)
	clientTLS := cryptotls.Client(clientTCP, &cryptotls.Config{InsecureSkipVerify: true})
	clientTLS.SetDeadline(time.Now().Add(2 * time.Second))

	serverWrapped := &stat.CounterConnection{
		Connection: xtls.Server(serverTCP, &cryptotls.Config{Certificates: []cryptotls.Certificate{pair}}),
	}
	defer serverWrapped.Close()

	hsErr := make(chan error, 1)
	interrupt := make(chan struct{})
	go func() {
		w := NewReplyWriter(serverWrapped)
		if err := w.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("part"))}); err != nil {
			hsErr <- err
			return
		}
		hsErr <- nil
		// Wait until client reads "part", then interrupt the reply.
		<-interrupt
		common.Interrupt(w)
	}()

	part := make([]byte, 4)
	if _, err := io.ReadFull(clientTLS, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want part", part, err)
	}
	if err := <-hsErr; err != nil {
		t.Fatal(err)
	}
	close(interrupt)

	_, err = io.ReadAll(clientTLS)
	if err == nil {
		t.Fatal("interrupted TLS reply ended with clean EOF (close_notify/FIN); want reset/unexpected EOF")
	}
	if !isTCPReset(err) && !goerrors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted TLS reply ended with %v; want reset or unexpected EOF", err)
	}
}

func TestReplyWriterInterruptUnwrapsProxyProtoAndResets(t *testing.T) {
	client, serverTCP := tcpPair(t)
	client.SetDeadline(time.Now().Add(2 * time.Second))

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

	_, err := io.ReadAll(client)
	if !isTCPReset(err) {
		t.Fatalf("interrupted proxyproto reply ended with %v; want TCP reset", err)
	}
}
