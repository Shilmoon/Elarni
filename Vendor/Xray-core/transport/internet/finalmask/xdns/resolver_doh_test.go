package xdns

import (
	"context"
	"errors"
	"io"
	gonet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// refusingPacketConn is the packet conn of a dialerProxy whose tunnel takes nothing: every write fails, and a
// read waits until Close, whatever its deadline says.
type refusingPacketConn struct {
	once   sync.Once
	closed chan struct{}
}

func (c *refusingPacketConn) ReadFrom([]byte) (int, gonet.Addr, error) {
	<-c.closed
	return 0, nil, gonet.ErrClosed
}

func (c *refusingPacketConn) WriteTo([]byte, gonet.Addr) (int, error) {
	return 0, errors.New("refused")
}

func (c *refusingPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *refusingPacketConn) LocalAddr() gonet.Addr {
	return &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}
}

func (c *refusingPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *refusingPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *refusingPacketConn) SetWriteDeadline(time.Time) error { return nil }

// A DoH resolver over HTTP/3 whose QUIC dial failed closed neither the packet conn it had dialed nor the QUIC
// transport over it. They are closed now, the packet conn first: the transport waits for its read loop,
// which this packet conn ends only by closing.
func TestDOHResolverClosesThePacketConnOfAFailedHTTP3Dial(t *testing.T) {
	conn := &refusingPacketConn{closed: make(chan struct{})}
	dialer := &internet.MaskDialer{DialUDP: func(_ context.Context, _ net.Destination) (net.PacketConn, net.Addr, error) {
		return conn, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 8443}, nil
	}}
	resolver, err := NewDOHResolver(context.Background(), &ResolverProto{
		Type:      "https",
		Addr:      "https://127.0.0.1:8443/dns-query",
		Worker:    1,
		TlsConfig: &tls.Config{ServerName: "fixture.test", NextProtocol: []string{"h3"}},
	}, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()

	resolver.Send([]byte("query"), farDeadline(), atOnce)
	select {
	case <-conn.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the packet conn of the failed dial is still open")
	}
}

// Every worker waits for the one HTTP/2 connection of the resolver, so a server that takes the connection and
// never answers the handshake must not hold them.
func TestDOHResolverGivesUpASilentHandshake(t *testing.T) {
	previous := tls.HandshakeTimeout
	tls.HandshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { tls.HandshakeTimeout = previous })
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	resolver, err := NewDOHResolver(context.Background(), &ResolverProto{
		Type:      "https",
		Addr:      "https://" + listener.Addr().String() + "/dns-query",
		Worker:    1,
		TlsConfig: &tls.Config{ServerName: "fixture.test", Fingerprint: "unsafe"},
	}, loopbackTCPDialer())
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()

	resolver.Send([]byte("query"), farDeadline(), atOnce)
	await(t, closed, "the connection of a handshake nobody answers is still open")
}

// A DoH answer that is not a 200 was reported with every response header, which reach the logs:
// a resolver names itself, its operator and the client's request there. The status says enough.
func TestDOHResolverReportsARefusedQueryByItsStatusOnly(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "resolver.fixture.test")
		w.Header().Set("Set-Cookie", "session=fixture-secret")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer server.Close()
	resolver := &DOHResolver{ctx: context.Background(), client: server.Client(), url: server.URL}
	err := resolver.do([]byte("query"))
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a refused query: %v", err)
	}
	for _, private := range []string{"resolver.fixture.test", "fixture-secret", "Set-Cookie", "header"} {
		if strings.Contains(err.Error(), private) {
			t.Errorf("the error names %q: %v", private, err)
		}
	}
}

// A request or an answer Go's HTTP client could not read was reported with its text, which names the
// resolver's URL and quotes the header or trailer it could not read: a malformed Location, Content-Length
// or trailer reached the logs. It is reported by its kind only.
func TestDOHResolverReportsAnUnreadableAnswerByItsKindOnly(t *testing.T) {
	answers := map[string]string{
		"/large":    "HTTP/1.1 200 OK\r\nContent-Length: 4097\r\n\r\n" + strings.Repeat("x", 4097),
		"/location": "HTTP/1.1 302 Found\r\nLocation: /fixture-secret%zz\r\nContent-Length: 0\r\n\r\n",
		"/length":   "HTTP/1.1 200 OK\r\nContent-Length: fixture-secret\r\n\r\n",
		"/trailer":  "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nfixture-secret\r\n\r\n",
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if connection, _, err := w.(http.Hijacker).Hijack(); err == nil {
			_, _ = connection.Write([]byte(answers[r.URL.Path]))
			_ = connection.Close()
		}
	}))
	defer server.Close()
	for path, want := range map[string]string{"/location": "request failed", "/length": "request failed", "/trailer": "answer failed", "/large": "answer too large"} {
		resolver := &DOHResolver{ctx: context.Background(), client: server.Client(), url: server.URL + path}
		err := resolver.do([]byte("query"))
		if err == nil || !strings.HasSuffix(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
			continue
		}
		for _, private := range []string{"fixture-secret", server.Listener.Addr().String(), path} {
			if strings.Contains(err.Error(), private) {
				t.Errorf("%s: the error names %q: %v", path, private, err)
			}
		}
	}
}
