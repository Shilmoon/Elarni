package http2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// alpnConn is a connection whose handshake chose protocol.
type alpnConn struct {
	net.Conn
	protocol string
}

func (c alpnConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{NegotiatedProtocol: c.protocol}
}

// testDialer dials when finish gets the result of the attempt; the connections end at servers that answer
// every request with 200.
type testDialer struct {
	protocol string
	finish   chan error
	dials    atomic.Int32
	closed   chan struct{} // gets a value when a server sees its connection close
}

func newTestDialer(protocol string) *testDialer {
	return &testDialer{protocol: protocol, finish: make(chan error), closed: make(chan struct{}, 10)}
}

func (d *testDialer) dial(ctx context.Context) (net.Conn, error) {
	d.dials.Add(1)
	select {
	case err := <-d.finish:
		if err != nil {
			return nil, err
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	client, server := net.Pipe()
	go func() {
		if d.protocol == NextProtoTLS {
			answerHTTP2(server)
		} else {
			answerHTTP1(server)
		}
		server.Close()
		d.closed <- struct{}{}
	}()
	return alpnConn{client, d.protocol}, nil
}

func answerHTTP1(conn net.Conn) {
	for requests := bufio.NewReader(conn); ; {
		if _, err := http.ReadRequest(requests); err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}
}

func answerHTTP2(conn net.Conn) {
	if _, err := io.ReadFull(conn, make([]byte, len(ClientPreface))); err != nil {
		return
	}
	var answer bytes.Buffer // goes out in one write: neither end of a pipe reads while it writes
	framer := NewFramer(&answer, conn)
	framer.WriteSettings()
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		if frame, ok := frame.(*HeadersFrame); ok {
			framer.WriteHeaders(HeadersFrameParam{StreamID: frame.StreamID, BlockFragment: []byte{0x88}, EndHeaders: true, EndStream: true}) // :status 200
			conn.Write(answer.Bytes())
			answer.Reset()
		}
	}
}

// request sends a request in the background and returns its result.
func request(ctx context.Context, transport http.RoundTripper) <-chan error {
	result := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
		resp, err := transport.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
		}
		result <- err
	}()
	return result
}

type closingTransport interface {
	http.RoundTripper
	CloseIdleConnections()
}

// forEachTransport runs test on fake time with the transports whose requests share a dial.
func forEachTransport(t *testing.T, test func(*testing.T, *testDialer, closingTransport)) {
	for _, tc := range []struct {
		name, protocol string
		alpn           bool
	}{{"h2", NextProtoTLS, false}, {"alpn h2", NextProtoTLS, true}, {"alpn http1", "http/1.1", true}} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dialer := newTestDialer(tc.protocol)
				config := ClientConfig{Dial: dialer.dial, Browser: Chromium}
				var transport closingTransport = config.NewHTTP2Transport()
				if tc.alpn {
					transport = &ALPNTransport{ClientConfig: config}
				}
				defer transport.CloseIdleConnections()
				test(t, dialer, transport)
				synctest.Wait()
			})
		})
	}
}

// The requests that wait for a connection share one dial. The end of the request that started it ended
// the dial, and the others started again with a handshake of their own.
func TestDialOutlivesTheRequestThatStartedIt(t *testing.T) {
	forEachTransport(t, func(t *testing.T, dialer *testDialer, transport closingTransport) {
		ctx, cancel := context.WithCancel(t.Context())
		first := request(ctx, transport)
		synctest.Wait()
		second := request(t.Context(), transport)
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("the cancelled request returned %v", err)
		}
		synctest.Wait()
		dialer.finish <- nil
		if err := <-second; err != nil {
			t.Fatalf("the request that waited with it failed: %v", err)
		}
		if dials := dialer.dials.Load(); dials != 1 {
			t.Fatalf("%d dials, want the one that was under way", dials)
		}
	})
}

// A request whose context ends does not wait for a dial that another one started.
func TestRequestLeavesTheDialOfAnother(t *testing.T) {
	forEachTransport(t, func(t *testing.T, dialer *testDialer, transport closingTransport) {
		first := request(t.Context(), transport)
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		if err := <-request(ctx, transport); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("a request with a second to live returned %v after %v", err, time.Since(start))
		}
		dialer.finish <- nil
		if err := <-first; err != nil {
			t.Fatal(err)
		}
	})
}

// A dial that ended because its time was over, together with the request that started it, says nothing
// about the server: a request that still has time dials again. Any other error is the answer for all.
func TestOnlyADialThatRanOutOfTimeIsRepeated(t *testing.T) {
	refused := errors.New("refused")
	for _, failure := range []error{context.DeadlineExceeded, context.Canceled, refused} {
		forEachTransport(t, func(t *testing.T, dialer *testDialer, transport closingTransport) {
			ctx, cancel := context.WithCancel(t.Context())
			first := request(ctx, transport)
			synctest.Wait()
			second := request(t.Context(), transport)
			synctest.Wait()
			cancel()
			<-first
			dialer.finish <- failure
			synctest.Wait()
			if failure == refused {
				if err := <-second; !errors.Is(err, refused) || dialer.dials.Load() != 1 {
					t.Fatalf("%v after %d dials, want the error of the one", err, dialer.dials.Load())
				}
				return
			}
			dialer.finish <- nil
			if err := <-second; err != nil || dialer.dials.Load() != 2 {
				t.Fatalf("%v after %d dials, want an answer after the second", err, dialer.dials.Load())
			}
		})
	}
}

// The connection that showed the protocol closes when no request takes it: a server drops one that stays
// silent, and the next request would have got it and failed. That request dials instead.
func TestUnusedFirstConnectionIsClosed(t *testing.T) {
	forEachTransport(t, func(t *testing.T, dialer *testDialer, transport closingTransport) {
		if _, ok := transport.(*ALPNTransport); !ok {
			return // its connections go to the pool
		}
		ctx, cancel := context.WithCancel(t.Context())
		first := request(ctx, transport)
		synctest.Wait()
		cancel()
		<-first
		dialer.finish <- nil
		start := time.Now()
		<-dialer.closed
		if waited := time.Since(start); waited != firstConnTTL {
			t.Fatalf("the unused connection closed after %v, want %v", waited, firstConnTTL)
		}
		second := request(t.Context(), transport)
		dialer.finish <- nil
		if err := <-second; err != nil || dialer.dials.Load() != 2 {
			t.Fatalf("%v after %d dials, want an answer after the second", err, dialer.dials.Load())
		}
	})
}
