package splithttp_test

import (
	"context"
	"io"
	gonet "net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

// A packet-up session whose connection reaches its XMUX request limit moves its
// uploads to another connection. Its packets must not wait while that connection
// does its TCP and TLS handshakes (Discord streams lagged every 15-25 s): here a
// new connection's handshake goes on only once more packets have come through.
func TestPacketUpRotationDoesNotStallUploads(t *testing.T) {
	var received atomic.Int64
	server := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x"}`),
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{certificate()}},
	}
	ln, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, freePort(t), server, func(conn stat.Connection) {
		go func() {
			defer conn.Close()
			b := make([]byte, 8)
			for {
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				received.Add(1)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	relay, passed := handshakeGate(t, ln.Addr().String(), &received)

	// About 33 POSTs a second (scMinPostsIntervalMs 30), so a new connection every 0.6 s.
	client := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x","mode":"packet-up","xmux":{"maxConnections":3,"hMaxRequestTimes":20}}`),
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", AllowInsecure: true},
	}
	t.Cleanup(func() { internet.ReleaseTransport(client) })
	conn, err := splithttp.Dial(context.Background(), destination(t, relay), client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var sent int64
	for deadline := time.Now().Add(15 * time.Second); passed.Load() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the uploads waited for the handshake of connection %d: %d of %d packets came", passed.Load()+2, received.Load(), sent)
		}
		if _, err := conn.Write(make([]byte, 8)); err != nil {
			t.Fatal(err)
		}
		sent++
	}
	for deadline := time.Now().Add(5 * time.Second); received.Load() != sent; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("received %d of %d packets", received.Load(), sent)
		}
	}
}

// handshakeGate forwards connections to target. One made once packets were received is held, with its
// handshake, until ten more were; passed counts those let through.
func handshakeGate(t *testing.T, target string, received *atomic.Int64) (address string, passed *atomic.Int32) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	passed = new(atomic.Int32)
	serve := func(client gonet.Conn) {
		defer client.Close()
		if before := received.Load(); before > 0 {
			for received.Load() < before+10 {
				if t.Context().Err() != nil {
					return
				}
				time.Sleep(time.Millisecond)
			}
			passed.Add(1)
		}
		server, err := gonet.Dial("tcp", target)
		if err != nil {
			return
		}
		defer server.Close()
		go func() {
			io.Copy(server, client)
			server.(*gonet.TCPConn).CloseWrite()
		}()
		io.Copy(client, server)
	}
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(client)
		}
	}()
	return ln.Addr().String(), passed
}

// delayRelay forwards connections to target and delays both directions by oneWay.
// The client's first bytes also wait out the round trip of the TCP handshake,
// which the relay itself answers at once.
func delayRelay(t *testing.T, target string, oneWay time.Duration) (string, *atomic.Int32) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted atomic.Int32
	go func() {
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			server, err := gonet.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			// Each direction ends with a FIN to its side; the connections close once both have ended.
			var both sync.WaitGroup
			both.Add(2)
			go func() { defer both.Done(); delayCopy(server, client, oneWay, time.Now().Add(2*oneWay)) }()
			go func() { defer both.Done(); delayCopy(client, server, oneWay, time.Time{}) }()
			go func() { both.Wait(); client.Close(); server.Close() }()
		}
	}()
	return ln.Addr().String(), &accepted
}

// delayCopy copies src to dst, sending each chunk delay after it arrived or after notBefore, and
// returns once the last chunk is sent. When src ends it only stops sending to dst, as src did:
// closing dst while its peer still sends resets the connection, and on Windows a reset discards
// what the peer has not read yet (the server's last response, in a keep-alive close).
func delayCopy(dst, src gonet.Conn, delay time.Duration, notBefore time.Time) {
	type chunk struct {
		at   time.Time
		data []byte
	}
	chunks := make(chan chunk, 1024)
	sent := make(chan struct{})
	defer func() { <-sent }()
	go func() {
		defer close(sent)
		defer dst.(*gonet.TCPConn).CloseWrite()
		for c := range chunks {
			time.Sleep(time.Until(c.at))
			if _, err := dst.Write(c.data); err != nil {
				src.Close()
				for range chunks {
				}
				return
			}
		}
	}()
	for {
		b := make([]byte, 32<<10)
		n, err := src.Read(b)
		if n > 0 {
			at := time.Now()
			if at.Before(notBefore) {
				at = notBefore
			}
			chunks <- chunk{at.Add(delay), b[:n]}
		}
		if err != nil {
			close(chunks)
			return
		}
	}
}

// Over HTTP/3, retiring a connection closes its QUIC transport. Rotation retired
// connections that still carried a session's posts, so the posts failed and the
// session ended.
func TestPacketUpH3RotationKeepsPostsInFlight(t *testing.T) {
	var received atomic.Int64
	port := freeUDPPort(t)
	server := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x"}`),
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{Certificate: []*tls.Certificate{certificate()}, NextProtocol: []string{"h3"}},
	}
	ln, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, port, server, func(conn stat.Connection) {
		go func() {
			defer conn.Close()
			b := make([]byte, 8)
			for {
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				received.Add(1)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	relay := udpDelayRelay(t, "127.0.0.1:"+port.String(), 40*time.Millisecond)
	client := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x","mode":"packet-up","xmux":{"maxConnections":3,"hMaxRequestTimes":10}}`),
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", AllowInsecure: true, NextProtocol: []string{"h3"}},
	}
	t.Cleanup(func() { internet.ReleaseTransport(client) })
	conn, err := splithttp.Dial(context.Background(), destination(t, relay), client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := 0
	b := make([]byte, 8)
	for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(10 * time.Millisecond) {
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("write %d failed: %v", sent, err)
		}
		sent++
	}
	for deadline := time.Now().Add(5 * time.Second); received.Load() < int64(sent); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("received %d of %d packets", received.Load(), sent)
		}
	}
}

func freeUDPPort(t *testing.T) net.Port {
	pc, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return net.Port(pc.LocalAddr().(*gonet.UDPAddr).Port)
}

// udpDelayRelay forwards datagrams to target and delays both directions by oneWay.
func udpDelayRelay(t *testing.T, target string, oneWay time.Duration) string {
	addr, _ := udpRelay(t, target, oneWay, nil)
	return addr
}

// udpRelay is udpDelayRelay that counts the client sockets it saw and, while drop
// is set, swallows datagrams both ways, as a dead network path does.
func udpRelay(t *testing.T, target string, oneWay time.Duration, drop *atomic.Bool) (string, func() int) {
	pc, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	server, err := gonet.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	upstreams := map[string]*gonet.UDPConn{}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, up := range upstreams {
			up.Close()
		}
	})
	dropping := func() bool { return drop != nil && drop.Load() }
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if dropping() {
				continue
			}
			mu.Lock()
			up, ok := upstreams[from.String()]
			if !ok {
				if up, err = gonet.DialUDP("udp", nil, server); err != nil {
					mu.Unlock()
					continue
				}
				upstreams[from.String()] = up
				go func() {
					b := make([]byte, 65536)
					for {
						n, err := up.Read(b)
						if err != nil {
							return
						}
						if dropping() {
							continue
						}
						data := append([]byte(nil), b[:n]...)
						time.AfterFunc(oneWay, func() { pc.WriteTo(data, from) })
					}
				}()
			}
			mu.Unlock()
			data := append([]byte(nil), b[:n]...)
			time.AfterFunc(oneWay, func() { up.Write(data) })
		}
	}()
	return pc.LocalAddr().String(), func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(upstreams)
	}
}

// A front server (nginx at keepalive_requests or on reload, a CDN) retires its
// HTTP/2 connection with a graceful GOAWAY. HTTP/2 resends the posts it left
// unprocessed only when their bodies can be read again; otherwise the session ended.
func TestPacketUpSurvivesFrontServerGoAway(t *testing.T) {
	const oneWay = 40 * time.Millisecond
	var received atomic.Int64
	ln, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, freePort(t), &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x"}`),
	}, func(conn stat.Connection) {
		go func() {
			defer conn.Close()
			b := make([]byte, 8)
			for {
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				received.Add(1)
			}
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	backend := &url.URL{Scheme: "http", Host: ln.Addr().String()}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(backend) }, FlushInterval: -1}
	var fronts [2]*httptest.Server
	for i := range fronts {
		fronts[i] = httptest.NewUnstartedServer(proxy)
		fronts[i].EnableHTTP2 = true
		fronts[i].StartTLS()
		t.Cleanup(fronts[i].Close)
	}

	// The relay sends new connections to the second front once the first retires.
	relay, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relay.Close() })
	var front atomic.Pointer[httptest.Server]
	front.Store(fronts[0])
	go func() {
		for {
			client, err := relay.Accept()
			if err != nil {
				return
			}
			server, err := gonet.Dial("tcp", front.Load().Listener.Addr().String())
			if err != nil {
				client.Close()
				continue
			}
			go delayCopy(server, client, oneWay, time.Time{})
			go delayCopy(client, server, oneWay, time.Time{})
		}
	}()

	client := &internet.MemoryStreamConfig{
		ProtocolName:     "splithttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x","mode":"packet-up"}`),
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "localhost", AllowInsecure: true},
	}
	t.Cleanup(func() { internet.ReleaseTransport(client) })
	conn, err := splithttp.Dial(context.Background(), destination(t, relay.Addr().String()), client)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := 0
	b := make([]byte, 8)
	for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(10 * time.Millisecond) {
		if front.Load() == fronts[0] && time.Since(start) > time.Second {
			front.Store(fronts[1])
			go fronts[0].Config.Shutdown(context.Background())
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("write %d failed: %v", sent, err)
		}
		sent++
	}
	for deadline := time.Now().Add(5 * time.Second); received.Load() < int64(sent); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("received %d of %d packets", received.Load(), sent)
		}
	}
}

// While XMUX has fewer connections than it may (after it retired one, or at the start),
// the flow that found one missing paid for a new TCP and TLS handshake, three round trips
// here, although a warm connection was free. It takes the warm one; the new one is dialed ahead.
func TestXHTTPNewFlowTakesAWarmConnection(t *testing.T) {
	const oneWay = 50 * time.Millisecond
	relay, accepted := delayRelay(t, echoServer(t, false, nil), oneWay)
	client := xhttpClient(t, false, `{"path":"/x","mode":"stream-one"}`) // two TCP connections
	dest := destination(t, relay)
	if err := echo(dialXHTTP(t, context.Background(), dest, client), 1); err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := echo(dialXHTTP(t, context.Background(), dest, client), 2); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed >= 4*oneWay {
		t.Fatalf("the second flow took %v; one round trip is %v", elapsed, 2*oneWay)
	}
	for deadline := time.Now().Add(2 * time.Second); accepted.Load() < 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the second connection was not dialed ahead")
		}
	}
}
