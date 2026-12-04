package hysteria

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

func TestMain(m *testing.M) {
	probeBound = 500 * time.Millisecond // set before any watcher reads it
	os.Exit(m.Run())
}

// relay stands in for the network between a client and a server until it is cut.
type relay struct {
	net.PacketConn
	cut atomic.Bool
}

func newRelay(t *testing.T, server net.Addr) *relay {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	r := &relay{PacketConn: socket}
	go func() {
		var client net.Addr
		packet := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			to := server
			if from.String() == server.String() {
				to = client
			} else {
				client = from
			}
			if !r.cut.Load() && to != nil {
				socket.WriteTo(packet[:n], to)
			}
		}
	}()
	return r
}

// echoServer echoes every TCP request stream after its frame type.
func echoServer(t *testing.T) *quic.Listener {
	certificate, _ := cert.MustGenerate(nil, cert.DNSNames("localhost"))
	certPEM, keyPEM := certificate.ToPEM()
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h3"}}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() {
						if _, err := quicvarint.Read(quicvarint.NewReader(stream)); err == nil {
							io.Copy(stream, stream)
						}
						stream.Close()
					}()
				}
			}()
		}
	}()
	return listener
}

// pooledClient is a client in the pool whose connection reaches the server through r.
func pooledClient(t *testing.T, r *relay) *client {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: socket}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr.Dial(ctx, r.LocalAddr(), &gotls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, newQuicConfig(&internet.QuicParams{DisableChromeParrot: true}))
	if err != nil {
		t.Fatal(err)
	}
	c := &client{lock: make(chan struct{}, 1), current: &connection{Conn: conn, tr: tr, pktConn: socket}}
	key := dialerConf{xnet.DestinationFromAddr(socket.LocalAddr()), &internet.MemoryStreamConfig{}}
	initmanager.Do(manager.start)
	manager.Lock()
	manager.m[key] = c
	manager.Unlock()
	t.Cleanup(func() {
		manager.Lock()
		delete(manager.m, key)
		manager.Unlock()
		c.clean(true)
	})
	return c
}

func (c *client) state() (current *connection, retired, moves int) {
	c.lock <- struct{}{}
	defer c.unlock()
	return c.current, len(c.retired), c.moves
}

func echoes(conn stat.Connection) error {
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{1}); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err
}

// retired waits until the socket path signal moved c off its connection, and returns that connection.
func retired(t *testing.T, c *client) *connection {
	old, _, _ := c.state()
	internet.SocketPathChanged()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if current, n, _ := c.state(); current == nil && n == 1 {
			return old
		}
		if time.Now().After(deadline) {
			t.Fatal("the connection stayed in use for new streams after the socket path changed")
		}
	}
}

// Platforms report path changes that leave the old network working; a connection that still
// answers must keep the streams on it.
func TestSpuriousPathChangeKeepsAHealthyConnectionsStreams(t *testing.T) {
	c := pooledClient(t, newRelay(t, echoServer(t).Addr()))
	stream, err := c.tcp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := echoes(stream); err != nil {
		t.Fatal(err)
	}
	old := retired(t, c)
	time.Sleep(3 * probeBound) // the check has run
	if !old.active() {
		t.Fatal("a connection that answered was closed")
	}
	if err := echoes(stream); err != nil {
		t.Fatalf("a stream on a healthy connection broke after a path change: %v", err)
	}
	stream.Close()
	time.Sleep(3 * idleCleanupInterval / 2)
	if old.active() {
		t.Error("a retired connection stayed open after its last stream ended")
	}
}

// After a real change the old path delivers nothing; its streams stalled until the idle timeout.
func TestPathChangeClosesAConnectionThatStoppedAnswering(t *testing.T) {
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	stream, err := c.tcp(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := echoes(stream); err != nil {
		t.Fatal(err)
	}
	r.cut.Store(true)
	old := retired(t, c)
	select {
	case <-old.Context().Done():
	case <-time.After(probeBound + time.Second):
		t.Fatal("a connection on a dead path stayed open")
	}
	if err := echoes(stream); err == nil {
		t.Fatal("a stream on a closed connection still echoed")
	}
}

// A path change hands new streams to a fresh dial. In a handoff's gap, before the new network is
// up, that dial fails at once, and every new flow failed for those seconds, although the old
// connection, whose socket follows the route, went on once the network was back.
func TestNewStreamsUseTheRetiredConnectionWhileAFreshDialFails(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 150 * time.Millisecond
	silent, err := net.ListenPacket("udp", "127.0.0.1:0") // where a fresh dial goes and gets no answer
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	failingDials := func(r *relay) *client {
		c := pooledClient(t, r)
		c.dest, c.config, c.tlsConfig = xnet.DestinationFromAddr(silent.LocalAddr()), &Config{}, &gotls.Config{InsecureSkipVerify: true}
		return c
	}
	c := failingDials(newRelay(t, echoServer(t).Addr()))
	old := retired(t, c)
	for deadline := time.Now().Add(2*probeBound + time.Second); !old.answered.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("retired connection did not answer after the move")
		}
	}
	stream, err := c.tcp(context.Background())
	if err != nil {
		t.Fatalf("a new stream failed while the old connection still answered: %v", err)
	}
	defer stream.Close()
	if err := echoes(stream); err != nil {
		t.Fatalf("a new stream on the old connection broke: %v", err)
	}
	if old.streams.Load() != 1 {
		t.Fatalf("the new stream is not on the old connection (%d streams there)", old.streams.Load())
	}
	// A connection that stopped answering is closed, and new streams do not wait on it.
	r := newRelay(t, echoServer(t).Addr())
	c = failingDials(r)
	r.cut.Store(true)
	old = retired(t, c)
	select {
	case <-old.Context().Done():
	case <-time.After(probeBound + time.Second):
		t.Fatal("a connection on a dead path stayed open")
	}
	started := time.Now()
	if late, err := c.tcp(context.Background()); err == nil {
		late.Close()
		t.Fatal("a new stream opened on a closed connection")
	}
	if elapsed := time.Since(started); elapsed > dialTimeout+time.Second {
		t.Errorf("a new stream took %v to fail, dial bound %v", elapsed, dialTimeout)
	}
}

// A dead retired connection must not take fallback streams before its check closes it, and a
// server-side TLS/auth rejection on a fresh dial must not silently ride the retired connection.
func TestFallbackRefusesUnprovenOrAuthRejectedDials(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 150 * time.Millisecond

	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()

	// Case 1: old connection's path died and check is still running (unanswered).
	r := newRelay(t, echoServer(t).Addr())
	c := pooledClient(t, r)
	c.dest, c.config, c.tlsConfig = xnet.DestinationFromAddr(silent.LocalAddr()), &Config{}, &gotls.Config{InsecureSkipVerify: true}
	r.cut.Store(true)
	old := retired(t, c)
	started := time.Now()
	if late, err := c.tcp(context.Background()); err == nil {
		late.Close()
		t.Fatal("a new stream fell back to an unproven dead retired connection")
	}
	if elapsed := time.Since(started); elapsed > dialTimeout+time.Second {
		t.Fatalf("stream waited %v instead of failing right after dialTimeout (%v)", elapsed, dialTimeout)
	}
	old.close()

	// Case 2: old connection answered, but fresh dial fails TLS verification against the server.
	r2 := newRelay(t, echoServer(t).Addr())
	c2 := pooledClient(t, r2)
	c2.dest = xnet.DestinationFromAddr(r2.LocalAddr())
	c2.config = &Config{}
	c2.tlsConfig = &gotls.Config{ServerName: "localhost", NextProtos: []string{"h3"}}
	old2 := retired(t, c2)
	for deadline := time.Now().Add(2*probeBound + time.Second); !old2.answered.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("healthy retired connection did not answer")
		}
	}
	if bad, err := c2.tcp(context.Background()); err == nil {
		bad.Close()
		t.Fatal("a server TLS verification failure silently fell back to the retired connection")
	}
}

// Platforms report a network change as a burst of signals; each must not cost another dial.
func TestBurstOfPathChangesRetiresOnceMore(t *testing.T) {
	c := pooledClient(t, newRelay(t, echoServer(t).Addr()))
	time.Sleep(probeBound) // a watcher pass from an earlier test is over
	_, _, before := c.state()
	// Signals spread over most of one check, as a path monitor reports a change. A loaded runner
	// oversleeps each step; one sent after the check would rightly start a third pass.
	signals := 0
	for start := time.Now(); time.Since(start) < probeBound*9/10; signals++ {
		internet.SocketPathChanged()
		time.Sleep(probeBound / 10)
	}
	time.Sleep(3 * probeBound)
	if _, _, moves := c.state(); moves-before < 1 || moves-before > 2 {
		t.Fatalf("a burst of %d signals retired connections %d times, want 1 or 2", signals, moves-before)
	}
}

// Without pings a quiet half minute ended the connection and every stream on it.
func TestKeepAliveDefaultsToTenSeconds(t *testing.T) {
	if got := newQuicConfig(&internet.QuicParams{}).KeepAlivePeriod; got != 10*time.Second {
		t.Errorf("default keepalive %v", got)
	}
	if got := newQuicConfig(&internet.QuicParams{KeepAlivePeriod: 25}).KeepAlivePeriod; got != 25*time.Second {
		t.Errorf("configured keepalive 25 s became %v", got)
	}
}

// Every new flow waited behind one dial holding the lock, and when it failed, dialed again in
// turn; the first flow's cancellation aborted the dial the others waited for.
func TestConcurrentDialsShareOneBoundedDial(t *testing.T) {
	defer func(d time.Duration) { dialTimeout = d }(dialTimeout)
	dialTimeout = 300 * time.Millisecond
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	sources := make(chan string, 1000)
	go func() {
		packet := make([]byte, 2048)
		for {
			_, from, err := server.ReadFrom(packet)
			if err != nil {
				return
			}
			sources <- from.String()
		}
	}()
	streamSettings := &internet.MemoryStreamConfig{ProtocolName: protocolName, ProtocolSettings: &Config{}, SecuritySettings: &tls.Config{}}
	defer internet.ReleaseTransport(streamSettings)
	dest := xnet.DestinationFromAddr(server.LocalAddr())
	first, cancelFirst := context.WithCancel(context.Background())
	results := make(chan time.Duration, 5)
	started := time.Now()
	for i := range 5 {
		ctx := context.Background()
		if i == 0 {
			ctx = first
		}
		go func() {
			if _, err := Dial(ctx, dest, streamSettings); err == nil {
				t.Error("dialed a server that never answers")
			}
			results <- time.Since(started)
		}()
		if i == 0 { // the first flow's dial is under way
			sources <- <-sources
		}
	}
	time.Sleep(50 * time.Millisecond)
	cancelFirst()
	for range 5 {
		if elapsed := <-results; elapsed > dialTimeout+time.Second {
			t.Errorf("a dial took %v, bound %v", elapsed, dialTimeout)
		}
	}
	if late := time.Since(started); late < dialTimeout {
		t.Errorf("the first flow's cancellation ended the shared dial after %v", late)
	}
	seen := map[string]bool{}
	for len(sources) > 0 {
		seen[<-sources] = true
	}
	if len(seen) != 1 {
		t.Errorf("5 concurrent flows dialed from %d sockets, want 1", len(seen))
	}
}
