package dns

import (
	"context"
	"io"
	gonet "net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

func shortPathChangeTimers(t *testing.T, settle, grace time.Duration) {
	previousSettle, previousGrace := pathChangeSettle, pathChangeGrace
	pathChangeSettle, pathChangeGrace = settle, grace
	t.Cleanup(func() { pathChangeSettle, pathChangeGrace = previousSettle, previousGrace })
}

func startedDNS(t *testing.T, server Server) {
	d := &DNS{cancel: func() {}, clients: []*Client{{server: server}}, pool: newContextPool()}
	common.Must(d.Start())
	t.Cleanup(func() { d.Close() })
}

// dohServer is an h2c DoH server on loopback; serve answers each query on connection conn.
type dohServer struct {
	url    *url.URL
	opened chan int
	closed chan int
}

func startDoHServer(t *testing.T, serve func(conn int, query []byte) []byte) *dohServer {
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	t.Cleanup(func() { listener.Close() })
	s := &dohServer{
		url:    &url.URL{Scheme: "https", Host: listener.Addr().String(), Path: "/dns-query"},
		opened: make(chan int, 8),
		closed: make(chan int, 8),
	}
	go func() {
		for conn := 0; ; conn++ {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			s.opened <- conn
			go func() {
				defer func() { s.closed <- conn }()
				(&http2.Server{}).ServeConn(c, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					query, _ := io.ReadAll(r.Body)
					if answer := serve(conn, query); answer != nil {
						w.Header().Set("Content-Type", "application/dns-message")
						w.Write(answer)
					}
				})})
			}()
		}
	}()
	return s
}

func receive[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("no %s", what)
		panic("unreachable")
	}
}

// Elarni: after a network change DoH kept sending every query over its pooled HTTP/2 connection,
// which was left on the old path, so each query waited out its timeout until the connection's
// health check gave up (about a minute).
func TestDoHMovesNewQueriesOffADeadConnectionOnAPathChange(t *testing.T) {
	shortPathChangeTimers(t, 50*time.Millisecond, 100*time.Millisecond)
	var firstDead atomic.Bool
	server := startDoHServer(t, func(conn int, query []byte) []byte {
		if conn == 0 && firstDead.Load() {
			select {} // the old path swallows everything
		}
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.1")
	})
	s := NewDoHNameServer(server.url, nil, true, true, false, 0, nil)
	startedDNS(t, s)
	if err := queryAWith(context.Background(), s, "warm.test", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	firstDead.Store(true)
	internet.SocketPathChanged()
	if err := queryAWith(context.Background(), s, "after.test", 2*time.Second); err != nil {
		t.Fatalf("query after the path change: %v", err)
	}
	if receive(t, server.opened, "first connection") != 0 || receive(t, server.opened, "fresh connection") != 1 {
		t.Fatal("unexpected connections")
	}
}

// A path change that turns out spurious must not drop what the healthy connection carries: its
// in-flight query still gets its answer, and the connection closes once it is idle.
func TestDoHPathChangeKeepsInFlightQueriesOfAHealthyConnection(t *testing.T) {
	shortPathChangeTimers(t, 50*time.Millisecond, time.Second)
	received, release := make(chan struct{}), make(chan struct{})
	server := startDoHServer(t, func(conn int, query []byte) []byte {
		if conn == 0 {
			close(received)
			<-release
		}
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.1")
	})
	s := NewDoHNameServer(server.url, nil, true, true, false, 0, nil)
	startedDNS(t, s)
	inFlight := make(chan error, 1)
	go func() { inFlight <- queryAWith(context.Background(), s, "slow.test", 5*time.Second) }()
	<-received
	internet.SocketPathChanged()
	if err := queryAWith(context.Background(), s, "after.test", 2*time.Second); err != nil {
		t.Fatalf("query after the path change: %v", err)
	}
	if receive(t, server.opened, "first connection") != 0 || receive(t, server.opened, "fresh connection") != 1 {
		t.Fatal("the query after the path change reused the old connection")
	}
	close(release)
	if err := <-inFlight; err != nil {
		t.Fatalf("in-flight query on the healthy connection: %v", err)
	}
	if conn := receive(t, server.closed, "close of the retired connection"); conn != 0 {
		t.Fatalf("connection %d closed, want the retired one", conn)
	}
}

type countingRetirer struct {
	Server
	retired chan time.Duration
}

func (r countingRetirer) retire(grace time.Duration) { r.retired <- grace }

// A burst of path change signals retires at once and once more when it settles, not once per signal.
func TestPathChangeBurstsRetireConnectionsAtMostTwice(t *testing.T) {
	shortPathChangeTimers(t, 50*time.Millisecond, time.Second)
	server := countingRetirer{retired: make(chan time.Duration, 16)}
	d := &DNS{cancel: func() {}, clients: []*Client{{server: server}}, pool: newContextPool()}
	common.Must(d.Start())
	for range 5 {
		internet.SocketPathChanged()
	}
	if len(server.retired) != 1 {
		t.Fatalf("%d retires during the burst, want 1", len(server.retired))
	}
	time.Sleep(200 * time.Millisecond)
	if len(server.retired) != 2 {
		t.Fatalf("%d retires after the burst settled, want 2", len(server.retired))
	}
	common.Must(d.Close())
	internet.SocketPathChanged()
	if len(server.retired) != 2 {
		t.Fatal("a closed DNS still retired connections")
	}
}

// udpFlows is a routing.Dispatcher whose every Dispatch opens a flow that answer serves.
type udpFlows struct {
	routing.Dispatcher
	opened atomic.Int32
	answer func(flow int, query []byte) []byte
	ended  chan int
}

func (f *udpFlows) Dispatch(_ context.Context, dest net.Destination) (*buf.Link, error) {
	flow := int(f.opened.Add(1)) - 1
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	go func() {
		defer func() { f.ended <- flow }()
		for {
			mb, err := upReader.ReadMultiBuffer()
			if err != nil {
				return
			}
			for _, b := range mb {
				if answer := f.answer(flow, b.Bytes()); answer != nil {
					reply := buf.New()
					reply.Write(answer)
					reply.UDP = &dest
					downWriter.WriteMultiBuffer(buf.MultiBuffer{reply})
				}
			}
			buf.ReleaseMulti(mb)
		}
	}()
	return &buf.Link{Reader: downReader, Writer: upWriter}, nil
}

func udpTestContext(t *testing.T) context.Context {
	return context.Background()
}

func queryAWith(ctx context.Context, s Server, domain string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ips, _, err := s.QueryIP(ctx, domain, dns.IPOption{IPv4Enable: true})
	if err == nil && len(ips) != 1 {
		err = dns.ErrEmptyResponse
	}
	return err
}

// Elarni: a UDP query was sent once, so a lost datagram cost the whole query timeout, and the app's
// own retry joined the same lookup instead of sending another.
func TestUDPQueriesAreResentOnce(t *testing.T) {
	var sent atomic.Int32
	flows := &udpFlows{ended: make(chan int, 8), answer: func(_ int, query []byte) []byte {
		if sent.Add(1) == 1 {
			return nil // lost
		}
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.1")
	}}
	s := NewClassicNameServer(net.UDPDestination(net.ParseAddress("192.0.2.53"), 53), flows, true, false, 0, nil)
	s.resendAfter = 50 * time.Millisecond
	defer s.Close()
	if err := queryAWith(udpTestContext(t), s, "lossy.test", 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if sent.Load() != 2 {
		t.Fatalf("%d datagrams sent, want 2", sent.Load())
	}
}

// After a path change new UDP queries take a fresh flow, and the old flow still delivers the answer
// to a query it carries, then closes.
func TestUDPPathChangeMovesNewQueriesAndKeepsInFlightAnswers(t *testing.T) {
	shortPathChangeTimers(t, 50*time.Millisecond, time.Second)
	received, release := make(chan struct{}), make(chan struct{})
	flows := &udpFlows{ended: make(chan int, 8), answer: func(flow int, query []byte) []byte {
		if flow == 0 {
			close(received)
			<-release // a healthy but slow old path
		}
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.1")
	}}
	s := NewClassicNameServer(net.UDPDestination(net.ParseAddress("192.0.2.53"), 53), flows, true, false, 0, nil)
	s.resendAfter = time.Hour
	startedDNS(t, s)
	ctx := udpTestContext(t)
	inFlight := make(chan error, 1)
	go func() { inFlight <- queryAWith(ctx, s, "slow.test", 5*time.Second) }()
	<-received
	internet.SocketPathChanged()
	if err := queryAWith(ctx, s, "after.test", 2*time.Second); err != nil {
		t.Fatalf("query after the path change: %v", err)
	}
	if flows.opened.Load() != 2 {
		t.Fatalf("%d flows, want a fresh one after the path change", flows.opened.Load())
	}
	close(release)
	if err := <-inFlight; err != nil {
		t.Fatalf("in-flight query on the old flow: %v", err)
	}
	if flow := receive(t, flows.ended, "end of the retired flow"); flow != 0 {
		t.Fatalf("flow %d ended, want the retired one", flow)
	}
}

// Elarni: a lookup joins the query already under way for its name. When the core's failover moved the
// traffic to another server, that query had been sent through the one that failed: the lookup asked
// after the move waited for it and failed with it, seconds after everything else worked again.
func TestALookupAskedAfterAskAnewDoesNotJoinAQuerySentBefore(t *testing.T) {
	var dead atomic.Bool
	dead.Store(true)
	sent := make(chan struct{}, 8)
	flows := &udpFlows{ended: make(chan int, 8), answer: func(_ int, query []byte) []byte {
		sent <- struct{}{}
		if dead.Load() {
			return nil
		}
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.1")
	}}
	s := NewClassicNameServer(net.UDPDestination(net.ParseAddress("192.0.2.53"), 53), flows, true, false, 0, nil)
	s.resendAfter = time.Hour
	defer s.Close()
	ctx := udpTestContext(t)
	before := make(chan error, 1)
	go func() { before <- queryAWith(ctx, s, "moved.test", time.Second) }()
	<-sent
	dead.Store(false)
	AskAnew()
	if err := queryAWith(ctx, s, "moved.test", time.Second); err != nil {
		t.Fatalf("a lookup asked after the move waited for the query sent before it: %v", err)
	}
	// The answer reaches the lookup that waited since before the move too.
	if err := <-before; err != nil {
		t.Fatalf("the lookup asked before the move: %v", err)
	}
	if n := len(sent) + 1; n != 2 {
		t.Fatalf("%d queries sent, want the one before the move and the one after", n)
	}
}

// dohLinks is a routing.Dispatcher that hands each dial's far end to serve, as a proxy outbound would.
type dohLinks struct {
	routing.Dispatcher
	dials atomic.Int32
	serve func(dial int, conn gonet.Conn)
}

func (d *dohLinks) Dispatch(context.Context, net.Destination) (*buf.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	far := cnc.NewConnection(cnc.ConnectionInputMulti(downWriter), cnc.ConnectionOutputMulti(upReader), cnc.ConnectionOnClose(downWriter))
	go d.serve(int(d.dials.Add(1))-1, far)
	return &buf.Link{Reader: downReader, Writer: upWriter}, nil
}

func serveDoH(conn gonet.Conn) {
	(&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(reply(query, dnsmessage.RCodeSuccess, "192.0.2.1"))
	})})
}

// A query that times out while its connection is still being set up through a slow proxy must not
// take the setup down with it: the next query uses the connection once it is ready.
func TestDoHQueryTimeoutLeavesTheConnectionBeingSetUp(t *testing.T) {
	ready := make(chan struct{})
	links := &dohLinks{serve: func(_ int, conn gonet.Conn) {
		<-ready // the proxy is still connecting
		serveDoH(conn)
	}}
	u, _ := url.Parse("https://dns.test/dns-query")
	s := NewDoHNameServer(u, links, true, true, false, 0, nil)
	defer s.Close()
	ctx := udpTestContext(t)
	if err := queryAWith(ctx, s, "early.test", 200*time.Millisecond); err == nil {
		t.Fatal("the query answered before the connection was ready")
	}
	close(ready)
	if err := queryAWith(ctx, s, "later.test", 5*time.Second); err != nil {
		t.Fatalf("query on the connection that finished setting up: %v", err)
	}
	if links.dials.Load() != 1 {
		t.Fatalf("%d dials, want the first connection reused", links.dials.Load())
	}
}

// slowDoHLinks is dohLinks behind an outbound that takes until ready to dial.
type slowDoHLinks struct {
	*dohLinks
	dialing chan struct{}
	ready   chan struct{}
}

func (d *slowDoHLinks) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	d.dialing <- struct{}{}
	<-d.ready
	return d.dohLinks.Dispatch(ctx, dest)
}

// Elarni: the HTTP/2 client dials with the context of the query that came first. When that query ends,
// the dial must go on for those that wait for it, instead of starting over.
func TestDoHDialOutlivesTheQueryThatAskedForIt(t *testing.T) {
	links := &slowDoHLinks{
		dohLinks: &dohLinks{serve: func(_ int, conn gonet.Conn) { serveDoH(conn) }},
		dialing:  make(chan struct{}, 4), ready: make(chan struct{}),
	}
	u, _ := url.Parse("https://dns.test/dns-query")
	s := NewDoHNameServer(u, links, true, true, false, 0, nil)
	defer s.Close()
	ctx := udpTestContext(t)
	firstCtx, cancel := context.WithCancel(ctx)
	first := make(chan error, 1)
	go func() {
		_, err := s.dohHTTPSContext(firstCtx, nil)
		first <- err
	}()
	receive(t, links.dialing, "dial of the first query")
	cancel()
	if err := receive(t, first, "end of the first query"); err == nil {
		t.Fatal("the first query answered before its connection was dialed")
	}
	close(links.ready)
	if err := queryAWith(ctx, s, "later.test", 5*time.Second); err != nil {
		t.Fatalf("query on the connection that the first one asked for: %v", err)
	}
	if links.dials.Load() != 1 {
		t.Fatalf("%d dials, want the first query's to go on", links.dials.Load())
	}
}

// Elarni: a DoH connection's setup outlives the query that asked for it, and later queries wait for that
// setup, so without a deadline a TLS handshake stalled on a dead path held every query until the proxy link died.
func TestDoHAbandonsAStalledConnectionSetup(t *testing.T) {
	previous := dohSetupTimeout
	dohSetupTimeout = 500 * time.Millisecond
	t.Cleanup(func() { dohSetupTimeout = previous })
	closed := make(chan time.Duration, 4)
	links := &dohLinks{serve: func(_ int, conn gonet.Conn) {
		start := time.Now()
		io.Copy(io.Discard, conn) // a path that swallows the handshake
		closed <- time.Since(start)
	}}
	u, _ := url.Parse("https://dns.test/dns-query")
	s := NewDoHNameServer(u, links, false, true, false, 0, nil)
	defer s.Close()
	ctx := udpTestContext(t)
	queryAWith(ctx, s, "first.test", 100*time.Millisecond)
	select {
	case after := <-closed:
		if after < 300*time.Millisecond {
			t.Fatalf("the setup ended with the first query after %v, not after its own budget", after)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled setup was never abandoned")
	}
	// The handshake closes the link before the transport drops the failed dial, so a query sent in
	// between shares that dial's error (seen on a loaded Windows VM); the next one dials afresh.
	for deadline := time.Now().Add(time.Second); links.dials.Load() < 2 && time.Now().Before(deadline); {
		queryAWith(ctx, s, "second.test", 200*time.Millisecond)
	}
	if links.dials.Load() != 2 {
		t.Fatalf("%d dials, want a fresh one after the stalled setup", links.dials.Load())
	}
}
