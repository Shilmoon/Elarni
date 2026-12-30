package grpc

import (
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/grpc/encoding"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

// What a flow asks the server of crowdedPool for with its first byte.
const (
	askEcho     = 'e' // every byte back
	askDownload = 'd' // 3 MB/s without an end
	askPage     = 'p' // bulkBytes at once, then nothing
)

type crowdedPool struct {
	*dialer
	path *freezetest.Path
	dest net.Destination
}

func newCrowdedPool(t *testing.T, config *Config) *crowdedPool {
	after := bulkAfter
	t.Cleanup(func() { bulkAfter = after }) // last, once the dialer is closed
	bulkAfter = 200 * time.Millisecond
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	encoding.RegisterGRPCServiceServerX(s, Listener{ctx: context.Background(), handler: func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			ask := make([]byte, 1)
			if _, err := io.ReadFull(conn, ask); err != nil {
				return
			}
			switch ask[0] {
			case askEcho:
				conn.Write(ask)
				io.Copy(conn, conn)
			case askPage:
				conn.Write(make([]byte, bulkBytes))
				io.Copy(io.Discard, conn) // a browser keeps the connection to a site
			case askDownload:
				for {
					if _, err := conn.Write(make([]byte, 30<<10)); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()
	}}, "svc", "Tun", "TunMulti")
	go s.Serve(listener)
	t.Cleanup(s.Stop)
	path := freezetest.New(t, "tcp", listener.Addr())
	d := newDialer(context.Background(), config)
	t.Cleanup(func() { d.Close() })
	return &crowdedPool{d, path, net.DestinationFromAddr(path.Addr())}
}

func (p *crowdedPool) open(t *testing.T, ask byte) stat.Connection {
	t.Helper()
	conn, err := p.Dial(context.Background(), p.dest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte{ask}); err != nil {
		t.Fatal(err)
	}
	return conn
}

// download starts a download that is read until the test ends, and returns what it has read.
func (p *crowdedPool) download(t *testing.T) *atomic.Int64 {
	t.Helper()
	conn, read := p.open(t, askDownload), new(atomic.Int64)
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, err := conn.Read(b)
			read.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	return read
}

func (p *crowdedPool) echo(t *testing.T) {
	t.Helper()
	if _, err := io.ReadFull(p.open(t, askEcho), make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
}

func (p *crowdedPool) wait(t *testing.T, what string, reached func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		p.mu.Lock()
		ok := reached()
		p.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("not within 5 s: %s", what)
		}
	}
}

// setRoundTrip has the connections of the pool to have taken roundTrip to dial.
func (p *crowdedPool) setRoundTrip(roundTrip time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.pool(p.dest) {
		c.roundTrip.Store(int64(roundTrip))
	}
}

// crowd starts downloads until connections of the pool each have two, without the distance between the dials.
func (p *crowdedPool) crowd(t *testing.T, connections int) {
	t.Helper()
	for n := 1; ; n++ {
		p.download(t)
		p.download(t)
		p.wait(t, "every connection has two downloads", func() bool {
			for _, c := range p.pool(p.dest) {
				if c.downloads(time.Now()) < 2 {
					return false
				}
			}
			return len(p.pool(p.dest)) == n
		})
		p.setRoundTrip(internet.AnotherCarrierRoundTrip)
		if n == connections {
			return
		}
		p.mu.Lock()
		p.widenings[p.dest] = &internet.CarrierReplacement{}
		p.mu.Unlock()
		p.echo(t)
		p.wait(t, "another connection", func() bool { return len(p.pool(p.dest)) == n+1 })
	}
}

// All downloads shared the congestion window of one connection: four got 39 Mbit/s of 100 at 300 ms and 1 % loss.
func TestNewDownloadsLeaveACrowdedConnection(t *testing.T) {
	for name, config := range map[string]*Config{"tun": {ServiceName: "svc"}, "multi": {ServiceName: "svc", MultiMode: true}} {
		t.Run(name, func(t *testing.T) {
			p := newCrowdedPool(t, config)
			first, second := p.download(t), p.download(t)
			p.wait(t, "two downloads", func() bool { return p.clients[p.dest].downloads(time.Now()) == 2 })
			if n := p.path.Connections(); n != 1 {
				t.Fatalf("%d connections before a flow needed another", n)
			}
			p.setRoundTrip(internet.AnotherCarrierRoundTrip)
			p.echo(t) // on the connection that is up: nothing waits for the new one's handshake
			if n := p.clients[p.dest].streams.Load(); n != 3 {
				t.Errorf("%d flows on the first connection, want the one that found it crowded there too", n)
			}
			p.wait(t, "a second connection", func() bool { return len(p.pool(p.dest)) == 2 })
			p.download(t)
			p.download(t)
			p.wait(t, "the next downloads on the second connection", func() bool { return p.pool(p.dest)[1].downloads(time.Now()) == 2 })
			a, b := first.Load(), second.Load()
			p.wait(t, "the first downloads go on", func() bool { return first.Load() > a && second.Load() > b })
		})
	}
}

// At a round trip of 100 ms another connection gave downloads 5 % and a call beside them half as much delay again.
func TestDownloadsShareAConnectionOnAShortPath(t *testing.T) {
	const limit = internet.AnotherCarrierRoundTrip
	p := newCrowdedPool(t, &Config{ServiceName: "svc"})
	p.crowd(t, 1)
	for _, roundTrip := range []time.Duration{0, limit - 1} {
		p.setRoundTrip(roundTrip)
		p.echo(t)
		time.Sleep(100 * time.Millisecond)
		if n := p.path.Connections(); n != 1 {
			t.Fatalf("%d connections at a round trip of %v, want 1", n, roundTrip)
		}
	}
	p.setRoundTrip(limit)
	p.echo(t)
	p.wait(t, "a second connection at the limit", func() bool { return len(p.pool(p.dest)) == 2 })
	// It took the time of loopback: the first dial was long for another reason.
	p.download(t)
	p.download(t)
	p.wait(t, "every connection has two downloads", func() bool { return p.pool(p.dest)[1].downloads(time.Now()) == 2 })
	p.pool(p.dest)[1].roundTrip.CompareAndSwap(0, 1) // the clock of Windows may stand still that long, and 0 is not known
	p.mu.Lock()
	p.widenings[p.dest] = &internet.CarrierReplacement{}
	p.mu.Unlock()
	p.echo(t)
	time.Sleep(100 * time.Millisecond)
	if n := p.path.Connections(); n != 2 {
		t.Errorf("%d connections after the second one showed a short path, want 2", n)
	}
}

// A censor sees every connection.
func TestDownloadsTakeAtMostThreeConnections(t *testing.T) {
	p := newCrowdedPool(t, &Config{ServiceName: "svc"})
	p.crowd(t, maxConnections)
	p.mu.Lock()
	p.widenings[p.dest] = &internet.CarrierReplacement{}
	p.mu.Unlock()
	for range 10 {
		p.echo(t)
	}
	time.Sleep(100 * time.Millisecond)
	if n := p.path.Connections(); n != 3 {
		t.Errorf("%d connections, want 3", n)
	}
}

// Pages, one download beside them, and downloads that ended open no connection.
func TestBrowsingStaysOnOneConnection(t *testing.T) {
	p := newCrowdedPool(t, &Config{ServiceName: "svc"})
	bulkAfter = time.Second // no file takes that long on a busy machine
	p.download(t)
	p.wait(t, "a download", func() bool { return p.clients[p.dest].downloads(time.Now()) == 1 })
	p.setRoundTrip(internet.AnotherCarrierRoundTrip)
	for range 10 {
		var files []stat.Connection
		for range 6 {
			files = append(files, p.open(t, askPage))
		}
		for _, file := range files {
			if _, err := io.CopyN(io.Discard, file, bulkBytes); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := p.path.Connections(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

func TestBulkFlow(t *testing.T) {
	var f bulkFlow
	at := time.Now()
	f.received(bulkBytes, at)
	if f.bulk(at) {
		t.Error("a page's file counts as a download")
	}
	for range bulkAfter / time.Second {
		at = at.Add(time.Second)
		f.received(1, at)
	}
	if !f.bulk(at) {
		t.Error("a download does not count")
	}
	if f.bulk(at.Add(bulkPause)) {
		t.Error("a download that stands still counts")
	}
	at = at.Add(bulkPause) // a connection to a site, used again and again
	f.received(1, at)
	if f.bulk(at) {
		t.Error("the bytes from before a pause count")
	}
}

// With another connection at hand nothing has to be dialed when the first one stops passing packets.
func TestACrowdedPoolLeavesItsFrozenConnection(t *testing.T) {
	p := newCrowdedPool(t, &Config{ServiceName: "svc"})
	p.crowd(t, 1)
	p.path.Freeze() // the open one only
	p.echoAfterWiden(t)
}

func (p *crowdedPool) echoAfterWiden(t *testing.T) {
	t.Helper()
	conn := p.open(t, askEcho) // finds the first connection crowded, and hangs on it
	defer conn.Close()
	p.wait(t, "a second connection", func() bool { return len(p.pool(p.dest)) == 2 })
	frozen, spare := p.pool(p.dest)[0], p.pool(p.dest)[1]
	freezetest.Shorten(t)
	p.mu.Lock()
	p.replacements[p.dest] = nil // a dial would crash
	p.mu.Unlock()
	for end := time.Now().Add(5 * time.Second); !frozen.doubt.Frozen(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the connection is not taken for frozen")
		}
		frozen.doubt.Sent()
	}
	p.echo(t)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, retired := p.retired[frozen]; p.clients[p.dest] != spare || !retired || p.path.Connections() != 2 {
		t.Errorf("first in the pool %p, want %p; the frozen one is retired: %v; %d connections, want 2", p.clients[p.dest], spare, retired, p.path.Connections())
	}
}

// The caller of Dial changes its outbounds once it has the connection, while another one is dialed with what they said.
// Only the race detector sees that.
func TestADialInTheBackgroundReadsNoOutboundOfTheCaller(t *testing.T) {
	dial := func(t *testing.T, p *crowdedPool, ctx context.Context) {
		ob := &session.Outbound{Target: p.dest}
		conn, err := p.Dial(session.ContextWithOutbounds(ctx, []*session.Outbound{ob}), p.dest)
		ob.CanSpliceCopy = 3
		if err == nil {
			t.Cleanup(func() { conn.Close() })
		}
		p.wait(t, "a second connection", func() bool { return p.path.Connections() == 2 })
	}
	t.Run("for a crowded pool", func(t *testing.T) {
		p := newCrowdedPool(t, &Config{ServiceName: "svc"})
		p.crowd(t, 1)
		dial(t, p, context.Background())
	})
	t.Run("for a frozen connection", func(t *testing.T) {
		p := newCrowdedPool(t, &Config{ServiceName: "svc"})
		freezetest.Shorten(t)
		p.echo(t)
		p.path.Freeze()
		frozen := p.clients[p.dest]
		p.wait(t, "the connection is taken for frozen", func() bool { frozen.doubt.Sent(); return frozen.doubt.Frozen() })
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // it does not wait for the replacement
		dial(t, p, ctx)
	})
}

// The connections beside the first one share its end: a network change and the dialer's Close.
func TestEveryConnectionOfThePoolEndsWithIt(t *testing.T) {
	p := newCrowdedPool(t, &Config{ServiceName: "svc"})
	p.crowd(t, 2)
	p.mu.Lock()
	old := p.pool(p.dest)
	p.mu.Unlock()
	signalMove(t, p.dialer)
	p.mu.Lock()
	for _, c := range old {
		if _, retired := p.retired[c]; !retired {
			t.Error("a connection from before the network change is not retired")
		}
	}
	p.mu.Unlock()
	p.echo(t)
	p.mu.Lock()
	all := append(old, p.pool(p.dest)...)
	p.mu.Unlock()
	if len(all) != 3 {
		t.Fatalf("%d connections, want two old ones and a new one", len(all))
	}
	p.Close()
	for _, c := range all {
		if c.GetState() != connectivity.Shutdown {
			t.Errorf("a connection is %v after the dialer closed", c.GetState())
		}
	}
}
