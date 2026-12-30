package splithttp

import (
	"context"
	"io"
	gonet "net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type openConn struct{}

func (openConn) IsClosed() bool { return false }

func (openConn) roundTrip() time.Duration { return internet.AnotherCarrierRoundTrip }

// fullManager returns a manager whose TCP streams use every connection they
// may: all but the one kept for UDP flows.
func fullManager(connections int32) (*XmuxManager, []*XmuxClient) {
	m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: connections, To: connections}},
		func() XmuxConn { return openConn{} })
	var clients []*XmuxClient
	for range connections - 1 {
		clients = append(clients, m.GetXmuxClient(context.Background()))
	}
	return m, clients
}

func flowContext(network net.Network, port net.Port) context.Context {
	return session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.Destination{
		Network: network, Address: net.ParseAddress("192.0.2.1"), Port: port}}})
}

func TestXmuxGivesUDPFlowsTheirOwnConnection(t *testing.T) {
	m, tcp := fullManager(3)
	if len(tcp) != 2 || tcp[0] == tcp[1] {
		t.Fatal("TCP streams did not get two connections")
	}
	udp := m.GetXmuxClient(flowContext(net.Network_UDP, 50000))
	if slices.Contains(tcp, udp) {
		t.Fatal("a UDP flow shares a connection with TCP streams")
	}
	for range 100 {
		if got := m.GetXmuxClient(flowContext(net.Network_UDP, 53)); got != udp {
			t.Fatal("UDP flows took more than one connection")
		}
		if got := m.GetXmuxClient(flowContext(net.Network_TCP, 443)); got == udp {
			t.Fatal("a TCP stream joined the UDP connection")
		}
		// QUIC carries downloads.
		if got := m.GetXmuxClient(flowContext(net.Network_UDP, 443)); got == udp {
			t.Fatal("a QUIC flow joined the UDP connection")
		}
	}
	if len(m.xmuxClients) != 3 {
		t.Fatalf("got %d connections, want 3", len(m.xmuxClients))
	}
}

func TestXmuxSharesTheOnlyConnection(t *testing.T) {
	m, _ := fullManager(1)
	tcp := m.GetXmuxClient(context.Background())
	if m.GetXmuxClient(flowContext(net.Network_UDP, 50000)) != tcp {
		t.Fatal("a UDP flow opened a connection beyond maxConnections 1")
	}
}

func TestXmuxAvoidsDownloadingConnections(t *testing.T) {
	m, clients := fullManager(4)
	now := time.Now()
	clients[0].noteDownload(1<<20, now)
	clients[1].noteDownload(1<<20, now)
	for range 100 {
		if got := m.GetXmuxClient(context.Background()); got != clients[2] {
			t.Fatalf("new stream went to connection %d, which is busy downloading", slices.Index(clients, got))
		}
	}
}

func TestXmuxKeepsConnectionCapWhenAllDownload(t *testing.T) {
	m, clients := fullManager(4)
	for _, c := range clients {
		c.noteDownload(1<<20, time.Now())
	}
	for range 100 {
		if got := m.GetXmuxClient(context.Background()); !slices.Contains(clients, got) {
			t.Fatal("opened a new connection beyond maxConnections")
		}
	}
	if len(m.xmuxClients) != 3 {
		t.Fatalf("got %d connections, want 3", len(m.xmuxClients))
	}
}

func TestXmuxDownloadActivityWindow(t *testing.T) {
	var c XmuxClient
	t0 := time.Now()
	c.noteDownload(busyBytes-1, t0)
	if c.busy(t0) {
		t.Fatal("a small download marked the connection busy")
	}
	c.noteDownload(1, t0.Add(time.Millisecond))
	if !c.busy(t0.Add(time.Millisecond)) {
		t.Fatal("a bulk download did not mark the connection busy")
	}
	if c.busy(t0.Add(time.Millisecond + busyWindow)) {
		t.Fatal("the busy mark did not expire")
	}
	// Bytes from an old window do not count toward a new one.
	c.noteDownload(busyBytes-1, t0.Add(3*busyWindow))
	if c.busy(t0.Add(3 * busyWindow)) {
		t.Fatal("bytes from an expired window still counted")
	}
}

// Dial must report the bytes it downloads to the connection that carries them.
func TestDialReportsDownloadToXmux(t *testing.T) {
	for _, mode := range []string{"packet-up", "stream-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) { testDialReportsDownload(t, mode) })
	}
}

func testDialReportsDownload(t *testing.T, mode string) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(ln.Addr().(*gonet.TCPAddr).Port)
	ln.Close()
	server := &internet.MemoryStreamConfig{ProtocolName: "xhttp", ProtocolSettings: &Config{Path: "/x"}}
	listener, err := ListenXH(context.Background(), net.LocalHostIP, port, server, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 1))
			conn.Write(make([]byte, 2*busyBytes))
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client := &internet.MemoryStreamConfig{ProtocolName: "xhttp", ProtocolSettings: &Config{Path: "/x", Mode: mode}}
	d := OpenDialer(t, client).(*dialer)
	conn, err := d.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 2*busyBytes)); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	manager, found := d.xmux[dialerConf{net.TCPDestination(net.LocalHostIP, port), client}]
	d.mu.Unlock()
	if !found || !slices.ContainsFunc(manager.xmuxClients, func(c *XmuxClient) bool { return c.busy(time.Now()) }) {
		t.Fatal("downloaded bytes were not reported to the xmux connection")
	}
}

// Another dial can retire a connection before the session that got it starts running.
func TestRetiredClientStaysUsableForTheSessionThatGotIt(t *testing.T) {
	m := NewXmuxManager(&XmuxConfig{CMaxReuseTimes: &RangeConfig{From: 1, To: 1}}, func() XmuxConn {
		return &DefaultDialerClient{client: &http.Client{}, open: new(atomic.Int32), dialUploadConn: func(context.Context) (gonet.Conn, error) {
			ours, _ := gonet.Pipe()
			return ours, nil
		}}
	})
	a, _ := m.holdXmuxClient(context.Background())
	_, removed := m.holdXmuxClient(context.Background())
	closeUnused(removed) // as getHTTPClient does
	a.AddRunning()
	client := a.XmuxConn.(*DefaultDialerClient)
	if _, err := client.uploadConn(context.Background(), client.dialUploadConn); err != nil {
		t.Fatalf("the client was closed under its session: %v", err)
	}
}

// The last session of a connection can end while XMUX takes the connection out of use. It closes the
// connection and forgets it as soon as NotUsed is set, so the connection must be tracked by then.
func TestRetiringTracksAClientBeforeItsLastSessionCanCloseIt(t *testing.T) {
	for name, tc := range map[string]struct {
		config *XmuxConfig
		retire func(*XmuxManager)
	}{
		"path change": {&XmuxConfig{}, func(m *XmuxManager) { closeUnused(m.retire()) }},
		"reuse limit": {&XmuxConfig{CMaxReuseTimes: &RangeConfig{From: 1, To: 1}},
			func(m *XmuxManager) { m.GetExistingXmuxClient(context.Background()) }},
	} {
		t.Run(name, func(t *testing.T) {
			conn := &closableXmuxConn{}
			m := NewXmuxManager(tc.config, func() XmuxConn { return conn })
			client := m.GetXmuxClient(context.Background())
			client.AddRunning()

			m.retiredMu.Lock() // keeps retire from tracking the client
			retired := make(chan struct{})
			go func() {
				defer close(retired)
				tc.retire(m)
			}()
			early := false
			for end := time.Now().Add(50 * time.Millisecond); !early && time.Now().Before(end); time.Sleep(time.Millisecond) {
				early = client.NotUsed.Load()
			}
			m.retiredMu.Unlock()
			if early {
				t.Error("the last session could close the connection before it was tracked")
			}

			client.DoneRunning()
			<-retired
			if !conn.closed.Load() {
				t.Error("the retired connection stayed open after its last session")
			}
			if len(m.takeRetired()) != 0 {
				t.Error("a closed connection is still tracked as retired")
			}
		})
	}
}

func TestGetExistingXmuxClient(t *testing.T) {
	xmuxConfig := &XmuxConfig{
		MaxConnections: &RangeConfig{From: 2, To: 2},
	}

	xmuxManager := NewXmuxManager(xmuxConfig, func() XmuxConn {
		return openConn{}
	})

	if xmuxManager.GetExistingXmuxClient(context.Background()) != nil {
		t.Error("got a client without creating one")
	}
	xmuxClient := xmuxManager.GetXmuxClient(context.Background())
	for i := 0; i < 4; i++ {
		if xmuxManager.GetExistingXmuxClient(context.Background()) != xmuxClient {
			t.Error("did not reuse the existing client")
		}
	}
}

// dialingConn is warm once up is set: a request on it finds its connection.
type dialingConn struct {
	up  *atomic.Bool
	rtt time.Duration
}

func (dialingConn) IsClosed() bool { return false }
func (c dialingConn) warm() bool   { return c.up.Load() }

func (c dialingConn) roundTrip() time.Duration { return c.rtt }

// dialingManager returns a manager whose connections have the given round trips; those after them have the last one.
func dialingManager(roundTrips ...time.Duration) (*XmuxManager, *[]*atomic.Bool, *int) {
	var ups []*atomic.Bool
	m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: 3, To: 3}}, func() XmuxConn {
		up := new(atomic.Bool)
		ups = append(ups, up)
		return dialingConn{up, roundTrips[min(len(ups), len(roundTrips))-1]}
	})
	dials := 0
	m.preDial = func(context.Context, XmuxConn) *done.Instance { dials++; return done.New() }
	return m, &ups, &dials
}

// onFakeClock runs test in a bubble without the usual log: that keeps a goroutine there, and the clock stands still if
// no earlier test has started it.
func onFakeClock(t *testing.T, test func(*testing.T)) {
	log.RegisterHandler(noLog{})
	defer log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter()))
	synctest.Test(t, test)
}

// A flow on its own takes the warm connection, as if the pool had no room: a connection dialed ahead for the next one
// closed again when none came in time.
func TestXmuxGivesAFlowOnItsOwnTheWarmConnection(t *testing.T) {
	onFakeClock(t, func(t *testing.T) {
		m, ups, dials := dialingManager(internet.AnotherCarrierRoundTrip)
		warm := m.GetXmuxClient(context.Background())
		(*ups)[0].Store(true)
		for range 10 {
			time.Sleep(together)
			if m.GetXmuxClient(context.Background()) != warm {
				t.Fatal("a flow on its own did not get the warm connection")
			}
		}
		if len(*ups) != 1 || *dials != 0 {
			t.Errorf("%d connections and %d dialed ahead, want 1 and 0", len(*ups), *dials)
		}
	})
}

// Eight downloads that started together all went to the one warm connection, and shared its congestion window. Only
// one waits for the handshake of another: the files of a page start together too.
func TestXmuxOpensAnotherConnectionForFlowsThatStartTogether(t *testing.T) {
	onFakeClock(t, func(t *testing.T) {
		m, ups, dials := dialingManager(internet.AnotherCarrierRoundTrip)
		warm := m.GetXmuxClient(context.Background())
		(*ups)[0].Store(true)
		time.Sleep(time.Second)
		for i := range 8 {
			if other := m.GetXmuxClient(context.Background()) != warm; other != (i == 1) {
				t.Errorf("flow %d waits for a handshake: %v", i, other)
			}
		}
		(*ups)[1].Store(true)
		used := map[*XmuxClient]bool{}
		for range 64 {
			used[m.GetXmuxClient(context.Background())] = true
		}
		if len(used) != 2 || len(*ups) != 2 || *dials != 0 {
			t.Errorf("flows use %d of %d connections, %d dialed ahead, want 2, 2 and 0", len(used), len(*ups), *dials)
		}
		// Idle, the second connection closed. The next flows that start together open it again.
		(*ups)[1].Store(false)
		time.Sleep(time.Second)
		others := 0
		for range 8 {
			if m.GetXmuxClient(context.Background()) != warm {
				others++
			}
		}
		if others != 1 || len(*ups) != 2 {
			t.Errorf("%d of 8 flows opened the closed connection again, %d connections, want 1 and 2", others, len(*ups))
		}
	})
}

// At a round trip of 100 ms another connection gave downloads 2 % and a call beside them more than twice the delay.
func TestXmuxKeepsFlowsTogetherOnAShortPath(t *testing.T) {
	const limit = internet.AnotherCarrierRoundTrip
	for name, c := range map[string]struct {
		roundTrips  []time.Duration // of the first connection and of the next one
		connections int
	}{
		"below the limit":     {[]time.Duration{limit - 1}, 1},
		"at the limit":        {[]time.Duration{limit}, 2},
		"unknown":             {[]time.Duration{0}, 1},
		"long for a lost SYN": {[]time.Duration{time.Second + limit/2, limit / 2}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			onFakeClock(t, func(t *testing.T) {
				m, ups, dials := dialingManager(c.roundTrips...)
				warm := m.GetXmuxClient(context.Background())
				(*ups)[0].Store(true)
				burst := func() (others int) {
					time.Sleep(2 * openPause)
					for range 8 {
						if m.GetXmuxClient(context.Background()) != warm {
							others++
						}
					}
					return others
				}
				if n := burst(); n != c.connections-1 || len(*ups) != c.connections || *dials != 0 {
					t.Fatalf("%d of 8 flows left the warm connection, %d connections, %d dialed ahead, want %d, %d and 0", n, len(*ups), *dials, c.connections-1, c.connections)
				}
				if len(c.roundTrips) == 1 {
					return
				}
				// The second connection came up, showed that the path is short, and closed idle.
				(*ups)[1].Store(true)
				m.GetXmuxClient(context.Background())
				(*ups)[1].Store(false)
				if n := burst(); n != 0 {
					t.Errorf("%d of 8 flows left the warm connection of a short path", n)
				}
			})
		})
	}
}

// A censor may block new connections and leave the open ones: not one flow of every page may hang.
func TestXmuxTriesAConnectionThatDoesNotComeUpOnceAMinute(t *testing.T) {
	onFakeClock(t, func(t *testing.T) {
		m, ups, _ := dialingManager(internet.AnotherCarrierRoundTrip)
		warm := m.GetXmuxClient(context.Background())
		(*ups)[0].Store(true)
		others := func() (n int) {
			for range 8 {
				if m.GetXmuxClient(context.Background()) != warm {
					n++
				}
			}
			return n
		}
		time.Sleep(time.Second)
		if n := others(); n != 1 {
			t.Fatalf("%d of 8 flows tried a second connection, want 1", n)
		}
		for range 59 {
			time.Sleep(time.Second)
			if n := others(); n != 0 {
				t.Fatalf("%d of 8 flows got the connection that did not come up", n)
			}
		}
		time.Sleep(time.Second)
		if n := others(); n != 1 {
			t.Errorf("%d of 8 flows tried again after a minute, want 1", n)
		}
	})
	for _, state := range []string{"closed", "still dialing", "early, not answered"} {
		t.Run("beside a busy one, "+state, func(t *testing.T) {
			onFakeClock(t, func(t *testing.T) {
				var conns []*freezingConn
				m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: 3, To: 3}}, func() XmuxConn {
					conns = append(conns, &freezingConn{})
					return conns[len(conns)-1]
				})
				busy := m.GetXmuxClient(context.Background())
				conns[0].up = true
				flow := func() *XmuxClient {
					busy.noteDownload(busyBytes, time.Now())
					return m.GetXmuxClient(context.Background())
				}
				second := flow()
				if second == busy || len(conns) != 2 {
					t.Fatal("no second connection beside a busy one")
				}
				conns[1].closed, conns[1].early = state == "closed", state == "early, not answered"
				if state != "closed" && flow() != second {
					t.Error("a flow did not wait for the handshake beside a busy connection")
				}
				time.Sleep(openBound)
				for at := openBound; at < openPause; at += time.Second {
					if flow() != busy || len(conns) != 2 {
						t.Fatalf("%v after the dial a flow did not take the connection that is up; %d connections, want 2", at, len(conns))
					}
					time.Sleep(time.Second)
				}
				if flow() == busy {
					t.Error("no flow tried again after a minute")
				}
				time.Sleep(openBound)
				if flow() != busy {
					t.Error("the next try started no new pause")
				}
				// Up now, it takes the flows. Once it closed the next one is opened at once: handshakes work.
				last := conns[len(conns)-1]
				last.up = true
				third := flow()
				if third == busy {
					t.Error("a flow joined the busy connection although another one is up")
				}
				last.up, last.early, last.closed = false, false, true
				if flow() == busy {
					t.Error("no connection was opened after one that had come up closed")
				}
				// It does not come up either, but then the network changes.
				time.Sleep(openBound)
				m.retire()
				busy = m.GetXmuxClient(context.Background())
				conns[len(conns)-1].up = true
				if flow() == busy {
					t.Error("the pause outlived a network change")
				}
			})
		})
	}
}

// A new connection is quicker than a warm one queued behind a download, and a connection
// that is not up is no warm one: packet-up moved its posts to it at once and they waited.
func TestXmuxTakesTheNewConnectionWhenNoWarmOneIsFree(t *testing.T) {
	m, ups, dials := dialingManager(internet.AnotherCarrierRoundTrip)
	first := m.GetXmuxClient(context.Background())
	if m.GetXmuxClient(context.Background()) == first || *dials != 0 {
		t.Fatal("a new flow was handed a connection that still needs its handshake")
	}
	m, ups, dials = dialingManager(internet.AnotherCarrierRoundTrip)
	first = m.GetXmuxClient(context.Background())
	(*ups)[0].Store(true)
	first.noteDownload(busyBytes, time.Now())
	if m.GetXmuxClient(context.Background()) == first || *dials != 0 {
		t.Fatal("a new flow queued behind a download while a new connection was due")
	}
}

// HTTP/3 requests beyond the server's stream limit wait for a stream until their response bound retires the connection.
func TestXmuxCapsSessionsPerHTTP3Connection(t *testing.T) {
	m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return openConn{} })
	m.sessionLimit = 2
	first := m.GetXmuxClient(context.Background())
	first.AddRunning()
	if m.GetXmuxClient(context.Background()) != first {
		t.Fatal("a connection under its session limit was not shared")
	}
	first.AddRunning()
	if m.GetXmuxClient(context.Background()) == first {
		t.Fatal("a connection at its session limit took another session")
	}
}

type freezingConn struct{ up, early, stuck, persistent, closed bool }

func (c *freezingConn) IsClosed() bool { return c.closed }
func (c *freezingConn) warm() bool     { return c.up || c.early }
func (c *freezingConn) answered() bool { return c.up }
func (c *freezingConn) frozen() bool   { return c.stuck }
func (c *freezingConn) persist()       { c.persistent = true }

// The connection dialed for a frozen one keeps dialing past the 5 s of a QUIC handshake, for whatever reason the pool
// had room for it. Only the one for a pool without a passing connection did.
func TestXmuxReplacementsOfFrozenConnectionsPersist(t *testing.T) {
	for name, connections := range map[string]int32{"beside a passing one": 3, "beside a full one": 1} {
		t.Run(name, func(t *testing.T) {
			var conns []*freezingConn
			m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: connections, To: connections}}, func() XmuxConn {
				conns = append(conns, &freezingConn{})
				return conns[len(conns)-1]
			})
			m.sessionLimit = 1
			m.GetXmuxClient(context.Background()).AddRunning()
			m.GetXmuxClient(context.Background()).AddRunning()
			if len(conns) != 2 || conns[0].persistent || conns[1].persistent {
				t.Fatal("want two ordinary connections")
			}
			conns[0].up, conns[1].up, conns[0].stuck = true, true, true
			m.GetXmuxClient(context.Background())
			if len(conns) != 3 || !conns[2].persistent {
				t.Fatalf("%d connections, want a third that persists", len(conns))
			}
		})
	}
}

type noLog struct{}

func (noLog) Handle(log.Message) {}

// A censor that freezes one connection after another: only connections that are dialed keep a distance, not the
// frozen ones that leave the pool.
func TestXmuxCountsOnlyDialedReplacements(t *testing.T) {
	log.RegisterHandler(noLog{}) // the usual one keeps a goroutine, which no bubble may
	defer log.RegisterHandler(log.NewLogger(log.CreateStdoutLogWriter()))
	for _, c := range []struct {
		name        string
		connections int32 // one of several is kept for UDP
		before      int   // connections open when the first freezes
	}{{"one connection allowed", 1, 1}, {"the pool is full without it", 3, 3}, {"a dial follows", 3, 2}} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var conns []*freezingConn
				m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: c.connections, To: c.connections}}, func() XmuxConn {
					conns = append(conns, &freezingConn{up: true})
					return conns[len(conns)-1]
				})
				for len(conns) < c.before {
					m.newXmuxClient(false)
				}
				conns[0].stuck = true
				m.GetXmuxClient(context.Background())
				if c.before == 3 { // two passing ones are all the pool may have
					if len(conns) != 3 || len(m.xmuxClients) != 2 {
						t.Fatalf("%d connections, %d in the pool, want 3 and 2", len(conns), len(m.xmuxClients))
					}
					conns[1].stuck = true
					m.GetXmuxClient(context.Background())
				}
				if len(conns) != c.before+1 {
					t.Fatalf("%d connections, want one replacement for %d", len(conns), c.before)
				}
				// next freezes the latest connection and returns when, from now, another one is dialed.
				next := func() time.Duration {
					start, had := time.Now(), len(conns)
					conns[had-1].stuck = true
					for m.GetXmuxClient(context.Background()); len(conns) == had && time.Since(start) < time.Minute; m.GetXmuxClient(context.Background()) {
						time.Sleep(100 * time.Millisecond)
					}
					return time.Since(start)
				}
				for range 60 { // it works past the distance of 5 s, and what is frozen leaves the pool
					time.Sleep(100 * time.Millisecond)
					m.GetXmuxClient(context.Background())
				}
				if len(m.xmuxClients) != int(max(c.connections-1, 1)) {
					t.Errorf("%d connections in the pool while the replacement is up", len(m.xmuxClients))
				}
				if after := next(); after != 0 {
					t.Errorf("the second replacement came after %v more", after)
				}
				if after := next(); after < 9*time.Second || after > 11*time.Second {
					t.Errorf("the third replacement came %v after the second, want the doubled distance", after)
				}
			})
		})
	}
}

// managerDialer returns an open dialer whose connections m manages.
func managerDialer(t *testing.T, m *XmuxManager) *dialer {
	d := OpenDialer(t, &internet.MemoryStreamConfig{}).(*dialer)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.xmux[dialerConf{MemoryStreamConfig: d.settings}] = m
	return d
}

// A burst of network changes retires the pool once at its start and once at its end, not once per change.
func TestPathChangeBurstsCoalesce(t *testing.T) {
	t.Cleanup(SetPathChangeTiming(time.Second, 200*time.Millisecond))
	m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return openConn{} })
	d := managerDialer(t, m)
	client := func() *XmuxClient {
		d.mu.Lock()
		defer d.mu.Unlock()
		return m.GetXmuxClient(context.Background())
	}
	first := client()
	socketPathChanged()
	if !first.NotUsed.Load() {
		t.Fatal("the first change left the old connection in use")
	}
	second := client()
	for range 5 {
		socketPathChanged()
	}
	if second.NotUsed.Load() {
		t.Fatal("a change during the burst retired the pool again at once")
	}
	for deadline := time.Now().Add(time.Second); !second.NotUsed.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the end of the burst did not retire the connections dialed during it")
		}
	}
	third := client()
	time.Sleep(500 * time.Millisecond) // two more windows
	if third.NotUsed.Load() {
		t.Fatal("the burst retired the pool a third time")
	}
}

type closableXmuxConn struct {
	closed atomic.Bool
}

func (c *closableXmuxConn) IsClosed() bool { return c.closed.Load() }
func (c *closableXmuxConn) Close() error {
	c.closed.Store(true)
	return nil
}

// Elarni (1.5): retired/rotated XmuxClients still draining active sessions remain tracked so
// the dialer's Close (core Stop) closes them immediately instead of leaking them past core Stop.
func TestDialerCloseClosesRetiredXmuxClients(t *testing.T) {
	conn := &closableXmuxConn{}
	m := NewXmuxManager(&XmuxConfig{MaxConnections: &RangeConfig{From: 1, To: 1}}, func() XmuxConn { return conn })
	d := managerDialer(t, m)

	client := m.GetXmuxClient(context.Background())
	client.AddRunning()

	// Retire the client while it still has an active session (Running == 1).
	retired := m.retire()
	closeUnused(retired)
	if conn.closed.Load() {
		t.Fatal("retired client closed while still carrying an active session")
	}

	// Core Stop closes the dialer: retired client must now be closed immediately.
	d.Close()
	if d.ctx.Err() == nil {
		t.Fatal("dialer ctx was not canceled")
	}
	if !conn.closed.Load() {
		t.Fatal("retired XmuxClient was not closed by the dialer's Close")
	}
}

// Elarni (1.5): canceling the dialer's ctx on core Stop (Close) must abort a pending HTTP/3
// dial immediately instead of waiting out setupTimeout.
func TestDialerCloseAbortsPendingH3Dial(t *testing.T) {
	silent, err := gonet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	addr := silent.LocalAddr().(*gonet.UDPAddr)
	dest := net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))

	streamSettings := &internet.MemoryStreamConfig{
		ProtocolName:     "xhttp",
		ProtocolSettings: &Config{Path: "/x"},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{
			AllowInsecure: true,
			NextProtocol:  []string{"h3"},
			ServerName:    "127.0.0.1",
		},
	}

	d := OpenDialer(t, streamSettings).(*dialer)
	dialDone := make(chan error, 1)
	go func() {
		conn, err := d.Dial(context.Background(), dest)
		if conn != nil {
			_ = conn.Close()
		}
		dialDone <- err
	}()

	// Wait briefly until the H3 entry is registered, then close the dialer.
	deadline := time.Now().Add(2 * time.Second)
	for {
		d.mu.Lock()
		_, exists := d.xmux[dialerConf{dest, streamSettings}]
		d.mu.Unlock()
		if exists {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("H3 dialer was never registered")
		}
		time.Sleep(5 * time.Millisecond)
	}

	start := time.Now()
	d.Close()

	select {
	case err := <-dialDone:
		if err == nil {
			t.Fatal("expected H3 dial to silent UDP endpoint to fail")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("pending H3 dial took %v after Close, want immediate abort", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pending H3 dial did not abort when Close canceled the dialer's ctx")
	}
}

// A dial that comes after the outbound closed used to open connections that lived until their idle timeout.
func TestClosedDialerRefusesDials(t *testing.T) {
	d := OpenDialer(t, &internet.MemoryStreamConfig{ProtocolName: "xhttp", ProtocolSettings: &Config{Path: "/x"}}).(*dialer)
	d.Close()
	conn, err := d.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, 9))
	if err == nil {
		conn.Close()
		t.Fatal("a closed dialer dialed")
	}
	if !strings.Contains(err.Error(), "XHTTP dialer closed") {
		t.Fatalf("error %v, want one that says the dialer is closed", err)
	}
	openDialers.Lock()
	defer openDialers.Unlock()
	if _, open := openDialers.all[d]; open {
		t.Fatal("a closed dialer still waits for network changes")
	}
}
