package tuic

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	quic "github.com/sagernet/sing-quic/tuic"
	M "github.com/sagernet/sing/common/metadata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// offline stands for a time without any network: no route to any server, and r delivers nothing. The
// returned function ends it.
func offline(t *testing.T, r *relay) (online func()) {
	r.cut.Store(true)
	restore := internet.SetRouteStateProbeForTest(func(*net.UDPAddr) internet.RouteState { return internet.RouteMissing })
	var once sync.Once
	online = func() { once.Do(func() { restore(); r.cut.Store(false) }) }
	t.Cleanup(online)
	return online
}

// newConnectionsGoNowhere points c's new connections at a socket that never answers.
func newConnectionsGoNowhere(t *testing.T, c *Client) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })
	at := silent.LocalAddr().(*net.UDPAddr)
	c.config.Address, c.config.Port = xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), uint32(at.Port)
}

// shortHandshakes limits the handshakes of the upstreams made from here on, which get no answer: a handshake
// that must succeed belongs before it.
func shortHandshakes(t *testing.T) {
	saved := handshakeTimeout
	handshakeTimeout = probeBound * 6 / 10
	t.Cleanup(func() { handshakeTimeout = saved })
}

func newFlow(c *Client) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.dialTCP(ctx, noGateway{}, xnet.TCPDestination(xnet.LocalHostIP, 80))
}

// Wi-Fi gone, mobile data not up yet: no route leads anywhere for a few seconds. The connection would carry
// on once the next network is up (its socket follows the routes), but its check heard nothing and closed it,
// ending every flow on it.
func TestCarrierSurvivesAGapWithoutARoute(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	online := offline(t, r)
	signalMove(t, c)
	time.Sleep(3 * probeBound)
	if len(old.sockets.open()) == 0 {
		t.Fatal("a connection waiting for a network was closed during the gap")
	}
	online()
	if err := echoes(flow); err != nil {
		t.Fatalf("a flow did not go on after the gap: %v", err)
	}
}

// A connection that answered after one change was not checked again: when a later change left it on a dead
// path, its flows waited for the idle timeout.
func TestALaterChangeRechecksACarrierThatAnsweredBefore(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	signalMove(t, c)
	time.Sleep(3 * probeBound) // it answered
	if len(old.sockets.open()) == 0 {
		t.Fatal("a connection that answered was closed")
	}
	r.cut.Store(true)
	internet.SocketPathChanged()
	if !closesWithin(old, 2*probeBound+time.Second) {
		t.Fatal("a retired connection left on a dead path by a later change stayed open")
	}
}

// A new connection can fail early while the old connection's check still runs on a path that is there but
// dead: new flows were handed to that connection and hung.
func TestFallbackWaitsForTheVerdictOfACheckingCarrier(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	flow, _ := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	shortHandshakes(t)
	newConnectionsGoNowhere(t, c)
	r.cut.Store(true)
	signalMove(t, c)
	started := time.Now()
	if late, err := newFlow(c); err == nil {
		late.Close()
		t.Fatal("a new flow went to a connection whose path is dead")
	}
	if elapsed := time.Since(started); elapsed > handshakeTimeout+probeBound+time.Second {
		t.Errorf("a new flow took %v to fail", elapsed)
	}
}

// Step 2's benefit, kept: in the gap a new connection cannot be had, and a new flow waits on the old one,
// which goes on with the next network.
func TestFallbackUsesAnOfflineCarrier(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	shortHandshakes(t)
	newConnectionsGoNowhere(t, c)
	online := offline(t, r)
	signalMove(t, c)
	fresh, err := newFlow(c)
	if err != nil {
		t.Fatalf("a new flow failed in the gap: %v", err)
	}
	defer fresh.Close()
	time.Sleep(2 * probeBound)
	online()
	if err := echoes(fresh); err != nil {
		t.Fatalf("a flow opened in the gap did not go through: %v", err)
	}
	if len(old.sockets.open()) == 0 {
		t.Fatal("the old connection closed")
	}
}

// A retired connection takes flows only over the socket it has: if it ended, its client must not dial the
// server again through the old upstream, which no check watches.
func TestARetiredUpstreamOpensNoNewSocket(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	flow, old := dialFlow(t, c)
	if err := echoes(flow); err != nil {
		t.Fatal(err)
	}
	signalMove(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if socket, err := old.sockets.DialContext(ctx, "udp", M.SocksaddrFromNet(r.LocalAddr())); err == nil {
		socket.Close()
		t.Fatal("a retired upstream opened a new socket")
	}
}

// If a path change retires the upstream right after initialize handed its client to open (so the
// dial hits errRetired, e.g. after an idle close), open must initialize a fresh current upstream
// instead of failing through fallback.
func TestOpenRetriesOnCurrentAfterErrRetired(t *testing.T) {
	r := newRelay(t, startService(t, echo{}))
	c := tuicClient(t, r)
	// Initialize c.current without dialing any socket (simulating an idle-closed upstream).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var calls int
	var conn net.Conn
	err := c.open(ctx, noGateway{}, func(ctx context.Context, client *quic.Client) error {
		calls++
		if calls == 1 {
			// Concurrent path change retires this upstream before DialConn opens a socket.
			c.moved()
		}
		var dialErr error
		conn, dialErr = client.DialConn(ctx, M.ParseSocksaddr("127.0.0.1:80"))
		return dialErr
	})
	if err != nil {
		t.Fatalf("open failed after racing moved(): %v", err)
	}
	defer conn.Close()
	if calls != 2 {
		t.Fatalf("open called flow %d times, want 2 (retry on fresh current)", calls)
	}
	if err := echoes(conn); err != nil {
		t.Fatalf("flow on fresh current broke: %v", err)
	}
}
