//go:build linux || darwin || windows

package internet

import (
	"context"
	goerrors "errors"
	"io"
	stdnet "net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// pathFixture is a loopback server and the network view a test gives the path check.
type pathFixture struct {
	listener stdnet.Listener
	accepted chan stdnet.Conn
	onHost   bool // the server counts as this host's own address, as it is; else it stands in for a remote one
}

func newPathFixture(t *testing.T) *pathFixture {
	return newPathFixtureOn(t, "127.0.0.1:0")
}

// newPathFixtureOn listens on address. Its server stands in for a remote one: the check takes the sockets
// to it for sockets to another host, not for the ones to this host's own address it leaves alone.
func newPathFixtureOn(t *testing.T, address string) *pathFixture {
	listener, err := stdnet.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	return newPathFixtureFrom(t, listener)
}

// newPathFixtureFrom serves listener, as newPathFixtureOn does.
func newPathFixtureFrom(t *testing.T, listener stdnet.Listener) *pathFixture {
	f := &pathFixture{listener: listener, accepted: make(chan stdnet.Conn, 16)}
	served := listener.Addr().(*stdnet.TCPAddr)
	onHost := peerOnThisHost
	t.Cleanup(func() { peerOnThisHost = onHost })
	peerOnThisHost = func(addresses localAddresses, remote *stdnet.TCPAddr) bool {
		if remote.Port == served.Port && remote.IP.Equal(served.IP) && !f.onHost {
			return false
		}
		return onHost(addresses, remote)
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			f.accepted <- conn
		}
	}()
	t.Cleanup(func() { listener.Close() })
	return f
}

func (f *pathFixture) server(t *testing.T) stdnet.Conn {
	t.Helper()
	select {
	case server := <-f.accepted:
		t.Cleanup(func() { server.Close() })
		return server
	case <-time.After(time.Second):
		t.Fatal("not accepted")
	}
	return nil
}

// dial opens a socket through the system dialer, as an outbound does, and returns both ends.
func (f *pathFixture) dial(t *testing.T, ctx context.Context) (net.Conn, stdnet.Conn) {
	return f.dialFrom(t, ctx, nil)
}

func (f *pathFixture) dialFrom(t *testing.T, ctx context.Context, src net.Address) (net.Conn, stdnet.Conn) {
	t.Helper()
	conn, err := (&DefaultSystemDialer{}).Dial(ctx, src, net.DestinationFromAddr(f.listener.Addr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn, f.server(t)
}

// network replaces what the path check reads of the system for the test.
func network(t *testing.T, addresses localAddresses, gone bool, source stdnet.IP) {
	read, bind, probe := readLocalAddresses, addressGone, probeSource
	t.Cleanup(func() { readLocalAddresses, addressGone, probeSource = read, bind, probe })
	readLocalAddresses = func() localAddresses { return addresses }
	addressGone = func(*stdnet.TCPAddr) bool { return gone }
	probeSource = func(*pathSocket) (*stdnet.UDPAddr, error) { return &stdnet.UDPAddr{IP: source}, nil }
}

// sourceGone is a network in which a socket's source 127.0.0.1 no longer carries traffic, so that a change
// ends the socket at once: its interface is down where the system sends from no such address (Windows, Apple
// systems), the address is no longer assigned where it does (Linux, Android: downAddressSends). A new socket
// would get source.
func sourceGone(t *testing.T, source stdnet.IP) {
	if downAddressSends {
		network(t, localAddresses{listed: true, up: map[string]bool{}}, true, source)
		return
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, source)
}

// probeFails makes the probe of a new socket's source fail with err.
func probeFails(err error) {
	probeSource = func(*pathSocket) (*stdnet.UDPAddr, error) { return nil, err }
}

// pathChanged reports a network change and waits for its check of the sockets.
func pathChanged() {
	SocketPathChanged()
	waitPathChecks()
}

// waitPathChecks waits until no check is due or running.
func waitPathChecks() {
	pathChecks.Lock()
	defer pathChecks.Unlock()
	for pathChecks.running {
		pathChecksIdle.Wait()
	}
}

func tracked(conn net.Conn) bool {
	pathSockets.Lock()
	defer pathSockets.Unlock()
	for s := range pathSockets.all {
		if c := s.conn.Value(); c != nil && stdnet.Conn(c) == conn {
			return true
		}
	}
	return false
}

// alive reports whether bytes still cross the connection both ways.
func alive(t *testing.T, conn net.Conn, server stdnet.Conn) bool {
	if _, err := conn.Write([]byte("x")); err != nil {
		return false
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	got := make([]byte, 1)
	if _, err := io.ReadFull(server, got); err != nil {
		return false
	}
	return true
}

// endedSoon waits for the end of what the server receives and returns it.
func endedSoon(t *testing.T, server stdnet.Conn) error {
	t.Helper()
	server.SetReadDeadline(time.Now().Add(time.Second))
	_, err := io.Copy(io.Discard, server) // what was sent before the cut, then the end
	if ne, ok := err.(stdnet.Error); ok && ne.Timeout() {
		t.Fatal("the socket left on a gone path was not ended")
	}
	return err
}

// isReset: ECONNRESET, or WSAECONNRESET (10054) on Windows.
func isReset(err error) bool {
	return goerrors.Is(err, syscall.ECONNRESET) || goerrors.Is(err, syscall.Errno(10054))
}

// The bench's network switch: the link of the socket's address went down (the address stays; on Linux and
// Android, which still send from it, the address went too: sourceGone). The socket must end at once and its
// session hear of it first, or the app sees a FIN and the stalled connection waits out the keepalive.
func TestPathChangeEndsSocketOnDownInterface(t *testing.T) {
	f := newPathFixture(t)
	var lostBeforeClose []bool
	var conn net.Conn
	ctx := ContextWithPathLoss(context.Background(), func() {
		_, err := conn.Write([]byte("y"))
		lostBeforeClose = append(lostBeforeClose, err == nil)
	})
	conn, server := f.dial(t, ctx)
	sourceGone(t, stdnet.IPv4(127, 0, 0, 1))
	pathChanged()
	if len(lostBeforeClose) != 1 || !lostBeforeClose[0] {
		t.Fatalf("session told %v; want once, before the socket closed", lostBeforeClose)
	}
	endedSoon(t, server)
	if tracked(conn) {
		t.Fatal("an ended socket stayed in the set")
	}
}

// The loss can make the session close the socket itself (a UDP flow's session ends and closes its
// outbound): the close must still be abortive, or the system keeps the socket to retransmit its data and
// FIN on the dead path.
func TestPathChangeResetsSocketThatItsSessionClosesFirst(t *testing.T) {
	f := newPathFixture(t)
	var conn net.Conn
	conn, server := f.dial(t, ContextWithPathLoss(context.Background(), func() { conn.Close() }))
	sourceGone(t, stdnet.IPv4(127, 0, 0, 1))
	pathChanged()
	if err := endedSoon(t, server); !isReset(err) {
		t.Fatalf("the cut socket ended with %v; want a reset", err)
	}
}

// Wi-Fi gone, its address removed: binding to the address fails, so the socket ends too. Android does
// not list interfaces to apps; binding still tells.
func TestPathChangeEndsSocketWhoseAddressIsGone(t *testing.T) {
	for _, listed := range []bool{true, false} {
		f := newPathFixture(t)
		_, server := f.dial(t, context.Background())
		network(t, localAddresses{listed: listed, up: map[string]bool{}}, true, stdnet.IPv4(127, 0, 0, 1))
		pathChanged()
		endedSoon(t, server)
	}
}

// Android reports a change at every tunnel start, Linux and Windows at each resume: a socket on the
// path a new one would take is not cut. Its path may still have died behind the same source (a NAT that
// dropped the mapping, a gateway that failed over), so on Linux, Android and Windows it gets the check
// that cannot cut a live peer for the window, and its own settings back after it; Apple systems leave it
// alone.
func TestPathChangeKeepsSocketOnTheSamePath(t *testing.T) {
	window := deadPeerWindow
	deadPeerWindow = 500 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	pathChanged() // the real system: loopback is up and stays the path to the server
	expectSameSourceCheck(t, conn, server, own)
	if !tracked(conn) {
		t.Fatal("a live socket left the set")
	}
}

// A socket bound to its source (sendThrough) keeps that source whatever the routes say: a new socket of
// the same dial gets it too, so the socket stays on the path of a new one, with the same check.
func TestPathChangeKeepsSocketBoundToItsSource(t *testing.T) {
	if probe, err := stdnet.ListenPacket("udp4", "127.0.0.2:0"); err != nil {
		t.Skip("this system has no 127.0.0.2: ", err)
	} else {
		probe.Close()
	}
	window := deadPeerWindow
	deadPeerWindow = 500 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	f := newPathFixture(t)
	conn, server := f.dialFrom(t, context.Background(), net.ParseAddress("127.0.0.2"))
	own := ownSettings(t, conn)
	pathChanged() // the real system: a socket to 127.0.0.1 not bound to its source gets 127.0.0.1
	expectSameSourceCheck(t, conn, server, own)
}

// socketSettings are what the dead-peer checks change on a socket.
type socketSettings struct{ idle, interval, count, limit int }

func ownSettings(t *testing.T, conn net.Conn) socketSettings {
	t.Helper()
	return socketSettings{keepAliveIdle(t, conn), keepAliveInterval(t, conn), keepAliveCount(t, conn), retransmitLimit(t, conn)}
}

// sameSourceCheckArmed tells whether this system gives a socket left on the same source the check that
// cannot cut a live peer: Linux, Android and Windows do; Apple systems leave it alone.
var sameSourceCheckArmed = runtime.GOOS != "darwin" && runtime.GOOS != "ios"

// expectSameSourceCheck asserts the check of a socket whose source a new socket would get too, right after
// the change: same-source keepalive settings, the retransmission limit the socket's own; the live
// peer is not cut through the window, and the socket's own settings are back after it. Apple systems
// change nothing.
func expectSameSourceCheck(t *testing.T, conn net.Conn, server stdnet.Conn, own socketSettings) {
	t.Helper()
	if got := ownSettings(t, conn); !sameSourceCheckArmed {
		if got.idle != 45 {
			t.Fatalf("keepalive idle %d s on a socket whose path did not change, want the dialer's 45", got.idle)
		}
		if got != own {
			t.Fatalf("settings %+v on a socket whose path did not change, want its own %+v", got, own)
		}
	} else if want := (socketSettings{int(deadPeerSameSourceIdle.Seconds()), int(deadPeerSameSourceInterval.Seconds()), deadPeerSameSourceCount, own.limit}); got != want {
		t.Fatalf("settings %+v during the check of a socket on the same source, want %+v (its own %+v)", got, want, own)
	}
	if !alive(t, conn, server) {
		t.Fatal("a network change ended a socket on the same path")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if !alive(t, conn, server) {
			t.Fatal("the check ended a live socket on the same path")
		}
		got := ownSettings(t, conn)
		if got == own {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the check's window, want the socket's own %+v", got, own)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if own.idle != 45 {
		t.Fatalf("keepalive idle %d s after the check, want the dialer's 45", own.idle)
	}
}

// IP_TRANSPARENT lets a socket send from an address the host does not have: binding to it fails, which
// tells nothing of its path.
func TestPathChangeKeepsTransparentSocket(t *testing.T) {
	f := newPathFixture(t)
	conn, err := stdnet.Dial("tcp4", f.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	server := f.server(t)
	trackPathSocket(context.Background(), conn, &stdnet.Dialer{}, &SocketConfig{Tproxy: SocketConfig_TProxy}, pathGeneration.Load())
	network(t, localAddresses{listed: false}, true, stdnet.IPv4(127, 0, 0, 1))
	pathChanged()
	if !alive(t, conn, server) {
		t.Fatal("a network change ended a transparent socket because its source is not the host's")
	}
}

// Wi-Fi still up but the system now sends by mobile data: the old path may still work (another cable
// plugged in) or be dead (Wi-Fi without internet). The socket gets the short dead-peer settings and,
// if it lives on, its own back. A later change inside the window starts the window again: the path may
// have died only then.
func TestPathChangeChecksSocketLeftOnAnotherNetwork(t *testing.T) {
	window := deadPeerWindow
	deadPeerWindow = 300 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	before := retransmitLimit(t, conn)
	armedLimit := deadPeerLimit()
	if deadPeerMonitored {
		armedLimit = before // the system's limit would also end a live peer that keeps its window shut
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged()
	if got := retransmitLimit(t, conn); got != armedLimit {
		t.Fatalf("retransmission limit %d during the check, want %d", got, armedLimit)
	}
	if got := keepAliveIdle(t, conn); got != int(deadPeerIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s during the check, want %v", got, deadPeerIdle)
	}
	time.Sleep(200 * time.Millisecond)
	pathChanged() // the second change renews the window and keeps the saved settings
	time.Sleep(200 * time.Millisecond)
	if got := keepAliveIdle(t, conn); got != int(deadPeerIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s 200 ms after a second change, want the check's %v", got, deadPeerIdle)
	}
	if !alive(t, conn, server) {
		t.Fatal("the check ended a live socket")
	}
	deadline := time.Now().Add(2 * time.Second)
	for keepAliveIdle(t, conn) != 45 {
		if time.Now().After(deadline) {
			t.Fatal("keepalive idle not restored to the dialer's 45 s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := retransmitLimit(t, conn); got != before {
		t.Fatalf("retransmission limit %d after the check, want %d", got, before)
	}
}

// A probe that finds no route at all says the network is gone for now (Wi-Fi off, mobile data not up
// yet): the socket is held with its own settings, since it may carry on with the same tuple once a
// network is back, and no check runs while nothing can answer it. The next change with a route judges it:
// from another source it gets the dead-peer check of a socket left on another network, from the same one
// the check that cannot cut a live peer (not on Apple systems). A probe that fails for another reason (no
// descriptor left, a controller refusing) says nothing, and a live socket keeps its settings.
func TestPathChangeHoldsASocketWithoutARoute(t *testing.T) {
	window := deadPeerWindow
	deadPeerWindow = 500 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	for _, c := range []struct {
		name string
		err  error
		then stdnet.IP // the source a new socket gets at the next change, or nil
	}{
		{"no route, then another source", noRouteError, stdnet.IPv4(192, 0, 2, 7)},
		{"no route, then the same source", noRouteError, stdnet.IPv4(127, 0, 0, 1)},
		{"no descriptor", syscall.EMFILE, nil},
	} {
		f := newPathFixture(t)
		conn, server := f.dial(t, context.Background())
		own := ownSettings(t, conn)
		network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, nil)
		probeFails(&stdnet.OpError{Op: "dial", Net: "udp", Err: &osSyscallError{c.err}})
		pathChanged()
		if got := ownSettings(t, conn); got != own || got.idle != 45 {
			t.Fatalf("%s: settings %+v after the change, want the socket's own %+v with the dialer's 45 s keepalive", c.name, got, own)
		}
		if !alive(t, conn, server) {
			t.Fatalf("%s: a socket without a route was ended", c.name)
		}
		if c.then == nil {
			continue
		}
		network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, c.then)
		pathChanged() // the route is back
		if !c.then.Equal(stdnet.IPv4(127, 0, 0, 1)) {
			armedLimit := deadPeerLimit()
			if deadPeerMonitored {
				armedLimit = own.limit // the system's limit would also end a live peer that keeps its window shut
			}
			if got, want := ownSettings(t, conn), (socketSettings{int(deadPeerIdle.Seconds()), int(deadPeerIdle.Seconds()), deadPeerCount, armedLimit}); got != want {
				t.Fatalf("%s: settings %+v once the route is back, want the dead-peer check's %+v", c.name, got, want)
			}
			continue
		}
		expectSameSourceCheck(t, conn, server, own)
	}
}

// A check that runs when the route goes too (the network that answered the change left as well) would end
// the socket by its short keepalive in the gap, where nothing can answer: the socket's own settings come
// back at once, and the next change with a route starts a check afresh.
func TestPathChangeDisarmsTheCheckWhenTheRouteGoes(t *testing.T) {
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged()
	if got := keepAliveIdle(t, conn); got != int(deadPeerIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s: the check did not start", got)
	}
	probeFails(&stdnet.OpError{Op: "dial", Net: "udp", Err: &osSyscallError{noRouteError}})
	pathChanged()
	if got := ownSettings(t, conn); got != own {
		t.Fatalf("settings %+v once the route went, want the socket's own %+v", got, own)
	}
	if !alive(t, conn, server) {
		t.Fatal("a socket without a route was ended")
	}
}

// Wi-Fi to mobile data and back within one check's window: the socket is on its own source again, its
// original path most likely back. The short check of a socket left on another network (Windows: TCP_MAXRT
// of 6 s) would end it while a retransmission waits for that path's recovery: the socket's own settings come
// back and the check of the same source starts (Apple systems: the socket's own settings only).
func TestPathChangeBackToTheOriginalSource(t *testing.T) {
	window := deadPeerWindow
	deadPeerWindow = 500 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged() // A -> B: another source
	armedLimit := deadPeerLimit()
	if deadPeerMonitored {
		armedLimit = own.limit
	}
	if got, want := ownSettings(t, conn), (socketSettings{int(deadPeerIdle.Seconds()), int(deadPeerIdle.Seconds()), deadPeerCount, armedLimit}); got != want {
		t.Fatalf("settings %+v after the move, want the dead-peer check's %+v", got, want)
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(127, 0, 0, 1))
	pathChanged() // B -> A: the socket's own source again, inside the window
	if got := retransmitLimit(t, conn); got != own.limit {
		t.Fatalf("retransmission limit %d right after the return, want the socket's own %d", got, own.limit)
	}
	expectSameSourceCheck(t, conn, server, own)
}

// A direct connection to this host's own address (a local service by its Wi-Fi address) is delivered inside
// the host: its interface going down, or another network taking the default route, does not touch it. It is
// neither cut nor checked. A socket to another host whose source is on that interface still ends, except on
// Linux and Android, which still send from that address: there it gets the check of a socket left on another
// network, which its evidence decides.
func TestPathChangeLeavesASocketToThisHost(t *testing.T) {
	local := newPathFixture(t)
	local.onHost = true
	conn, server := local.dial(t, context.Background())
	other, otherServer := local.dial(t, context.Background())
	own := ownSettings(t, conn)
	remote := newPathFixture(t)
	remoteConn, remoteServer := remote.dial(t, context.Background())
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged()
	for _, c := range []struct {
		conn   net.Conn
		server stdnet.Conn
	}{{conn, server}, {other, otherServer}} {
		if !alive(t, c.conn, c.server) {
			t.Fatal("a network change ended a connection to this host's own address")
		}
		if _, err := c.server.Write([]byte("y")); err != nil {
			t.Fatal(err)
		}
		c.conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(c.conn, make([]byte, 1)); err != nil {
			t.Fatalf("a connection to this host's own address stopped receiving: %v", err)
		}
	}
	if got := ownSettings(t, conn); got != own {
		t.Fatalf("settings %+v on a connection to this host's own address, want its own %+v", got, own)
	}
	if downAddressSends {
		if got := keepAliveIdle(t, remoteConn); got != int(deadPeerIdle.Seconds()) {
			t.Fatalf("keepalive idle %d s on a socket to another host from an address whose interface is down, want the dead-peer check's %v", got, deadPeerIdle)
		}
		if !alive(t, remoteConn, remoteServer) {
			t.Fatal("a socket to another host was cut for its source's interface alone, on a system that still sends from it")
		}
	} else {
		endedSoon(t, remoteServer)
	}
	// An address of an interface that is down is still this host's.
	if !peerOnThisHost(localAddresses{listed: true, up: map[string]bool{"192.0.2.9": false}}, &stdnet.TCPAddr{IP: stdnet.IPv4(192, 0, 2, 9)}) {
		t.Fatal("an address of a down interface not taken for this host's own")
	}
	// Without a listing (Android) nothing tells this host's addresses: the socket is judged as before.
	if peerOnThisHost(localAddresses{}, &stdnet.TCPAddr{IP: stdnet.IPv4(192, 0, 2, 9)}) {
		t.Fatal("an address taken for this host's own without a listing")
	}
}

type osSyscallError struct{ err error }

func (e *osSyscallError) Error() string { return "connect: " + e.err.Error() }
func (e *osSyscallError) Unwrap() error { return e.err }

// Every outbound TCP socket enters the set; one the program closed must leave it with what it holds (the
// session's loss function holds the app's connection), also when no dial or change follows.
func TestPathSocketsForgetClosedSockets(t *testing.T) {
	interval := pathSweepInterval
	pathSweepInterval = 20 * time.Millisecond
	t.Cleanup(func() { pathSweepInterval = interval })
	pathSockets.Lock()
	if pathSockets.sweeper != nil {
		pathSockets.sweeper.Reset(pathSweepInterval)
	}
	pathSockets.Unlock()
	f := newPathFixture(t)
	port := f.listener.Addr().(*stdnet.TCPAddr).Port
	for range 5 {
		conn, server := f.dial(t, context.Background())
		conn.Close()
		server.Close()
	}
	kept := func() int {
		pathSockets.Lock()
		defer pathSockets.Unlock()
		n := 0
		for s := range pathSockets.all {
			if s.remote.Port == port {
				n++
			}
		}
		return n
	}
	for deadline := time.Now().Add(2 * time.Second); kept() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d closed sockets kept in the set", kept())
		}
	}
}

// A negotiated Multipath TCP connection carries on by its other subflows when the address of the first one
// goes (Linux).
func TestPathChangeKeepsMultipathSocket(t *testing.T) {
	var lc stdnet.ListenConfig
	lc.SetMultipathTCP(true)
	listener, err := lc.Listen(context.Background(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan stdnet.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, net.DestinationFromAddr(listener.Addr()), &SocketConfig{TcpMptcp: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	server := <-accepted
	defer server.Close()
	if multipath, _ := conn.(*stdnet.TCPConn).MultipathTCP(); !multipath {
		t.Skip("this system does not use Multipath TCP")
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, stdnet.IPv4(127, 0, 0, 1))
	pathChanged()
	if !alive(t, conn, server) {
		t.Fatal("a network change cut a Multipath TCP connection")
	}
}

// UDP sockets follow the path change through their own listeners; the set holds TCP only.
func TestPathSocketsHoldTCPOnly(t *testing.T) {
	echo, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, net.DestinationFromAddr(echo.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if tracked(conn) {
		t.Fatal("a UDP socket entered the TCP set")
	}
}

// The real bind check: an address the host does not have is gone, loopback is not.
func TestAddressGoneByBinding(t *testing.T) {
	if addressGone(&stdnet.TCPAddr{IP: stdnet.IPv4(127, 0, 0, 1)}) {
		t.Fatal("loopback reported gone")
	}
	if !addressGone(&stdnet.TCPAddr{IP: stdnet.IPv4(192, 0, 2, 77)}) {
		t.Fatal("an address the host does not have was not reported gone")
	}
}

// A link-local address belongs to its interface: the same one on another interface that is up does not
// keep a socket on a link that went down (where an address of a down link ends its sockets), nor make a new
// socket's source the same, nor count as assigned to a link that does not have it.
func TestScopedAddressesKeepTheirInterface(t *testing.T) {
	bind := addressGone
	t.Cleanup(func() { addressGone = bind })
	addressGone = func(*stdnet.TCPAddr) bool { return true } // what the listing lacks is no longer assigned
	ip := stdnet.ParseIP("fe80::1")
	l := localAddresses{listed: true}
	l.add(ip, "en0", false)
	l.add(ip, "en1", true)
	l.add(stdnet.IPv4(192, 0, 2, 1), "en0", false)
	l.add(stdnet.IPv4(192, 0, 2, 1), "en1", true)
	l.add(stdnet.ParseIP("fe80::2"), "en1", true)
	if downAddressSends {
		// Linux, Android: an address still assigned to a link that is down still sends.
		if l.gone(&stdnet.TCPAddr{IP: ip, Zone: "en0"}) {
			t.Error("fe80::1, still assigned to a link that went down, reported gone on a system that sends from it")
		}
	} else if !l.gone(&stdnet.TCPAddr{IP: ip, Zone: "en0"}) {
		t.Error("fe80::1 on the link that went down kept by the same address on another link")
	}
	if !l.gone(&stdnet.TCPAddr{IP: stdnet.ParseIP("fe80::2"), Zone: "en0"}) {
		t.Error("fe80::2 of another link taken for an address of en0, which does not have it")
	}
	if l.gone(&stdnet.TCPAddr{IP: ip, Zone: "en1"}) {
		t.Error("fe80::1 on a link that is up reported gone")
	}
	if l.gone(&stdnet.TCPAddr{IP: stdnet.IPv4(192, 0, 2, 1)}) {
		t.Error("a global address that is still up on one link reported gone")
	}
	if sameSource(&stdnet.UDPAddr{IP: ip, Zone: "en1"}, &stdnet.TCPAddr{IP: ip, Zone: "en0"}) {
		t.Error("fe80::1 on another link taken for the same source")
	}
	if !sameSource(&stdnet.UDPAddr{IP: ip, Zone: "en0"}, &stdnet.TCPAddr{IP: ip, Zone: "en0"}) {
		t.Error("the same scoped source taken for another")
	}
}

// The platform's callback must not wait for the probes of many servers: the listeners of the change
// (DNS, pooled connections) run at once, the check after.
func TestPathChangeDoesNotWaitForTheCheck(t *testing.T) {
	f := newPathFixture(t)
	f.dial(t, context.Background())
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, nil)
	release := make(chan struct{})
	probeSource = func(*pathSocket) (*stdnet.UDPAddr, error) {
		<-release
		return &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)}, nil
	}
	defer waitPathChecks()
	defer close(release)
	heard := make(chan struct{}, 1)
	defer OnSocketPathChange(func() { heard <- struct{}{} })()
	returned := make(chan struct{})
	go func() {
		SocketPathChanged()
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the change waited for the probe")
	}
	select {
	case <-heard:
	default:
		t.Fatal("a listener of the change waited for the probe")
	}
}

// A socket that connected on the old path but entered the set after a change's check began would keep
// its long timers: it is checked once it enters.
func TestSocketDialedAcrossAPathChangeIsChecked(t *testing.T) {
	f := newPathFixture(t)
	conn, err := stdnet.Dial("tcp4", f.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	server := f.server(t)
	sourceGone(t, stdnet.IPv4(127, 0, 0, 1))
	before := pathGeneration.Load()
	pathChanged() // the change the dial did not see
	trackPathSocket(context.Background(), conn, &stdnet.Dialer{}, nil, before)
	waitPathChecks()
	endedSoon(t, server)
}

// The dead-peer decision of the systems whose own limit cannot tell a dead peer from a live one that keeps
// its window shut (Linux): a dead peer answers neither retransmissions nor probes.
func TestSilentPeer(t *testing.T) {
	for _, c := range []struct {
		name                string
		retransmits, probes uint8
		sinceAck            time.Duration
		dead                bool
	}{
		{"retransmits unanswered", 3, 0, 7 * time.Second, true},
		{"probes unanswered", 0, 2, 30 * time.Second, true},
		{"live peer with its window shut, probes spaced out", 0, 1, 25 * time.Second, false},
		{"retransmissions an ACK answered", 2, 0, time.Second, false},
		{"idle and live", 0, 0, 40 * time.Second, false},
		{"one lost segment", 1, 0, 7 * time.Second, false},
	} {
		if got := silentPeer(c.retransmits, c.probes, c.sinceAck, 6*time.Second); got != c.dead {
			t.Errorf("%s: dead %v, want %v", c.name, got, c.dead)
		}
	}
}

// The same source's check on Linux and Android judges a peer by what happened after the check began: a gap
// without any route left retransmissions nothing could answer, and the last ACK long ago.
func TestFreshEvidence(t *testing.T) {
	start := time.Unix(1000, 0)
	for _, c := range []struct {
		name                string
		base                [2]uint8 // retransmits, probes when the check began
		retransmits, probes uint8
		sinceAck, after     time.Duration
		dead                bool
	}{
		{"retransmissions of the gap only", [2]uint8{5, 0}, 5, 0, 20 * time.Second, 7 * time.Second, false},
		{"one fresh retransmission after the gap", [2]uint8{5, 0}, 6, 0, 20 * time.Second, 7 * time.Second, false},
		{"three fresh retransmissions unanswered", [2]uint8{5, 0}, 8, 0, 20 * time.Second, 7 * time.Second, true},
		{"three fresh, but too soon after the check began", [2]uint8{0, 0}, 3, 0, 20 * time.Second, 3 * time.Second, false},
		{"keepalives unanswered", [2]uint8{0, 0}, 0, 2, 40 * time.Second, 7 * time.Second, true},
		{"an ACK since, then retransmissions", [2]uint8{5, 0}, 3, 0, 7 * time.Second, 8 * time.Second, true},
		{"an ACK just now", [2]uint8{0, 0}, 3, 0, time.Second, 8 * time.Second, false},
		{"a live peer with its window shut", [2]uint8{0, 0}, 0, 1, 25 * time.Second, 25 * time.Second, false},
		// A sender already in backoff when the check began gets few retransmissions in it: two fresh ones
		// with no ACK suffice then.
		{"backed off: two fresh retransmissions unanswered", [2]uint8{5, 0}, 7, 0, 30 * time.Second, 7 * time.Second, true},
		{"backed off: two fresh, but an ACK just now", [2]uint8{5, 0}, 7, 0, time.Second, 7 * time.Second, false},
		{"not backed off: two fresh retransmissions", [2]uint8{2, 0}, 4, 0, 30 * time.Second, 7 * time.Second, false},
	} {
		e := newFreshEvidence(c.base[0], c.base[1], start)
		if got := e.silent(c.retransmits, c.probes, c.sinceAck, 6*time.Second, start.Add(c.after)); got != c.dead {
			t.Errorf("%s: dead %v, want %v", c.name, got, c.dead)
		}
	}
}

// The loss episode a check began in (or the first one in it) keeps the check going past its window until
// the evidence is conclusive or an ACK ends the episode: a sender in backoff retransmits too rarely for the
// window. Linux tells an ACK by its retransmission count falling.
func TestFreshEvidenceLossEpisode(t *testing.T) {
	start := time.Unix(1000, 0)
	type reading struct {
		retransmits uint8
		continues   bool
		dead        bool
	}
	for _, c := range []struct {
		name     string
		base     uint8
		readings []reading
	}{
		{"backed off and blackholed", 5, []reading{{5, true, false}, {6, true, false}, {7, true, true}}},
		{"backed off, then the path recovers", 5, []reading{{6, true, false}, {0, false, false}, {2, false, false}}},
		{"no episode", 0, []reading{{0, false, false}, {0, false, false}}},
		{"an episode that began in the check", 0, []reading{{1, true, false}, {2, true, false}, {0, false, false}, {1, false, false}}},
	} {
		e := newFreshEvidence(c.base, 0, start)
		if got, want := e.lossContinues(), c.base > 0; got != want {
			t.Errorf("%s: episode continues %v at the start, want %v", c.name, got, want)
		}
		for i, r := range c.readings {
			if got := e.silent(r.retransmits, 0, time.Minute, 6*time.Second, start.Add(time.Duration(7+i)*time.Second)); got != r.dead {
				t.Errorf("%s, reading %d: dead %v, want %v", c.name, i, got, r.dead)
			}
			if got := e.lossContinues(); got != r.continues {
				t.Errorf("%s, reading %d: episode continues %v, want %v", c.name, i, got, r.continues)
			}
		}
	}
}

// The same source's check of a sender on Windows: data in flight, a retransmission timeout since the check
// began, and no sign of the peer for the check's timeout.
func TestSenderEvidence(t *testing.T) {
	start := time.Unix(1000, 0)
	base := senderSample{bytesIn: 100, acked: 5000, inFlight: 1000, window: 65535, timeouts: 2}
	for _, c := range []struct {
		name  string
		then  func(s *senderSample)
		after time.Duration
		dead  bool
	}{
		{"a timeout, nothing heard", func(s *senderSample) { s.timeouts++ }, 7 * time.Second, true},
		{"nothing heard, no timeout since the check began", func(s *senderSample) {}, 7 * time.Second, false},
		{"a timeout, too soon", func(s *senderSample) { s.timeouts++ }, 3 * time.Second, false},
		{"a timeout, then an ACK", func(s *senderSample) { s.timeouts++; s.acked += 500; s.inFlight -= 500 }, 7 * time.Second, false},
		{"a timeout, then a duplicate ACK", func(s *senderSample) { s.timeouts++; s.dupAcks++ }, 7 * time.Second, false},
		{"a timeout, then data from the peer", func(s *senderSample) { s.timeouts++; s.bytesIn++ }, 7 * time.Second, false},
		{"a retransmission is not a sign of the peer", func(s *senderSample) { s.timeouts++; s.acked -= 1000 }, 7 * time.Second, true},
		{"nothing in flight: keepalives decide", func(s *senderSample) { s.timeouts++; s.inFlight = 0 }, 7 * time.Second, false},
		{"a live peer with its window shut", func(s *senderSample) { s.timeouts++; s.window = 0 }, 7 * time.Second, false},
	} {
		now := base
		c.then(&now)
		last := base
		if now.inFlight == 0 {
			last.inFlight, last.acked = 0, base.acked+int64(base.inFlight) // acknowledged before the check began
			now.acked = last.acked
		}
		e := senderEvidence{last: last, timeouts: base.timeouts, heard: start}
		if got := e.stalled(now, 6*time.Second, start.Add(c.after)); got != c.dead {
			t.Errorf("%s: dead %v, want %v", c.name, got, c.dead)
		}
	}
}

// The sender's evidence over time: only retransmissions of data that stayed outstanding, with no sign of the
// peer since they began, count. A timeout the peer recovered from is not evidence against data sent later,
// and a check that began inside a timeout episode counts the retransmissions that go on in it.
func TestSenderEvidenceSequences(t *testing.T) {
	start := time.Unix(1000, 0)
	type step struct {
		after time.Duration
		then  func(s *senderSample)
		dead  bool
	}
	for _, c := range []struct {
		name  string
		first senderSample
		steps []step
	}{
		{"a timeout, all acknowledged, idle, then one new byte", senderSample{acked: 5000, inFlight: 1000, window: 65535, timeouts: 0, retrans: 0}, []step{
			{time.Second, func(s *senderSample) { s.timeouts, s.retrans = 1, 1000 }, false},
			{2 * time.Second, func(s *senderSample) { s.acked, s.inFlight = 6000, 0 }, false},
			{20 * time.Second, func(s *senderSample) {}, false},
			{21 * time.Second, func(s *senderSample) { s.inFlight = 1 }, false},
			{22 * time.Second, func(s *senderSample) {}, false},
		}},
		{"a timeout, an ACK, then the rest of the episode", senderSample{acked: 5000, inFlight: 1000, window: 65535}, []step{
			{time.Second, func(s *senderSample) { s.timeouts, s.retrans = 1, 500 }, false},
			{2 * time.Second, func(s *senderSample) { s.acked, s.inFlight = 5500, 500 }, false},
			{7 * time.Second, func(s *senderSample) {}, false},
		}},
		{"inside a timeout episode: its retransmissions go on, nothing heard", senderSample{acked: 5000, inFlight: 1000, window: 65535, timeouts: 1, retrans: 3000}, []step{
			{3 * time.Second, func(s *senderSample) { s.retrans = 4000 }, false},
			{7 * time.Second, func(s *senderSample) {}, true},
		}},
		{"inside a timeout episode, nothing retransmitted since", senderSample{acked: 5000, inFlight: 1000, window: 65535, timeouts: 1, retrans: 3000}, []step{
			{7 * time.Second, func(s *senderSample) {}, false},
			{30 * time.Second, func(s *senderSample) {}, false},
		}},
		{"a live peer with its window shut", senderSample{acked: 5000, inFlight: 1000, window: 0, timeouts: 1, retrans: 3000}, []step{
			{3 * time.Second, func(s *senderSample) { s.timeouts, s.retrans = 2, 4000 }, false},
			{7 * time.Second, func(s *senderSample) { s.retrans = 5000 }, false},
			{30 * time.Second, func(s *senderSample) { s.timeouts = 3 }, false},
		}},
	} {
		e := newSenderEvidence(c.first, start)
		now := c.first
		for i, s := range c.steps {
			s.then(&now)
			if got := e.stalled(now, 6*time.Second, start.Add(s.after)); got != s.dead {
				t.Errorf("%s, step %d: dead %v, want %v", c.name, i, got, s.dead)
			}
		}
	}
}

// Concurrent cut calls (for example a dead-peer check and a second network change racing on the
// same socket) must invoke the socket's loss callback at most once.
func TestCutRunsLossOnlyOnce(t *testing.T) {
	f := newPathFixture(t)
	var calls atomic.Int32
	ctx := ContextWithPathLoss(context.Background(), func() { calls.Add(1) })
	conn, _ := f.dial(t, ctx)
	tcpConn := conn.(*stdnet.TCPConn)

	pathSockets.Lock()
	var tracked *pathSocket
	for s := range pathSockets.all {
		if s.open() == tcpConn {
			tracked = s
			break
		}
	}
	pathSockets.Unlock()
	if tracked == nil {
		t.Fatal("dialed socket was not tracked")
	}

	var won atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if tracked.cut(tcpConn) {
				won.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("loss callback ran %d times, want 1", got)
	}
	if got := won.Load(); got != 1 {
		t.Fatalf("cut succeeded %d times, want 1", got)
	}
}

// Passing nil to ContextWithPathLoss clears any parent session loss callback, so pooled transport
// sockets do not retain an individual session's closure.
func TestContextWithNilPathLossClearsParent(t *testing.T) {
	parent := ContextWithPathLoss(context.Background(), func() {})
	if PathLossFromContext(parent) == nil {
		t.Fatal("parent loss function missing")
	}
	cleared := ContextWithPathLoss(parent, nil)
	if PathLossFromContext(cleared) != nil {
		t.Fatal("ContextWithPathLoss(parent, nil) did not clear parent loss function")
	}
}

// Flapping network changes every few seconds must not throw away ongoing unacknowledged-loss
// evidence; only recovery (an ACK or nothing in flight) resets the baseline.
func TestEvidenceRenewalKeepsBaselineAcrossFlappingChanges(t *testing.T) {
	start := time.Unix(1000, 0)
	// Linux/Android freshEvidence: retransmits accumulate across renewals every 2 s with no ACK.
	f := newFreshEvidence(0, 0, start)
	if f.silent(1, 0, 2*time.Second, 6*time.Second, start.Add(2*time.Second)) {
		t.Fatal("freshEvidence dead too soon at 2 s")
	}
	if f.renew(2, 0, 3*time.Second, start.Add(3*time.Second)) {
		t.Fatal("freshEvidence reset baseline without an ACK")
	}
	if f.renew(3, 0, 5*time.Second, start.Add(5*time.Second)) {
		t.Fatal("freshEvidence reset baseline at 5 s without an ACK")
	}
	if !f.silent(4, 0, 6*time.Second, 6*time.Second, start.Add(6*time.Second)) {
		t.Fatal("freshEvidence did not declare dead at 6 s after flapping renewals")
	}
	// Once an ACK arrives (retransmits fall to 0), renewal resets the baseline.
	if !f.renew(0, 0, 100*time.Millisecond, start.Add(7*time.Second)) {
		t.Fatal("freshEvidence did not reset baseline after recovery")
	}
	if f.silent(3, 0, 3*time.Second, 6*time.Second, start.Add(10*time.Second)) {
		t.Fatal("freshEvidence did not start fresh clock after recovery")
	}

	// Windows senderEvidence: stalled upload across renewals every 3 s with no sign of peer.
	base := senderSample{bytesIn: 100, acked: 5000, inFlight: 1000, window: 65535, timeouts: 1, retrans: 1000}
	s := newSenderEvidence(base, start)
	step1 := base
	step1.timeouts, step1.retrans = 2, 2000
	if s.renew(step1, start.Add(3*time.Second)) {
		t.Fatal("senderEvidence reset baseline while data stayed unacknowledged")
	}
	step2 := step1
	step2.retrans = 3000
	if !s.stalled(step2, 6*time.Second, start.Add(6*time.Second)) {
		t.Fatal("senderEvidence did not declare stalled at 6 s after flapping renewal")
	}
	// Once the peer ACKs data, renewal resets the baseline.
	recovered := step2
	recovered.acked += 500
	recovered.inFlight -= 500
	if !s.renew(recovered, start.Add(7*time.Second)) {
		t.Fatal("senderEvidence did not reset baseline after peer ACK")
	}
}

// StreamRouteState indexes tracked sockets by 4-tuple and cleans up closed entries on sweep.
func TestStreamRouteStateTupleIndex(t *testing.T) {
	f := newPathFixture(t)
	conn, _ := f.dial(t, context.Background())
	tuple, ok := makeSocketTuple(conn.LocalAddr().(*stdnet.TCPAddr), conn.RemoteAddr().(*stdnet.TCPAddr))
	if !ok {
		t.Fatal("failed to build tuple for dialed socket")
	}
	pathSockets.Lock()
	_, indexed := pathSockets.byTuple[tuple]
	pathSockets.Unlock()
	if !indexed {
		t.Fatal("tracked socket missing from byTuple index")
	}
	state := StreamRouteState(conn)
	if got := state(); got != RouteAvailable {
		t.Fatalf("StreamRouteState on live loopback socket = %v, want RouteAvailable", got)
	}
	conn.Close()
	if got := StreamRouteState(conn)(); got != RouteUnknown {
		t.Fatalf("StreamRouteState on closed socket = %v, want RouteUnknown", got)
	}
	pathSockets.Lock()
	sweepLocked()
	_, stillIndexed := pathSockets.byTuple[tuple]
	pathSockets.Unlock()
	if stillIndexed {
		t.Fatal("closed socket remained in byTuple index after sweep")
	}
}
