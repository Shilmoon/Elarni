//go:build linux || darwin || windows

package internet

import (
	"context"
	goerrors "errors"
	"io"
	stdnet "net"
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
}

func newPathFixture(t *testing.T) *pathFixture {
	listener, err := stdnet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &pathFixture{listener: listener, accepted: make(chan stdnet.Conn, 16)}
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

// The bench's network switch: the link of the socket's address went down (the address stays). The
// socket must end at once and its session hear of it first, or the app sees a FIN and the stalled
// connection waits out the keepalive.
func TestPathChangeEndsSocketOnDownInterface(t *testing.T) {
	f := newPathFixture(t)
	var lostBeforeClose []bool
	var conn net.Conn
	ctx := ContextWithPathLoss(context.Background(), func() {
		_, err := conn.Write([]byte("y"))
		lostBeforeClose = append(lostBeforeClose, err == nil)
	})
	conn, server := f.dial(t, ctx)
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, stdnet.IPv4(127, 0, 0, 1))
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
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, stdnet.IPv4(127, 0, 0, 1))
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
// path a new one would take is left alone, with its own settings.
func TestPathChangeKeepsSocketOnTheSamePath(t *testing.T) {
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	before := retransmitLimit(t, conn)
	pathChanged() // the real system: loopback is up and stays the path to the server
	if !alive(t, conn, server) {
		t.Fatal("a network change ended a socket on the same path")
	}
	if after := retransmitLimit(t, conn); after != before {
		t.Fatalf("retransmission limit %d -> %d on a socket whose path did not change", before, after)
	}
	if got := keepAliveIdle(t, conn); got != 45 {
		t.Fatalf("keepalive idle %d s on a socket whose path did not change, want the dialer's 45", got)
	}
	if !tracked(conn) {
		t.Fatal("a live socket left the set")
	}
}

// A socket bound to its source (sendThrough) keeps that source whatever the routes say: a new socket of
// the same dial gets it too, so the socket stays on the path of a new one.
func TestPathChangeKeepsSocketBoundToItsSource(t *testing.T) {
	if probe, err := stdnet.ListenPacket("udp4", "127.0.0.2:0"); err != nil {
		t.Skip("this system has no 127.0.0.2: ", err)
	} else {
		probe.Close()
	}
	f := newPathFixture(t)
	conn, server := f.dialFrom(t, context.Background(), net.ParseAddress("127.0.0.2"))
	pathChanged() // the real system: a socket to 127.0.0.1 not bound to its source gets 127.0.0.1
	if got := keepAliveIdle(t, conn); got != 45 {
		t.Fatalf("keepalive idle %d s on a socket bound to its source, want the dialer's 45", got)
	}
	if !alive(t, conn, server) {
		t.Fatal("a network change ended a socket bound to its source")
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

// A probe that fails for want of a route says the path is gone; one that fails for another reason (no
// descriptor left, a controller refusing) says nothing, and a live socket keeps its settings.
func TestPathChangeChecksSocketOnlyWhenTheProbeFindsNoRoute(t *testing.T) {
	for _, c := range []struct {
		name    string
		err     error
		checked bool
	}{
		{"no route", noRouteError, true},
		{"no descriptor", syscall.EMFILE, false},
	} {
		f := newPathFixture(t)
		conn, _ := f.dial(t, context.Background())
		network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, nil)
		probeFails(&stdnet.OpError{Op: "dial", Net: "udp", Err: &osSyscallError{c.err}})
		pathChanged()
		if checked := keepAliveIdle(t, conn) == int(deadPeerIdle.Seconds()); checked != c.checked {
			t.Errorf("%s: dead-peer check %v, want %v", c.name, checked, c.checked)
		}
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
// keep a socket on a link that went down, nor make a new socket's source the same.
func TestScopedAddressesKeepTheirInterface(t *testing.T) {
	ip := stdnet.ParseIP("fe80::1")
	l := localAddresses{listed: true}
	l.add(ip, "en0", false)
	l.add(ip, "en1", true)
	l.add(stdnet.IPv4(192, 0, 2, 1), "en0", false)
	l.add(stdnet.IPv4(192, 0, 2, 1), "en1", true)
	if !l.gone(&stdnet.TCPAddr{IP: ip, Zone: "en0"}) {
		t.Error("fe80::1 on the link that went down kept by the same address on another link")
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
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": false}}, false, stdnet.IPv4(127, 0, 0, 1))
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
