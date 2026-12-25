//go:build linux || darwin || windows

package internet

import (
	"context"
	"math/rand/v2"
	stdnet "net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// moverCall is one call of the socket mover a test stands in for the Windows binder.
type moverCall struct {
	dest    *stdnet.UDPAddr
	movable bool
}

// stubMover installs a mover that records each call and reports the socket lost when lost says so,
// as the Windows binder does for an unmovable socket whose adapter no longer reaches its server.
type stubMover struct {
	mu     sync.Mutex
	calls  []moverCall
	closed int // sockets that were closed when the mover got them
	lost   func(dest *stdnet.UDPAddr, movable bool) bool
}

func installMover(t *testing.T, lost func(dest *stdnet.UDPAddr, movable bool) bool) *stubMover {
	m := &stubMover{lost: lost}
	saved := MovePacketSocket
	t.Cleanup(func() { MovePacketSocket = saved })
	MovePacketSocket = func(dest *stdnet.UDPAddr, conn syscall.RawConn, movable bool) (bool, bool) {
		// A socket the program closes meanwhile stays where it is, as with the Windows binder.
		if conn.Control(func(uintptr) {}) != nil {
			m.mu.Lock()
			m.closed++
			m.mu.Unlock()
			return false, false
		}
		m.mu.Lock()
		m.calls = append(m.calls, moverCall{dest: dest, movable: movable})
		m.mu.Unlock()
		if m.lost != nil && m.lost(dest, movable) {
			return false, true
		}
		return movable, false
	}
	return m
}

// handedClosed fails the test when the mover got a closed socket where nothing closed one meanwhile.
func (m *stubMover) handedClosed(t *testing.T) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed != 0 {
		t.Fatalf("the mover was handed %d closed sockets", m.closed)
	}
}

// called returns the calls for sockets to port.
func (m *stubMover) called(port int) []moverCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var calls []moverCall
	for _, call := range m.calls {
		if call.dest.Port == port {
			calls = append(calls, call)
		}
	}
	return calls
}

// udpServer is a loopback UDP echo server, the destination of the test's sockets.
func udpServer(t *testing.T) *stdnet.UDPConn {
	t.Helper()
	server, err := stdnet.ListenUDP("udp4", &stdnet.UDPAddr{IP: stdnet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := server.ReadFromUDP(buf)
			if err != nil {
				return
			}
			server.WriteToUDP(buf[:n], from)
		}
	}()
	return server
}

// dialPacket opens a UDP socket to server through the system dialer, as an outbound does.
func dialPacket(t *testing.T, ctx context.Context, server *stdnet.UDPConn) *net.PacketConnWrapper {
	t.Helper()
	conn, err := (&DefaultSystemDialer{}).Dial(ctx, nil, net.DestinationFromAddr(server.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*net.PacketConnWrapper)
}

func serverPort(server *stdnet.UDPConn) int { return server.LocalAddr().(*stdnet.UDPAddr).Port }

// echoes reports whether a datagram to the server comes back on conn.
func echoes(conn *net.PacketConnWrapper) bool {
	if _, err := conn.Write([]byte("x")); err != nil {
		return false
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	defer conn.SetReadDeadline(time.Time{})
	buf := make([]byte, 16)
	n, _, err := conn.ReadFrom(buf)
	return err == nil && n == 1
}

func packetSocketCount(port int) int {
	packetSockets.Lock()
	defer packetSockets.Unlock()
	n := 0
	for s := range packetSockets.all {
		if s.dest.Port == port {
			n++
		}
	}
	return n
}

// Without a mover (every platform but the Windows TUN core) no UDP socket enters the set; with one, each
// does, with its destination and whether its dial can follow a move.
func TestPacketSocketsRegisterOnlyWithAMover(t *testing.T) {
	saved := MovePacketSocket
	t.Cleanup(func() { MovePacketSocket = saved })
	MovePacketSocket = nil
	server := udpServer(t)
	port := serverPort(server)
	dialPacket(t, ContextWithMovableSocket(context.Background()), server)
	if n := packetSocketCount(port); n != 0 {
		t.Fatalf("%d sockets entered the set without a mover", n)
	}

	m := installMover(t, nil)
	movable := dialPacket(t, ContextWithMovableSocket(context.Background()), server)
	fixed := dialPacket(t, context.Background(), server)
	SocketPathChanged()
	calls := m.called(port)
	if len(calls) != 2 {
		t.Fatalf("mover called %d times for the two sockets opened with it (%+v), want 2", len(calls), calls)
	}
	var sawMovable, sawFixed bool
	for _, call := range calls {
		if !call.dest.IP.Equal(server.LocalAddr().(*stdnet.UDPAddr).IP) {
			t.Fatalf("mover got destination %v, want %v", call.dest, server.LocalAddr())
		}
		sawMovable = sawMovable || call.movable
		sawFixed = sawFixed || !call.movable
	}
	if !sawMovable || !sawFixed {
		t.Fatalf("mover calls %+v: want one movable socket and one that is not", calls)
	}
	if !echoes(movable) || !echoes(fixed) {
		t.Fatal("a socket the mover kept stopped working")
	}
	m.handedClosed(t)
}

// A network change hands each live socket to the mover before the listeners hear of it, and closes one the
// mover reports lost (an unmovable socket whose adapter no longer reaches its server): its flow learns
// first, so the app's next datagram opens a socket on the new path.
func TestPathChangeClosesALostUnmovableSocket(t *testing.T) {
	m := installMover(t, func(_ *stdnet.UDPAddr, movable bool) bool { return !movable })
	server := udpServer(t)
	port := serverPort(server)
	var flowEnded atomic.Bool
	fixed := dialPacket(t, ContextWithPathLoss(context.Background(), func() { flowEnded.Store(true) }), server)
	movable := dialPacket(t, ContextWithMovableSocket(context.Background()), server)
	var sawSocketsFirst atomic.Bool
	remove := OnSocketPathChange(func() { sawSocketsFirst.Store(flowEnded.Load()) })
	t.Cleanup(remove)
	SocketPathChanged()
	if !flowEnded.Load() {
		t.Fatal("the flow of the lost socket was not ended")
	}
	if !sawSocketsFirst.Load() {
		t.Fatal("the listeners heard of the change before the sockets were reconciled")
	}
	if _, err := fixed.Write([]byte("x")); err == nil {
		t.Fatal("the lost socket was not closed")
	}
	if !echoes(movable) {
		t.Fatal("the movable socket stopped working")
	}
	if n := packetSocketCount(port); n != 1 {
		t.Fatalf("%d sockets left in the set, want the movable one", n)
	}
	m.handedClosed(t)
}

// The set holds its sockets weakly: one the program dropped without closing is collected, and closed or
// collected sockets leave the set with what they hold (the flow's loss function) also when no dial or
// change follows.
func TestPacketSocketsForgetReleasedSockets(t *testing.T) {
	installMover(t, nil)
	server := udpServer(t)
	port := serverPort(server)
	var collected atomic.Int32
	for i := range 6 {
		conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, net.DestinationFromAddr(server.LocalAddr()), nil)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			conn.Close()
			continue
		}
		udp := conn.(*net.PacketConnWrapper).PacketConn.(*stdnet.UDPConn)
		runtime.AddCleanup(udp, func(*atomic.Int32) { collected.Add(1) }, &collected)
	}
	if n := packetSocketCount(port); n != 6 {
		t.Fatalf("%d of 6 sockets entered the set", n)
	}
	packetSockets.Lock()
	interval := packetSweepInterval
	packetSweepInterval = 20 * time.Millisecond
	if packetSockets.sweeper != nil {
		packetSockets.sweeper.Reset(packetSweepInterval)
	}
	packetSockets.Unlock()
	t.Cleanup(func() {
		packetSockets.Lock()
		packetSweepInterval = interval
		if packetSockets.sweeper != nil {
			packetSockets.sweeper.Reset(packetSweepInterval)
		}
		packetSockets.Unlock()
	})
	for deadline := time.Now().Add(5 * time.Second); collected.Load() != 3 || packetSocketCount(port) != 0; time.Sleep(10 * time.Millisecond) {
		runtime.GC()
		if time.Now().After(deadline) {
			t.Fatalf("%d of 3 dropped sockets collected, %d sockets kept in the set", collected.Load(), packetSocketCount(port))
		}
	}
}

// A socket bound on the old path that entered the set after a change copied it is reconciled as it
// enters: a movable one is handed to the mover, an unmovable one it reports lost never reaches the caller.
func TestPacketSocketOpenedAcrossAChangeIsReconciled(t *testing.T) {
	m := installMover(t, func(_ *stdnet.UDPAddr, movable bool) bool { return !movable })
	server := udpServer(t)
	port := serverPort(server)
	saved := RequiredSocketController
	t.Cleanup(func() { RequiredSocketController = saved })
	// The change comes after the socket was bound, before it entered the set.
	RequiredSocketController = func(string, string, syscall.RawConn) error {
		SocketPathChanged()
		return nil
	}
	movable := dialPacket(t, ContextWithMovableSocket(context.Background()), server)
	if calls := m.called(port); len(calls) != 1 || !calls[0].movable {
		t.Fatalf("mover calls %+v for the movable socket opened across a change, want one", calls)
	}
	if !echoes(movable) {
		t.Fatal("the reconciled socket does not work")
	}
	conn, err := (&DefaultSystemDialer{}).Dial(context.Background(), nil, net.DestinationFromAddr(server.LocalAddr()), nil)
	if err == nil {
		conn.Close()
		t.Fatal("the dial handed out a socket whose adapter was lost while it opened")
	}
	if n := packetSocketCount(port); n != 1 {
		t.Fatalf("%d sockets in the set, want the movable one", n)
	}
	m.handedClosed(t)
}

// A socket its dial pinned to a source address stays where it is: the mover never sees it.
// An unspecified source (0.0.0.0 or ::, e.g. sendThrough "::") is unpinned and still tracked.
func TestPathChangeLeavesAPinnedPacketSocketAlone(t *testing.T) {
	m := installMover(t, func(*stdnet.UDPAddr, bool) bool { return true })
	server := udpServer(t)
	conn, err := (&DefaultSystemDialer{}).Dial(ContextWithMovableSocket(context.Background()), net.LocalHostIP, net.DestinationFromAddr(server.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	SocketPathChanged()
	if calls := m.called(serverPort(server)); len(calls) != 0 {
		t.Fatalf("mover calls %+v for a pinned socket", calls)
	}
	if !echoes(conn.(*net.PacketConnWrapper)) {
		t.Fatal("the pinned socket stopped working")
	}
	// Verify sendThrough "::" (net.AnyIPv6) is tracked as unpinned.
	server6, err := stdnet.ListenUDP("udp6", &stdnet.UDPAddr{IP: stdnet.IPv6loopback})
	if err != nil {
		return // host without IPv6 loopback
	}
	t.Cleanup(func() { server6.Close() })
	conn6, err := (&DefaultSystemDialer{}).Dial(ContextWithMovableSocket(context.Background()), net.AnyIPv6, net.DestinationFromAddr(server6.LocalAddr()), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn6.Close() })
	SocketPathChanged()
	if calls := m.called(serverPort(server6)); len(calls) != 1 || !calls[0].movable {
		t.Fatalf("mover calls %+v for an unpinned :: socket, want 1 movable call", calls)
	}
}

// Sockets open, close and get dropped while changes come in a burst: run with -race.
func TestPacketSocketsSurviveABurstOfChanges(t *testing.T) {
	installMover(t, func(_ *stdnet.UDPAddr, movable bool) bool { return !movable && rand.IntN(2) == 0 })
	server := udpServer(t)
	port := serverPort(server)
	stop := make(chan struct{})
	var changes sync.WaitGroup
	changes.Add(1)
	go func() {
		defer changes.Done()
		for {
			select {
			case <-stop:
				return
			default:
				SocketPathChanged()
			}
		}
	}()
	var dials sync.WaitGroup
	kept := make(chan *net.PacketConnWrapper, 64)
	for worker := range 8 {
		dials.Add(1)
		go func() {
			defer dials.Done()
			for i := range 25 {
				ctx := context.Background()
				if (worker+i)%2 == 0 {
					ctx = ContextWithMovableSocket(ctx)
				}
				conn, err := (&DefaultSystemDialer{}).Dial(ctx, nil, net.DestinationFromAddr(server.LocalAddr()), nil)
				if err != nil {
					continue // reported lost as it opened
				}
				switch i % 3 {
				case 0:
					conn.Close()
				case 1:
					select {
					case kept <- conn.(*net.PacketConnWrapper):
					default:
						conn.Close()
					}
				}
			}
		}()
	}
	dials.Wait()
	close(stop)
	changes.Wait()
	close(kept)
	for conn := range kept {
		t.Cleanup(func() { conn.Close() })
	}
	SocketPathChanged()
	packetSockets.Lock()
	packetSockets.sweepLocked()
	packetSockets.Unlock()
	packetSockets.Lock()
	defer packetSockets.Unlock()
	for s := range packetSockets.all {
		if s.dest.Port == port && s.open() == nil {
			t.Fatal("a closed socket stayed in the set after a sweep")
		}
	}
}
