package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// heldFlow is one UDP socket of the client's stack to an echo on the server's stack, kept for the whole
// test: a flow an app holds open, which no new dial through the outbound restarts.
type heldFlow struct {
	conn  net.Conn
	round int
}

func holdFlow(t *testing.T, f *tunnelFixture, port uint16) *heldFlow {
	t.Helper()
	remote := netip.AddrPortFrom(netip.MustParseAddr("10.29.0.1"), port)
	full, family := convertToFullAddr(remote)
	server, err := gonet.DialUDP(f.serverStack, &full, nil, family)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	go func() {
		packet := make([]byte, 64)
		for {
			n, peer, err := server.ReadFrom(packet)
			if err != nil {
				return
			}
			server.WriteTo(packet[:n], peer)
		}
	}()
	conn, err := f.clientNet.DialUDPAddrPort(netip.AddrPort{}, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &heldFlow{conn: conn}
}

// echoTimeout bounds the wait for an echo generously so a loaded runner does not flake;
// first-handshake recovery is verified by counting initiations received by the server (<= 1)
// rather than racing a wall-clock timeout against RekeyTimeout (5 s).
const echoTimeout = 10 * time.Second

// echoes reports whether a datagram of the held flow comes back within the given time. It sends again
// every 200 ms and ignores the echoes of earlier rounds.
func (h *heldFlow) echoes(within time.Duration) bool {
	h.round++
	payload := fmt.Sprintf("round %d", h.round)
	reply := make([]byte, 64)
	for deadline := time.Now().Add(within); time.Now().Before(deadline); {
		if _, err := h.conn.Write([]byte(payload)); err != nil {
			return false
		}
		h.conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		for {
			n, err := h.conn.Read(reply)
			if err != nil {
				break
			}
			if string(reply[:n]) == payload {
				return true
			}
		}
	}
	return false
}

// restoreScene is a started tunnel with a held flow whose client sockets fail to open while offline,
// as a socket bound to a path that went away does.
type restoreScene struct {
	fixture     *tunnelFixture
	handler     *Handler
	flow        *heldFlow
	offline     atomic.Bool
	opens       atomic.Int32 // the client sockets the bind tried to open
	initiations atomic.Int32 // handshake initiations received by the server
	// With sceneOptions.holdLoss: the bind's report of a socket that closed under it waits in its
	// goroutine; lossHeld receives when it does, releaseLoss lets it on, and lossCommitted receives
	// once the handler has taken it.
	lossHeld, lossCommitted chan struct{}
	releaseLoss             func()
	// dropFrom is the client port whose datagrams the server neither reads nor answers, 0 for none.
	dropFrom atomic.Int32
}

type sceneOptions struct {
	amnezia   bool
	ctx       context.Context        // the first dial's, which the bind dials its sockets with; Background when nil
	sockopt   *internet.SocketConfig // the outbound's socket settings
	finalMask *finalmask.FinalMask
	holdLoss  bool
}

func newRestoreScene(t *testing.T, amnezia bool) *restoreScene {
	t.Helper()
	return newRestoreSceneWith(t, sceneOptions{amnezia: amnezia})
}

// droppingSocket is the server's socket, which ignores the datagrams of one client port both ways, as a
// path that went away does for the socket still on it, and counts WireGuard/AmneziaWG handshake initiations.
type droppingSocket struct {
	net.PacketConn
	from        *atomic.Int32
	initiations *atomic.Int32
	amnezia     bool
}

func (d droppingSocket) dropped(addr net.Addr) bool {
	udp, ok := addr.(*net.UDPAddr)
	return ok && d.from.Load() != 0 && udp.Port == int(d.from.Load())
}

func (d droppingSocket) isInitiation(p []byte) bool {
	if len(p) != 148 {
		return false
	}
	kind := binary.LittleEndian.Uint32(p[:4])
	if d.amnezia {
		return kind >= 100000 && kind <= 100100
	}
	return kind == 1
}

func (d droppingSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := d.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if d.dropped(addr) {
			continue
		}
		if d.initiations != nil && d.isInitiation(p[:n]) {
			d.initiations.Add(1)
		}
		return n, addr, nil
	}
}

func (d droppingSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if d.dropped(addr) {
		return len(p), nil
	}
	return d.PacketConn.WriteTo(p, addr)
}

func newRestoreSceneWith(t *testing.T, o sceneOptions) *restoreScene {
	t.Helper()
	settings := map[string]string{}
	if o.amnezia {
		settings = map[string]string{"jc": "2", "jmin": "10", "jmax": "20", "h1": "100000-100100", "h2": "200000-200100", "h3": "300000-300100", "h4": "400000-400100"}
	}
	s := &restoreScene{}
	f := newTunnelFixture(t, fixtureOptions{amnezia: o.amnezia, settings: settings, dns: offlineDNS{&atomic.Bool{}},
		wrapServer: func(c net.PacketConn) net.PacketConn {
			return droppingSocket{PacketConn: c, from: &s.dropFrom, initiations: &s.initiations, amnezia: o.amnezia}
		}})
	s.fixture = f
	s.handler = f.handler
	if o.sockopt != nil || o.finalMask != nil {
		f.handler.streamSettings = &internet.MemoryStreamConfig{SocketSettings: o.sockopt, FinalMask: o.finalMask}
	}
	ctx := o.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint := f.handler.conf.Peers[0].Endpoint
	previous := internet.RequiredSocketController
	internet.RequiredSocketController = func(_, address string, _ syscall.RawConn) error {
		if address != endpoint {
			return nil
		}
		s.opens.Add(1)
		if s.offline.Load() {
			return errors.New("no socket on the new path")
		}
		return nil
	}
	t.Cleanup(func() { internet.RequiredSocketController = previous })
	if err := f.handler.init(ctx); err != nil {
		t.Fatal(err)
	}
	if o.holdLoss {
		s.holdLoss(t)
	}
	s.flow = holdFlow(t, f, 5310)
	if !s.flow.echoes(echoTimeout) {
		t.Fatal("the tunnel did not start")
	}
	return s
}

// resetServerPeer clears the server peer's handshake flood/timestamp state immediately (without sleeping
// through the 20 ms flood window) before a restore that requires a fresh handshake.
func (s *restoreScene) resetServerPeer(t *testing.T) {
	t.Helper()
	s.fixture.removeClient(t)
	s.fixture.addClient(t)
	s.initiations.Store(0)
}

// expectRestoredEcho asserts that the held flow echoes and that at most one handshake initiation was
// needed (confirming the first initiation was not lost by a double rebind).
func (s *restoreScene) expectRestoredEcho(t *testing.T, msg string) {
	t.Helper()
	if !s.flow.echoes(echoTimeout) {
		t.Error(msg)
		return
	}
	if n := s.initiations.Load(); n > 1 {
		t.Errorf("recovery needed %d handshake initiations, want at most 1", n)
	}
}

// holdLoss puts the gate of sceneOptions.holdLoss before the handler's take of a lost socket. The bind's
// read loop reads downFunc when its socket closes, so the bind opens a socket again after the gate is in:
// the loop of that socket reports through it.
func (s *restoreScene) holdLoss(t *testing.T) {
	t.Helper()
	s.lossHeld, s.lossCommitted = make(chan struct{}, 1), make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	s.releaseLoss = func() { once.Do(func() { close(release) }) }
	t.Cleanup(s.releaseLoss)
	h := s.handler
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.bind
	b.mu.Lock()
	taken := b.downFunc
	b.downFunc = func(generation uint64) error {
		s.lossHeld <- struct{}{}
		<-release
		err := taken(generation)
		s.lossCommitted <- struct{}{}
		return err
	}
	b.mu.Unlock()
	if err := h.dev.BindUpdate(); err != nil {
		t.Fatal(err)
	}
}

// move runs the step a network change runs, with the new path failing or working, and returns how many
// client sockets it tried to open.
func (s *restoreScene) move(fail bool) int32 {
	s.offline.Store(fail)
	s.opens.Store(0)
	s.handler.pathChanged()
	return s.opens.Load()
}

func forBothEngines(t *testing.T, test func(t *testing.T, amnezia bool)) {
	for _, amnezia := range []bool{false, true} {
		t.Run(fmt.Sprintf("amnezia=%t", amnezia), func(t *testing.T) { test(t, amnezia) })
	}
}

// Regression: a network change whose new socket failed to open took the device down, and the next
// change only rebound the down device, which opens nothing. Flows an app held through the tunnel stayed
// dead until the app opened a new one, the only thing that brought the device back up.
func TestWireGuardComesBackAfterAFailedRebind(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		s := newRestoreScene(t, amnezia)
		if n := s.move(true); n != 1 {
			t.Errorf("the failing change tried %d sockets, want 1", n)
		}
		s.resetServerPeer(t)
		n := s.move(false)
		s.expectRestoredEcho(t, "the held flow stayed dead after the next change")
		if n != 1 {
			t.Errorf("the next change opened %d sockets, want 1", n)
		}
	})
}

// Regression: each change after a failing one must try the new path again, and the one that works must
// open one socket: Up opens it itself, and a rebind right after would close it with the first handshake
// initiation sent from it, so the reply would find no socket.
func TestWireGuardRestoresOnceAfterRepeatedFailedChanges(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		s := newRestoreScene(t, amnezia)
		for i := range 3 {
			if n := s.move(true); n != 1 {
				t.Errorf("failing change %d tried %d sockets, want 1", i+1, n)
			}
		}
		s.resetServerPeer(t)
		n := s.move(false)
		s.expectRestoredEcho(t, "the held flow stayed dead after the change that worked")
		if n != 1 {
			t.Errorf("the change that worked opened %d sockets, want 1", n)
		}
	})
}

// Regression: the bind takes the device down when its socket closes under it, from a goroutine of its
// own. When that close came from a socket a change had since replaced, it took down the device the
// change had just brought back. The late close is what that goroutine runs, with the replaced socket's
// generation.
func TestWireGuardIgnoresTheCloseOfAReplacedSocket(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		for _, failedFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("failedFirst=%t", failedFirst), func(t *testing.T) {
				s := newRestoreScene(t, amnezia)
				replaced, _ := s.handler.bind.opened()
				if failedFirst {
					s.move(true)
					s.resetServerPeer(t)
				}
				if n := s.move(false); n != 1 {
					t.Fatalf("the change opened %d sockets, want 1", n)
				}
				s.opens.Store(0)
				if err := s.handler.bind.downFunc(replaced); err != nil {
					t.Fatal(err)
				}
				s.expectRestoredEcho(t, "the close of the replaced socket took the tunnel down")
				if n := s.opens.Load(); n != 0 {
					t.Errorf("the tunnel opened %d sockets after the late close, want 0", n)
				}
			})
		}
	})
}

// The socket closing under the bind still takes the device down, and the next change brings it back up
// for the flows held through it.
func TestWireGuardComesBackAfterItsSocketClosed(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		s := newRestoreScene(t, amnezia)
		b := s.handler.bind
		b.mu.Lock()
		socket := b.PacketConn
		b.mu.Unlock()
		socket.Close() // as the system does
		for deadline := time.Now().Add(10 * time.Second); ; {
			b.mu.Lock()
			down := b.PacketConn == nil
			b.mu.Unlock()
			if down {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the device stayed up on a closed socket")
			}
			time.Sleep(time.Millisecond)
		}
		s.resetServerPeer(t)
		n := s.move(false)
		s.expectRestoredEcho(t, "the held flow stayed dead after the change")
		if n != 1 {
			t.Errorf("the change opened %d sockets, want 1", n)
		}
	})
}

// Control: a change whose new socket opens rebinds the device, and the held flow goes on.
func TestWireGuardRebindKeepsAHeldFlow(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		s := newRestoreScene(t, amnezia)
		if n := s.move(false); n != 1 {
			t.Errorf("the change opened %d sockets, want 1", n)
		}
		if !s.flow.echoes(echoTimeout) {
			t.Error("the held flow stopped after the rebind")
		}
	})
}

// withPacketMover installs a stub internet.MovePacketSocket, as the Windows core installs its own beside
// RequiredSocketController, for the rest of the test. The stub keeps every socket where it is, as the
// mover keeps one whose adapter still routes its server, also when another adapter is preferred now. It
// counts the movable sockets to endpoint it was handed. Call it before the scene, so that the handler
// closes before the hook is restored.
func withPacketMover(t *testing.T, endpoint func() string) *atomic.Int32 {
	t.Helper()
	var handed atomic.Int32
	previous := internet.MovePacketSocket
	internet.MovePacketSocket = func(dest *net.UDPAddr, _ syscall.RawConn, movable bool) (moved, lost bool) {
		if movable && dest.String() == endpoint() {
			handed.Add(1)
		}
		return false, false
	}
	t.Cleanup(func() { internet.MovePacketSocket = previous })
	return &handed
}

// socket returns the bind's open socket and the generation Open gave it.
func (s *restoreScene) socket() (net.PacketConn, uint64) {
	b := s.handler.bind
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.PacketConn, b.generation
}

// Regression: where the platform moves UDP sockets itself (Windows), each change
// still rebound an up device, closing its socket on adapter A, which the platform kept because A still
// routes the peer, and opening one on the now-preferred adapter B. When B has a default route but drops
// the peer's UDP, the tunnel died, and the new socket opened, so no failed-rebind recovery ran. The held
// flow must go on over the same socket, which the platform moves only when A loses its route.
func TestWireGuardKeepsItsSocketWhereThePlatformMovesSockets(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		var endpoint atomic.Value
		endpoint.Store("")
		handed := withPacketMover(t, func() string { return endpoint.Load().(string) })
		s := newRestoreScene(t, amnezia)
		endpoint.Store(s.handler.conf.Peers[0].Endpoint)
		socket, generation := s.socket()
		// The platform's step of a change: the bind's socket is one it may move.
		internet.SocketPathChanged()
		if handed.Load() == 0 {
			t.Error("the platform was not handed the bind's socket as a movable one")
		}
		if n := s.move(false); n != 0 {
			t.Errorf("the change opened %d sockets, want 0", n)
		}
		if now, nowGeneration := s.socket(); now != socket || nowGeneration != generation {
			t.Errorf("the change replaced the bind's socket (generation %d, was %d)", nowGeneration, generation)
		}
		if !s.flow.echoes(echoTimeout) {
			t.Error("the held flow stopped after the change")
		}
	})
}

// Where the platform moves sockets, a device a closed socket took down (the platform closes one it cannot
// move) still comes back up on the next change that opens a socket, and tries again on each one after a
// change whose socket failed to open.
func TestWireGuardComesBackUpWhereThePlatformMovesSockets(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		for _, failedFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("failedFirst=%t", failedFirst), func(t *testing.T) {
				withPacketMover(t, func() string { return "" })
				s := newRestoreScene(t, amnezia)
				socket, _ := s.socket()
				socket.Close() // as the platform does with a socket that cannot move
				for deadline := time.Now().Add(10 * time.Second); ; {
					if now, _ := s.socket(); now == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("the device stayed up on a closed socket")
					}
					time.Sleep(time.Millisecond)
				}
				if failedFirst {
					if n := s.move(true); n != 1 {
						t.Errorf("the failing change tried %d sockets, want 1", n)
					}
				}
				s.resetServerPeer(t)
				n := s.move(false)
				s.expectRestoredEcho(t, "the held flow stayed dead after the change")
				if n != 1 {
					t.Errorf("the change opened %d sockets, want 1", n)
				}
			})
		}
	})
}

// Regression: the bind reports a socket that closed under it from a goroutine of its
// own. Where the platform moves sockets, the only change that would restore the tunnel could come before
// that report: it saw an up device that keeps its socket and did nothing, and the report then took the
// device down until a change that might never come. The report brings the device back at once when a
// change came after its socket opened.
func TestWireGuardComesBackWhenItsSocketLossIsReportedAfterTheChange(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		withPacketMover(t, func() string { return "" })
		s := newRestoreSceneWith(t, sceneOptions{amnezia: amnezia, holdLoss: true})
		socket, _ := s.socket()
		socket.Close() // as the platform does with a socket that cannot move
		select {
		case <-s.lossHeld:
		case <-time.After(10 * time.Second):
			t.Fatal("the bind did not report its closed socket")
		}
		if n := s.move(false); n != 0 {
			t.Errorf("the change opened %d sockets before the loss was reported, want 0", n)
		}
		s.resetServerPeer(t)
		s.releaseLoss()
		select {
		case <-s.lossCommitted:
		case <-time.After(10 * time.Second):
			t.Fatal("the handler did not take the loss")
		}
		if n := s.opens.Load(); n != 1 {
			t.Errorf("the tunnel opened %d sockets after the loss, want 1", n)
		}
		s.expectRestoredEcho(t, "the held flow stayed dead after the loss came after the change")
	})
}

// loopbackInterface returns the name of the system's loopback interface.
func loopbackInterface(t *testing.T) string {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagLoopback != 0 && i.Flags&net.FlagUp != 0 {
			return i.Name
		}
	}
	t.Fatal("no loopback interface")
	return ""
}

// Regression: where the platform moves sockets, a change rebound no bind at all, also
// one whose socket the platform does not track: one pinned to an interface (which may come back under the
// same name with a new index, the old socket left on the old one) or to a source address. Such a bind must
// rebind on a change as before; the server ignoring its old socket stands for the path that left it.
func TestWireGuardRebindsAnUntrackedSocketWhereThePlatformMovesSockets(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		pinned := map[string]func(t *testing.T) sceneOptions{
			"interface": func(t *testing.T) sceneOptions {
				return sceneOptions{sockopt: &internet.SocketConfig{Interface: loopbackInterface(t)}}
			},
			"source": func(*testing.T) sceneOptions {
				ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Gateway: xnet.ParseAddress("127.0.0.1")}})
				return sceneOptions{ctx: ctx}
			},
		}
		for _, name := range []string{"interface", "source"} {
			t.Run(name, func(t *testing.T) {
				var endpoint atomic.Value
				endpoint.Store("")
				handed := withPacketMover(t, func() string { return endpoint.Load().(string) })
				o := pinned[name](t)
				o.amnezia = amnezia
				s := newRestoreSceneWith(t, o)
				endpoint.Store(s.handler.conf.Peers[0].Endpoint)
				socket, generation := s.socket()
				s.dropFrom.Store(int32(socket.LocalAddr().(*net.UDPAddr).Port))
				s.opens.Store(0)
				// The whole step of a change: the platform's, then the handler's.
				internet.SocketPathChanged()
				for deadline := time.Now().Add(5 * time.Second); ; {
					if _, now := s.socket(); now != generation {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("the change kept the pinned socket")
					}
					time.Sleep(time.Millisecond)
				}
				if n := handed.Load(); n != 0 {
					t.Errorf("the platform was handed the pinned socket %d times, want 0", n)
				}
				if n := s.opens.Load(); n != 1 {
					t.Errorf("the change opened %d sockets, want 1", n)
				}
				if !s.flow.echoes(echoTimeout) {
					t.Error("the held flow stayed dead after the change")
				}
			})
		}
	})
}

// wrapperPacketConn models a FinalMask PacketConn (like udphop) that wraps an inner system UDP socket.
type wrapperPacketConn struct {
	net.PacketConn
}

type noopUDPMask struct{}

func (noopUDPMask) WrapPacketConnClient(raw net.PacketConn, _ *xnet.Destination, _ *finalmask.Dialer) (net.PacketConn, error) {
	return &wrapperPacketConn{PacketConn: raw}, nil
}

func (noopUDPMask) WrapPacketConnServer(raw net.PacketConn, _ net.Addr, _ *finalmask.ListenConfig) (net.PacketConn, error) {
	return raw, nil
}

// Regression: with a FinalMask (such as udphop), the bind's PacketConn is the mask's conn rather than
// the inner system UDP socket. Even when MovePacketSocket is installed, the bind must report untracked
// and rebind on a network change so a closed inner socket cannot leave the tunnel permanently dead.
func TestWireGuardFinalMaskIsUntrackedAndRebinds(t *testing.T) {
	withPacketMover(t, func() string { return "" })
	fm := finalmask.NewFinalMask(nil, []finalmask.UDPMask{noopUDPMask{}}, nil, nil,
		func(ctx context.Context, dest xnet.Destination) (net.PacketConn, net.Addr, error) {
			conn, err := internet.DialSystem(ctx, dest, nil)
			if err != nil {
				return nil, nil, err
			}
			wrapper := conn.(*xnet.PacketConnWrapper)
			return wrapper.PacketConn, wrapper.Dest, nil
		}, nil)
	s := newRestoreSceneWith(t, sceneOptions{finalMask: fm})
	if s.handler.bind.socketMoves() {
		t.Fatal("FinalMask bind reported socketMoves() == true, want false")
	}
	_, generation := s.socket()
	if n := s.move(false); n != 1 {
		t.Fatalf("pathChanged on FinalMask bind opened %d sockets, want 1", n)
	}
	if _, now := s.socket(); now == generation {
		t.Fatal("pathChanged did not rebind the FinalMask bind")
	}
	if !s.flow.echoes(echoTimeout) {
		t.Fatal("held flow failed after FinalMask rebind")
	}
}

// Regression: pathChanged runs BindUpdate outside h.mu so new flows calling init() on an up tunnel do
// not stall behind a slow rebind or DNS lookup on the new network.
func TestWireGuardInitDoesNotBlockBehindPathChangedRebind(t *testing.T) {
	s := newRestoreScene(t, false)
	entered, proceed := make(chan struct{}), make(chan struct{})
	var gate sync.Once
	endpoint := s.handler.conf.Peers[0].Endpoint
	saved := internet.RequiredSocketController
	internet.RequiredSocketController = func(network, address string, c syscall.RawConn) error {
		if address == endpoint {
			gate.Do(func() {
				close(entered)
				<-proceed
			})
		}
		return saved(network, address, c)
	}
	t.Cleanup(func() { internet.RequiredSocketController = saved })

	rebindDone := make(chan struct{})
	go func() {
		defer close(rebindDone)
		s.handler.pathChanged()
	}()
	<-entered
	initDone := make(chan error, 1)
	go func() {
		initDone <- s.handler.init(context.Background())
	}()
	select {
	case err := <-initDone:
		if err != nil {
			t.Fatalf("init during pathChanged failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(proceed)
		t.Fatal("init() blocked behind pathChanged BindUpdate")
	}
	close(proceed)
	<-rebindDone
}

// A change reported while the handler closes, after a failing one took the device down, neither
// panics nor brings the closed device up.
func TestWireGuardChangeAfterCloseDoesNothing(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		s := newRestoreScene(t, amnezia)
		s.move(true)
		if err := s.handler.Close(); err != nil {
			t.Fatal(err)
		}
		if n := s.move(false); n != 0 {
			t.Errorf("a change after Close opened %d sockets, want 0", n)
		}
	})
}
