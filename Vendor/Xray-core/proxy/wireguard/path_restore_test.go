package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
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

// firstHandshake bounds the wait for an echo that needs a new handshake: under RekeyTimeout (5 s), the
// engines' wait before they send a lost initiation again, so the echo fails when the first one is lost.
const firstHandshake = 3 * time.Second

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
	handler *Handler
	flow    *heldFlow
	offline atomic.Bool
	opens   atomic.Int32 // the client sockets the bind tried to open
}

func newRestoreScene(t *testing.T, amnezia bool) *restoreScene {
	t.Helper()
	settings := map[string]string{}
	if amnezia {
		settings = map[string]string{"jc": "2", "jmin": "10", "jmax": "20", "h1": "100000-100100", "h2": "200000-200100", "h3": "300000-300100", "h4": "400000-400100"}
	}
	f := newTunnelFixture(t, fixtureOptions{amnezia: amnezia, settings: settings, dns: offlineDNS{&atomic.Bool{}}})
	s := &restoreScene{handler: f.handler}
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
	if err := f.handler.init(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.flow = holdFlow(t, f, 5310)
	if !s.flow.echoes(10 * time.Second) {
		t.Fatal("the tunnel did not start")
	}
	// The server drops an initiation within 20 ms of the one it took last (flood) or in the same
	// 16.7 ms step of its timestamp (replay), and the engine sends it again only after 5 s. A network
	// change does not come that close after a handshake; a test that changes at once would wait 5 s.
	time.Sleep(50 * time.Millisecond)
	return s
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
		n := s.move(false)
		if !s.flow.echoes(firstHandshake) {
			t.Error("the held flow stayed dead after the next change")
		}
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
		n := s.move(false)
		if !s.flow.echoes(firstHandshake) {
			t.Error("the held flow stayed dead after the change that worked")
		}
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
				replaced := s.handler.bind.openedGeneration()
				if failedFirst {
					s.move(true)
				}
				if n := s.move(false); n != 1 {
					t.Fatalf("the change opened %d sockets, want 1", n)
				}
				s.opens.Store(0)
				if err := s.handler.bind.downFunc(replaced); err != nil {
					t.Fatal(err)
				}
				if !s.flow.echoes(firstHandshake) {
					t.Error("the close of the replaced socket took the tunnel down")
				}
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
		n := s.move(false)
		if !s.flow.echoes(firstHandshake) {
			t.Error("the held flow stayed dead after the change")
		}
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
		if !s.flow.echoes(firstHandshake) {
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

// Regression (review-2 finding 9): where the platform moves UDP sockets itself (Windows), each change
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
		if !s.flow.echoes(firstHandshake) {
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
				n := s.move(false)
				if !s.flow.echoes(firstHandshake) {
					t.Error("the held flow stayed dead after the change")
				}
				if n != 1 {
					t.Errorf("the change opened %d sockets, want 1", n)
				}
			})
		}
	})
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
