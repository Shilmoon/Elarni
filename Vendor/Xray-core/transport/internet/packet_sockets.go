package internet

import (
	"context"
	stdnet "net"
	"sync"
	"syscall"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// Elarni: the UDP sockets the system dialer opened, so that a network change can take them off an adapter
// that no longer reaches their server. Where the embedder binds each socket to an interface (Windows:
// IP_UNICAST_IF), a socket keeps that interface after a change: a QUIC or WireGuard connection on it sends
// into a lost adapter until it times out, and a direct UDP flow goes silent.

// MovePacketSocket is an embedding hook set before starting the core, beside RequiredSocketController, by
// an embedder that binds sockets to an interface (only the Windows TUN core). After a network change it gets
// each live UDP socket of the system dialer with the destination it was opened for. A socket whose interface
// still reaches dest stays (moved and lost false), also when another interface is preferred now. One whose
// interface no longer does is bound anew to the one that does when movable (moved), and reported lost when
// not: the socket is then closed. Nil: no socket is recorded.
var MovePacketSocket func(dest *stdnet.UDPAddr, conn syscall.RawConn, movable bool) (moved, lost bool)

type movableSocketKey struct{}

// ContextWithMovableSocket returns a context whose system UDP sockets may move to another interface after
// a network change (Elarni): those of a QUIC or WireGuard connection, which carry on from a new path. A
// direct UDP flow's socket is not movable: the app's peer may know it by its address, and it may send to
// other destinations than the first; it is closed instead, and the app's next datagram opens one there.
func ContextWithMovableSocket(ctx context.Context) context.Context {
	return context.WithValue(ctx, movableSocketKey{}, true)
}

func movableSocket(ctx context.Context) bool {
	movable, _ := ctx.Value(movableSocketKey{}).(bool)
	return movable
}

type trackedSocketKey struct{}

// ContextWithTrackedSocket returns a context whose system dialer calls tracked for each UDP socket it records
// for MovePacketSocket, before the dial returns it (Elarni). A caller that would reopen its socket after a
// network change learns that the platform keeps this one where it still reaches its server and moves it
// when it stops; a socket the platform does not record (no hook, pinned to a source or an interface,
// transparent) keeps its path, so its caller reopens it. A dial through another outbound (dialerProxy) may
// call tracked for that outbound's own socket, later: its caller does not count it.
func ContextWithTrackedSocket(ctx context.Context, tracked func()) context.Context {
	return context.WithValue(ctx, trackedSocketKey{}, tracked)
}

// packetSocket is one UDP socket of the system dialer.
type packetSocket struct {
	conn    weak.Pointer[stdnet.UDPConn] // weak, and no RawConn kept: the set holds no descriptor open
	dest    *stdnet.UDPAddr
	movable bool
	lost    func() // from the dial's context, see ContextWithPathLoss
}

var packetSweepInterval = pathSweepInterval

var packetSockets struct {
	sync.Mutex
	all     map[*packetSocket]struct{}
	swept   int         // sockets left by the last sweep
	sweeper *time.Timer // the next timed sweep while the set is not empty
}

var errPacketSocketLost = errors.New("network change: the interface of the new socket no longer reaches its server")

// trackPacketSocket records a UDP socket the system dialer opened to dest when an embedder moves sockets;
// generation is pathGeneration before the socket was opened. It returns an error when a change the socket
// was opened across left it lost: the socket is closed then.
func trackPacketSocket(ctx context.Context, conn net.PacketConn, dest *stdnet.UDPAddr, src net.Address, sockopt *SocketConfig, generation uint64) error {
	if MovePacketSocket == nil {
		return nil
	}
	udp, ok := conn.(*stdnet.UDPConn)
	if !ok {
		return nil
	}
	// A socket its dial pinned to a source address or an interface, or a transparent one, keeps its path.
	pinned := src != nil && !(src.Family().IsIP() && src.IP().IsUnspecified())
	if pinned || sockopt != nil && (sockopt.Interface != "" || sockopt.Tproxy.IsEnabled()) {
		return nil
	}
	s := &packetSocket{conn: weak.Make(udp), dest: dest, movable: movableSocket(ctx), lost: PathLossFromContext(ctx)}
	packetSockets.Lock()
	if packetSockets.all == nil {
		packetSockets.all = map[*packetSocket]struct{}{}
	}
	packetSockets.all[s] = struct{}{}
	// A sweep each time the set doubled: a constant cost per socket.
	if len(packetSockets.all) >= 2*packetSockets.swept+64 {
		sweepPacketSocketsLocked()
	}
	if packetSockets.sweeper == nil {
		packetSockets.sweeper = time.AfterFunc(packetSweepInterval, sweepPacketSockets)
	}
	packetSockets.Unlock()
	// The socket may have been bound on the path a change since left, after that change copied the set.
	if pathGeneration.Load() != generation {
		if _, lost := s.reconcile(MovePacketSocket); lost {
			// The caller never gets it: its dial fails as one does on a path that is gone.
			// Close only when this dial removed it; if movePacketSockets won forget(), it closed it.
			if s.forget() {
				udp.Close()
			}
			return errPacketSocketLost
		}
	}
	if tracked, _ := ctx.Value(trackedSocketKey{}).(func()); tracked != nil {
		tracked()
	}
	return nil
}

// sweepPacketSocketsLocked drops the closed sockets; under packetSockets.
func sweepPacketSocketsLocked() {
	for s := range packetSockets.all {
		if s.open() == nil {
			delete(packetSockets.all, s)
		}
	}
	packetSockets.swept = len(packetSockets.all)
}

func sweepPacketSockets() {
	packetSockets.Lock()
	defer packetSockets.Unlock()
	sweepPacketSocketsLocked()
	if len(packetSockets.all) == 0 {
		packetSockets.sweeper = nil
		return
	}
	packetSockets.sweeper.Reset(packetSweepInterval)
}

// open returns the socket's connection while it is open.
func (s *packetSocket) open() *stdnet.UDPConn {
	conn := s.conn.Value()
	if conn == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil || raw.Control(func(uintptr) {}) != nil {
		return nil
	}
	return conn
}

// forget takes the socket out of the set and reports whether it was there: of a change and a dial that
// reconcile it together, one ends it.
func (s *packetSocket) forget() bool {
	packetSockets.Lock()
	defer packetSockets.Unlock()
	_, ok := packetSockets.all[s]
	delete(packetSockets.all, s)
	return ok
}

// reconcile hands the socket to the mover; outside every lock, as the mover calls controllers and reads the
// embedder's network state.
func (s *packetSocket) reconcile(move func(*stdnet.UDPAddr, syscall.RawConn, bool) (bool, bool)) (moved, lost bool) {
	conn := s.open()
	if conn == nil {
		s.forget()
		return false, false
	}
	raw, err := conn.SyscallConn() // from the live socket: the set keeps none
	if err != nil {
		return false, false
	}
	return move(s.dest, raw, s.movable)
}

// movePacketSockets runs on a network change, before its listeners: each socket whose interface no longer
// reaches its server moves to the one that does, or is closed when it cannot move. A QUIC connection's
// check that follows then sees it on its new path.
func movePacketSockets() {
	move := MovePacketSocket
	if move == nil {
		return
	}
	packetSockets.Lock()
	sockets := make([]*packetSocket, 0, len(packetSockets.all))
	for s := range packetSockets.all {
		sockets = append(sockets, s)
	}
	packetSockets.Unlock()
	var movedCount, closed int
	for _, s := range sockets {
		moved, lost := s.reconcile(move)
		if moved {
			movedCount++
		}
		if lost && s.forget() {
			if conn := s.conn.Value(); conn != nil {
				// Its flow learns first, so that the app's next datagram opens a socket on the new path.
				if s.lost != nil {
					s.lost()
				}
				conn.Close()
				closed++
			}
		}
	}
	if movedCount != 0 || closed != 0 {
		errors.LogInfo(context.Background(), "network change: moved ", movedCount, " UDP sockets to the interface that now reaches their server, closed ", closed, " that could not move")
	}
}
