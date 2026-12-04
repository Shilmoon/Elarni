package internet

import (
	"context"
	stdnet "net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
)

// Elarni: the TCP sockets the system dialer opened, so that a network change ends the ones it left
// behind. A socket keeps its source address after its network is gone: its packets leave by the new
// network with a source nobody answers there, so a connection that only receives waits out the keepalive
// (45 s + 9 x 45 s) and one that sends waits out its retransmissions (about 15 min). A UDP flow carried by
// such a socket (XUDP) stalls with it until the TUN's idle timer ends the flow.

// pathSocket is one TCP socket of the system dialer.
type pathSocket struct {
	conn    weak.Pointer[stdnet.TCPConn]
	local   *stdnet.TCPAddr
	remote  *stdnet.TCPAddr
	bound   *stdnet.UDPAddr                                        // the dial's own source (sendThrough), or nil
	control func(network, address string, c syscall.RawConn) error // the dial's, so a probe takes the same path
	sockopt *SocketConfig                                          // with control: sockets sharing both share a probe
	lost    func()                                                 // from the dial's context, see ContextWithPathLoss

	check *deadPeerCheck // the dead-peer check that runs, or nil; under pathSockets
}

// deadPeerCheck is the dead-peer check of one socket: the socket's own settings, and when they come back.
type deadPeerCheck struct {
	saved   deadPeerSettings
	until   time.Time
	timeout time.Duration
}

var pathSockets struct {
	sync.Mutex
	all     map[*pathSocket]struct{}
	swept   int         // sockets left by the last sweep
	sweeper *time.Timer // the next timed sweep while the set is not empty
}

// pathGeneration counts the network changes, so that a socket whose dial overlapped one is checked too.
var pathGeneration atomic.Uint64

// The dead-peer check of a socket that a network change left on a network still up: a live path answers a
// keepalive or acknowledges data within deadPeerTimeout, a dead one is ended then. The socket's own settings
// come back after deadPeerWindow, which a later change renews. Where the system cannot bound retransmission
// without also ending a live peer that keeps its window shut (Linux), the check reads the socket's TCP state
// every deadPeerPoll instead (deadPeerMonitored).
const (
	deadPeerIdle  = 2 * time.Second
	deadPeerCount = 3
	deadPeerPoll  = time.Second
)

var (
	deadPeerTimeout = 6 * time.Second
	deadPeerWindow  = 20 * time.Second
	// Closed sockets leave the set at a sweep: when the set doubled, and on this timer while it is not empty,
	// so that the sessions their loss functions hold are let go also when no dial follows.
	pathSweepInterval = 30 * time.Second
)

type pathLossKey struct{}

// ContextWithPathLoss returns a context whose system TCP sockets call lost right before a network change
// ends them (Elarni): the TUN then resets the app's connection, where a FIN would pass the cut for the end
// of the reply.
func ContextWithPathLoss(ctx context.Context, lost func()) context.Context {
	return context.WithValue(ctx, pathLossKey{}, lost)
}

// PathLossFromContext returns the function ContextWithPathLoss put in ctx, or nil.
func PathLossFromContext(ctx context.Context) func() {
	lost, _ := ctx.Value(pathLossKey{}).(func())
	return lost
}

// trackPathSocket records a TCP socket the system dialer opened with dialer; generation is pathGeneration
// before the dial.
func trackPathSocket(ctx context.Context, conn stdnet.Conn, dialer *stdnet.Dialer, sockopt *SocketConfig, generation uint64) {
	tcp, ok := conn.(*stdnet.TCPConn)
	if !ok {
		return
	}
	// A transparent socket may send from an address the host does not have: neither binding nor routes tell
	// its path.
	if sockopt != nil && sockopt.Tproxy.IsEnabled() {
		return
	}
	// A Multipath TCP connection moves to its other subflows itself when the first one's address goes.
	if multipath, _ := tcp.MultipathTCP(); multipath {
		return
	}
	local, _ := tcp.LocalAddr().(*stdnet.TCPAddr)
	remote, _ := tcp.RemoteAddr().(*stdnet.TCPAddr)
	if local == nil || remote == nil {
		return
	}
	s := &pathSocket{conn: weak.Make(tcp), local: local, remote: remote, control: dialer.Control, sockopt: sockopt, lost: PathLossFromContext(ctx)}
	if bound, ok := dialer.LocalAddr.(*stdnet.TCPAddr); ok && bound != nil {
		s.bound = &stdnet.UDPAddr{IP: bound.IP, Zone: bound.Zone}
	}
	pathSockets.Lock()
	if pathSockets.all == nil {
		pathSockets.all = map[*pathSocket]struct{}{}
	}
	pathSockets.all[s] = struct{}{}
	// A sweep each time the set doubled: a constant cost per socket.
	if len(pathSockets.all) >= 2*pathSockets.swept+64 {
		sweepLocked()
	}
	if pathSockets.sweeper == nil {
		pathSockets.sweeper = time.AfterFunc(pathSweepInterval, sweepPathSockets)
	}
	pathSockets.Unlock()
	// The dial may have connected on the path a change since left: the check of that change may have
	// missed it.
	if pathGeneration.Load() != generation {
		requestPathCheck(s)
	}
}

// sweepLocked drops the closed sockets; under pathSockets.
func sweepLocked() {
	for other := range pathSockets.all {
		if other.open() == nil {
			delete(pathSockets.all, other)
		}
	}
	pathSockets.swept = len(pathSockets.all)
}

func sweepPathSockets() {
	pathSockets.Lock()
	defer pathSockets.Unlock()
	sweepLocked()
	if len(pathSockets.all) == 0 {
		pathSockets.sweeper = nil
		return
	}
	pathSockets.sweeper.Reset(pathSweepInterval)
}

// open returns the socket's connection while it is open.
func (s *pathSocket) open() *stdnet.TCPConn {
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

func (s *pathSocket) forget() {
	pathSockets.Lock()
	delete(pathSockets.all, s)
	pathSockets.Unlock()
}

// localAddresses tells which local addresses still carry traffic.
type localAddresses struct {
	listed bool
	up     map[string]bool // addressKey -> its interface is up
}

// addressKey names a local address; a link-local IPv6 address belongs to its interface, which another
// interface may share it with.
func addressKey(ip stdnet.IP, zone string) string {
	if ip.To4() == nil && ip.IsLinkLocalUnicast() && zone != "" {
		return ip.String() + "%" + zone
	}
	return ip.String()
}

func (l *localAddresses) add(ip stdnet.IP, ifname string, up bool) {
	if l.up == nil {
		l.up = map[string]bool{}
	}
	key := addressKey(ip, ifname)
	l.up[key] = l.up[key] || up
}

// readLocalAddresses reads the interfaces; Android refuses the listing to apps, then only binding tells.
var readLocalAddresses = func() localAddresses {
	interfaces, err := stdnet.Interfaces()
	if err != nil {
		return localAddresses{}
	}
	all := localAddresses{listed: true, up: map[string]bool{}}
	for _, ifc := range interfaces {
		addresses, err := ifc.Addrs()
		if err != nil {
			continue
		}
		// Not FlagRunning: some links never report it. A link that lost its carrier but stays up
		// moves the route, and its sockets get the dead-peer check.
		up := ifc.Flags&stdnet.FlagUp != 0
		for _, address := range addresses {
			if prefix, ok := address.(*stdnet.IPNet); ok {
				all.add(prefix.IP, ifc.Name, up)
			}
		}
	}
	return all
}

// addressGone reports a local address that is no longer assigned: binding to it fails.
var addressGone = func(address *stdnet.TCPAddr) bool {
	conn, err := stdnet.ListenUDP("udp", &stdnet.UDPAddr{IP: address.IP, Zone: address.Zone})
	if err != nil {
		return isAddressNotAvailable(err)
	}
	conn.Close()
	return false
}

// gone reports a source address no packet can use any more: no longer assigned, or on an interface that
// is down.
func (l localAddresses) gone(address *stdnet.TCPAddr) bool {
	if l.listed {
		if up, ok := l.up[addressKey(address.IP, address.Zone)]; ok {
			return !up
		}
	}
	return addressGone(address)
}

// probeSource returns the source address a new socket of the same dial would get now: a connected UDP
// socket with the dial's own controllers and source, which sends nothing.
var probeSource = func(s *pathSocket) (*stdnet.UDPAddr, error) {
	dialer := stdnet.Dialer{Control: s.control}
	if s.bound != nil {
		dialer.LocalAddr = s.bound
	}
	conn, err := dialer.Dial("udp", s.remote.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.LocalAddr().(*stdnet.UDPAddr), nil
}

// IsNoRoute reports an error indicating the host has no route to the destination.
func IsNoRoute(err error) bool { return isNoRoute(err) }

// sameSource reports whether a probe's source is the socket's.
func sameSource(probe *stdnet.UDPAddr, local *stdnet.TCPAddr) bool {
	return probe != nil && probe.IP.Equal(local.IP) && addressKey(probe.IP, probe.Zone) == addressKey(local.IP, local.Zone)
}

// The checks run off the caller of SocketPathChanged, one at a time: a change that comes during a check
// asks for one more, which sees the latest state.
var pathChecks struct {
	sync.Mutex
	running bool
	all     bool          // a check of every socket is due
	sockets []*pathSocket // single sockets due a check (dialed across a change)
}

var pathChecksIdle = sync.NewCond(&pathChecks)

// requestPathCheck asks for a check of s, or of every socket when s is nil.
func requestPathCheck(s *pathSocket) {
	pathChecks.Lock()
	defer pathChecks.Unlock()
	if s == nil {
		pathChecks.all = true
	} else {
		pathChecks.sockets = append(pathChecks.sockets, s)
	}
	if !pathChecks.running {
		pathChecks.running = true
		go runPathChecks()
	}
}

func runPathChecks() {
	for {
		pathChecks.Lock()
		all, sockets := pathChecks.all, pathChecks.sockets
		pathChecks.all, pathChecks.sockets = false, nil
		if !all && len(sockets) == 0 {
			pathChecks.running = false
			pathChecksIdle.Broadcast()
			pathChecks.Unlock()
			return
		}
		pathChecks.Unlock()
		if all {
			pathSockets.Lock()
			sockets = make([]*pathSocket, 0, len(pathSockets.all))
			for s := range pathSockets.all {
				sockets = append(sockets, s)
			}
			pathSockets.Unlock()
		}
		checkPathSockets(sockets)
	}
}

// checkPathSockets runs after a network change: a socket whose source address is gone ends at once, one
// whose server a new socket would now reach from another address, or not at all, gets a dead-peer check, the
// others stay.
func checkPathSockets(sockets []*pathSocket) {
	if len(sockets) == 0 {
		return
	}
	addresses := readLocalAddresses()
	// Most sockets go to the same few servers with the same options: one probe each.
	type probeKey struct {
		remote, bound string
		sockopt       *SocketConfig
	}
	type probed struct {
		source *stdnet.UDPAddr
		err    error
	}
	probes := map[probeKey]probed{}
	var cut, checked int
	for _, s := range sockets {
		conn := s.open()
		if conn == nil {
			s.forget()
			continue
		}
		if addresses.gone(s.local) {
			s.cut(conn)
			cut++
			continue
		}
		key := probeKey{remote: s.remote.String(), sockopt: s.sockopt}
		if s.bound != nil {
			key.bound = s.bound.String()
		}
		result, ok := probes[key]
		if !ok {
			result.source, result.err = probeSource(s)
			probes[key] = result
		}
		if result.err == nil && sameSource(result.source, s.local) {
			continue
		}
		// A probe that failed for another reason than a missing route (no descriptor left, a controller
		// refusing) tells nothing of the path.
		if result.err != nil && !isNoRoute(result.err) {
			continue
		}
		if s.checkDeadPeer(conn) {
			checked++
		}
	}
	if cut != 0 || checked != 0 {
		errors.LogInfo(context.Background(), "network change: ended ", cut, " connections whose address is gone, checking ", checked, " left on another network")
	}
}

// cut ends a socket whose path is gone. Its session learns first, so the app gets a reset rather than the
// FIN the end of the outbound would give it; the close is abortive also when the session makes it.
func (s *pathSocket) cut(conn *stdnet.TCPConn) {
	s.forget()
	conn.SetLinger(0) // nothing will acknowledge a FIN: the system need not keep the socket for it
	if s.lost != nil {
		s.lost()
	}
	conn.Close()
}

// checkDeadPeer arms the dead-peer check, or renews the one that runs, and reports whether it did.
func (s *pathSocket) checkDeadPeer(conn *stdnet.TCPConn) bool {
	pathSockets.Lock()
	defer pathSockets.Unlock()
	until := time.Now().Add(deadPeerWindow)
	if s.check != nil {
		s.check.until = until // the path may have died only now; the saved settings stay the socket's own
		return true
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var saved deadPeerSettings
	armErr := raw.Control(func(fd uintptr) { saved, err = armDeadPeer(fd) })
	if armErr != nil || err != nil {
		return false
	}
	s.check = &deadPeerCheck{saved: saved, until: until, timeout: deadPeerTimeout}
	go s.watchDeadPeer(s.check)
	return true
}

// watchDeadPeer ends the check when its window ends or the socket closes, and, where the check reads the TCP
// state, ends the socket whose peer went silent.
func (s *pathSocket) watchDeadPeer(check *deadPeerCheck) {
	for {
		pathSockets.Lock()
		wait := time.Until(check.until)
		if wait <= 0 {
			s.check = nil
			if conn := s.open(); conn != nil {
				if raw, err := conn.SyscallConn(); err == nil {
					raw.Control(func(fd uintptr) { check.saved.restore(fd) })
				}
			}
			pathSockets.Unlock()
			return
		}
		pathSockets.Unlock()
		time.Sleep(min(wait, deadPeerPoll))
		conn := s.open()
		if conn == nil {
			pathSockets.Lock()
			s.check = nil
			pathSockets.Unlock()
			return
		}
		if deadPeerMonitored && s.silent(conn, check.timeout) {
			pathSockets.Lock()
			s.check = nil
			pathSockets.Unlock()
			errors.LogInfo(context.Background(), "network change: ended a connection whose server stopped answering")
			s.cut(conn)
			return
		}
	}
}

func (s *pathSocket) silent(conn *stdnet.TCPConn, timeout time.Duration) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	silent := false
	raw.Control(func(fd uintptr) {
		if retransmits, probes, sinceAck, ok := peerState(fd); ok {
			silent = silentPeer(retransmits, probes, sinceAck, timeout)
		}
	})
	return silent
}

// silentPeer decides from a socket's TCP state that its peer is gone: three retransmissions of the same data
// unanswered (the system's own threshold for a bad path, tcp_retries1) or two probes, and no ACK for the
// check's timeout. A live peer that keeps its window shut answers each window probe, which clears the count.
func silentPeer(retransmits, probes uint8, sinceAck, timeout time.Duration) bool {
	return sinceAck >= timeout && (retransmits >= 3 || probes >= 2)
}
