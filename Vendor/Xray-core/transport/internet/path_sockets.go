package internet

import (
	"context"
	"maps"
	stdnet "net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

// Elarni: the TCP sockets the system dialer opened, so that a network change ends the ones it left
// behind. A socket keeps its source address after its network is gone: its packets leave by the new
// network with a source nobody answers there, so a connection that only receives waits out the keepalive
// (45 s + 9 x 45 s) and one that sends waits out its retransmissions (about 15 min). A UDP flow carried by
// such a socket (XUDP) stalls with it until the TUN's idle timer ends the flow.

// socketTuple is the normalized 4-tuple of a tracked TCP socket for O(1) lookup in StreamRouteState.
type socketTuple struct {
	local  netip.AddrPort
	remote netip.AddrPort
}

func makeSocketTuple(local, remote *stdnet.TCPAddr) (socketTuple, bool) {
	if local == nil || remote == nil {
		return socketTuple{}, false
	}
	l, lok := netip.AddrFromSlice(local.IP)
	r, rok := netip.AddrFromSlice(remote.IP)
	if !lok || !rok {
		return socketTuple{}, false
	}
	return socketTuple{
		local:  netip.AddrPortFrom(l.Unmap().WithZone(local.Zone), uint16(local.Port)),
		remote: netip.AddrPortFrom(r.Unmap().WithZone(remote.Zone), uint16(remote.Port)),
	}, true
}

// pathSocket is one TCP socket of the system dialer.
type pathSocket struct {
	conn     weak.Pointer[stdnet.TCPConn]
	local    *stdnet.TCPAddr
	remote   *stdnet.TCPAddr
	tuple    socketTuple
	hasTuple bool
	bound    *stdnet.UDPAddr                                        // the dial's own source (sendThrough), or nil
	control  func(network, address string, c syscall.RawConn) error // the dial's, so a probe takes the same path
	sockopt  *SocketConfig                                          // with control: sockets sharing both share a probe
	lost     func()                                                 // from the dial's context, see ContextWithPathLoss

	check *deadPeerCheck // the dead-peer check that runs, or nil; under pathSockets
}

// deadPeerCheck is the dead-peer check of one socket: the socket's own settings, and when they come back.
// Its fields are under pathSockets, but for kind, saved and timeout, which do not change.
type deadPeerCheck struct {
	kind    checkKind
	saved   deadPeerSettings // the socket's own, from before the first change, put back at the end
	until   time.Time
	timeout time.Duration
	// Elarni: what the check reads of the socket's TCP state, from the baseline of the last change that armed
	// or renewed the check. Each renewal starts a fresh baseline and the next generation: a poll reads a copy
	// and acts on it, and keeps it, only if no renewal came in between.
	watch      peerWatch
	generation uint64
}

// checkKind tells the two dead-peer checks apart.
type checkKind int

const (
	// checkMoved: a new socket of the same dial would leave from another source, so the socket was left on
	// another network, which may be dead: the short settings, a bounded retransmission where the system
	// can bound it without ending a live peer.
	checkMoved checkKind = iota
	// checkSameSource (Elarni): a new socket would leave from the socket's own source, so its path is most
	// likely the one that worked, but it may have died behind that source (a NAT that dropped the mapping, a
	// gateway that failed over): a check that cannot end a live peer, judged only by what the socket's TCP
	// state shows after it began. Keepalives find an idle receiver's dead peer; a sender's is found where the
	// system tells its retransmissions (Linux, Android, Windows: sameSourceChecked), else by the system's own
	// retransmission limit.
	checkSameSource
)

// socketSet holds the open sockets of the system dialer; under its lock.
type socketSet[S interface {
	comparable
	isOpen() bool
}] struct {
	sync.Mutex
	interval *time.Duration // between two timed sweeps
	all      map[S]struct{}
	swept    int         // sockets left by the last sweep
	sweeper  *time.Timer // the next timed sweep while the set is not empty
	dropped  func(S)     // told of each socket that leaves, or nil
}

func (t *socketSet[S]) addLocked(s S) {
	if t.all == nil {
		t.all = map[S]struct{}{}
	}
	t.all[s] = struct{}{}
	// A sweep each time the set doubled: a constant cost per socket.
	if len(t.all) >= 2*t.swept+64 {
		t.sweepLocked()
	}
	if t.sweeper == nil {
		t.sweeper = time.AfterFunc(*t.interval, t.sweep)
	}
}

func (t *socketSet[S]) removeLocked(s S) bool {
	_, ok := t.all[s]
	delete(t.all, s)
	if ok && t.dropped != nil {
		t.dropped(s)
	}
	return ok
}

// sweepLocked drops the closed sockets.
func (t *socketSet[S]) sweepLocked() {
	for s := range t.all {
		if !s.isOpen() {
			t.removeLocked(s)
		}
	}
	t.swept = len(t.all)
}

func (t *socketSet[S]) sweep() {
	t.Lock()
	defer t.Unlock()
	t.sweepLocked()
	if len(t.all) == 0 {
		t.sweeper = nil
		return
	}
	t.sweeper.Reset(*t.interval)
}

// forget takes the socket out of the set and reports whether it was there: of a change and a dial that
// reconcile it together, one ends it.
func (t *socketSet[S]) forget(s S) bool {
	t.Lock()
	defer t.Unlock()
	return t.removeLocked(s)
}

func (t *socketSet[S]) snapshot() []S {
	t.Lock()
	defer t.Unlock()
	return slices.Collect(maps.Keys(t.all))
}

// openConn returns the socket's connection while it is open.
func openConn[T any, C interface {
	*T
	syscall.Conn
}](weakly weak.Pointer[T]) C {
	conn := C(weakly.Value())
	if conn == nil {
		return nil
	}
	raw, err := conn.SyscallConn()
	if err != nil || raw.Control(func(uintptr) {}) != nil {
		return nil
	}
	return conn
}

var pathSockets = struct {
	socketSet[*pathSocket]
	byTuple map[socketTuple]*pathSocket
}{socketSet: socketSet[*pathSocket]{interval: &pathSweepInterval}}

// pathGeneration counts the network changes, so that a socket whose dial overlapped one is checked too.
var pathGeneration atomic.Uint64

// The dead-peer check of a socket that a network change left on a network still up: a live path answers a
// keepalive or acknowledges data within deadPeerTimeout, a dead one is ended then. The socket's own settings
// come back after deadPeerWindow, which a later change renews. Where the system cannot bound retransmission
// without also ending a live peer that keeps its window shut (Linux), the check reads the socket's TCP state
// every deadPeerPoll instead (deadPeerMonitored).
const (
	deadPeerPoll = time.Second
)

var (
	deadPeerIdle  = 2 * time.Second
	deadPeerCount = 3
	// Keepalive timings for checkSameSource: longer than checkMoved so an idle socket survives a
	// brief stall (such as 3-8 s of Wi-Fi re-association after resume, where Linux probes at once
	// if already idle past TCP_KEEPIDLE), while still ending an unanswered peer within deadPeerWindow
	// (5 probes x 2 s = 10 s on an already-idle socket, up to 15 s on a freshly active one).
	deadPeerSameSourceIdle     = 5 * time.Second
	deadPeerSameSourceInterval = 2 * time.Second
	deadPeerSameSourceCount    = 5
	deadPeerTimeout            = 6 * time.Second
	deadPeerWindow             = 20 * time.Second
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
	tuple, hasTuple := makeSocketTuple(local, remote)
	s := &pathSocket{conn: weak.Make(tcp), local: local, remote: remote, tuple: tuple, hasTuple: hasTuple, control: dialer.Control, sockopt: sockopt, lost: PathLossFromContext(ctx)}
	if bound, ok := dialer.LocalAddr.(*stdnet.TCPAddr); ok && bound != nil {
		s.bound = &stdnet.UDPAddr{IP: bound.IP, Zone: bound.Zone}
	}
	pathSockets.Lock()
	if pathSockets.byTuple == nil {
		pathSockets.byTuple = map[socketTuple]*pathSocket{}
		pathSockets.dropped = func(s *pathSocket) {
			if s.hasTuple && pathSockets.byTuple[s.tuple] == s {
				delete(pathSockets.byTuple, s.tuple)
			}
		}
	}
	if s.hasTuple {
		pathSockets.byTuple[s.tuple] = s
	}
	pathSockets.addLocked(s)
	pathSockets.Unlock()
	// The dial may have connected on the path a change since left: the check of that change may have
	// missed it.
	if pathGeneration.Load() != generation {
		requestPathCheck(s)
	}
}

func (s *pathSocket) open() *stdnet.TCPConn { return openConn(s.conn) }
func (s *pathSocket) isOpen() bool          { return s.open() != nil }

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
// is down where the system does not send from such an address (downAddressSends).
func (l localAddresses) gone(address *stdnet.TCPAddr) bool {
	if l.listed {
		if up, ok := l.up[addressKey(address.IP, address.Zone)]; ok {
			// Elarni: on Linux and Android a socket from an address still assigned to an interface that is
			// down may still carry traffic by another route: the probe and its check judge it, not this.
			return !up && !downAddressSends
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
			sockets = pathSockets.snapshot()
		}
		checkPathSockets(sockets)
	}
}

// checkPathSockets runs after a network change: a socket to this host's own address is left alone
// (Elarni), one whose source address is gone ends at once (on Linux and Android, an address still assigned
// to an interface that is down is not gone: Elarni), one whose server a new socket would now reach
// from another address gets a dead-peer check, one whose server no route reaches now is held with its own
// settings until a change with a route judges it (Elarni), and one whose source a new socket would get too
// gets the check that cannot end a live peer where the system tells enough (sameSourceChecked), else its
// own settings.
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
	var cut, checked, offline int
	for _, s := range sockets {
		conn := s.open()
		if conn == nil {
			pathSockets.forget(s)
			continue
		}
		// Elarni: a socket to this host's own address never leaves the host: neither its interface going down
		// nor another network taking the route ends or checks it.
		if peerOnThisHost(addresses, s.remote) {
			continue
		}
		if addresses.gone(s.local) {
			if s.cut(conn) {
				cut++
			}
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
		if result.err != nil {
			// A probe that failed for another reason than a missing route (no descriptor left, a controller
			// refusing) tells nothing of the path.
			if !noRoute(result.err) {
				continue
			}
			// Elarni: no route at all, the seconds without any network. Nothing can answer a check now, and
			// the socket may carry on with its tuple once a network is back: it is held as offline with its
			// own settings (a check that runs ends), and the next change with a route judges it afresh.
			s.disarm(conn)
			offline++
			continue
		}
		kind := checkMoved
		if sameSource(result.source, s.local) {
			if !sameSourceChecked {
				// Elarni: back on its own source, a socket left on another network at an earlier change gets
				// its own settings back.
				s.disarm(conn)
				continue
			}
			kind = checkSameSource
		}
		if s.checkDeadPeer(conn, kind) {
			checked++
		}
	}
	if cut != 0 || checked != 0 || offline != 0 {
		errors.LogInfo(context.Background(), "network change: ended ", cut, " connections whose address is gone, checking ", checked, ", holding ", offline, " without a route")
	}
}

// cut ends a socket whose path is gone. Its session learns first, so the app gets a reset rather than the
// FIN the end of the outbound would give it; the close is abortive also when the session makes it.
func (s *pathSocket) cut(conn *stdnet.TCPConn) bool {
	if !pathSockets.forget(s) {
		return false
	}
	conn.SetLinger(0) // nothing will acknowledge a FIN: the system need not keep the socket for it
	if s.lost != nil {
		s.lost()
	}
	conn.Close()
	return true
}

// checkDeadPeer arms the dead-peer check of kind, or renews the one that runs, and reports whether it did.
func (s *pathSocket) checkDeadPeer(conn *stdnet.TCPConn, kind checkKind) bool {
	pathSockets.Lock()
	defer pathSockets.Unlock()
	until := time.Now().Add(deadPeerWindow)
	if check := s.check; check != nil {
		if check.kind == kind {
			// Elarni: reset the evidence baseline only when the socket showed recovery (an ACK or
			// no active loss); keeping the existing baseline while unacknowledged data remains
			// stalled prevents repeated network changes (e.g. a flapping interface) from resetting
			// the clock indefinitely. The saved settings stay the socket's own.
			if raw, err := conn.SyscallConn(); err == nil {
				raw.Control(func(fd uintptr) {
					if check.watch.renew(fd, time.Now()) {
						check.generation++
					}
				})
			}
			check.until = until
			return true
		}
		// The socket's source was a new socket's at an earlier change and now it is not, or (Elarni) the
		// socket is back on its own source, its original path most likely back too: its own settings back,
		// then the check the change calls for.
		s.disarmLocked(conn)
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	check := &deadPeerCheck{kind: kind, until: until, timeout: deadPeerTimeout}
	armErr := raw.Control(func(fd uintptr) {
		if check.saved, err = armDeadPeer(fd, kind); err == nil {
			check.watch = newPeerWatch(fd, kind)
		}
	})
	if armErr != nil || err != nil {
		return false
	}
	s.check = check
	go s.watchDeadPeer(check)
	return true
}

// disarm ends the check that runs, if one does, and puts the socket's own settings back.
func (s *pathSocket) disarm(conn *stdnet.TCPConn) {
	pathSockets.Lock()
	defer pathSockets.Unlock()
	s.disarmLocked(conn)
}

// disarmLocked is disarm under pathSockets. The check's watcher sees that it no longer runs and stops.
func (s *pathSocket) disarmLocked(conn *stdnet.TCPConn) {
	check := s.check
	if check == nil {
		return
	}
	s.check = nil
	if raw, err := conn.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) { check.saved.restore(fd) })
	}
}

// watchDeadPeer ends the check when its window ends (not while a loss episode the check reads goes on) or
// the socket closes, and, where the check reads the TCP state, ends the socket whose peer went silent. It
// stops when the check was disarmed or replaced, which put the settings back.
func (s *pathSocket) watchDeadPeer(check *deadPeerCheck) {
	for {
		pathSockets.Lock()
		if s.check != check {
			pathSockets.Unlock()
			return
		}
		wait := time.Until(check.until)
		if wait <= 0 && check.watch.lossContinues() {
			// Elarni: a sender whose loss episode goes on with no ACK, the evidence not yet conclusive: the
			// check goes on until it is, an ACK ends the episode or the socket closes.
			check.until = time.Now().Add(deadPeerPoll)
			wait = deadPeerPoll
		}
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
		pathSockets.Lock()
		if s.check != check {
			pathSockets.Unlock()
			return
		}
		if conn == nil {
			s.check = nil
			pathSockets.Unlock()
			return
		}
		generation, watch := check.generation, check.watch
		pathSockets.Unlock()
		silent := s.silent(conn, &watch, check.timeout)
		if hook := pathPollRead.Load(); hook != nil {
			(*hook)(silent)
		}
		pathSockets.Lock()
		if s.check != check {
			pathSockets.Unlock()
			return // disarmed or replaced while the state was read: the route went, or the path changed again
		}
		if check.generation != generation {
			// Elarni: a later change renewed the check while the state was read: what was read belongs to the
			// path before it, the fresh baseline decides.
			pathSockets.Unlock()
			continue
		}
		check.watch = watch
		if !silent {
			pathSockets.Unlock()
			continue
		}
		s.check = nil
		pathSockets.Unlock()
		errors.LogInfo(context.Background(), "network change: ended a connection whose server stopped answering")
		s.cut(conn)
		return
	}
}

// pathPollRead, when set (tests), runs after a check's poll read the socket's TCP state and before the poll
// acts on what it read.
var pathPollRead atomic.Pointer[func(silent bool)]

// silent reads the socket's TCP state into watch, a copy of its check's.
func (s *pathSocket) silent(conn *stdnet.TCPConn, watch *peerWatch, timeout time.Duration) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	silent := false
	raw.Control(func(fd uintptr) { silent = watch.silent(fd, timeout, time.Now()) })
	return silent
}

// silentPeer decides from a socket's TCP state that its peer is gone: three retransmissions of the same data
// unanswered (the system's own threshold for a bad path, tcp_retries1) or two probes, and no ACK for the
// check's timeout. A live peer that keeps its window shut answers each window probe, which clears the count.
func silentPeer(retransmits, probes uint8, sinceAck, timeout time.Duration) bool {
	return sinceAck >= timeout && (retransmits >= 3 || probes >= 2)
}

// freshEvidence is silentPeer for checkSameSource (Linux, Android), from what happened after the check
// began: the retransmissions a gap without any route left unanswered, before the route came back, are not
// evidence against the peer, nor is the time since its last ACK before the check.
type freshEvidence struct {
	since               time.Time
	retransmits, probes uint8 // the system's counts when the check began, 0 once an ACK cleared them
	last                uint8 // the retransmission count at the last reading
	// Elarni: a sender already in backoff when the check began retransmits too rarely to give three fresh
	// retransmissions in the check's window. While that loss episode goes on, two suffice, and the episode
	// keeps the check going past its window (lossContinues).
	backedOff bool // the episode the check began in had three retransmissions (tcp_retries1) or more
	acked     bool // the retransmission count fell since the check began: an ACK ended the loss episode
}

func newFreshEvidence(retransmits, probes uint8, since time.Time) freshEvidence {
	return freshEvidence{since: since, retransmits: retransmits, probes: probes, last: retransmits, backedOff: retransmits >= 3}
}

// lossContinues reports a loss episode with no ACK since the check began: the one the check began in, or
// the first one in it. The check goes on until the evidence is conclusive or an ACK ends the episode.
func (e *freshEvidence) lossContinues() bool { return !e.acked && e.last > 0 }

// renew resets the baseline on a same-kind check renewal only when an ACK arrived or no active
// loss episode is ongoing; while unacknowledged retransmissions continue with no ACK, the baseline
// is kept so flapping changes cannot postpone the dead-peer verdict forever.
func (e *freshEvidence) renew(retransmits, probes uint8, sinceAck time.Duration, now time.Time) bool {
	if e.acked || retransmits < e.last || retransmits < e.retransmits || (retransmits == 0 && probes == 0) || sinceAck < now.Sub(e.since) {
		*e = newFreshEvidence(retransmits, probes, now)
		return true
	}
	return false
}

func (e *freshEvidence) silent(retransmits, probes uint8, sinceAck, timeout time.Duration, now time.Time) bool {
	// Only an ACK lowers the system's count.
	if retransmits < e.last {
		e.acked = true
	}
	e.last = retransmits
	// An ACK clears the system's counts: all that follows is fresh.
	if retransmits < e.retransmits {
		e.retransmits = 0
	}
	if probes < e.probes {
		e.probes = 0
	}
	if e.backedOff && !e.acked && retransmits-e.retransmits >= 2 {
		return min(sinceAck, now.Sub(e.since)) >= timeout
	}
	return silentPeer(retransmits-e.retransmits, probes-e.probes, min(sinceAck, now.Sub(e.since)), timeout)
}

// senderSample is what Windows tells of a socket's sending (SIO_TCP_INFO).
type senderSample struct {
	bytesIn  uint64 // received from the peer
	acked    int64  // sent and acknowledged: bytes out, less those retransmitted and those in flight
	inFlight uint32 // sent and not acknowledged
	window   uint32 // the peer's receive window
	dupAcks  uint32 // duplicate ACKs received
	timeouts uint32 // retransmission timeout episodes
	retrans  uint32 // bytes retransmitted
}

// senderEvidence decides for checkSameSource on Windows that a sender's peer is gone: data in flight, a
// retransmission (a new timeout episode, or more bytes retransmitted) since the peer was last heard or
// nothing was in flight, and no sign of the peer (an ACK that acknowledges data, a duplicate ACK, data
// received) for the check's timeout. Elarni: a timeout the peer recovered from is no evidence against data
// sent later, and a check that began inside a timeout episode counts the retransmissions that go on in it.
// A peer that keeps its window shut (a window of 0) is never judged: the system's window probes keep it.
// An idle receiver has nothing in flight: its keepalives decide. Where none of this can be read, a sender
// waits for the system's own retransmission limit.
type senderEvidence struct {
	last     senderSample
	timeouts uint32    // the timeout episodes when the peer was last heard or nothing was in flight
	retrans  uint32    // the bytes retransmitted then
	heard    time.Time // then: the check's start, the last sample that showed the peer or had nothing in flight
}

func newSenderEvidence(sample senderSample, at time.Time) senderEvidence {
	return senderEvidence{last: sample, timeouts: sample.timeouts, retrans: sample.retrans, heard: at}
}

// renew resets the baseline only when the peer was heard or nothing is in flight; while unacknowledged
// data remains stalled with no sign of the peer, the existing baseline is kept across flapping changes.
func (e *senderEvidence) renew(now senderSample, at time.Time) bool {
	heard := now.bytesIn != e.last.bytesIn || now.acked > e.last.acked || now.dupAcks != e.last.dupAcks
	if heard || now.inFlight == 0 || e.last.inFlight == 0 {
		*e = newSenderEvidence(now, at)
		return true
	}
	e.last = now
	return false
}

func (e *senderEvidence) stalled(now senderSample, timeout time.Duration, at time.Time) bool {
	heard := now.bytesIn != e.last.bytesIn || now.acked > e.last.acked || now.dupAcks != e.last.dupAcks
	e.last = now
	// The peer answered, or nothing waits for it: the next transmission starts the clock afresh.
	if heard || now.inFlight == 0 {
		e.timeouts, e.retrans, e.heard = now.timeouts, now.retrans, at
		return false
	}
	return now.window > 0 && (now.timeouts != e.timeouts || now.retrans != e.retrans) && at.Sub(e.heard) >= timeout
}

// peerOnThisHost reports a peer whose address is this host's own, on any interface, up or down: the
// system delivers the packets inside the host. Without a listing (Android) it cannot tell.
var peerOnThisHost = func(addresses localAddresses, remote *stdnet.TCPAddr) bool {
	if remote.IP.IsLoopback() {
		return true
	}
	if !addresses.listed {
		return false
	}
	_, ok := addresses.up[addressKey(remote.IP, remote.Zone)]
	return ok
}

// StreamRouteState returns how to read the route state of conn's TCP socket, one the system dialer opened
// (through wrappers that report its addresses, such as TLS): a socket of the same dial, to the same server
// from the same source with the same options, the probe the socket's own check after a change takes.
// Unknown for a connection the system dialer did not open (a dialer proxy). Elarni: XHTTP/2's connection
// check waits through a gap without any network, as its TCP socket does.
func StreamRouteState(conn stdnet.Conn) func() RouteState {
	unknown := func() RouteState { return RouteUnknown }
	local, _ := conn.LocalAddr().(*stdnet.TCPAddr)
	remote, _ := conn.RemoteAddr().(*stdnet.TCPAddr)
	tuple, ok := makeSocketTuple(local, remote)
	if !ok {
		return unknown
	}
	pathSockets.Lock()
	found := pathSockets.byTuple[tuple]
	pathSockets.Unlock()
	if found == nil || found.open() == nil {
		return unknown
	}
	server := &stdnet.UDPAddr{IP: found.remote.IP, Port: found.remote.Port, Zone: found.remote.Zone}
	var src net.Address
	if found.bound != nil {
		src = net.IPAddress(found.bound.IP)
	}
	sockopt := found.sockopt
	return func() RouteState { return RouteStateOf(server, src, sockopt) }
}
