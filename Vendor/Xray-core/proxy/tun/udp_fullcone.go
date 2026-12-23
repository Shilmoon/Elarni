package tun

import (
	"context"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/xudp"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// udpFlowKey binds a flow to its app socket, so replies from any peer reach the app (full cone) and the
// socket leaves by one outbound socket, with one public port for every peer: an app that asks STUN servers
// for its address and then talks to a peer from the same socket (WebRTC, a game) needs them all to see that
// one port. A DNS datagram's flow also keys on its server (Elarni): routing hijacks port 53 to the DNS
// outbound, which drops anything else, so one socket's DNS and other traffic must not follow whichever
// came first. So does the flow of a FakeDNS name that the rules send another way than the socket's flow
// went (a blocked name, a name for a server): a flow is routed once, by its first datagram.
type udpFlowKey struct{ src, dst net.Destination }

func flowKey(src, dst net.Destination) udpFlowKey {
	if dst.Port == 53 {
		return udpFlowKey{src, dst}
	}
	return udpFlowKey{src: src}
}

// sub-handler specifically for udp connections under main handler
type udpConnectionHandler struct {
	sync.RWMutex

	udpConns map[udpFlowKey]*udpConn
	closed   bool
	// numbers tells the flows of the one app socket served here apart for the server they go to; nil for the TUN,
	// whose flows carry no id.
	numbers *xudp.FlowNumbers

	handleConnection func(conn net.Conn, dest net.Destination)
	writePacket      func(data []byte, src net.Destination, dst net.Destination) error
	// fake reports a FakeDNS address and real looks up the address of its name; both nil without FakeDNS.
	fake func(net.Address) bool
	real func(context.Context, net.Address) (net.Address, error)
	// nameOf is the name FakeDNS gave an address out for, empty without one; nil where numbers is.
	nameOf func(net.Address) string
	// realDomain looks up a literal domain destination (e.g. SOCKS5 ATYP domain) in preferredFamily.
	realDomain func(context.Context, net.Address, net.AddressFamily) (net.Address, error)
	// alike reports whether the rules send what a socket sends to a peer, by its name when it is a FakeDNS
	// address, to the outbound its flow went to; nil when nothing can tell, and every peer then stays in
	// the socket's flow.
	alike func(context.Context, *routing_session.FlowRoute, net.Destination) bool
	// checkPeers asks alike for literal IP and domain peers too, not only FakeDNS names and stale
	// flows after a move (TUN and SocketFlows on Apple SOCKS5 UDP associations).
	checkPeers bool
	// noteQUIC reads the QUIC connection that packets, all that src has sent to its new peer dst, begin, for alike
	// to know its name; true asks for the rest of its ClientHello. nil when nothing reads names.
	noteQUIC func(src, dst net.Destination, packets buf.MultiBuffer) bool
	// moves is the router's F5 routeGeneration (or legacy Moves), and inUse a context for one
	// decision by what is in use now, the server, its rules, policy selections and DNS, with that
	// generation (udp_moves.go); nil when the tunnel never moves.
	moves func() uint64
	inUse func() (context.Context, uint64)
	// owner starts the lookup of the app that owns a new flow's socket, nil where routing asks itself
	// (udp_owner.go).
	owner func(src, dst net.Destination) *net.SocketOwner
	clock func() time.Time // time.Now unless a test sets it
	// pending holds datagrams for new peers whose routing decision is currently settling in
	// checkPeers mode, keyed by (src, dst); guarded by RWMutex. socketPending bounds concurrent
	// settlements per socket src.
	pending       map[udpFlowKey]*pendingPeer
	socketPending map[net.Destination]int
}

func newUdpConnectionHandler(handleConnection func(conn net.Conn, dest net.Destination), writePacket func(data []byte, src net.Destination, dst net.Destination) error) *udpConnectionHandler {
	handler := &udpConnectionHandler{
		udpConns:         make(map[udpFlowKey]*udpConn),
		handleConnection: handleConnection,
		writePacket:      writePacket,
	}

	return handler
}

// HandlePacket handles UDP packets coming from tun, to forward to the dispatcher
// this custom handler support FullCone NAT of returning packets, binding connection only by the source addr:port
func (u *udpConnectionHandler) HandlePacket(src net.Destination, dst net.Destination, data *buf.Buffer) {
	data.UDP = &dst
	key, own := flowKey(src, dst), udpFlowKey{src, dst}
	if u.checkPeers && u.alike != nil && key != own {
		u.handlePeerPacket(key, own, src, dst, data)
		return
	}
	u.RLock()
	if u.closed {
		u.RUnlock()
		data.Release()
		return
	}
	if key != own && u.udpConns[own] != nil {
		key = own // this destination has a flow of its own
	}
	if conn, found := u.udpConns[key]; found {
		if conn.owner != nil {
			// The next DNS query may be another app's (Elarni: udp_owner.go).
			u.RUnlock()
			u.joinOwned(key, src, dst, data)
			return
		}
		queued, retired, apart := conn.take(dst, data)
		if !retired && !apart {
			if !queued {
				errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " original ", conn.dst.NetAddr(), " > queue full")
				data.Release()
			}
			u.RUnlock()
			return
		}
	}
	u.RUnlock()

	u.Lock()
	defer u.Unlock()
	if key != own && u.udpConns[own] != nil {
		key = own
	}
	u.place(key, src, dst, data)
}

// place hands a datagram to the flow with key, which it starts when there is none; u is locked.
func (u *udpConnectionHandler) place(key udpFlowKey, src, dst net.Destination, data *buf.Buffer) {
	u.placeAfter(key, src, dst, data, nil)
}

// placeAfter is place for a datagram that may start the socket's flow after former (udp_moves.go).
func (u *udpConnectionHandler) placeAfter(key udpFlowKey, src, dst net.Destination, data *buf.Buffer, former *udpConn) {
	if u.closed {
		data.Release()
		return
	}
	for {
		conn, found := u.udpConns[key]
		if !found {
			conn = &udpConn{handler: u, queue: newPacketQueue(udpQueueLimit), key: key, src: src, dst: dst, owner: u.ownerOf(src, dst)}
			if dst.Port == 53 {
				conn.done, conn.retire = conn.answered, conn.retireAnswered
			}
			if u.alike != nil && !key.dst.IsValid() {
				conn.route = routing_session.NewFlowRoute()
			}
			if u.moves != nil {
				conn.confirmed.Store(u.moves())
			}
			if former != nil && former.key == key {
				conn.follow(former)
			}
			if u.numbers != nil {
				// a DNS flow, which no peer needs to find at its port again
				conn.number = xudp.NewFlowNumber()
			}
			u.udpConns[key] = conn
		}
		// queue the packet for the reader of the connection, or discard it
		queued, retired, apart := conn.take(dst, data)
		if apart {
			// The rules send this name another way than the socket's flow went: it gets its own (Elarni).
			key = udpFlowKey{src, dst}
			continue
		}
		if retired {
			// Admission replaced this flow and its session is ending: the datagram starts a new one (Elarni).
			delete(u.udpConns, key)
			conn.evict()
			continue
		}
		if !queued {
			errors.LogDebug(context.Background(), "drop udp with size ", data.Len(), " to ", dst.NetAddr(), " original ", conn.dst.NetAddr(), " > queue full 2")
			data.Release()
		}
		if !found {
			// Started after its first datagram is queued and counted, so admission never takes it for answered.
			go u.handleConnection(conn, dst)
		}
		return
	}
}

// Close ends every flow when the stack stops (Elarni): their readers would otherwise wait out the idle timeout.
func (u *udpConnectionHandler) Close() {
	u.Lock()
	defer u.Unlock()
	u.closed = true
	for key := range u.udpConns {
		// with the socket's former flows, which still have their peers (udp_moves.go)
		u.endFlowsLocked(key)
	}
	for key, entry := range u.pending {
		delete(u.pending, key)
		buf.ReleaseMulti(entry.held)
		entry.held = nil
	}
	clear(u.socketPending)
}

func (u *udpConnectionHandler) connectionFinished(conn *udpConn) {
	u.Lock()
	conn.over.Store(true)
	if u.numbers != nil && !conn.finished && !conn.key.dst.IsValid() {
		first, names := conn.dst, conn.names.Load() // all that is kept of the flow
		u.numbers.End(conn.number, first, func(peer net.Destination) bool {
			return hasPeer(first, names, peer, false) || hasPeer(first, names, peer, true)
		})
	}
	conn.finished = true
	if conn.route != nil {
		conn.route.End()
	}
	// Close runs twice per flow; a newer conn may already own this key, or conn may sit inside the
	// socket's flow chain. Unlink any closed flows so expired flows release memory immediately.
	u.pruneFlowChainLocked(conn.key)
	u.Unlock()
	// Also of a former or evicted flow: cancel any active dispatch context and release unread
	// queued buffers immediately.
	conn.cancelDispatch()
	conn.queue.closeAndDiscard()
}

// udp connection abstraction
type udpConn struct {
	activity
	handler *udpConnectionHandler

	queue *packetQueue
	key   udpFlowKey
	src   net.Destination
	dst   net.Destination
	// datagrams from the app minus datagrams back to it; a DNS flow at zero has every query answered (Elarni)
	unanswered atomic.Int64
	// the FakeDNS addresses the app talks to besides dst; nil until it sends to one, or by a literal address
	// to the host of dst's name (Elarni)
	names atomic.Pointer[fakeNames]
	// where the dispatcher notes this flow's route, for a socket's flow whose names are checked against it
	route *routing_session.FlowRoute
	// The move of the tunnel the flow was routed under, or since found to go the way the rules in use
	// send it; the socket's flow before this one, which keeps its peers; and whether this one has ended
	// (Elarni: udp_moves.go).
	confirmed atomic.Uint64
	former    atomic.Pointer[udpConn]
	over      atomic.Bool
	// The app the socket belonged to as the flow began, nil where routing asks itself, and when the
	// socket last sent something and was last asked for its owner, kept by its newest flow (Elarni:
	// udp_owner.go).
	owner        *net.SocketOwner
	heard, asked atomic.Int64
	// number tells the flow from the socket's others at the server (xudp.FlowNumbers), and finished that its
	// outbound has let go of it; the handler's lock guards both, and number is set before the flow is served.
	number   uint64
	finished bool
	// earlier are the ended flows that had the number, whose peers the server's answers can be from.
	earlier xudp.EarlierFlows
	// Dispatch context cancellation attached by Handler.serve / SocketFlows.Open so LRU eviction
	// or handler Close terminates blocked outbounds (e.g. blackhole) promptly.
	cancelMu sync.Mutex
	cancel   context.CancelFunc
	canceled bool
}

// attachCancel binds the flow's dispatch context cancel func. It returns false (and invokes cancel
// immediately) if the flow was already evicted or closed before serve started.
func (c *udpConn) attachCancel(cancel context.CancelFunc) bool {
	c.cancelMu.Lock()
	already := c.canceled
	if !already {
		c.cancel = cancel
	}
	c.cancelMu.Unlock()
	if already {
		if cancel != nil {
			cancel()
		}
		return false
	}
	return true
}

// cancelDispatch marks the flow canceled and invokes any attached dispatch context cancel func.
func (c *udpConn) cancelDispatch() {
	c.cancelMu.Lock()
	c.canceled = true
	cancel := c.cancel
	c.cancel = nil
	c.cancelMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// evict terminates an evicted or closed flow, canceling its dispatch context, discarding and
// releasing any unread queued buffers, and signaling any route waiters.
func (c *udpConn) evict() {
	c.over.Store(true)
	c.former.Store(nil)
	c.cancelDispatch()
	c.queue.closeAndDiscard()
	if c.route != nil {
		c.route.End()
	}
}

// fakeNames turns the FakeDNS addresses one flow talks to, other than its first destination, into the
// addresses of their names and back (Elarni). The flow is routed and opened for its first destination,
// whose name the dispatcher and the outbound restore; any other fake address would reach the outbound as
// 198.18.x.x. A flow of its own for each of them sent every name from another outbound socket, so the
// app's one socket had a public port per name and one more for its peers, and nobody could reach it at the
// port a STUN server reported. Here the names the rules send to this flow's outbound stay in the flow and
// are looked up by this core's DNS, as the app's own lookup would be without FakeDNS. A name the rules
// send elsewhere keeps a flow of its own, with its own route: one socket cannot leave by two outbounds
// from one port. An outbound that notes in the flow's route the address it resolved the first destination
// to leaves replies from that address as they are, and appPeer gives them back the first destination's
// address by port: another name or a literal peer of the app can live on that host too. Literal peers
// keep their own set so they are noted even before the first name resolves and outside the fake-name cap.
type fakeNames struct {
	sync.Mutex
	remoteFirst net.Address               // authoritative remote reply IP latched on c.dst.Port when FlowRoute.Resolved() is nil
	remotePorts map[net.Port]net.Address  // secondary port of c.dst.Address -> latched remote reply IP
	real        map[udpPeer]net.Address   // fake/domain peer -> the address of its name
	fake        map[udpPeer]net.Address   // that address and the port the app sent to -> the address it sent to
	literal     map[udpPeer]struct{}      // literal address and port the app last sent to
	alike       map[udpPeer]bool          // fake/domain address and port -> the rules send it this flow's way
	waiting     map[udpPeer][]*buf.Buffer // datagrams held while that is found out and the name looked up
	// the other peers the flow talks to, and so keeps over a move of the tunnel (udp_moves.go); a new one
	// after a move waits in waiting as a name does
	peers map[udpPeer]struct{}
}

type udpPeer struct {
	address net.Address
	port    net.Port
}

const (
	// fakeNameBacklog bounds the datagrams held for one name while it is settled; more are dropped.
	fakeNameBacklog = 32
	// fakeNameLimit bounds the names one flow keeps; each one over it gets a flow of its own.
	fakeNameLimit = 256
)

// take hands the flow a datagram the app sent to dst. apart says it belongs in a flow of dst's own.
func (c *udpConn) take(dst net.Destination, b *buf.Buffer) (queued, retired, apart bool) {
	if dst == c.dst {
		queued, retired = c.enqueue(b)
		return queued, retired, false
	}
	isFake := c.handler.real != nil && c.handler.fake != nil && c.handler.fake(dst.Address)
	if !isFake && (c.route == nil || c.handler.alike == nil || (!c.handler.checkPeers && c.handler.moves == nil)) {
		if dst.Address.Family().IsIP() {
			c.noteLiteral(dst)
		}
		queued, retired = c.enqueue(b)
		return queued, retired, false
	}
	// A peer of the socket's flow before this one stays with it (udp_moves.go).
	if c.former.Load() != nil {
		if kept, queued := c.formerKeeps(dst, b); kept {
			return queued, false, false
		}
	}
	names := c.loadNames()
	peer := udpPeer{dst.Address, dst.Port}
	names.Lock()
	defer names.Unlock()
	if alike, settled := names.alike[peer]; settled {
		if !alike {
			return false, false, true
		}
		if isFake {
			queued, retired = c.enqueueFor(names, dst, b)
			return queued, retired, false
		}
		c.noteLiteralLocked(names, dst)
		queued, retired = c.enqueue(b)
		return queued, retired, false
	}
	if _, known := names.peers[peer]; known {
		c.noteLiteralLocked(names, dst)
		queued, retired = c.enqueue(b)
		return queued, retired, false
	}
	held, settling := names.waiting[peer]
	if !settling {
		if !isFake && !c.handler.checkPeers && !c.stale() {
			// A new peer of a flow that goes the way of what is in use: the flow's, as its first one is.
			if len(names.peers) < peerLimit {
				names.peers[peer] = struct{}{}
			}
			c.noteLiteralLocked(names, dst)
			queued, retired = c.enqueue(b)
			return queued, retired, false
		}
		if isFake && len(names.alike)+len(names.waiting) >= fakeNameLimit {
			return false, false, true
		}
		if !isFake && len(names.waiting) >= fakeNameLimit {
			return false, false, !c.stale()
		}
	}
	if len(held) >= fakeNameBacklog {
		return false, false, false
	}
	names.waiting[peer] = append(held, b)
	if !settling {
		go c.settle(names, dst, isFake)
	}
	return true, false, false
}

// loadNames returns the flow's fakeNames, which it makes on first use.
func (c *udpConn) loadNames() *fakeNames {
	if names := c.names.Load(); names != nil {
		return names
	}
	c.names.CompareAndSwap(nil, &fakeNames{
		remotePorts: make(map[net.Port]net.Address),
		real:        make(map[udpPeer]net.Address),
		fake:        make(map[udpPeer]net.Address),
		literal:     make(map[udpPeer]struct{}),
		alike:       make(map[udpPeer]bool),
		waiting:     make(map[udpPeer][]*buf.Buffer),
		peers:       make(map[udpPeer]struct{}),
	})
	return c.names.Load()
}

// noteLiteral remembers that the app last sent to dst, an address that is no FakeDNS one, by that address.
// When the flow's first destination is a FakeDNS address, the outbound may resolve it asynchronously (or
// remotely on a proxy outbound) after the app has already sent to a literal peer, so literals are recorded
// even before Resolved() is set and checked against it in appPeer.
func (c *udpConn) noteLiteral(dst net.Destination) {
	if !dst.Address.Family().IsIP() {
		return
	}
	peer := udpPeer{dst.Address, dst.Port}
	var first net.Address
	if c.route != nil {
		first = c.route.Resolved()
	}
	firstIsNamed := (c.handler.fake != nil && c.handler.fake(c.dst.Address)) ||
		(c.dst.Address != nil && c.dst.Address.Family().IsDomain())
	if c.route == nil || (first != nil && dst.Address != first) || (first == nil && !firstIsNamed) {
		if !c.handler.checkPeers {
			if names := c.names.Load(); names != nil {
				names.Lock()
				delete(names.fake, peer)
				names.Unlock()
			}
		}
		return
	}
	names := c.loadNames()
	names.Lock()
	defer names.Unlock()
	c.noteLiteralLocked(names, dst)
}

// noteLiteralLocked updates literal/fake mappings for a literal IP destination; names is locked.
func (c *udpConn) noteLiteralLocked(names *fakeNames, dst net.Destination) {
	if !dst.Address.Family().IsIP() {
		return
	}
	peer := udpPeer{dst.Address, dst.Port}
	if !c.handler.checkPeers {
		delete(names.fake, peer)
	}
	var first net.Address
	if c.route != nil {
		first = c.route.Resolved()
	}
	if first == nil && names.remoteFirst != nil && names.remoteFirst.Family().IsIP() {
		first = names.remoteFirst
	}
	firstIsNamed := (c.handler.fake != nil && c.handler.fake(c.dst.Address)) ||
		(c.dst.Address != nil && c.dst.Address.Family().IsDomain())
	if (first != nil && dst.Address != first) || (first == nil && !firstIsNamed) {
		return
	}
	if _, known := names.literal[peer]; known {
		return
	}
	if first != nil && len(names.literal) >= fakeNameLimit {
		for p := range names.literal {
			if p.address != first {
				delete(names.literal, p)
			}
		}
	}
	if len(names.literal) < fakeNameLimit {
		names.literal[peer] = struct{}{}
	} else {
		errors.LogDebug(context.Background(), "udp literal peer limit reached for ", c.src.NetAddr(), ", not noting ", dst.NetAddr())
	}
}

// settle finds out whether what the app sends to dst (FakeDNS address, literal IP, or domain) belongs
// in this flow and, for FakeDNS addresses, resolves where it goes from it, then passes on the datagrams
// that waited, in order.
func (c *udpConn) settle(names *fakeNames, dst net.Destination, isFake bool) {
	peer := udpPeer{dst.Address, dst.Port}
	// What is in use is read once: the peer is routed, and its name looked up, by one server's rules and
	// DNS, whatever the tunnel moves to meanwhile (udp_moves.go).
	ctx, move := context.Background(), uint64(0)
	if c.handler.inUse != nil {
		ctx, move = c.handler.inUse()
	}
	stale := c.route != nil && c.handler.inUse != nil && move != c.confirmed.Load()
	if c.route != nil && c.handler.alike != nil && (isFake || stale || c.handler.checkPeers) && !c.handler.alike(ctx, c.route, dst) {
		// Under the table's lock no datagram to dst passes the ones that waited on its way to their flow.
		c.handler.Lock()
		defer c.handler.Unlock()
		// Elarni (1.3): re-check stale under the table lock so a concurrent peer that just
		// confirmed c for this move is not evicted by a peer that sampled stale before alike().
		// Only allow the re-check to clear stale; a non-stale peer sampled for an older move
		// must never flip stale=true once another peer has confirmed c for a newer move.
		stale = stale && move != c.confirmed.Load()
		names.Lock()
		held := names.waiting[peer]
		delete(names.waiting, peer)
		if !stale && (isFake || len(names.alike) < fakeNameLimit) {
			names.alike[peer] = false
		}
		names.Unlock()
		key, former := udpFlowKey{c.src, dst}, (*udpConn)(nil)
		if stale {
			// The flow was routed by other rules than are in use, which send this peer another way: it
			// starts the socket's new flow, or joins the one another peer has started.
			key = c.key
			if c.handler.udpConns[key] == c && len(held) != 0 {
				delete(c.handler.udpConns, key)
				former = c
			}
		}
		for _, b := range held {
			c.handler.placeAfter(key, c.src, dst, b, former)
		}
		return
	}
	if stale {
		// Elarni (1.3): serialize confirmation with eviction under c.handler.Lock() so a
		// concurrent non-matching peer cannot evict c after it is confirmed for move, and
		// confirm only while c is still the socket's primary flow.
		c.handler.Lock()
		if c.handler.udpConns[c.key] == c {
			c.confirm(move)
		}
		c.handler.Unlock()
	}
	if !isFake {
		names.Lock()
		defer names.Unlock()
		held := names.waiting[peer]
		delete(names.waiting, peer)
		if len(names.peers) < peerLimit {
			names.peers[peer] = struct{}{}
		}
		c.noteLiteralLocked(names, dst)
		for _, b := range held {
			if queued, _ := c.enqueue(b); !queued {
				b.Release()
			}
		}
		return
	}
	var real net.Address
	var err error
	// The flow's first address at another port needs no lookup: the outbound sends it to the address of its
	// name, and appPeer maps the answers back.
	if dst.Address != c.dst.Address {
		names.Lock()
		real = names.real[peer]
		if real == nil {
			// Legacy !checkPeers reuse: reuse an already-resolved address for another port of the same name.
			for existingPeer, existingIP := range names.real {
				if existingPeer.address == dst.Address && existingIP != nil {
					real = existingIP
					break
				}
			}
		}
		names.Unlock()
		if real == nil {
			real, err = c.handler.real(flowLookupContext(ctx, c), dst.Address)
		}
	}
	names.Lock()
	defer names.Unlock()
	held := names.waiting[peer]
	delete(names.waiting, peer)
	if err != nil {
		// Not remembered: the next datagram asks again.
		errors.LogInfoInner(context.Background(), err, "drop ", len(held), " udp to ", dst.NetAddr(), " from ", c.src.NetAddr())
		buf.ReleaseMulti(held)
		return
	}
	names.alike[peer] = true
	if real != nil {
		if existing := names.real[peer]; existing != nil {
			real = existing
		} else {
			names.real[peer] = real
		}
	}
	for _, b := range held {
		if queued, _ := c.enqueueFor(names, dst, b); !queued {
			b.Release()
		}
	}
}

// enqueueFor queues a datagram the app sent to dst for the resolved address of that peer; names is locked.
func (c *udpConn) enqueueFor(names *fakeNames, dst net.Destination, b *buf.Buffer) (queued, retired bool) {
	real, looked := names.real[udpPeer{dst.Address, dst.Port}]
	if !looked {
		return c.enqueue(b)
	}
	sent := b.UDP
	peer := udpPeer{real, sent.Port}
	if !c.handler.checkPeers {
		names.fake[peer] = dst.Address
		delete(names.literal, peer)
	}
	b.UDP = &net.Destination{Network: net.Network_UDP, Address: real, Port: sent.Port}
	if queued, retired = c.enqueue(b); retired {
		b.UDP = sent // the datagram starts a new flow
	}
	return queued, retired
}

// appPeer returns the address the app knows a peer by (Elarni): the address it sent to at the peer's address
// and port. A reply from the address the outbound resolved the flow's first destination to reaches here as
// it is, and that host may serve the first name, other names and literal peers, each at its own port: at a
// port the app sent to the first destination at, the reply gets the first destination's address; at a port
// it sent to by another name or by the literal address, the address it last sent to; at any other port the
// first destination's again, the name the app knows that host by. When a remote proxy resolves the first
// destination without calling FlowRoute.Resolve, the first genuine reply on the first destination's port
// latches remoteFirst and subsequent restoration applies strictly to replies from remoteFirst so
// same-port unsolicited peers from other IPs retain their real source address.
func (c *udpConn) appPeer(peer net.Destination) net.Destination {
	var first net.Address
	if c.route != nil {
		first = c.route.Resolved()
	}
	atFirst := first != nil && peer.Address == first
	// A proxy outbound (Shadowsocks, Trojan, XUDP, ...) may resolve the flow's first FakeDNS or
	// domain destination remotely and report the real server IP on replies without calling FlowRoute.Resolve.
	firstIsNamed := (c.handler.fake != nil && c.handler.fake(c.dst.Address)) ||
		(c.dst.Address != nil && c.dst.Address.Family().IsDomain())
	remoteFirst := first == nil && firstIsNamed
	p := udpPeer{peer.Address, peer.Port}
	names := c.names.Load()
	if names == nil && remoteFirst {
		names = c.loadNames()
	}
	if names != nil {
		names.Lock()
		defer names.Unlock()
		if atFirst && (peer.Port == c.dst.Port || names.alike[udpPeer{c.dst.Address, peer.Port}]) {
			peer.Address = c.dst.Address
			return peer
		}
		if fake, ok := names.fake[p]; ok {
			peer.Address = fake
			return peer
		}
		if atFirst || remoteFirst {
			if _, ok := names.literal[p]; ok {
				return peer
			}
			if remoteFirst {
				// the server may have given this flow the socket of an earlier one, whose peers answer to it still
				if _, ok := names.peers[p]; ok || c.earlier.Had(peer) {
					return peer
				}
			}
		}
		if remoteFirst {
			if peer.Port == c.dst.Port {
				if names.remoteFirst == nil {
					names.remoteFirst = peer.Address
				}
				if peer.Address == names.remoteFirst {
					peer.Address = c.dst.Address
				}
				return peer
			}
			if names.alike[udpPeer{c.dst.Address, peer.Port}] {
				if names.remotePorts == nil {
					names.remotePorts = make(map[net.Port]net.Address)
				}
				portAddr, ok := names.remotePorts[peer.Port]
				if !ok {
					portAddr = peer.Address
					names.remotePorts[peer.Port] = portAddr
				}
				if peer.Address == portAddr {
					peer.Address = c.dst.Address
				}
				return peer
			}
		}
	}
	if atFirst {
		peer.Address = c.dst.Address
	}
	return peer
}

// retiredFlow in unanswered marks a flow admission replaced; it takes no more datagrams.
const retiredFlow = math.MinInt64 / 2

func (c *udpConn) answered() bool { return c.unanswered.Load() <= 0 }

// retireAnswered claims the flow for replacement while every query has its answer (Elarni).
func (c *udpConn) retireAnswered() bool { return c.unanswered.CompareAndSwap(0, retiredFlow) }

// answer counts n datagrams back to the app; extra replies (duplicates, forged answers) never count
// for queries the app sends later.
func (c *udpConn) answer(n int64) {
	for {
		old := c.unanswered.Load()
		if old <= 0 || c.unanswered.CompareAndSwap(old, max(old-n, 0)) {
			return
		}
	}
}

// enqueue hands a datagram from the app to the flow; queued is false when the queue is full, and retired
// when admission replaced the flow, which then takes nothing.
func (c *udpConn) enqueue(b *buf.Buffer) (queued, retired bool) {
	for {
		n := c.unanswered.Load()
		if n < 0 {
			return false, true
		}
		if c.unanswered.CompareAndSwap(n, n+1) {
			break
		}
	}
	if c.queue.push(b) {
		c.touch()
		return true, false
	}
	// A reply may have counted for this datagram already: a plain decrement would go below zero and
	// read as retired.
	c.answer(1)
	return false, false
}

// ReadMultiBuffer takes the whole backlog: the outbound then frames and encrypts it in one write.
func (c *udpConn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, ok := c.queue.popAll()
	if !ok {
		return nil, io.EOF
	}
	c.touch()
	return mb, nil
}

// Read packets from the connection
func (c *udpConn) Read(p []byte) (int, error) {
	b, ok := c.queue.pop()
	if !ok {
		return 0, io.EOF
	}
	c.touch()
	defer b.Release()
	n := copy(p, b.Bytes())
	if n != int(b.Len()) {
		return 0, io.ErrShortBuffer
	}
	return n, nil
}

func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c.touch()
	c.answer(int64(len(mb)))
	for i, b := range mb {
		dst := c.dst
		if b.UDP != nil {
			if name := b.UDP.Address; !name.Family().IsDomain() {
				dst = c.appPeer(*b.UDP)
			} else if peer, ok := c.earlier.Named(b.UDP.Port, func(address net.Address) bool {
				return address == name || c.handler.nameOf(address) == name.Domain()
			}); ok {
				dst = peer
			} else {
				errors.LogError(context.Background(), "impossible domain packet ", b.UDP, " reply via original target ", dst)
			}
		}
		err := c.handler.writePacket(b.Bytes(), dst, c.src)
		if err != nil {
			buf.ReleaseMulti(mb[i:])
			return err
		}
		b.Release()
	}
	return nil
}

// Write returning packets back
func (c *udpConn) Write(p []byte) (int, error) {
	// sending packets back mean sending payload with source/destination reversed
	c.touch()
	c.answer(1)
	err := c.handler.writePacket(p, c.dst, c.src)
	if err != nil {
		return 0, err
	}

	return len(p), nil
}

func (c *udpConn) Close() error {
	c.handler.connectionFinished(c)

	return nil
}

func (c *udpConn) LocalAddr() net.Addr {
	return c.dst.RawNetAddr()
}

func (c *udpConn) RemoteAddr() net.Addr {
	return c.src.RawNetAddr()
}

func (c *udpConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *udpConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *udpConn) SetWriteDeadline(t time.Time) error {
	return nil
}

// udpQueueLimit bounds the packets waiting for one UDP flow; more are dropped.
const udpQueueLimit = 1024

// packetQueue holds the packets waiting for one UDP flow. Unlike a buffered
// channel of the same bound it only allocates for packets actually queued, so
// the many idle flows kept until the idle timeout cost next to nothing.
type packetQueue struct {
	mu     sync.Mutex
	items  []*buf.Buffer
	limit  int
	notify chan struct{}
	closed bool
}

func newPacketQueue(limit int) *packetQueue {
	return &packetQueue{limit: limit, notify: make(chan struct{}, 1)}
}

// push queues b and reports whether it was accepted.
func (q *packetQueue) push(b *buf.Buffer) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.items) >= q.limit {
		return false
	}
	q.items = append(q.items, b)
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// pop blocks until a packet is queued or the queue is closed and drained.
func (q *packetQueue) pop() (*buf.Buffer, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			b := q.items[0]
			q.items[0] = nil
			q.items = q.items[1:]
			if len(q.items) == 0 {
				q.items = nil
			}
			q.mu.Unlock()
			return b, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		q.mu.Unlock()
		<-q.notify
	}
}

// popAll waits like pop, then takes every queued packet in order.
func (q *packetQueue) popAll() (buf.MultiBuffer, bool) {
	for {
		q.mu.Lock()
		if len(q.items) > 0 {
			mb := buf.MultiBuffer(q.items)
			q.items = nil
			q.mu.Unlock()
			return mb, true
		}
		if q.closed {
			q.mu.Unlock()
			return nil, false
		}
		q.mu.Unlock()
		<-q.notify
	}
}

func (q *packetQueue) close() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.closed {
		q.closed = true
		close(q.notify)
	}
}

// closeAndDiscard closes q and releases any unread queued buffers immediately.
func (q *packetQueue) closeAndDiscard() {
	q.mu.Lock()
	items := q.items
	q.items = nil
	if !q.closed {
		q.closed = true
		close(q.notify)
	}
	q.mu.Unlock()
	buf.ReleaseMulti(items)
}
