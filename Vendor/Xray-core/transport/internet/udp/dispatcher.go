package udp

import (
	"context"
	goerrors "errors"
	"io"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// idleTimeout ends a flow with no datagram in either direction.
var idleTimeout = time.Minute

type ResponseCallback func(ctx context.Context, packet *udp.Packet)

type connEntry struct {
	link   *transport.Link
	timer  *signal.ActivityTimer
	cancel context.CancelFunc
	// Elarni: written by the timer's goroutine, read under the dispatcher's lock.
	closed atomic.Bool
	// Elarni (moves.go): where the core notes the link's routing; the routeGeneration the link was
	// routed under; its first destination (for port-53 and family isolation); whether first is a
	// FakeDNS address and the authoritative remote reply IP latched when FlowRoute.Resolved() is
	// nil; the destinations it carries; per-peer FakeDNS/domain forward & reverse translation maps;
	// literal peers noted on a named-first link; last activity timestamp (for LRU eviction);
	// whether handleInput already finished; whether the outbound has taken its last datagram, so the
	// link only hands over the replies it still has; and the association's previous link. Non-atomic
	// fields are guarded by the dispatcher's lock.
	route       *routing_session.FlowRoute
	move        uint64
	first       net.Destination
	firstFake   bool
	remoteFirst net.Address
	remotePorts map[net.Port]net.Address
	peers       map[net.Destination]struct{}
	real        map[udpPeer]net.Address
	fake        map[udpPeer]net.Address
	literal     map[udpPeer]struct{}
	lastUsed    atomic.Int64
	ended       bool
	spent       bool
	former      *connEntry
	// Elarni: tells the link from the association's others at the server, which may give it the socket and so the
	// answers of the earlier links that had the number.
	number  uint64
	earlier xudp.EarlierFlows
}

// open tells whether the link takes datagrams. Under the dispatcher's lock.
func (c *connEntry) open() bool { return !c.closed.Load() && !c.ended && !c.spent }

func (c *connEntry) touch() { c.lastUsed.Store(time.Now().UnixNano()) }

func (c *connEntry) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.timer != nil {
		c.timer.SetTimeout(0)
	}
	return nil
}

func (c *connEntry) terminate() {
	if c.closed.Swap(true) {
		panic("terminate called more than once")
	}
	c.cancel()
	common.Interrupt(c.link.Reader)
	common.Interrupt(c.link.Writer)
	if c.route != nil {
		c.route.End()
	}
}

type Dispatcher struct {
	sync.RWMutex
	conn       *connEntry
	dispatcher routing.Dispatcher
	callback   ResponseCallback
	callClose  func() error
	closed     bool
	// Elarni: see KeptByReplies.
	repliesOnly bool
	// Elarni: the tunnel's moves, where the dispatcher tells of them (moves.go).
	rules movingRules
	// Elarni: the numbers of the association's links, under the lock.
	numbers xudp.FlowNumbers
	// Elarni: per-peer in-flight settlement serialization and optional FakeDNS/DNS hooks (moves.go).
	settling     map[net.Destination]chan struct{}
	hellos       map[net.Destination]*quicHello
	awaiting     atomic.Int32 // len(hellos), for the datagrams that need not look
	fakeDomainFn func(ctx context.Context, addr net.Address) (domain string, inPool bool)
	resolveIPFn  func(ctx context.Context, domain string, strategy internet.DomainStrategy) (net.Address, error)
}

func NewDispatcher(dispatcher routing.Dispatcher, callback ResponseCallback) *Dispatcher {
	rules, _ := dispatcher.(movingRules)
	return &Dispatcher{
		dispatcher: dispatcher,
		callback:   callback,
		rules:      rules,
	}
}

func errClosed() error { return errors.New("dispatcher is closed") }

// KeptByReplies makes only replies keep the flow, for a caller whose every datagram asks for an
// answer (Elarni). Its flow that gets none for the idle time is ended and the next datagram
// starts a new one, so a relay that went silent is left behind; a flow kept by sending would
// stay on it for as long as the caller asks.
func (v *Dispatcher) KeptByReplies() *Dispatcher {
	v.repliesOnly = true
	return v
}

func (v *Dispatcher) RemoveRay() {
	v.Lock()
	defer v.Unlock()
	v.closed = true
	// Elarni: with the links before the newest (moves.go).
	for link := v.conn; link != nil; {
		next := link.former
		link.former = nil
		link.peers = nil
		link.real = nil
		link.fake = nil
		link.literal = nil
		link.Close()
		link = next
	}
	v.conn = nil
	v.numbers = xudp.FlowNumbers{}
	for peer, hello := range v.hellos {
		buf.ReleaseMulti(v.takeHelloLocked(peer, hello))
	}
}

// getInboundRay is the link the datagram to peer goes by; dest is what its caller routes a new
// link by. Elarni: evaluates new peers per routing policy and preserves compatible full-cone sharing (moves.go).
func (v *Dispatcher) getInboundRay(ctx context.Context, dest, peer net.Destination) (*connEntry, net.Destination, error) {
	return v.resolveLink(ctx, dest, peer)
}

// isolateLinkContext gives each split UDP link its own Outbounds slice, cloned Content, and cloned
// AccessMessage so concurrent links on one association never race on shared per-flow metadata.
func isolateLinkContext(ctx context.Context) context.Context {
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	if content := session.ContentFromContext(ctx); content != nil {
		copied := &session.Content{
			SniffingRequest: content.SniffingRequest,
			Attributes:      maps.Clone(content.Attributes),
			SkipDNSResolve:  content.SkipDNSResolve,
		}
		ctx = session.ContextWithContent(ctx, copied)
	}
	if msg := log.AccessMessageFromContext(ctx); msg != nil {
		copied := *msg
		ctx = log.ContextWithAccessMessage(ctx, &copied)
	}
	return ctx
}

// open starts the association's newest link, routed as a connection to dest, with former the
// one before it. Holds the lock.
func (v *Dispatcher) open(ctx context.Context, dest net.Destination, firstFake bool, former *connEntry) (*connEntry, error) {
	errors.LogInfo(ctx, "establishing new connection for ", dest)

	// The link that had dest can have closed since the caller looked: its number is free now.
	entry := &connEntry{first: dest, firstFake: firstFake, former: v.kept(former)}
	entry.touch()
	entry.number, entry.earlier = v.numbers.Take(dest)
	ctx = session.ContextWithUDPFlow(isolateLinkContext(ctx), entry.number)
	if v.rules != nil {
		// Read before the link is routed: a route change in between keeps the link conservative.
		entry.move = v.routeGeneration()
		entry.route = routing_session.NewFlowRoute()
		ctx = routing_session.ContextWithFlowRoute(ctx, entry.route)
	}
	ctx, cancel := context.WithCancel(ctx)

	link, err := v.dispatcher.Dispatch(ctx, dest)
	if err != nil {
		cancel()
		if entry.route != nil {
			entry.route.End()
		}
		v.numbers.End(entry.number, dest, func(peer net.Destination) bool { return peer == dest })
		return nil, errors.New("failed to dispatch request to ", dest).Base(err)
	}
	entry.link, entry.cancel = link, cancel

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, idleTimeout)
	v.conn = v.kept(entry)
	go handleInput(ctx, v, entry, dest, v.callback)
	return entry, nil
}

// linkFinished unlinks an ended/expired link immediately to free its peer map and notifies
// callClose when no other link of the association remains open.
func (v *Dispatcher) linkFinished(ended *connEntry) {
	v.Lock()
	ended.ended = true
	v.forget(ended)
	v.conn = v.kept(v.conn)
	others := v.conn != nil
	callClose := v.callClose
	v.Unlock()
	if !others && callClose != nil {
		_ = callClose()
	}
}

func (v *Dispatcher) replySource(ctx context.Context, conn *connEntry, dest, peer net.Destination) net.Destination {
	if peer.Address == nil {
		return peer
	}
	if peer.Address.Family().IsDomain() {
		if first, ok := conn.earlier.Named(peer.Port, func(address net.Address) bool {
			name, _ := v.lookupFakeDNS(ctx, address)
			return name == peer.Address.Domain()
		}); ok {
			return first
		}
		return peer
	}
	var first net.Address
	if conn.route != nil {
		first = conn.route.Resolved()
	}
	atFirst := first != nil && peer.Address == first
	v.RLock()
	firstIsNamed := conn.firstFake || (dest.Address != nil && dest.Address.Family().IsDomain())
	remoteFirst := first == nil && firstIsNamed
	p := udpPeer{peer.Address, peer.Port}
	if atFirst && (peer.Port == dest.Port || conn.has(net.UDPDestination(dest.Address, peer.Port))) {
		v.RUnlock()
		peer.Address = dest.Address
		return peer
	}
	if orig, ok := conn.fake[p]; ok {
		v.RUnlock()
		peer.Address = orig
		return peer
	}
	if atFirst || remoteFirst {
		if _, ok := conn.literal[p]; ok {
			v.RUnlock()
			return peer
		}
		if conn.has(peer) || (remoteFirst && conn.earlier.Had(peer)) {
			v.RUnlock()
			return peer
		}
	}
	if remoteFirst {
		if peer.Port == dest.Port {
			if conn.remoteFirst != nil {
				match := peer.Address == conn.remoteFirst
				v.RUnlock()
				if match {
					peer.Address = dest.Address
				}
				return peer
			}
			v.RUnlock()
			v.Lock()
			// Recheck secondary peer maps under write lock before latching remoteFirst.
			if orig, ok := conn.fake[p]; ok {
				v.Unlock()
				peer.Address = orig
				return peer
			}
			if _, ok := conn.literal[p]; ok || conn.has(peer) {
				v.Unlock()
				return peer
			}
			if conn.remoteFirst == nil {
				conn.remoteFirst = peer.Address
			}
			match := peer.Address == conn.remoteFirst
			v.Unlock()
			if match {
				peer.Address = dest.Address
			}
			return peer
		}
		if conn.has(net.UDPDestination(dest.Address, peer.Port)) {
			if portAddr, ok := conn.remotePorts[peer.Port]; ok {
				match := peer.Address == portAddr
				v.RUnlock()
				if match {
					peer.Address = dest.Address
				}
				return peer
			}
			v.RUnlock()
			v.Lock()
			if orig, ok := conn.fake[p]; ok {
				v.Unlock()
				peer.Address = orig
				return peer
			}
			if _, ok := conn.literal[p]; ok || conn.has(peer) {
				v.Unlock()
				return peer
			}
			if conn.ended {
				v.Unlock()
				return peer
			}
			if conn.remotePorts == nil {
				conn.remotePorts = make(map[net.Port]net.Address)
			}
			portAddr, ok := conn.remotePorts[peer.Port]
			if !ok {
				portAddr = peer.Address
				conn.remotePorts[peer.Port] = portAddr
			}
			match := peer.Address == portAddr
			v.Unlock()
			if match {
				peer.Address = dest.Address
			}
			return peer
		}
	}
	v.RUnlock()
	return peer
}

func (v *Dispatcher) Dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) {
	// TODO: Add user to destString
	errors.LogDebug(ctx, "dispatch request to: ", destination)

	// Elarni: a full cone caller hands every datagram over with the first destination of its
	// socket; the datagram's own is the one the socket sends to.
	peer := destination
	if payload.UDP != nil {
		peer = *payload.UDP
	}
	packets := v.awaitHello(ctx, peer, payload)
	if packets == nil {
		return
	}
	conn, translated, err := v.getInboundRay(ctx, destination, peer)
	if err != nil {
		errors.LogInfoInner(ctx, err, "failed to get inbound")
		buf.ReleaseMulti(packets)
		return
	}
	for _, payload := range packets {
		if translated.IsValid() {
			// Always give the buffer its own Destination copy so downstream EndpointOverrideReader
			// mutations cannot race with callers (e.g. SOCKS/Shadowsocks) reading their saved *dest.
			own := translated
			payload.UDP = &own
		} else if payload.UDP != nil {
			dstCopy := *payload.UDP
			payload.UDP = &dstCopy
		}
	}
	outputStream := conn.link.Writer
	if outputStream == nil {
		buf.ReleaseMulti(packets)
		return
	}
	if err := outputStream.WriteMultiBuffer(packets); err != nil {
		errors.LogInfoInner(ctx, err, "failed to write first UDP payload")
		// Elarni: the outbound has ended, and its last replies may still wait for handleInput, which ends
		// the link after them; closing it here dropped them. The idle time ends it if the outbound does not.
		v.Lock()
		conn.spent = true
		v.Unlock()
		return
	}
	conn.touch()
	// Elarni: only replies kept the flow, so one that sends without an answer for a minute (an
	// upload, a telemetry or log stream) was ended under the sender and went on from a new port.
	if !v.repliesOnly {
		conn.timer.Update()
	}
}

func handleInput(ctx context.Context, v *Dispatcher, conn *connEntry, dest net.Destination, callback ResponseCallback) {
	defer func() {
		conn.Close()
		v.linkFinished(conn)
	}()

	input := conn.link.Reader
	timer := conn.timer

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}

		mb, err := input.ReadMultiBuffer()
		if err != nil {
			if !goerrors.Is(err, io.EOF) {
				errors.LogInfoInner(ctx, err, "failed to handle UDP input")
			}
			return
		}
		timer.Update()
		conn.touch()
		for _, b := range mb {
			src := dest
			if b.UDP != nil {
				src = v.replySource(ctx, conn, dest, *b.UDP)
				if src != *b.UDP {
					b.UDP = &src
				}
			}
			callback(ctx, &udp.Packet{
				Payload: b,
				Source:  src,
			})
		}
	}
}

type dispatcherConn struct {
	dispatcher *Dispatcher
	cache      chan *udp.Packet
	done       *done.Instance
	ctx        context.Context
}

func DialDispatcher(ctx context.Context, dispatcher routing.Dispatcher) (net.PacketConn, error) {
	c := &dispatcherConn{
		cache: make(chan *udp.Packet, 16),
		done:  done.New(),
		ctx:   ctx,
	}

	d := &Dispatcher{
		dispatcher: dispatcher,
		callback:   c.callback,
		callClose:  c.Close,
	}
	d.rules, _ = dispatcher.(movingRules)
	c.dispatcher = d
	return c, nil
}

func (c *dispatcherConn) callback(ctx context.Context, packet *udp.Packet) {
	select {
	case <-c.done.Wait():
		packet.Payload.Release()
		return
	case c.cache <- packet:
	default:
		packet.Payload.Release()
		return
	}
}

func (c *dispatcherConn) ReadFrom(p []byte) (int, net.Addr, error) {
	var packet *udp.Packet
s:
	select {
	case <-c.done.Wait():
		select {
		case packet = <-c.cache:
			break s
		default:
			return 0, nil, io.EOF
		}
	case packet = <-c.cache:
	}
	return copy(p, packet.Payload.Bytes()), &net.UDPAddr{
		IP:   packet.Source.Address.IP(),
		Port: int(packet.Source.Port),
	}, nil
}

func (c *dispatcherConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	buffer := buf.New()
	raw := buffer.Extend(buf.Size)
	n := copy(raw, p)
	buffer.Resize(0, int32(n))

	destination := net.DestinationFromAddr(addr)
	buffer.UDP = &destination
	c.dispatcher.Dispatch(c.ctx, destination, buffer)
	return n, nil
}

func (c *dispatcherConn) Close() error {
	return c.done.Close()
}

func (c *dispatcherConn) LocalAddr() net.Addr {
	return &net.UDPAddr{
		IP:   []byte{0, 0, 0, 0},
		Port: 0,
	}
}

func (c *dispatcherConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *dispatcherConn) SetWriteDeadline(t time.Time) error {
	return nil
}
