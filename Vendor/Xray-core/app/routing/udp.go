package routing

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
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/transport/internet"
)

// idleTimeout ends a flow with no datagram in either direction.
var idleTimeout = time.Minute

type UDPResponseCallback func(ctx context.Context, packet *udp.Packet)

type udpConnEntry struct {
	link   *buf.Link
	timer  *signal.ActivityTimer
	cancel context.CancelFunc
	// Elarni: written by the timer's goroutine, read under the dispatcher's lock.
	closed atomic.Bool
	// Elarni (udp_moves.go): where the core notes the link's routing; the routeGeneration the link was
	// routed under; its first destination (for port-53 and family isolation); whether first is a
	// FakeDNS address and the authoritative remote reply IP latched when FlowRoute.Resolved() is
	// nil; the destinations it carries; per-peer FakeDNS/domain forward & reverse translation maps;
	// literal peers noted on a named-first link; last activity timestamp (for LRU eviction);
	// whether handleUDPInput already finished; whether the outbound has taken its last datagram, so the
	// link only hands over the replies it still has; and the association's previous link. Non-atomic
	// fields are guarded by the dispatcher's lock.
	route       *FlowRoute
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
	former      *udpConnEntry
	// Elarni: tells the link from the association's others at the server.
	id *xudp.Flow
}

// open tells whether the link takes datagrams. Under the dispatcher's lock.
func (c *udpConnEntry) open() bool { return !c.closed.Load() && !c.ended && !c.spent }

func (c *udpConnEntry) touch() { c.lastUsed.Store(time.Now().UnixNano()) }

func (c *udpConnEntry) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	if c.timer != nil {
		c.timer.SetTimeout(0)
	}
	return nil
}

func (c *udpConnEntry) terminate() {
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

type UDPDispatcher struct {
	mu         sync.RWMutex
	conn       *udpConnEntry
	dispatcher Dispatcher
	callback   UDPResponseCallback
	closed     bool
	// Elarni: see KeptByReplies.
	repliesOnly bool
	// Elarni: the tunnel's moves, where the dispatcher tells of them (udp_moves.go).
	rules movingRules
	// Elarni: the numbers of the association's links, under the lock.
	numbers xudp.FlowNumbers
	// Elarni: per-peer in-flight settlement serialization and optional FakeDNS/DNS hooks (udp_moves.go).
	settling     map[net.Destination]chan struct{}
	hellos       map[net.Destination]*quicHello
	awaiting     atomic.Int32 // len(hellos), for the datagrams that need not look
	fakeDomainFn func(ctx context.Context, addr net.Address) (domain string, inPool bool)
	resolveIPFn  func(ctx context.Context, domain string, strategy internet.DomainStrategy) (net.Address, error)
}

func NewUDPDispatcher(dispatcher Dispatcher, callback UDPResponseCallback) *UDPDispatcher {
	rules, _ := dispatcher.(movingRules)
	return &UDPDispatcher{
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
func (v *UDPDispatcher) KeptByReplies() *UDPDispatcher {
	v.repliesOnly = true
	return v
}

// Close closes the links of the association and prevents new ones from being created.
func (v *UDPDispatcher) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	// Elarni: with the links before the newest (udp_moves.go).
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
	return nil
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
func (v *UDPDispatcher) open(ctx context.Context, dest net.Destination, firstFake bool, former *udpConnEntry) (*udpConnEntry, error) {
	errors.LogInfo(ctx, "establishing new connection for ", dest)

	// The link that had dest can have closed since the caller looked: its number is free now.
	entry := &udpConnEntry{first: dest, firstFake: firstFake, former: v.kept(former)}
	entry.touch()
	entry.id = v.numbers.Take(dest)
	ctx = session.ContextWithUDPFlow(isolateLinkContext(ctx), &entry.id.UDPFlow)
	if v.rules != nil {
		// Read before the link is routed: a route change in between keeps the link conservative.
		entry.move = v.routeGeneration()
		entry.route = NewFlowRoute()
		ctx = ContextWithFlowRoute(ctx, entry.route)
	}
	ctx, cancel := context.WithCancel(ctx)

	link, err := v.dispatcher.Dispatch(ctx, dest)
	if err != nil {
		cancel()
		if entry.route != nil {
			entry.route.End()
		}
		v.numbers.End(entry.id, dest, func(peer net.Destination) (net.Destination, bool) { return peer, peer == dest })
		return nil, errors.New("failed to dispatch request to ", dest).Base(err)
	}
	entry.link, entry.cancel = link, cancel

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, idleTimeout)
	v.conn = v.kept(entry)
	go handleUDPInput(ctx, v, entry, dest, v.callback)
	return entry, nil
}

// linkFinished unlinks an ended/expired link immediately to free its peer map.
func (v *UDPDispatcher) linkFinished(ended *udpConnEntry) {
	v.mu.Lock()
	ended.ended = true
	v.forget(ended)
	v.conn = v.kept(v.conn)
	v.mu.Unlock()
}

func (v *UDPDispatcher) replySource(conn *udpConnEntry, dest, peer net.Destination) net.Destination {
	if peer.Address == nil {
		return peer
	}
	if peer.Address.Family().IsDomain() {
		sender, _ := conn.id.Sender(peer)
		return sender
	}
	var first net.Address
	if conn.route != nil {
		first = conn.route.Resolved()
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	p := udpPeer{peer.Address, peer.Port}
	atPort := peer.Port == dest.Port || conn.has(net.UDPDestination(dest.Address, peer.Port))
	if atPort && first != nil && peer.Address == first {
		peer.Address = dest.Address
		return peer
	}
	if orig, ok := conn.fake[p]; ok {
		peer.Address = orig
		return peer
	}
	if !atPort || first != nil || !conn.isFirstNamed() {
		return peer
	}
	if _, ok := conn.literal[p]; ok || conn.has(peer) {
		return peer
	}
	if peer.Address != conn.remoteFirst {
		// not the first destination's if it is from another peer of an ended link
		if sent, ok := conn.id.Sender(peer); ok && sent.Address != dest.Address {
			return sent
		}
	}
	latched := conn.remoteFirst
	if peer.Port != dest.Port {
		latched = conn.remotePorts[peer.Port]
	}
	if latched == nil {
		latched = peer.Address
		if peer.Port == dest.Port {
			conn.remoteFirst = latched
		} else if conn.ended {
			return peer
		} else {
			if conn.remotePorts == nil {
				conn.remotePorts = make(map[net.Port]net.Address)
			}
			conn.remotePorts[peer.Port] = latched
		}
	}
	if peer.Address == latched {
		peer.Address = dest.Address
	}
	return peer
}

func (v *UDPDispatcher) Dispatch(ctx context.Context, destination net.Destination, payload *buf.Buffer) error {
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
		return nil
	}
	conn, translated, err := v.resolveLink(ctx, destination, peer)
	if err != nil {
		errors.LogInfoInner(ctx, err, "failed to get inbound")
		buf.ReleaseMulti(packets)
		return err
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
		return nil
	}
	if err := outputStream.WriteMultiBuffer(packets); err != nil {
		errors.LogInfoInner(ctx, err, "failed to write first UDP payload")
		// Elarni: the outbound has ended, and its last replies may still wait for handleUDPInput, which ends
		// the link after them; closing it here dropped them. The idle time ends it if the outbound does not.
		v.mu.Lock()
		conn.spent = true
		v.mu.Unlock()
		return err
	}
	conn.touch()
	// Elarni: only replies kept the flow, so one that sends without an answer for a minute (an
	// upload, a telemetry or log stream) was ended under the sender and went on from a new port.
	if !v.repliesOnly {
		conn.timer.Update()
	}
	return nil
}

func handleUDPInput(ctx context.Context, v *UDPDispatcher, conn *udpConnEntry, dest net.Destination, callback UDPResponseCallback) {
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
			if conn.closed.Load() {
				errors.LogDebugInner(ctx, err, "UDP input closed locally")
			} else if !goerrors.Is(err, io.EOF) {
				errors.LogInfoInner(ctx, err, "failed to handle UDP input")
			}
			return
		}
		timer.Update()
		conn.touch()
		for _, b := range mb {
			src := dest
			if b.UDP != nil {
				src = v.replySource(conn, dest, *b.UDP)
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
