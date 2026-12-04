package udp

import (
	"context"
	goerrors "errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/signal/done"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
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
	// Elarni (moves.go): where the core notes the link's routing; the tunnel's move the link was
	// routed under, or was last found to go the way of; the destinations it was sent; and the
	// association's link before it. All but route under the dispatcher's lock.
	route  *routing_session.FlowRoute
	move   uint64
	peers  map[net.Destination]struct{}
	former *connEntry
}

func (c *connEntry) Close() error {
	c.timer.SetTimeout(0)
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
	for link := v.conn; link != nil; link = link.former {
		link.Close()
	}
	v.conn = nil
}

// getInboundRay is the link the datagram to peer goes by; dest is what its caller routes a new
// link by. Elarni: one link was the association's for good (moves.go).
func (v *Dispatcher) getInboundRay(ctx context.Context, dest, peer net.Destination) (*connEntry, error) {
	// A move while the rules are asked has them asked again; a tunnel that moves on and on does
	// not hold the datagram for it.
	for range 3 {
		link, asked, err := v.linkOf(ctx, dest, peer)
		if err != nil || !asked {
			return link, err
		}
		if err := v.settle(ctx, link, peer); err != nil {
			return nil, err
		}
	}
	link, _, err := v.linkOf(ctx, dest, peer)
	return link, err
}

// open starts the association's newest link, routed as a connection to dest, with former the
// one before it. Holds the lock.
func (v *Dispatcher) open(ctx context.Context, dest net.Destination, former *connEntry) (*connEntry, error) {
	errors.LogInfo(ctx, "establishing new connection for ", dest)

	entry := &connEntry{former: former}
	if v.rules != nil {
		// Read before the link is routed: a move in between has it asked about once more, not
		// taken for one routed under that move.
		entry.move = v.rules.Moves()
		entry.route = routing_session.NewFlowRoute()
		ctx = routing_session.ContextWithFlowRoute(ctx, entry.route)
	}
	ctx, cancel := context.WithCancel(ctx)

	link, err := v.dispatcher.Dispatch(ctx, dest)
	if err != nil {
		cancel()
		return nil, errors.New("failed to dispatch request to ", dest).Base(err)
	}
	entry.link, entry.cancel = link, cancel

	entry.timer = signal.CancelAfterInactivity(ctx, entry.terminate, idleTimeout)
	v.conn = kept(entry)
	go handleInput(ctx, entry, dest, v.callback, v.over(entry))
	return entry, nil
}

// over is what the end of a link's input calls: the caller's callClose, when no other link of
// the association is open.
func (v *Dispatcher) over(ended *connEntry) func() error {
	if v.callClose == nil {
		return nil
	}
	return func() error {
		v.Lock()
		others := false
		for link := v.conn; link != nil; link = link.former {
			others = others || link != ended && !link.closed.Load()
		}
		v.Unlock()
		if others {
			return nil
		}
		return v.callClose()
	}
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
	conn, err := v.getInboundRay(ctx, destination, peer)
	if err != nil {
		errors.LogInfoInner(ctx, err, "failed to get inbound")
		return
	}
	outputStream := conn.link.Writer
	if outputStream != nil {
		if err := outputStream.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
			errors.LogInfoInner(ctx, err, "failed to write first UDP payload")
			conn.Close()
			return
		}
		// Elarni: only replies kept the flow, so one that sends without an answer for a minute (an
		// upload, a telemetry or log stream) was ended under the sender and went on from a new port.
		if !v.repliesOnly {
			conn.timer.Update()
		}
	}
}

func handleInput(ctx context.Context, conn *connEntry, dest net.Destination, callback ResponseCallback, callClose func() error) {
	defer func() {
		conn.Close()
		if callClose != nil {
			callClose()
		}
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
		for _, b := range mb {
			if b.UDP != nil {
				dest = *b.UDP
			}
			callback(ctx, &udp.Packet{
				Payload: b,
				Source:  dest,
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
