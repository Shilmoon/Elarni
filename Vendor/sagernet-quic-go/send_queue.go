package quic

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
)

type sender interface {
	Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN)
	SendProbe(*packetBuffer, net.Addr, packetInfo)
	Run() error
	WouldBlock() bool
	Available() <-chan struct{}
	Close()
}

type queueEntry struct {
	buf     *packetBuffer
	gsoSize uint16
	ecn     protocol.ECN
	written []chan struct{} // Elarni: closed once buf was written (see packed)
}

type sendQueue struct {
	queue       chan queueEntry
	closeCalled chan struct{} // runStopped when Close() is called
	runStopped  chan struct{} // runStopped when the run loop returns
	available   chan struct{}
	conn        sendConn
	// Elarni: the connection's, which its direct writes during the handshake share.
	sendErrors *sendErrors
	// Elarni: packed are closed once what was packed since the last Send was written: the next Send's entry
	// carries them. Only the connection's run loop, which packs and sends, uses them.
	packed []chan struct{}
	// Elarni: unsent takes the waiters of a packet whose write failed and was dropped (sendErrors.transient):
	// they wait for a later packet to carry their PING. Without it they stay open.
	unsent func([]chan struct{})
}

var _ sender = &sendQueue{}

const sendQueueCapacity = 8

func newSendQueue(conn sendConn, errs *sendErrors, unsent func([]chan struct{})) sender {
	return &sendQueue{
		unsent:      unsent,
		conn:        conn,
		runStopped:  make(chan struct{}),
		closeCalled: make(chan struct{}),
		available:   make(chan struct{}, 1),
		queue:       make(chan queueEntry, sendQueueCapacity),
		sendErrors:  errs,
	}
}

// Elarni: networkChangeGrace is how long, from the first failure, sends that fail with a lost
// interface, route or local address after the handshake lose only their packet, while a phone or
// laptop moves between Wi-Fi and mobile data. A send that goes through ends the streak. A failure
// past it closes the connection, as before, so that a route or address gone for good fails over
// at once instead of at the idle timeout. A variable so that tests can shorten it.
var networkChangeGrace = 5 * time.Second

// SetNetworkChangeGraceForTest sets networkChangeGrace for new connections until the returned
// function restores it (Elarni).
func SetNetworkChangeGraceForTest(d time.Duration) (restore func()) {
	saved := networkChangeGrace
	networkChangeGrace = d
	return func() { networkChangeGrace = saved }
}

// Elarni: sendErrors tells a failed send that loses only its packet, which loss recovery resends,
// from one that closes the connection. A connection's send queues and its direct writes during the
// handshake share one.
type sendErrors struct {
	// handshakeComplete is set by the connection once its handshake is complete. Before that, a
	// lost route or address still fails the dial at once.
	handshakeComplete atomic.Bool
	// networkChangeSince is the monotonic time of the first failure of the current streak of
	// sends that failed with a lost interface, route or local address; 0 while sends go through.
	networkChangeSince atomic.Int64
	// grace is networkChangeGrace when the connection was set up.
	grace time.Duration
	// hold, when set (SetNetworkGapHold), reports a known gap without any network: past grace, such a
	// failure stays transient while it lasts, and the idle timeout ends a connection whose gap does not end.
	hold atomic.Pointer[func() bool]
	// holdChecked is the monotonic time hold last ran, holdAnswer what it said; it runs at most once per
	// holdRecheck, from the send path.
	holdChecked atomic.Int64
	holdAnswer  atomic.Bool
}

// holdRecheck is how long an answer of a network gap hold stands.
const holdRecheck = time.Second

// held reports whether the hold, if any, says the network is gone for now.
func (s *sendErrors) held(now int64) bool {
	hold := s.hold.Load()
	if hold == nil {
		return false
	}
	if checked := s.holdChecked.Load(); checked != 0 && now-checked < int64(holdRecheck) {
		return s.holdAnswer.Load()
	}
	answer := (*hold)()
	s.holdAnswer.Store(answer)
	s.holdChecked.Store(now)
	return answer
}

// transient reports whether a send that failed with err loses only its packet: a full socket or
// interface queue (ENOBUFS), or a lost interface, route or local address once the handshake is
// complete, until the streak of such failures is grace old or, past it, while a hold reports a gap.
func (s *sendErrors) transient(err error) bool {
	if isNoBufferSpaceErr(err) {
		return true
	}
	if !s.handshakeComplete.Load() || !isNetworkChangeErr(err) {
		return false
	}
	now := int64(monotime.Now())
	since := s.networkChangeSince.Load()
	if since == 0 {
		s.networkChangeSince.Store(now)
		return true
	}
	return time.Duration(now-since) < s.grace || s.held(now)
}

// sent ends a streak of failed sends.
func (s *sendErrors) sent() {
	if s.networkChangeSince.Load() != 0 {
		s.networkChangeSince.Store(0)
	}
}

// Send sends out a packet. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise Send will panic.
func (h *sendQueue) Send(p *packetBuffer, gsoSize uint16, ecn protocol.ECN) {
	written := h.packed
	h.packed = nil
	select {
	case h.queue <- queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn, written: written}:
		// clear available channel if we've reached capacity
		if len(h.queue) == sendQueueCapacity {
			select {
			case <-h.available:
			default:
			}
		}
	case <-h.runStopped:
		closeAll(written)
	default:
		panic("sendQueue.Send would have blocked")
	}
}

// wrote (Elarni) reports that what was packed so far was written directly, past the queue.
func (h *sendQueue) wrote() {
	closeAll(h.packed)
	h.packed = nil
}

// unwritten (Elarni) takes the waiters of what was packed so far, whose direct write failed.
func (h *sendQueue) unwritten() []chan struct{} {
	waiters := h.packed
	h.packed = nil
	return waiters
}

func closeAll(chans []chan struct{}) {
	for _, ch := range chans {
		close(ch)
	}
}

func (h *sendQueue) SendProbe(p *packetBuffer, addr net.Addr, info packetInfo) {
	h.conn.WriteTo(p.Data, addr, info)
}

func (h *sendQueue) WouldBlock() bool {
	return len(h.queue) == sendQueueCapacity
}

func (h *sendQueue) Available() <-chan struct{} {
	return h.available
}

func (h *sendQueue) Run() error {
	defer close(h.runStopped)
	var shouldClose bool
	for {
		if shouldClose && len(h.queue) == 0 {
			return nil
		}
		select {
		case <-h.closeCalled:
			h.closeCalled = nil // prevent this case from being selected again
			// make sure that all queued packets are actually sent out
			shouldClose = true
		case e := <-h.queue:
			if err := h.conn.Write(e.buf.Data, e.gsoSize, e.ecn); err != nil {
				// This additional check enables:
				// 1. Checking for "datagram too large" message from the kernel, as such,
				// 2. Path MTU discovery,and
				// 3. Eventual detection of loss PingFrame.
				// Elarni: so do a full socket or interface queue (ENOBUFS), and a route or local
				// address that is gone during a network switch, for a while once the handshake is
				// complete (sendErrors.transient); loss recovery resends the packet.
				var tooLarge *DatagramTooLargeError
				if !isSendMsgSizeErr(err) && !h.sendErrors.transient(err) && !errors.As(err, &tooLarge) {
					return err
				}
				// Elarni: the packet did not leave; a later one carries the PING its waiters wait for.
				if len(e.written) > 0 && h.unsent != nil {
					h.unsent(e.written)
				}
			} else {
				h.sendErrors.sent()
				closeAll(e.written)
			}
			e.buf.Release()
			select {
			case h.available <- struct{}{}:
			default:
			}
		}
	}
}

func (h *sendQueue) Close() {
	close(h.closeCalled)
	// wait until the run loop returned
	<-h.runStopped
}
