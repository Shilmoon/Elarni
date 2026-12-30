package wireguard

import (
	"context"
	goerrors "errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/ipv4"
	"golang.zx2c4.com/wireguard/conn"
)

// x/net moves a batch in one recvmmsg or sendmmsg only on Linux; elsewhere it would
// still make one system call per datagram. Android has them too, but on a phone a call per
// datagram took 9% less CPU per MB and moved up to 11% more.
var batchSyscalls = runtime.GOOS == "linux"

// batchConn returns the system UDP socket under c, possibly behind byte counters, for
// batched I/O. Masks and diagnostics wrappers keep the per-datagram path.
func batchConn(c net.PacketConn) (*ipv4.PacketConn, *PacketCounterConnection) {
	counter, _ := c.(*PacketCounterConnection)
	if counter != nil {
		c = counter.PacketConn
	}
	if udp, ok := c.(*net.UDPConn); ok && batchSyscalls {
		// Both families share the message format; Linux accepts IPv4 addresses on a dual-stack socket.
		return ipv4.NewPacketConn(udp), counter
	}
	return nil, nil
}

// enlargeBuffers: with the default UDP buffers 8 downloads at 40 ms RTT lost thousands of datagrams
// and together ran slower than one (Elarni).
func enlargeBuffers(c net.PacketConn) {
	if counter, ok := c.(*PacketCounterConnection); ok {
		c = counter.PacketConn
	}
	internet.EnlargeUDPBuffers(c)
}

func newBatchMessages() []ipv4.Message {
	messages := make([]ipv4.Message, conn.IdealBatchSize)
	for i := range messages {
		messages[i].Buffers = make([][]byte, 1)
	}
	return messages
}

var batchMessages = sync.Pool{New: func() any { messages := newBatchMessages(); return &messages }}

// The wait between reads of a socket that keeps failing: none after the first error, then from
// receiveRetryMin doubling up to receiveRetryMax.
const (
	receiveRetryMin = 5 * time.Millisecond
	receiveRetryMax = time.Second
)

// perPacketError reports whether a read error answers one datagram sent before, as the error of an
// ICMP port unreachable does, instead of the socket failing: the next read may well return the
// peer's reply, so it comes at once (Elarni).
func perPacketError(err error) bool {
	for _, e := range perPacketErrors {
		if goerrors.Is(err, e) {
			return true
		}
	}
	return false
}

// frozenAfter is how long a peer may leave a tunnel's datagrams unanswered before its bind reports it. A peer that has
// nothing to say to what it got says so after 10 s (KeepaliveTimeout), so a tunnel that works never waits this long;
// tests set another.
var frozenAfter = 12500 * time.Millisecond

type bind struct {
	resolveFunc func(host string) (net.IP, error)
	// listenFunc opens the bind's socket. Elarni: tracked reports that the platform moves the socket after a
	// network change (internet.ContextWithTrackedSocket), so that a change need not reopen it.
	listenFunc func() (c net.PacketConn, tracked bool, err error)
	// downFunc takes the device down after its socket closed under it. Elarni: it gets the
	// generation of that socket, so that the late close of a socket a rebind has since replaced
	// cannot take down the device the rebind brought back.
	downFunc       func(generation uint64) error
	reserved       []byte
	preserveHeader bool
	// receiveRetry bounds the waits between reads of a socket that keeps failing, receiveRetryMin
	// and receiveRetryMax when unset; tests set others.
	receiveRetry retry.Backoff
	// sleep, set before the device starts, checks for sleep as a client's bind sends (sleep.go).
	sleep *sleepWatch
	// pathChanges, set before the device starts, counts the network changes a client's handler took
	// (Elarni); nil for a server's bind.
	pathChanges *atomic.Uint64
	// unanswered, set before the device starts, is called by a client's bind as it sends to a peer that answered
	// nothing for frozenAfter (Elarni). It must not block: the engine holds its network lock. keepalive has
	// the least and the largest size of a datagram that the peer does not answer; owed is when the first other one since the last that came in was sent, by
	// the monotonic clock, 0 for none.
	unanswered func()
	keepalive  [2]int
	owed       atomic.Int64

	net.PacketConn
	batch      *ipv4.PacketConn
	counter    *PacketCounterConnection
	closeCh    chan struct{}
	generation uint64 // counts the sockets Open opened (Elarni)
	// Elarni: of the socket Open opened last, the count of pathChanges before it opened, and whether the
	// platform moves it.
	openedChanges uint64
	tracked       bool
	open          atomic.Bool // true while PacketConn != nil; readable without b.mu
	mu            sync.Mutex
}

// isOpen reports whether the bind currently has an open socket, without blocking on b.mu.
func (b *bind) isOpen() bool {
	return b != nil && b.open.Load()
}

// opened returns the generation of the socket Open opened last and the count of network changes before
// it opened.
func (b *bind) opened() (generation, changes uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.generation, b.openedChanges
}

// socketMoves reports whether the bind has a socket open that the platform moves after a network change.
func (b *bind) socketMoves() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.PacketConn != nil && b.tracked
}

func (b *bind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.PacketConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	// Elarni: counted before the socket opens, so that a change while it opens counts as one after it.
	var changes uint64
	if b.pathChanges != nil {
		changes = b.pathChanges.Load()
	}
	c, tracked, err := b.listenFunc()
	if err != nil {
		return nil, 0, err
	}
	enlargeBuffers(c)
	b.PacketConn = c
	b.open.Store(true)
	ch := make(chan struct{})
	b.closeCh = ch
	b.generation++
	generation := b.generation
	b.openedChanges, b.tracked = changes, tracked
	b.owed.Store(0)
	batch, counter := batchConn(c)
	var messages []ipv4.Message
	if batch != nil {
		b.batch, b.counter = batch, counter
		messages = newBatchMessages()
	}

	// One goroutine calls each receive function, and the peer's address rarely changes.
	var last *conn.StdNetEndpoint
	retryBounds := b.receiveRetry
	if retryBounds.Min == 0 && retryBounds.Max == 0 {
		retryBounds = retry.Backoff{Min: receiveRetryMin, Max: receiveRetryMax}
	}
	return []conn.ReceiveFunc{
		func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (n int, err error) {
			// Elarni: a socket error that repeats at once (a dead interface, a mask that keeps
			// failing) spun this loop on a whole core and wrote a log line per turn.
			backoff := retryBounds
			for {
				var addr net.Addr
				n = 1
				if batch != nil {
					n = min(len(bufs), len(messages))
					for i := range n {
						messages[i].Buffers[0] = bufs[i]
					}
					n, err = batch.ReadBatch(messages[:n], 0)
				} else {
					sizes[0], addr, err = c.ReadFrom(bufs[0])
				}
				if err != nil {
					if goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
						select {
						case <-ch:
						default:
							errors.LogErrorInner(context.Background(), err, "unexpected closed")
							if b.downFunc != nil {
								go func() {
									common.Must(b.downFunc(generation))
								}()
							}
						}
						return 0, net.ErrClosed
					}
					errors.LogErrorInner(context.Background(), err, "bind recv err")
					if perPacketError(err) {
						continue
					}
					if !backoff.Wait(ch) {
						return 0, net.ErrClosed
					}
					continue
				}
				if b.owed.Load() != 0 {
					b.owed.Store(0)
				}
				for i := range n {
					if batch != nil {
						sizes[i], addr = messages[i].N, messages[i].Addr
						if counter != nil && counter.ReadCounter != nil {
							counter.ReadCounter.Add(int64(sizes[i]))
						}
					}
					if sizes[i] > 3 && !b.preserveHeader {
						bufs[i][1] = 0
						bufs[i][2] = 0
						bufs[i][3] = 0
					}
					if from := addr.(*net.UDPAddr).AddrPort(); last == nil || last.AddrPort != from {
						last = &conn.StdNetEndpoint{AddrPort: from}
					}
					eps[i] = last
				}
				return n, nil
			}
		},
	}, uint16(c.LocalAddr().(*net.UDPAddr).Port), nil
}

func (b *bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.PacketConn != nil {
		close(b.closeCh)
		_ = b.PacketConn.Close()
		b.PacketConn, b.batch, b.counter = nil, nil, nil
		b.open.Store(false)
	}
	return nil
}

func (b *bind) SetMark(mark uint32) error {
	return nil
}

func (b *bind) Send(bufs [][]byte, ep conn.Endpoint) (err error) {
	b.mu.Lock()
	c, batch, counter := b.PacketConn, b.batch, b.counter
	b.mu.Unlock()

	if c == nil {
		return syscall.EAFNOSUPPORT
	}
	if b.sleep != nil {
		b.sleep.sending()
	}

	addr := net.UDPAddrFromAddrPort(ep.(*conn.StdNetEndpoint).AddrPort)
	for i := range bufs {
		if len(bufs[i]) > 3 && len(b.reserved) == 3 {
			bufs[i][1] = b.reserved[0]
			bufs[i][2] = b.reserved[1]
			bufs[i][3] = b.reserved[2]
		}
	}
	b.asked(bufs) // before the answer can come
	defer func() {
		if err != nil {
			b.owed.Store(0) // nothing went out: there is no network
		}
	}()
	if batch != nil {
		return b.sendBatch(batch, counter, bufs, addr)
	}
	for i := range bufs {
		_, err = c.WriteTo(bufs[i], addr)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "bind send err")
			break
		}
	}
	return err
}

// asked notes that bufs were sent.
func (b *bind) asked(bufs [][]byte) {
	if b.unanswered == nil || !slices.ContainsFunc(bufs, func(p []byte) bool { return len(p) < b.keepalive[0] || len(p) > b.keepalive[1] }) {
		return
	}
	now := int64(time.Since(monotonicBase))
	if owed := b.owed.Load(); owed == 0 {
		b.owed.Store(now)
	} else if now-owed >= int64(frozenAfter) {
		b.unanswered()
	}
}

func (b *bind) sendBatch(batch *ipv4.PacketConn, counter *PacketCounterConnection, bufs [][]byte, addr *net.UDPAddr) error {
	pooled := batchMessages.Get().(*[]ipv4.Message)
	defer batchMessages.Put(pooled)
	for len(bufs) > 0 {
		messages := (*pooled)[:min(len(bufs), len(*pooled))]
		for i := range messages {
			messages[i].Buffers[0], messages[i].Addr = bufs[i], addr
		}
		n, err := batch.WriteBatch(messages, 0)
		if err != nil {
			errors.LogErrorInner(context.Background(), err, "bind send err")
			return err
		}
		if counter != nil && counter.WriteCounter != nil {
			for _, buf := range bufs[:n] {
				counter.WriteCounter.Add(int64(len(buf)))
			}
		}
		bufs = bufs[n:]
	}
	return nil
}

func (b *bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if b.resolveFunc == nil {
		e, err := netip.ParseAddrPort(s)
		if err != nil {
			return nil, err
		}
		return &conn.StdNetEndpoint{
			AddrPort: e,
		}, nil
	}
	host, sport, err := net.SplitHostPort(s)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(sport)
	if err != nil {
		return nil, err
	}
	if port < 0 || port > 65535 {
		return nil, errors.New("invalid port " + sport)
	}
	ip, err := b.resolveFunc(host)
	if err != nil {
		return nil, err
	}
	addr, _ := netip.AddrFromSlice(ip)
	return &conn.StdNetEndpoint{
		AddrPort: netip.AddrPortFrom(addr, uint16(port)),
	}, nil
}

func (b *bind) BatchSize() int {
	if batchSyscalls {
		return conn.IdealBatchSize
	}
	return 1
}
