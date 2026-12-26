package xdns

import (
	"context"
	"io"
	"sync"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// tcpAnswerTimeout bounds the wait of a worker for the answer to its query. Elarni: a resolver that drops a
// query (on an upstream timeout, say) took the worker out for good, and with every worker taken Send waited
// for ever. The xdns server holds a query for up to maxResponseDelay
const tcpAnswerTimeout = 5 * time.Second

// TCPResolver sends each query on a connection of one of its workers, over DNS's 2-byte length framing,
// and reads its answer there before the worker takes the next one.
type TCPResolver struct {
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer
	// timeout is how long a worker waits for an answer: then its connection is closed (Elarni)
	timeout time.Duration

	udpAddr   *net.UDPAddr
	readCh    chan []byte
	sendCh    chan *query
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
}

func NewTCPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	return newTCPResolver(ctx, config, dialer, tcpAnswerTimeout)
}

func newTCPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer, timeout time.Duration) (*TCPResolver, error) {
	// Elarni: without a worker no query would be taken, and Send would wait until Close
	if config.Worker < 1 || config.Worker > maxResolverWorkers {
		return nil, errors.New("invalid worker: ", config.Worker)
	}
	dest, err := net.ParseDestination("tcp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &TCPResolver{
		ctx:     connCtx,
		cancel:  cancel,
		dest:    dest,
		dialer:  dialer,
		timeout: timeout,
		readCh:  make(chan []byte),
		sendCh:  make(chan *query),
	}
	// Elarni: the workers are counted before NewTCPResolver returns, so that Close waits for every one
	for range config.Worker {
		r.wg.Add(1)
		go r.worker()
	}
	return r, nil
}

func (r *TCPResolver) setaddr(addr net.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch v := addr.(type) {
	case *net.TCPAddr:
		r.udpAddr = &net.UDPAddr{IP: v.IP, Port: v.Port}
	case *net.UDPAddr:
		r.udpAddr = v
	default:
		panic(v)
	}
}

func (r *TCPResolver) read(reader io.Reader, p []byte) (l int, err error) {
	if _, err := io.ReadFull(reader, p[:2]); err != nil {
		return 0, err
	}
	l = int(p[0])<<8 | int(p[1])
	if l == 0 || l > 4096 {
		return 0, errors.New("err resp len ", l)
	}
	if _, err = io.ReadFull(reader, p[:l]); err != nil {
		return 0, err
	}
	return l, nil
}

// tcpResolverConn pairs a worker TCP connection with its r.ctx AfterFunc cancel hook
// so Close() immediately unblocks pending Read/Write calls without double-closing.
type tcpResolverConn struct {
	net.Conn
	stop func() bool
	// shut closes Conn once, for Close, the answer timeout and the worker alike, and returns when it is
	// closed (Elarni)
	shut func()
}

func (c *tcpResolverConn) close() {
	if c.Conn == nil {
		return
	}
	c.stop()
	c.shut()
	*c = tcpResolverConn{}
}

func (r *TCPResolver) do(conn *tcpResolverConn, buf *[4096 + 2]byte, p []byte) error {
	if conn.Conn == nil {
		c, err := r.dialer.DialTCP(r.ctx, r.dest)
		if err != nil {
			return err
		}
		shut := sync.OnceFunc(func() { _ = c.Close() })
		*conn = tcpResolverConn{Conn: c, stop: context.AfterFunc(r.ctx, shut), shut: shut}
		r.setaddr(c.RemoteAddr())
	}

	// Elarni: closing the connection ends the wait as a read deadline would, also for the connection of a
	// dialerProxy, which may not keep one
	timer := time.AfterFunc(r.timeout, conn.shut)
	l := len(p)
	buf[0] = byte(l >> 8)
	buf[1] = byte(l)
	copy(buf[2:], p)
	if _, err := conn.Write(buf[:2+len(p)]); err != nil {
		timer.Stop()
		conn.close()
		return err
	}

	b := pool4K.Get().([]byte)
	l, err := r.read(conn, b)
	if !timer.Stop() {
		// the connection is closed, even if the answer came just in time
		conn.close()
		if err != nil {
			err = errors.New("no answer within ", r.timeout).Base(err)
		}
	}
	if err != nil {
		conn.close()
		pool4K.Put(b[:cap(b)])
		return err
	}
	select {
	case <-r.ctx.Done():
		pool4K.Put(b[:cap(b)])
	case r.readCh <- b[:l]:
	}
	return nil
}

func (r *TCPResolver) worker() {
	defer r.wg.Done()

	var conn tcpResolverConn
	defer conn.close()
	var buf [4096 + 2]byte
	for r.ctx.Err() == nil {
		var q *query
		select {
		case <-r.ctx.Done():
			return
		case q = <-r.sendCh:
		}
		if !q.take() {
			continue
		}
		if err := r.do(&conn, &buf, q.p); err != nil && r.ctx.Err() == nil {
			// Elarni: without the error, which names the resolver
			errors.LogError(context.Background(), "xdns: a query to a resolver failed")
		}
	}
}

func (r *TCPResolver) Addr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udpAddr
}

func (r *TCPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

// Send hands the query to a free worker, where it takes its turn to leave, by its deadline. Elarni: with every
// worker busy the query waits until deadline and no longer, and is dropped then. A worker without a
// connection dials before it writes, so a query may leave after its turn by as long as the dial takes.
func (r *TCPResolver) Send(p []byte, deadline time.Time, depart func() error) error {
	if r.ctx.Err() != nil {
		return io.ErrClosedPipe
	}
	return handOver(r.sendCh, r.ctx.Done(), p, deadline, depart)
}

// Close ends the workers and Read. Elarni: it closes the workers' connections and waits for the workers, as
// the resolver before them did with its one connection: a worker that waited for an answer never saw Close,
// so Read, and the xdns client above it, went on waiting after it
func (r *TCPResolver) Close() {
	r.closeOnce.Do(func() {
		r.cancel()
		r.wg.Wait()
		close(r.readCh)
	})
}
