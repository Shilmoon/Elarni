package xdns

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type UDPResolver struct {
	ctx    context.Context
	cancel context.CancelFunc
	dest   net.Destination
	dialer *internet.MaskDialer

	conn    net.PacketConn
	udpAddr *net.UDPAddr

	readCh    chan []byte
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.Mutex
	// dialing is open while a redial runs. The redial has a goroutine of its own, so that neither a send,
	// which waits for it or for Close, nor Close waits for a dial that hangs (Elarni)
	dialing chan struct{}
}

func NewUDPResolver(ctx context.Context, config *ResolverProto, dialer *internet.MaskDialer) (Resolver, error) {
	dest, err := net.ParseDestination("udp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	r := &UDPResolver{
		ctx:    connCtx,
		cancel: cancel,
		dest:   dest,
		dialer: dialer,
		readCh: make(chan []byte),
	}
	conn, remoteAddr, err := dialer.DialUDP(ctx, dest)
	if err != nil {
		r.Close()
		return nil, err
	}
	r.mu.Lock()
	err = r.install(conn, remoteAddr)
	r.mu.Unlock()
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// socket returns the socket and the address it sends to. Without a socket it starts a redial, if none runs,
// and waits for it, for Close or for deadline: it returns an error after Close, at the deadline and after a
// dial that failed (Elarni).
func (r *UDPResolver) socket(deadline time.Time) (net.PacketConn, *net.UDPAddr, error) {
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		return nil, nil, io.ErrClosedPipe
	}
	if r.conn != nil {
		defer r.mu.Unlock()
		return r.conn, r.udpAddr, nil
	}
	if r.dialing == nil {
		r.dialing = make(chan struct{})
		go r.redial(r.dialing)
	}
	dialing := r.dialing
	r.mu.Unlock()
	expired := time.NewTimer(time.Until(deadline))
	defer expired.Stop()
	select {
	case <-r.ctx.Done():
		return nil, nil, io.ErrClosedPipe
	case <-expired.C:
		return nil, nil, errSendDeadline
	case <-dialing:
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.conn == nil {
		return nil, nil, errNoSocket
	}
	return r.conn, r.udpAddr, nil
}

// redial dials a socket in place of a dead one. Close cancels it and does not wait for it (Elarni).
func (r *UDPResolver) redial(dialing chan struct{}) {
	conn, remoteAddr, err := r.dialer.DialUDP(r.ctx, r.dest)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		_ = r.install(conn, remoteAddr)
	}
	r.dialing = nil
	close(dialing)
}

// install takes the socket of a dial and starts its reader, under mu. A socket that comes after Close is
// closed and gets no reader (Elarni).
func (r *UDPResolver) install(conn net.PacketConn, remoteAddr net.Addr) error {
	if err := r.ctx.Err(); err != nil {
		_ = conn.Close()
		return err
	}
	r.conn = conn
	r.udpAddr = remoteAddr.(*net.UDPAddr)
	r.wg.Add(1)
	go r.recv(conn, r.udpAddr)
	return nil
}

func (r *UDPResolver) recv(conn net.PacketConn, udpAddr *net.UDPAddr) {
	defer r.wg.Done()

	// the placeholder address of a dialerProxy stream, which has one peer already
	anySource := udpAddr.Port == 0 && udpAddr.IP.IsUnspecified()
	var buf [MaxEDNS0 + 1]byte
	for {
		n, addr, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		// the socket is not connected, so anyone can send to it: only the resolver answers (Elarni)
		if from, ok := addr.(*net.UDPAddr); !anySource && (!ok || from.Port != udpAddr.Port || !from.IP.Equal(udpAddr.IP)) {
			continue
		}
		if n > MaxEDNS0 {
			continue
		}
		pool := answerPool(n)
		p := pool.Get().([]byte)
		copy(p, buf[:n])
		select {
		case <-r.ctx.Done():
			pool.Put(p[:cap(p)])
		case r.readCh <- p[:n]:
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	_ = conn.Close()
	// a redial may have put its socket here already
	if r.conn == conn {
		r.conn = nil
	}
}

func (r *UDPResolver) Addr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.udpAddr
}

func (r *UDPResolver) Read(p []byte) (n int, err error) {
	packet, ok := <-r.readCh
	if ok {
		if len(packet) <= len(p) {
			n = copy(p, packet)
		}
		answerPool(cap(packet)).Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

// Send has the query take its turn to leave when the socket is there, after a redial too, so that the write
// is what keeps the rate, and writes it by deadline or not at all. A write still under way at deadline, on a
// socket whose write deadline does nothing as that of a dialerProxy stream, ends as the socket is closed;
// the next query redials (Elarni).
func (r *UDPResolver) Send(p []byte, deadline time.Time, depart func() error) error {
	conn, udpAddr, err := r.socket(deadline)
	if err != nil {
		return err
	}
	if err := leave(deadline, depart); err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(deadline)
	// 0 while the write is under way, 1 once it has ended, 2 once deadline has cut it off
	var state atomic.Int32
	cutOff := time.AfterFunc(time.Until(deadline), func() {
		if state.CompareAndSwap(0, 2) {
			_ = conn.Close()
		}
	})
	defer cutOff.Stop()
	_, err = conn.WriteTo(p, udpAddr)
	if !state.CompareAndSwap(0, 1) && err != nil {
		return errSendDeadline
	}
	return err
}

func (r *UDPResolver) Close() {
	r.closeOnce.Do(func() {
		r.cancel()
		r.mu.Lock()
		conn := r.conn
		r.conn = nil
		r.mu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		r.wg.Wait()
		close(r.readCh)
	})
}
