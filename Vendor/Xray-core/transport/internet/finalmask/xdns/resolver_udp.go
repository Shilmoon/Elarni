package xdns

import (
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

type UDPResolver struct {
	dest   net.Destination
	dialer *finalmask.Dialer

	conn    net.PacketConn
	udpAddr *net.UDPAddr

	readCh  chan []byte
	closeCh chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	// dialing is open while a redial runs. The redial has a goroutine of its own, so that neither a send,
	// which waits for it or for Close, nor Close waits for a dial that hangs (Elarni)
	dialing chan struct{}
}

func NewUDPResolver(config *ResolverProto, dialer *finalmask.Dialer) (Resolver, error) {
	dest, err := net.ParseDestination("udp:" + config.Addr)
	if err != nil {
		return nil, err
	}
	r := &UDPResolver{
		dest:    dest,
		dialer:  dialer,
		readCh:  make(chan []byte),
		closeCh: make(chan struct{}),
	}
	conn, err := dialer.DialUDP(dest)
	if err != nil {
		r.Close()
		return nil, err
	}
	r.mu.Lock()
	r.install(conn)
	r.mu.Unlock()
	return r, nil
}

func (r *UDPResolver) closed() bool {
	select {
	case <-r.closeCh:
		return true
	default:
		return false
	}
}

// socket returns the socket and the address it sends to. Without a socket it starts a redial, if none runs,
// and waits for it, for Close or for deadline: it returns an error after Close, at the deadline and after a
// dial that failed (Elarni).
func (r *UDPResolver) socket(deadline time.Time) (net.PacketConn, *net.UDPAddr, error) {
	r.mu.Lock()
	if r.closed() {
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
	expired, stop := expiry(deadline)
	defer stop()
	select {
	case <-r.closeCh:
		return nil, nil, io.ErrClosedPipe
	case <-expired:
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

// redial dials a socket in place of a dead one. Close does not wait for it (Elarni).
func (r *UDPResolver) redial(dialing chan struct{}) {
	conn, err := r.dialer.DialUDP(r.dest)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.install(conn)
	}
	r.dialing = nil
	close(dialing)
}

// install takes the socket of a dial and starts its reader, under mu. A socket that comes after Close is
// closed and gets no reader (Elarni).
func (r *UDPResolver) install(c net.Conn) {
	conn := c.(*net.PacketConnWrapper).PacketConn
	if r.closed() {
		_ = conn.Close()
		return
	}
	r.conn = conn
	r.udpAddr = c.RemoteAddr().(*net.UDPAddr)
	r.wg.Add(1)
	go r.recv(conn, r.udpAddr)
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
		case <-r.closeCh:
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
	if deadline.IsZero() {
		_, err = conn.WriteTo(p, udpAddr)
		return err
	}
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
	r.mu.Lock()
	if r.closed() {
		r.mu.Unlock()
		return
	}
	close(r.closeCh)
	conn := r.conn
	r.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	r.wg.Wait()
	close(r.readCh)
}
