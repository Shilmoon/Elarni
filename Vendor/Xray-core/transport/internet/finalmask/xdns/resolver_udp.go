package xdns

import (
	"io"
	"sync"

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
// and waits for it or for Close: it returns nil after Close and after a dial that failed (Elarni).
func (r *UDPResolver) socket() (net.PacketConn, *net.UDPAddr) {
	r.mu.Lock()
	if r.conn != nil || r.closed() {
		defer r.mu.Unlock()
		return r.conn, r.udpAddr
	}
	if r.dialing == nil {
		r.dialing = make(chan struct{})
		go r.redial(r.dialing)
	}
	dialing := r.dialing
	r.mu.Unlock()
	select {
	case <-r.closeCh:
		return nil, nil
	case <-dialing:
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conn, r.udpAddr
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
	var buf [4096]byte
	for {
		n, addr, err := conn.ReadFrom(buf[:])
		if err != nil {
			break
		}
		// the socket is not connected, so anyone can send to it: only the resolver answers (Elarni)
		if from, ok := addr.(*net.UDPAddr); !anySource && (!ok || from.Port != udpAddr.Port || !from.IP.Equal(udpAddr.IP)) {
			continue
		}
		p := pool4K.Get().([]byte)
		copy(p, buf[:n])
		select {
		case <-r.closeCh:
			pool4K.Put(p[:cap(p)])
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
		n = copy(p, packet)
		pool4K.Put(packet[:cap(packet)])
		return n, nil
	}
	return 0, io.ErrClosedPipe
}

func (r *UDPResolver) Send(p []byte) {
	if conn, udpAddr := r.socket(); conn != nil {
		_, _ = conn.WriteTo(p, udpAddr)
	}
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
