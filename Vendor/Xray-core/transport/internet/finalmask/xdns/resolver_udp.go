package xdns

import (
	"errors"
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
	// dialMu lets one send at a time dial. Close does not take it, so it does not wait for a dial (Elarni)
	dialMu sync.Mutex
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
	if _, _, err := r.dial(); err != nil {
		r.Close()
		return nil, err
	}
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

// socket returns the socket and the address it sends to, nil without a socket
func (r *UDPResolver) socket() (net.PacketConn, *net.UDPAddr, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conn, r.udpAddr, r.closed()
}

// dial returns the socket, a new one if there is none. The dial runs outside mu, so Close does not wait
// for it: a socket that comes after Close is closed and gets no reader (Elarni).
func (r *UDPResolver) dial() (net.PacketConn, *net.UDPAddr, error) {
	r.dialMu.Lock()
	defer r.dialMu.Unlock()
	if conn, udpAddr, closed := r.socket(); closed {
		return nil, nil, errors.New("closed")
	} else if conn != nil {
		return conn, udpAddr, nil
	}
	c, err := r.dialer.DialUDP(r.dest)
	if err != nil {
		return nil, nil, err
	}
	conn := c.(*net.PacketConnWrapper).PacketConn
	udpAddr := c.RemoteAddr().(*net.UDPAddr)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed() {
		_ = conn.Close()
		return nil, nil, errors.New("closed")
	}
	r.conn = conn
	r.udpAddr = udpAddr
	r.wg.Add(1)
	go r.recv(conn, udpAddr)
	return conn, udpAddr, nil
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
	conn, udpAddr, _ := r.socket()
	if conn == nil {
		var err error
		if conn, udpAddr, err = r.dial(); err != nil {
			return
		}
	}
	_, _ = conn.WriteTo(p, udpAddr)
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
