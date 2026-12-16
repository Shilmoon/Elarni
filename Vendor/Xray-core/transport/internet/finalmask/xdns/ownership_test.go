package xdns

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
)

// inertPacketConn sends nothing anywhere: ReadFrom blocks until Close.
type inertPacketConn struct {
	done   chan struct{}
	once   sync.Once
	closes atomic.Int32
}

func (c *inertPacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.done
	return 0, nil, io.ErrClosedPipe
}

func (c *inertPacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}

func (c *inertPacketConn) Close() error {
	c.closes.Add(1)
	c.once.Do(func() { close(c.done) })
	return nil
}

func (c *inertPacketConn) LocalAddr() net.Addr              { return &net.UDPAddr{IP: []byte{0, 0, 0, 0}} }
func (c *inertPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *inertPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *inertPacketConn) SetWriteDeadline(time.Time) error { return nil }

// countingDialer stands in for the system dialer FinalMask gets: it records every
// UDP socket asked for and fails the destinations refuse names.
type countingDialer struct {
	sync.Mutex
	refuse func(net.Destination) bool
	dialed []net.Destination
	conns  []*inertPacketConn
}

func (d *countingDialer) dialUDP(_ context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
	d.Lock()
	defer d.Unlock()
	d.dialed = append(d.dialed, dest)
	if d.refuse != nil && d.refuse(dest) {
		return nil, nil, errors.New("refused " + dest.String())
	}
	conn := &inertPacketConn{done: make(chan struct{})}
	d.conns = append(d.conns, conn)
	return conn, &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)}, nil
}

// requireAllClosed fails unless every socket the dialer opened is closed.
func (d *countingDialer) requireAllClosed(t *testing.T) {
	t.Helper()
	d.Lock()
	defer d.Unlock()
	for i, conn := range d.conns {
		if conn.closes.Load() == 0 {
			t.Errorf("socket %d of %d (%v) was never closed", i+1, len(d.conns), d.dialed)
		}
	}
}

func ownershipConfig(resolvers ...string) *Config {
	config := &Config{Domains: []*DomainProto{{Name: "t.example.com", LenLimit: 255, LabelLimit: 63, Types: []int32{16}, Edns0: 1232}}}
	for _, addr := range resolvers {
		config.Resolvers = append(config.Resolvers, &ResolverProto{Type: "udp", Addr: addr})
	}
	return config
}

func ownershipMask(config *Config, dialer *countingDialer) *finalmask.FinalMask {
	return finalmask.NewFinalMask(nil, []finalmask.UDPMask{config}, nil, nil, dialer.dialUDP, nil)
}

// The VLESS address of an XDNS server is logical: a dial opens sockets to the
// resolvers only, and never looks up or opens a socket toward that address,
// which may be a name that does not resolve.
func TestDialOpensSocketsOnlyToResolvers(t *testing.T) {
	resolver := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	dialer := &countingDialer{refuse: func(dest net.Destination) bool { return dest != resolver }}
	conn, err := ownershipMask(ownershipConfig("192.0.2.53:53"), dialer).DialUDP(context.Background(),
		net.UDPDestination(net.DomainAddress("vpn.invalid"), 53))
	if err != nil {
		t.Fatalf("dial: %v (sockets asked for: %v)", err, dialer.dialed)
	}
	if len(dialer.dialed) != 1 {
		t.Errorf("sockets asked for: %v, want only %v", dialer.dialed, resolver)
	}
	read := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 64))
		read <- err
	}()
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-read:
		if err == nil {
			t.Error("a read after Close returned no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the receive loop outlived Close")
	}
	dialer.requireAllClosed(t)
}

// A dial whose second resolver fails closes the socket of the first.
func TestDialClosesEarlierResolversWhenALaterOneFails(t *testing.T) {
	second := net.UDPDestination(net.ParseAddress("198.51.100.53"), 53)
	dialer := &countingDialer{refuse: func(dest net.Destination) bool { return dest == second }}
	if _, err := ownershipMask(ownershipConfig("192.0.2.53:53", "198.51.100.53:53"), dialer).DialUDP(context.Background(),
		net.UDPDestination(net.ParseAddress("192.0.2.10"), 53)); err == nil {
		t.Fatal("the dial succeeded without its second resolver")
	}
	first := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	if len(dialer.dialed) != 2 || dialer.dialed[0] != first || dialer.dialed[1] != second || len(dialer.conns) != 1 {
		t.Fatalf("sockets asked for: %v (%d opened), want %v then %v (1 opened)", dialer.dialed, len(dialer.conns), first, second)
	}
	dialer.requireAllClosed(t)
}
