package xdns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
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

// countingDialer stands in for the system dialer FinalMask dials with: it records every
// UDP socket asked for and fails the destinations refuse names.
type countingDialer struct {
	sync.Mutex
	refuse func(net.Destination) bool
	dialed []net.Destination
	conns  []*inertPacketConn
}

func (d *countingDialer) Dial(_ context.Context, _ net.Address, dest net.Destination, _ *internet.SocketConfig) (net.Conn, error) {
	d.Lock()
	defer d.Unlock()
	d.dialed = append(d.dialed, dest)
	if d.refuse != nil && d.refuse(dest) {
		return nil, errors.New("refused " + dest.String())
	}
	conn := &inertPacketConn{done: make(chan struct{})}
	d.conns = append(d.conns, conn)
	return &net.PacketConnWrapper{PacketConn: conn, Dest: &net.UDPAddr{IP: dest.Address.IP(), Port: int(dest.Port)}}, nil
}

func (d *countingDialer) DestIpAddress() net.IP { return nil }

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

func ownershipMask(t *testing.T, config *Config, dialer *countingDialer) internet.FinalMask {
	internet.UseAlternativeSystemDialer(dialer)
	t.Cleanup(func() { internet.UseAlternativeSystemDialer(nil) })
	return internet.NewFinalMask(nil, []internet.UDPMask{config}, nil)
}

// The VLESS address of an XDNS server is logical: a dial opens sockets to the
// resolvers only, and never looks up or opens a socket toward that address,
// which may be a name that does not resolve.
func TestDialOpensSocketsOnlyToResolvers(t *testing.T) {
	resolver := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	dialer := &countingDialer{refuse: func(dest net.Destination) bool { return dest != resolver }}
	conn, err := ownershipMask(t, ownershipConfig("192.0.2.53:53"), dialer).DialUDP(context.Background(),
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
	if _, err := ownershipMask(t, ownershipConfig("192.0.2.53:53", "198.51.100.53:53"), dialer).DialUDP(context.Background(),
		net.UDPDestination(net.ParseAddress("192.0.2.10"), 53)); err == nil {
		t.Fatal("the dial succeeded without its second resolver")
	}
	first := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	if len(dialer.dialed) != 2 || dialer.dialed[0] != first || dialer.dialed[1] != second || len(dialer.conns) != 1 {
		t.Fatalf("sockets asked for: %v (%d opened), want %v then %v (1 opened)", dialer.dialed, len(dialer.conns), first, second)
	}
	dialer.requireAllClosed(t)
}

// A client outlives the context of its dial and ends with its outbound, without a Close of its own: its reader
// and its writers learn of it, its connections close and its place returns.
func TestClientEndsWithItsOutbound(t *testing.T) {
	for _, kind := range []string{"udp", "tcp", "https"} {
		t.Run(kind, func(t *testing.T) {
			sockets := &countingDialer{}
			config, dialer := ownershipConfig("192.0.2.53:53"), loopbackTCPDialer()
			var queried, ended <-chan struct{}
			switch kind {
			case "udp":
				dialer.DialUDP = func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
					conn, err := sockets.Dial(ctx, nil, dest, nil)
					if err != nil {
						return nil, nil, err
					}
					return conn.(*net.PacketConnWrapper).PacketConn, conn.RemoteAddr(), nil
				}
			case "tcp":
				server := newSilentDNSOverTCP(t, func(int) bool { return false })
				queried, ended = server.queried, server.ended
				config.Resolvers = []*ResolverProto{{Type: "tcp", Addr: server.addr, Worker: 1}}
			case "https":
				asked, left := make(chan struct{}, 8), make(chan struct{}, 8)
				queried, ended = asked, left
				server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body) // the server sees the client leave once the body is read
					asked <- struct{}{}
					<-r.Context().Done()
					left <- struct{}{}
				}))
				t.Cleanup(server.Close)
				config.Resolvers = []*ResolverProto{{Type: "https", Addr: server.URL + "/dns-query", Worker: 1, TlsConfig: &tls.Config{AllowInsecure: true}}}
			}
			owner, closeOutbound := context.WithCancel(context.Background())
			defer closeOutbound()
			dialer.OwnerCtx = owner
			ctx, endDial := context.WithCancel(context.Background())
			a := newAccount(roomy(), time.Now)
			conn, err := newClientOn(ctx, a, config.newMask(), dialer, new(counts))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			endDial()
			if _, err := conn.WriteTo([]byte("ping"), nil); err != nil {
				t.Fatalf("a write after the end of the dial's context: %v", err)
			}
			if queried != nil {
				await(t, queried, "no query left after the end of the dial's context")
			} else {
				eventually(t, "no query left after the end of the dial's context", func() bool { return a.stats().dispatched == 1 })
			}
			read := make(chan error, 1)
			go func() {
				_, _, err := conn.ReadFrom(make([]byte, 64))
				read <- err
			}()

			closeOutbound()
			select {
			case err := <-read:
				if err != io.ErrClosedPipe {
					t.Fatalf("a read after the end of the outbound returned %v, want %v", err, io.ErrClosedPipe)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the client outlived its outbound")
			}
			if _, err := conn.WriteTo([]byte("late"), nil); err != io.ErrClosedPipe {
				t.Fatalf("a write after the end of the outbound returned %v, want %v", err, io.ErrClosedPipe)
			}
			if s := a.stats(); s.clients != 0 || s.inFlight != 0 || s.queued != 0 {
				t.Fatalf("after the end of the outbound: %+v, want no client and no question", s)
			}
			if ended != nil {
				await(t, ended, "the connection to the resolver outlived the outbound")
			}
			sockets.requireAllClosed(t)
		})
	}
}

// A redial of a UDP resolver has the values of the first dial, as the core's DNS and the mark that keeps
// addresses out of the logs, but not its end; Close ends a redial under way.
func TestUDPResolverRedialsUnderItsOwnContext(t *testing.T) {
	type key struct{}
	first := newNotedPacketConn()
	dest := &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53}
	redials := make(chan context.Context, 1)
	dials := 0
	ctx, endDial := context.WithCancel(context.WithValue(context.Background(), key{}, "value"))
	resolver, err := NewUDPResolver(ctx, &ResolverProto{Type: "udp", Addr: dest.String()}, &internet.MaskDialer{DialUDP: func(ctx context.Context, _ net.Destination) (net.PacketConn, net.Addr, error) {
		if dials++; dials == 1 {
			return first, dest, nil
		}
		redials <- ctx
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	endDial()
	first.die(t)
	sent := make(chan error, 1)
	go func() { sent <- resolver.Send([]byte("query"), farDeadline(), atOnce) }()
	var redial context.Context
	select {
	case redial = <-redials:
	case <-time.After(5 * time.Second):
		t.Fatal("a send on a dead socket did not redial")
	}
	if redial.Err() != nil || redial.Value(key{}) != "value" {
		t.Fatalf("the redial's context: %v, value %v; want it open, with the value of the first dial", redial.Err(), redial.Value(key{}))
	}
	closes(t, "Close waits for the redial", resolver.Close)
	await(t, redial.Done(), "the redial outlived Close")
	if err := <-sent; err == nil {
		t.Fatal("a query without a socket left")
	}
}
