package kcp

import (
	"bytes"
	"context"
	gonet "net"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// silentResolver takes DNS questions and answers none.
func silentResolver(t *testing.T) gonet.PacketConn {
	t.Helper()
	resolver, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resolver.Close() })
	return resolver
}

// The table of transports is the core's, which these tests do not import.
func init() {
	internet.Transports[ProtocolName] = internet.Transport{NewConfig: NewConfig}
}

func xdnsStream(t *testing.T, domain string, resolver gonet.PacketConn) *internet.MemoryStreamConfig {
	t.Helper()
	settings, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{ProtocolName: ProtocolName, Udpmasks: []*serial.TypedMessage{
		serial.ToTypedMessage(&xdns.Config{
			Domains:   []*xdns.DomainProto{{Name: domain, LenLimit: 255, LabelLimit: 63, Types: []int32{16}, Edns0: 1232}},
			Resolvers: []*xdns.ResolverProto{{Type: "udp", Addr: resolver.LocalAddr().String()}},
		}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return settings
}

// newDialer returns the dialer of an outbound with settings.
func newDialer(settings *internet.MemoryStreamConfig) *dialer {
	d, _ := NewDialer(context.Background(), settings)
	return d.(*dialer)
}

func dialXDNS(d *dialer) (stat.Connection, error) {
	return d.Dial(context.Background(), net.TCPDestination(net.DomainAddress("vpn.invalid"), 443))
}

// dialOnceFree dials as soon as there is a place: a connection gives its own back a moment after it ends.
func dialOnceFree(t *testing.T, d *dialer) stat.Connection {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		conn, err := dialXDNS(d)
		if err == nil {
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("no closed connection gave its place back: %v", err)
		}
	}
}

// How the outbound of a connection, which still writes, and the connection itself come to be closed.
var xdnsEnds = map[string]func(t *testing.T, silent *dialer, resolver gonet.PacketConn) (end func()){
	"the connection first": func(t *testing.T, silent *dialer, _ gonet.PacketConn) func() {
		conn := dialOnceFree(t, silent)
		writeXDNS(t, conn)
		return func() { conn.Close(); silent.Close() }
	},
	"the outbound first": func(t *testing.T, silent *dialer, _ gonet.PacketConn) func() {
		conn := dialOnceFree(t, silent)
		writeXDNS(t, conn)
		return func() {
			silent.Close()
			writeXDNS(t, conn) // still in use
			conn.Close()
		}
	},
	"the outbound during the dial": func(t *testing.T, silent *dialer, resolver gonet.PacketConn) func() {
		// The dial has its place and stops at the socket to its resolver.
		dialing, goOn, dialed := make(chan struct{}), make(chan struct{}), make(chan stat.Connection, 1)
		var held atomic.Bool
		internet.ControllersLock.Lock()
		before := internet.Controllers
		internet.Controllers = append(slices.Clone(before), func(_, address string, _ syscall.RawConn) error {
			if address == resolver.LocalAddr().String() && held.CompareAndSwap(false, true) {
				close(dialing)
				<-goOn
			}
			return nil
		})
		internet.ControllersLock.Unlock()
		t.Cleanup(func() {
			internet.ControllersLock.Lock()
			internet.Controllers = before
			internet.ControllersLock.Unlock()
		})
		go func() {
			defer close(dialed)
			dialed <- dialOnceFree(t, silent)
		}()
		select {
		case <-dialing:
		case <-dialed:
			t.FailNow()
		}
		silent.Close()
		close(goOn)
		conn := <-dialed
		if conn == nil {
			t.FailNow()
		}
		writeXDNS(t, conn)
		return func() { conn.Close() }
	},
}

func writeXDNS(t *testing.T, conn stat.Connection) {
	t.Helper()
	if _, err := conn.Write(make([]byte, 4096)); err != nil {
		t.Fatalf("a connection in use ended: %v", err)
	}
}

// The XDNS connections of a closed outbound give their places in the limits of the process back once they are
// closed, whichever comes first, though their resolvers never answer: another server's connection gets one at
// once. It had to wait until their closing exchange with the server gave up, 8 s at least.
func TestAClosedOutboundLeavesXDNSToTheNextOne(t *testing.T) {
	for name, start := range xdnsEnds {
		t.Run(name, func(t *testing.T) {
			// The clients of other tests may still close: the places are taken up to the last one here.
			roomForClosingClients(t)
			resolver := silentResolver(t)
			end := start(t, newDialer(xdnsStream(t, "t.example.com", resolver)), resolver)
			var taken []stat.Connection
			full := newDialer(xdnsStream(t, "n.example.com", resolver))
			t.Cleanup(func() {
				full.Close()
				for _, conn := range taken {
					conn.Close()
				}
			})
			for {
				conn, err := dialXDNS(full)
				if err != nil {
					break
				}
				taken = append(taken, conn)
			}
			end()
			taken = append(taken, dialOnceFree(t, full))
		})
	}
}

// So do their questions without an answer: the next server's connection asks the same resolver at once.
func TestAClosedOutboundLeavesItsXDNSQuestionsToTheNextOne(t *testing.T) {
	for name, start := range xdnsEnds {
		t.Run(name, func(t *testing.T) {
			roomForClosingClients(t)
			limits := xdns.DefaultLimits(false)
			limits.Clients, limits.EndpointInFlight = 64, 4
			if err := xdns.SetLimits(limits); err != nil {
				t.Fatal(err)
			}
			resolver := silentResolver(t)
			end := start(t, newDialer(xdnsStream(t, "t.example.com", resolver)), resolver)
			question := make([]byte, 2048)
			resolver.SetReadDeadline(time.Now().Add(20 * time.Second))
			for n := range limits.EndpointInFlight { // the connection takes them all
				if _, _, err := resolver.ReadFrom(question); err != nil {
					t.Fatalf("%d questions, want %d: %v", n, limits.EndpointInFlight, err)
				}
			}
			end()
			next := newDialer(xdnsStream(t, "n.example.com", resolver))
			conn := dialOnceFree(t, next)
			defer func() { next.Close(); conn.Close() }()
			writeXDNS(t, conn)
			resolver.SetReadDeadline(time.Now().Add(5 * time.Second))
			for asked := false; !asked; {
				n, _, err := resolver.ReadFrom(question)
				if err != nil {
					t.Fatalf("the next server's connection could not ask: %v", err)
				}
				asked = bytes.Contains(question[:n], []byte("\x01n\x07example"))
			}
		})
	}
}
