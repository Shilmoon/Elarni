//go:build android

package libXray

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	xinternet "github.com/xtls/xray-core/transport/internet"
)

type androidTestController bool

func (c androidTestController) ProtectFd(int) bool { return bool(c) }

// Successful traffic cannot prove that a denied protection callback propagates.
func TestAndroidRequiredSocketProtection(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	raw, err := socket.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		SetAndroidSocketController(androidTestController(false))
		if err := xinternet.RequiredSocketController("udp", "127.0.0.1:53", raw); err == nil {
			t.Fatal("protection denial was ignored")
		}
		SetAndroidSocketController(androidTestController(true))
		if err := xinternet.RequiredSocketController("udp", "127.0.0.1:53", raw); err != nil {
			t.Fatal(err)
		}
	}
}

// androidProtector answers ProtectFd as allow says when asked and keeps each descriptor it was asked about.
type androidProtector struct {
	sync.Mutex
	allow   bool
	fds     []int
	allowed []bool
}

func (p *androidProtector) ProtectFd(fd int) bool {
	p.Lock()
	defer p.Unlock()
	p.fds = append(p.fds, fd)
	p.allowed = append(p.allowed, p.allow)
	return p.allow
}

// ports maps the local UDP ports of the protected sockets still open to their descriptors:
// the protection is asked before the socket binds.
func (p *androidProtector) ports() map[int]int {
	p.Lock()
	defer p.Unlock()
	ports := map[int]int{}
	for i, fd := range p.fds {
		if !p.allowed[i] {
			continue
		}
		// A wildcard UDP socket toward an IPv4 resolver is dual-stack.
		switch address, _ := syscall.Getsockname(fd); inet := address.(type) {
		case *syscall.SockaddrInet4:
			ports[inet.Port] = fd
		case *syscall.SockaddrInet6:
			ports[inet.Port] = fd
		}
	}
	return ports
}

func (p *androidProtector) asked() int {
	p.Lock()
	defer p.Unlock()
	return len(p.fds)
}

// sever ends the reader of UDP socket fd as a network error does: connected to a closed
// loopback port, the socket gets that port's ICMP error at its next read, and its resolver
// dials a replacement at its next send (resolver_udp.go).
func sever(t *testing.T, fd int) {
	closed, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := closed.LocalAddr().(*net.UDPAddr).Port
	closed.Close()
	var peer syscall.Sockaddr = &syscall.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}
	if address, _ := syscall.Getsockname(fd); address != nil {
		if _, dual := address.(*syscall.SockaddrInet6); dual {
			peer = &syscall.SockaddrInet6{Port: port, Addr: [16]byte{10: 0xff, 11: 0xff, 12: 127, 15: 1}}
		}
	}
	// A descriptor its reader closed already refuses both.
	if syscall.Connect(fd, peer) == nil {
		syscall.Write(fd, []byte{0})
	}
}

// An XDNS outbound sends to its resolvers only, each through a socket the VpnService
// protects: protection denied leaves every resolver without a datagram, and every
// datagram a resolver gets leaves a protected socket. A resolver whose socket failed
// dials a replacement, which asks protection again: a denied one sends nothing, and an
// allowed one delivers from its own protected socket (Elarni).
func TestAndroidXDNSResolverSocketsNeedProtection(t *testing.T) {
	t.Cleanup(func() { SetAndroidSocketController(androidTestController(true)) })
	for _, test := range []struct{ allow, replacement bool }{{false, false}, {true, true}, {true, false}} {
		allow := test.allow
		t.Run(fmt.Sprintf("allow=%v/replacement=%v", allow, test.replacement), func(t *testing.T) {
			var access sync.Mutex
			sources := map[int]int{}
			received := func() map[int]int {
				access.Lock()
				defer access.Unlock()
				copied := map[int]int{}
				for port, count := range sources {
					copied[port] = count
				}
				return copied
			}
			var addresses []string
			for range 2 {
				// Open until the process ends: a client of an earlier run lingers through mKCP's
				// close handshake (seconds) and would reach a later run's resolver on a reused port.
				resolver, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				addresses = append(addresses, `"udp://`+resolver.LocalAddr().String()+`"`)
				go func() {
					packet := make([]byte, 4096)
					for {
						_, peer, err := resolver.ReadFrom(packet)
						if err != nil {
							return
						}
						access.Lock()
						sources[peer.(*net.UDPAddr).Port]++
						access.Unlock()
					}
				}()
			}
			protector := &androidProtector{allow: allow}
			SetAndroidSocketController(protector)
			// Example A's shape with loopback resolvers; the VLESS address is logical.
			config, err := serial.DecodeJSONConfig(strings.NewReader(`{"log": {"loglevel": "none"}, "outbounds": [{"protocol": "vless",
				"settings": {"vnext": [{"address": "192.0.2.10", "port": 53, "users": [{"id": "00000000-0000-4000-8000-000000000001", "encryption": "none"}]}]},
				"streamSettings": {"network": "kcp", "kcpSettings": {"mtu": 1350, "tti": 200}, "security": "tls", "tlsSettings": {"serverName": "vpn.example.com"},
				"finalmask": {"udp": [{"type": "xdns", "settings": {"domains": [{"names": ["t.example.com"], "types": [16], "edns0": 1232}],
				"resolvers": [{"addrs": [` + strings.Join(addresses, ", ") + `]}], "extraPoll": 0}}]}}}]}`))
			if err != nil {
				t.Fatal(err)
			}
			built, err := config.Build()
			if err != nil {
				t.Fatal(err)
			}
			instance, err := core.New(built)
			if err != nil {
				t.Fatal(err)
			}
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { instance.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := core.Dial(ctx, instance, xnet.TCPDestination(xnet.LocalHostIP, 9))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			go conn.Write([]byte("hello"))
			// The client opens one socket per resolver, and sends take turns between them; a
			// denial ends it at the first.
			sockets := 1
			if allow {
				sockets = len(addresses)
			}
			deadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) && (protector.asked() < sockets || allow && len(received()) < sockets) {
				time.Sleep(20 * time.Millisecond)
			}
			if protector.asked() < sockets {
				t.Fatalf("protection was asked for %d sockets, want %d", protector.asked(), sockets)
			}
			if !allow {
				// A datagram from a socket whose protection was denied would come within the TTI.
				time.Sleep(500 * time.Millisecond)
				if got := received(); len(got) > 0 {
					t.Fatalf("resolvers got datagrams although protection was denied: %v", got)
				}
				return
			}
			got := received()
			if len(got) == 0 {
				t.Fatal("no resolver got a datagram")
			}
			protected := protector.ports()
			for port := range got {
				if _, ok := protected[port]; !ok {
					t.Fatalf("a resolver got datagrams from port %d, which no protected socket holds (protected: %v)", port, protected)
				}
			}
			// One resolver's socket fails. A send that takes the error before the reader does
			// leaves it open, and it is severed again.
			var port int
			for port = range got {
			}
			protector.Lock()
			protector.allow = test.replacement
			protector.Unlock()
			asked := protector.asked()
			for attempt := 0; attempt < 10 && protector.asked() == asked; attempt++ {
				sever(t, protected[port])
				for wait := time.Now().Add(time.Second); time.Now().Before(wait) && protector.asked() == asked; {
					time.Sleep(20 * time.Millisecond)
				}
			}
			if protector.asked() == asked {
				t.Fatalf("no replacement of the socket on port %d asked for protection", port)
			}
			// A port no resolver heard from before is the replacement's. A denied one is asked
			// again at each send and delivers nothing.
			fresh := func() int {
				for source := range received() {
					if _, seen := got[source]; !seen {
						return source
					}
				}
				return 0
			}
			deadline = time.Now().Add(10 * time.Second)
			for time.Now().Before(deadline) && (test.replacement && fresh() == 0 || !test.replacement && protector.asked() < asked+3) {
				time.Sleep(20 * time.Millisecond)
			}
			if !test.replacement {
				if protector.asked() < asked+3 {
					t.Fatalf("the later sends asked protection %d times, want 3", protector.asked()-asked)
				}
				if source := fresh(); source != 0 {
					t.Fatalf("a resolver got datagrams from port %d although the replacement's protection was denied", source)
				}
				return
			}
			if source := fresh(); source == 0 {
				t.Fatalf("no resolver got a datagram from a replacement of the socket on port %d", port)
			} else if _, ok := protector.ports()[source]; !ok {
				t.Fatalf("a resolver got datagrams from port %d, which no protected socket holds", source)
			}
		})
	}
}
