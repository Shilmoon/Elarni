// Package udptest has what the tests of the UDP and QUIC transports share (Elarni).
package udptest

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// SilentSocket takes datagrams and never answers, as an address without a route does.
type SilentSocket struct {
	net.PacketConn
	received atomic.Int32
}

// ListenSilent opens a SilentSocket until the test ends.
func ListenSilent(t *testing.T, network, address string) (*SilentSocket, error) {
	socket, err := net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	s := &SilentSocket{PacketConn: socket}
	t.Cleanup(func() { socket.Close() })
	go func() {
		packet := make([]byte, 65535)
		for {
			if _, _, err := socket.ReadFrom(packet); err != nil {
				return
			}
			s.received.Add(1)
		}
	}()
	return s, nil
}

// Settled returns how many datagrams arrived once none came for 100 ms.
func (s *SilentSocket) Settled() int32 {
	for {
		n := s.received.Load()
		time.Sleep(100 * time.Millisecond)
		if s.received.Load() == n {
			return n
		}
	}
}

// LoopbackNames is the core's DNS: every name has ::1 and then 127.0.0.1.
type LoopbackNames struct{}

func (LoopbackNames) Type() interface{} { return dns.ClientType() }
func (LoopbackNames) Start() error      { return nil }
func (LoopbackNames) Close() error      { return nil }
func (LoopbackNames) LookupIP(_ string, option dns.IPOption) ([]net.IP, uint32, error) {
	var ips []net.IP
	if option.IPv6Enable {
		ips = append(ips, net.IPv6loopback)
	}
	if option.IPv4Enable {
		ips = append(ips, net.IPv4(127, 0, 0, 1).To4())
	}
	return ips, 60, nil
}

// LoopbackNamesContext is a context whose dials ask LoopbackNames.
func LoopbackNamesContext() context.Context {
	return internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return LoopbackNames{}, nil })
}

// DialLog stands between a client and a server, records when each dial's first Initial packet
// arrives, and drops every datagram while Cut. A dial is told by the connection ID its first
// Initial packet is sent to, which a client picks anew for each connection (a source port can
// come back); the ID the server gives the client later is not a new dial.
type DialLog struct {
	net.PacketConn
	Cut    atomic.Bool
	mu     sync.Mutex
	starts []time.Time
}

// quicIDs returns the destination and source connection IDs of a QUIC long-header packet, and
// whether it is an Initial one.
func quicIDs(p []byte) (dcid, scid string, initial, ok bool) {
	if len(p) < 7 || p[0]&0x80 == 0 {
		return "", "", false, false
	}
	version := binary.BigEndian.Uint32(p[1:5])
	kind := p[0] & 0x30 >> 4
	n := int(p[5])
	if len(p) < 7+n || len(p) < 7+n+int(p[6+n]) {
		return "", "", false, false
	}
	return string(p[6 : 6+n]), string(p[7+n : 7+n+int(p[6+n])]), version == 1 && kind == 0 || version == 0x6b3343cf && kind == 1, true
}

// NewDialLog opens a DialLog before server until the test ends.
func NewDialLog(t *testing.T, server net.Addr) *DialLog {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	l := &DialLog{PacketConn: socket}
	go func() {
		seen := map[string]bool{} // connection IDs of dials and those the server gave
		var client net.Addr
		packet := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFrom(packet)
			if err != nil {
				return
			}
			to := server
			if from.String() == server.String() {
				to = client
				if _, scid, _, ok := quicIDs(packet[:n]); ok {
					seen[scid] = true
				}
			} else {
				// a client's first Initial goes to an ID of its own choice, at least 8 bytes long
				if dcid, _, initial, ok := quicIDs(packet[:n]); ok && initial && len(dcid) >= 8 && !seen[dcid] {
					seen[dcid] = true
					l.mu.Lock()
					l.starts = append(l.starts, time.Now())
					l.mu.Unlock()
				}
				client = from
			}
			if !l.Cut.Load() && to != nil {
				socket.WriteTo(packet[:n], to)
			}
		}
	}()
	return l
}

// Dials returns when each dial so far started.
func (l *DialLog) Dials() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.starts)
}

// ReceiveBuffer returns the size of conn's receive buffer.
func ReceiveBuffer(t *testing.T, conn syscall.Conn) int {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	raw.Control(func(fd uintptr) { size, err = getReceiveBuffer(fd) })
	if err != nil {
		t.Fatal(err)
	}
	return size
}
