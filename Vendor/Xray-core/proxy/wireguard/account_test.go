package wireguard

import (
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/outboundtest"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// silencedSocket is the server's socket, which gets and sends nothing while silent.
type silencedSocket struct {
	net.PacketConn
	silent *atomic.Bool
}

func (s silencedSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		if n, addr, err := s.PacketConn.ReadFrom(p); err != nil || !s.silent.Load() {
			return n, addr, err
		}
	}
}

func (s silencedSocket) WriteTo(p []byte, addr net.Addr) (int, error) {
	if s.silent.Load() {
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, addr)
}

func accountOf(t *testing.T, target func(xnet.Address, xnet.Port) xnet.Destination) (*outboundtest.Account, *tunnelFixture) {
	silent := new(atomic.Bool)
	f := newTunnelFixture(t, fixtureOptions{wrapServer: func(c net.PacketConn) net.PacketConn { return silencedSocket{c, silent} }})
	f.handler.policyManager = new(policy.Instance)
	return &outboundtest.Account{Handler: f.outbound(t), Echo: target(xnet.ParseAddress("10.29.0.1"), 5320), Silence: func() { silent.Store(true) }}, f
}

// echoTCP has the site echo what its TCP connections get.
func echoTCP(t *testing.T, f *tunnelFixture) {
	at, _ := convertToFullAddr(netip.AddrPortFrom(netip.MustParseAddr("10.29.0.1"), 5320))
	listener, err := gonet.ListenTCP(f.serverStack, at, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
}

// The outbound opens the socket to its server itself, and what waited on it was in no account: only the
// selector's own probe, every 30 s, told that the server had died.
func TestTheAccountSeesTheFlows(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		account, f := accountOf(t, xnet.TCPDestination)
		echoTCP(t, f)
		account.SeesItsFlows(t)
	})
	t.Run("udp", func(t *testing.T) {
		account, f := accountOf(t, xnet.UDPDestination)
		holdFlow(t, f, 5320) // for its echo
		account.SeesItsFlows(t)
	})
}

// A TCP connection is opened through the tunnel before the flow's first bytes are taken: a dead server owes the
// answer to that too.
func TestTheAccountSeesAFlowThatWaitsForItsConnection(t *testing.T) {
	account, _ := accountOf(t, xnet.TCPDestination)
	account.Silence()
	account.SeesADial(t)
}

// A site that takes a probe's connection shows that the server lives, though the probe's page comes too late.
func TestAProbeThatConnectsHeardTheServer(t *testing.T) {
	account, f := accountOf(t, xnet.TCPDestination)
	echoTCP(t, f)
	account.HearsAProbe(t)
}
