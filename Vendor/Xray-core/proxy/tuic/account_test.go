package tuic

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/internal/outboundtest"
)

// packetEcho echoes UDP flows too.
type packetEcho struct{ echo }

func (packetEcho) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	defer conn.Close()
	packets, packet := bufio.NewNetPacketConn(conn), make([]byte, 1500)
	for {
		n, from, err := packets.ReadFrom(packet)
		if err != nil {
			return
		}
		if _, err := packets.WriteTo(packet[:n], from); err != nil {
			return
		}
	}
}

// The outbound opens the socket to its server itself, and what waited on it was in no account: only the
// selector's own probe, every 30 s, told that the server had died.
func TestTheAccountSeesTheFlows(t *testing.T) {
	for name, target := range map[string]func(xnet.Address, xnet.Port) xnet.Destination{"tcp": xnet.TCPDestination, "udp": xnet.UDPDestination} {
		t.Run(name, func(t *testing.T) {
			path := freezetest.New(t, "udp", startService(t, packetEcho{}))
			at := path.Addr().(*net.UDPAddr)
			c := clientOf(t, &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port), UdpStream: true}, nil)
			(&outboundtest.Account{Handler: c.parent, Echo: target(xnet.LocalHostIP, 80), Silence: path.Silence}).SeesItsFlows(t)
		})
	}
}

// A server that is dead from the start owes the flows that wait for the connection to it.
func TestTheAccountSeesAFlowThatWaitsForItsConnection(t *testing.T) {
	path := freezetest.New(t, "udp", startService(t, echo{}))
	path.Silence()
	at := path.Addr().(*net.UDPAddr)
	c := clientOf(t, &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port)}, nil)
	(&outboundtest.Account{Handler: c.parent, Echo: xnet.TCPDestination(xnet.LocalHostIP, 80)}).SeesADial(t)
}
