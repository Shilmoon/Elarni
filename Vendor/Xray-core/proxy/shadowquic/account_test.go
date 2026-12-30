package shadowquic

import (
	"context"
	"net"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/internal/freezetest"
	"github.com/xtls/xray-core/internal/outboundtest"
	"github.com/xtls/xray-core/proxy"
)

// The client owns the socket to the server, and what waited on it was in no account: only the selector's own
// probe, every 30 s, told that the server had died. The client answers the start of each flow itself: that is no
// answer of the server.
func TestTheAccountSeesTheFlows(t *testing.T) {
	onlyProgram(t)
	for name, target := range map[string]xnet.Destination{
		"tcp": xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(tcpEcho(t))),
		"udp": xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(udpEchoServer(t))),
	} {
		t.Run(name, func(t *testing.T) {
			path := freezetest.New(t, "udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(StartTestServer(t))})
			at := path.Addr().(*net.UDPAddr)
			handler := outboundtest.New(t, outboundtest.Outbound{}, func(ctx context.Context) (proxy.Outbound, error) {
				return NewClient(ctx, &ClientConfig{Address: xnet.NewIPOrDomain(xnet.IPAddress(at.IP)), Port: uint32(at.Port),
					Username: "user", Password: "pass", ServerName: "localhost", Alpn: []string{"h3"}, UdpOverStream: true})
			})
			(&outboundtest.Account{Handler: handler, Echo: target, Silence: path.Silence}).SeesItsFlows(t)
		})
	}
}
