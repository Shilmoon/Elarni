package shadowquic

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// A client started with a protect path has its socket to the server protected by the core's socket
// controller before it carries a flow (Android's VPN would otherwise take that socket's packets); the
// client of the program and the core's protect server meet the way they do on Android.
func TestClientProtectsItsSocketToTheServer(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	usePath(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server), binding{})
	starts := recordStarts(t, startProgram)
	seen := useController(t, nil)
	path := useProtectServer(t)
	c := lifecycleClient(t, server)
	tcp, udp := tcpEcho(t), udpEchoServer(t)

	stream := openFlow(t, c, xnet.Network_TCP, tcp)
	mustEcho(t, stream, "stream")
	protectedUDP := 0
	for _, call := range seen.list() {
		if call.network == "udp" && call.local != "" {
			protectedUDP++
		}
	}
	if protectedUDP == 0 {
		t.Fatalf("no UDP socket was protected before the first flow went through: %+v", seen.list())
	}
	datagrams := openFlow(t, c, xnet.Network_UDP, udp)
	mustEcho(t, datagrams, "datagram")
	if all := starts.list(); len(all) != 1 || all[0].settings.ProtectPath != path {
		t.Fatalf("clients started: %+v", all)
	}
}

// A client whose socket the core refuses to protect carries no flow.
func TestClientWithRefusedProtectionCarriesNoFlow(t *testing.T) {
	UseClientProgram(t)
	server := StartTestServer(t)
	usePath(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), server), binding{})
	seen := useController(t, errors.New("denied"))
	useProtectServer(t)
	c := lifecycleClient(t, server)

	refused := openFlow(t, c, xnet.Network_TCP, tcpEcho(t))
	if err := refused.echoWithin("refused", 6*time.Second); err == nil {
		t.Fatal("a flow went through a client whose socket was not protected")
	}
	if len(seen.list()) == 0 {
		t.Fatal("the client did not ask for protection")
	}
}
