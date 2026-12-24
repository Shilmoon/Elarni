package wireguard

import (
	"context"
	"io"
	"net/netip"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

func TestARefusedUploadAndAWholeReply(t *testing.T) {
	refusaltest.Run(t, func(t *testing.T, given chan struct{}) (xnet.Destination, func(context.Context, *transport.Link) error) {
		f := newTunnelFixture(t, fixtureOptions{})
		f.handler.policyManager = refusaltest.Policy{}
		full, family := convertToFullAddr(netip.MustParseAddrPort("10.29.0.1:18190"))
		listener, err := gonet.ListenTCP(f.serverStack, full, family)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.ReadFull(conn, make([]byte, refusaltest.Part))
			conn.Write([]byte(refusaltest.Answer))
			<-given
			conn.Close()
		}()
		return xnet.TCPDestination(xnet.ParseAddress("10.29.0.1"), 18190), func(ctx context.Context, link *transport.Link) error {
			return f.handler.Process(ctx, link, nil)
		}
	})
}
