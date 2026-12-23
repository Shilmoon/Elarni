package tuic

import (
	"context"
	"io"
	"net"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport"
)

// refuses answers a TCP flow and ends it with the rest of its upload unread.
type refuses struct {
	echo
	given chan struct{}
}

func (r refuses) NewConnectionEx(_ context.Context, conn net.Conn, _, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	io.ReadFull(conn, make([]byte, refusaltest.Part))
	conn.Write([]byte(refusaltest.Answer))
	<-r.given
	conn.Close()
}

func TestARefusedUploadAndAWholeReply(t *testing.T) {
	refusaltest.Run(t, func(t *testing.T, given chan struct{}) (xnet.Destination, func(context.Context, *transport.Link) error) {
		c := tuicClient(t, newRelay(t, startService(t, refuses{given: given})))
		c.policy = refusaltest.Policy{}
		return xnet.TCPDestination(xnet.LocalHostIP, 80), func(ctx context.Context, link *transport.Link) error {
			return c.Process(ctx, link, noGateway{})
		}
	})
}
