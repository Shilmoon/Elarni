package tuic

import (
	"context"
	"io"
	"net"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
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
	refusaltest.Run(t, func(t *testing.T, given chan struct{}) (xnet.Destination, func(context.Context, *buf.Link) error) {
		c := tuicClient(t, newRelay(t, startService(t, refuses{given: given})))
		return xnet.TCPDestination(xnet.LocalHostIP, 80), func(ctx context.Context, link *buf.Link) error {
			return c.Process(ctx, link)
		}
	})
}
