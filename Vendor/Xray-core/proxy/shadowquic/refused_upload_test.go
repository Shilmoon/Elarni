package shadowquic

import (
	"context"
	"io"
	"net"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/proxy/internal/refusaltest"
	"github.com/xtls/xray-core/transport"
)

// The ShadowQUIC client, a SOCKS5 server on loopback, closes a flow that its server refused with the rest of the
// upload unread.
func TestARefusedUploadAndAWholeReply(t *testing.T) {
	refusaltest.Run(t, func(t *testing.T, given chan struct{}) (xnet.Destination, func(context.Context, *transport.Link) error) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			io.ReadFull(conn, make([]byte, 3)) // one method: none
			conn.Write([]byte{5, 0})
			io.ReadFull(conn, make([]byte, 10)) // CONNECT to an IPv4 address
			conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 80})
			io.ReadFull(conn, make([]byte, refusaltest.Part))
			conn.Write([]byte(refusaltest.Answer))
			<-given
		}()
		c := &Client{config: &ClientConfig{Address: xnet.NewIPOrDomain(xnet.LocalHostIP), Port: 443, ServerName: "localhost"}, policy: refusaltest.Policy{},
			current: &upstream{address: listener.Addr().String(), native: &stubNativeClient{running: true}}}
		t.Cleanup(func() { c.Close() })
		return xnet.TCPDestination(xnet.LocalHostIP, 80), func(ctx context.Context, link *transport.Link) error {
			return c.Process(ctx, link, nil)
		}
	})
}
