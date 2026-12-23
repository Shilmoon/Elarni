package dispatcher

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: a loopback outbound hands the pipe its inbound writes to back to DispatchLink, which wraps it. When
// the outbound behind it has ended, that inbound must be told: an upload of the HTTP inbound to a blocked host
// waited for room in the pipe for good.
func TestAnEndedOutboundEndsTheUplinkOfADispatchedPipe(t *testing.T) {
	sets := newFlowSets(t)
	for _, tag := range []string{"a1", "b1", "default"} {
		sets.handlers.again[tag] = func(_ context.Context, link *transport.Link) { common.Interrupt(link.Reader) }
	}
	for name, sniffing := range map[string]bool{"without sniffing": false, "with sniffing": true} {
		t.Run(name, func(t *testing.T) {
			ctx := session.ContextWithContent(sets.ctx, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: sniffing}})
			uplink, upload := pipe.New(pipe.WithoutSizeLimit())
			_, reply := pipe.New()
			data := func() buf.MultiBuffer { return buf.MergeBytes(nil, []byte("POST / HTTP/1.1\r\n\r\n")) }
			common.Must(upload.WriteMultiBuffer(data()))
			common.Must(sets.dispatcher.DispatchLink(ctx, net.TCPDestination(net.ParseAddress("192.0.2.1"), 80), &transport.Link{Reader: uplink, Writer: reply}))
			if err := upload.WriteMultiBuffer(data()); err == nil {
				t.Error("the upload goes on into a pipe that nothing reads")
			}
		})
	}
}
