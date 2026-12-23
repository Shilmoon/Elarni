package dispatcher

import (
	"context"
	"io"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// dispatchTo sends link through the dispatcher to an outbound that does end with it.
func dispatchTo(t *testing.T, link *transport.Link, sniffing bool, end func(link *transport.Link)) {
	t.Helper()
	sets := newFlowSets(t)
	sets.handlers.again["own-direct"] = func(_ context.Context, link *transport.Link) { end(link) }
	ctx := session.ContextWithContent(sets.ctx, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: sniffing}})
	common.Must(sets.dispatcher.DispatchLink(ctx, net.TCPDestination(net.ParseAddress("192.0.2.1"), 80), link))
}

func firstBytes() buf.MultiBuffer { return buf.MergeBytes(nil, []byte("POST / HTTP/1.1\r\n\r\n")) }

// Elarni: a loopback outbound hands the pipe its inbound writes to back to DispatchLink, which wraps it. When
// the outbound behind it has ended, that inbound must be told: an upload of the HTTP inbound to a blocked host
// waited for room in the pipe for good.
func TestAnEndedOutboundEndsTheUplinkOfADispatchedPipe(t *testing.T) {
	for name, sniffing := range map[string]bool{"without sniffing": false, "with sniffing": true} {
		t.Run(name, func(t *testing.T) {
			uplink, upload := pipe.New(pipe.WithSizeLimit(1))
			defer upload.Interrupt()
			_, reply := pipe.New()
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				for upload.WriteMultiBuffer(firstBytes()) == nil { // the second waits until the first is read
				}
			}()
			dispatchTo(t, &transport.Link{Reader: uplink, Writer: reply}, sniffing, func(link *transport.Link) { common.Interrupt(link.Reader) })
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Error("the upload waits for room in a pipe that nothing reads")
			}
		})
	}
}

// A connection is not a pipe: the outbound that reads no more of it may still answer through it.
func TestAnEndedUplinkLeavesTheConnectionOpenForTheReply(t *testing.T) {
	for name, wrap := range map[string]func(buf.Reader) buf.Reader{
		"bare": func(conn buf.Reader) buf.Reader { return conn },
		// As the HTTP inbound hands over a tunnel whose first bytes came with the CONNECT.
		"with bytes read before": func(conn buf.Reader) buf.Reader {
			return &buf.BufferedReader{Reader: conn, Buffer: firstBytes()}
		},
		"wrapped twice": func(conn buf.Reader) buf.Reader {
			return &buf.BufferedReader{Reader: &buf.BufferedReader{Reader: conn}, Buffer: firstBytes()}
		},
	} {
		t.Run(name, func(t *testing.T) {
			app, conn := stdnet.Pipe()
			defer app.Close()
			app.SetDeadline(time.Now().Add(5 * time.Second))
			closable := struct {
				buf.Reader
				io.Closer
			}{buf.NewReader(conn), conn}
			got := make(chan []byte)
			go func() {
				reply, _ := io.ReadAll(app)
				got <- reply
			}()
			dispatchTo(t, &transport.Link{Reader: wrap(closable), Writer: buf.NewWriter(conn)}, false, func(link *transport.Link) {
				common.Interrupt(link.Reader)
				link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply")))
			})
			conn.Close()
			if reply := <-got; string(reply) != "reply" {
				t.Errorf("the app read %q; the outbound answered \"reply\"", reply)
			}
		})
	}
}
