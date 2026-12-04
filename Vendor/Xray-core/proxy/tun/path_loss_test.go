package tun

import (
	"context"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
)

// cutMidReply sends part of a reply and, once the app has it, ends the outbound the way end says.
type cutMidReply struct {
	routing.Dispatcher
	read chan struct{} // the app read the part
	end  func(ctx context.Context, link *transport.Link) error
}

func (d cutMidReply) DispatchLink(ctx context.Context, _ net.Destination, link *transport.Link) error {
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("part"))}); err != nil {
		return err
	}
	select {
	case <-d.read:
	case <-time.After(2 * time.Second):
		return io.ErrNoProgress
	}
	return d.end(ctx, link)
}

// readAfterCut dials through the TUN, reads the part the outbound sent, lets it end, and returns how the
// app's connection ended.
func readAfterCut(t *testing.T, end func(ctx context.Context, link *transport.Link) error) error {
	t.Helper()
	read := make(chan struct{})
	conn, err := dialThroughTun(t, &Handler{dispatcher: cutMidReply{read: read, end: end}})(40000)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	part := make([]byte, 4)
	if _, err := io.ReadFull(conn, part); err != nil || string(part) != "part" {
		t.Fatalf("read %q, %v; want the part that was sent", part, err)
	}
	close(read)
	rest, err := io.ReadAll(conn)
	if len(rest) != 0 {
		t.Fatalf("read %q after the cut", rest)
	}
	return err
}

func isAppReset(err error) bool {
	return err != nil && strings.Contains(err.Error(), "connection reset by peer")
}

// A download whose server socket a network change ended must not look finished to the app: a FIN would
// end a body without a length as if complete. The app must get a reset after what arrived.
func TestPathLossResetsTheAppConnection(t *testing.T) {
	err := readAfterCut(t, func(ctx context.Context, _ *transport.Link) error {
		lost := internet.PathLossFromContext(ctx)
		if lost == nil {
			return nil
		}
		lost()
		return io.ErrUnexpectedEOF
	})
	if !isAppReset(err) {
		t.Fatalf("the cut connection ended with %v; want a reset", err)
	}
}

// An outbound that fails in the middle (its socket timed out on a dead path, its mux carrier ended) ends
// the link with an interrupt: the app gets a reset, not the FIN of a finished reply.
func TestOutboundInterruptResetsTheAppConnection(t *testing.T) {
	err := readAfterCut(t, func(_ context.Context, link *transport.Link) error {
		common.Interrupt(link.Writer)
		return io.ErrUnexpectedEOF
	})
	if !isAppReset(err) {
		t.Fatalf("the interrupted connection ended with %v; want a reset", err)
	}
}

// A reply that ended keeps its FIN when the outbound fails afterwards (its upload side): a reset could
// drop the end of the reply the app has not read yet.
func TestOutboundInterruptAfterTheReplyKeepsItsEnd(t *testing.T) {
	err := readAfterCut(t, func(_ context.Context, link *transport.Link) error {
		common.Close(link.Writer)
		time.Sleep(20 * time.Millisecond) // the FIN reaches the app
		common.Interrupt(link.Writer)
		return io.ErrUnexpectedEOF
	})
	if err != nil {
		t.Fatalf("the finished reply ended with %v; want its FIN", err)
	}
}

// udpRelay hands over each flow's first datagram, then stalls as an XUDP flow on a socket left on a gone
// network: it reads nothing more and waits for its session to end.
type udpRelay struct {
	routing.Dispatcher
	sessions chan context.Context
	payloads chan []byte
}

func (d udpRelay) DispatchLink(ctx context.Context, _ net.Destination, link *transport.Link) error {
	d.sessions <- ctx
	mb, err := link.Reader.ReadMultiBuffer()
	if err != nil {
		<-ctx.Done()
		return nil
	}
	data := make([]byte, mb.Len())
	mb.Copy(data)
	buf.ReleaseMulti(mb)
	d.payloads <- data
	<-ctx.Done()
	return nil
}

// The loss must end the stalled flow so that the app's next datagram, the first one, opens a flow on
// the new path; without it the flow waits out the two-minute UDP idle timer (127 s on the bench). A
// one-shot request (a DNS query, a STUN binding) has no retry to cover a datagram the old flow swallowed.
func TestPathLossEndsTheUDPFlow(t *testing.T) {
	dispatcher := udpRelay{sessions: make(chan context.Context, 2), payloads: make(chan []byte, 2)}
	handler := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: dispatcher}
	l := newLink()
	l.out = func([]byte) {}
	newTestStack(t, l, handler.HandleConnection)
	src, dst := netip.MustParseAddrPort("198.18.0.2:40000"), netip.MustParseAddrPort("198.18.0.3:50000")
	session := func() context.Context {
		select {
		case ctx := <-dispatcher.sessions:
			return ctx
		case <-time.After(time.Second):
			t.Fatal("no UDP session dispatched")
		}
		return nil
	}
	payload := func() string {
		select {
		case p := <-dispatcher.payloads:
			return string(p)
		case <-time.After(time.Second):
			t.Fatal("the flow got no datagram")
		}
		return ""
	}
	l.in <- udpPacket(src, dst, []byte("1"))
	first := session()
	if got := payload(); got != "1" {
		t.Fatalf("first flow got %q", got)
	}
	lost := internet.PathLossFromContext(first)
	if lost == nil {
		t.Fatal("the UDP session carries no loss function")
	}
	lost()
	select {
	case <-first.Done():
	case <-time.After(time.Second):
		t.Fatal("the loss did not end the stalled flow")
	}
	l.in <- udpPacket(src, dst, []byte("2"))
	session()
	if got := payload(); got != "2" {
		t.Fatalf("the new flow got %q; want the first datagram after the loss", got)
	}
}
