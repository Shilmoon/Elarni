package udp

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/udp"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// endingPeer hands the test the outbound's end of every link.
type endingPeer struct{ links chan endingLink }

type endingLink struct {
	*transport.Link
	ctx context.Context
}

func (*endingPeer) Type() interface{} { return routing.DispatcherType() }
func (*endingPeer) Start() error      { return nil }
func (*endingPeer) Close() error      { return nil }
func (*endingPeer) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (p *endingPeer) Dispatch(ctx context.Context, _ net.Destination) (*transport.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	p.links <- endingLink{&transport.Link{Reader: upReader, Writer: downWriter}, ctx}
	return &transport.Link{Reader: downReader, Writer: upWriter}, nil
}

func (p *endingPeer) link(t *testing.T) endingLink {
	t.Helper()
	select {
	case link := <-p.links:
		return link
	case <-time.After(5 * time.Second):
		t.Fatal("the datagram opened no link")
		return endingLink{}
	}
}

func datagram(text string) *buf.Buffer {
	b := buf.New()
	b.WriteString(text)
	return b
}

func reply(t *testing.T, link endingLink, text string) {
	t.Helper()
	if err := link.Writer.WriteMultiBuffer(buf.MultiBuffer{datagram(text)}); err != nil {
		t.Fatalf("the reply %q was refused: %v", text, err)
	}
}

// The outbound of a flow ends while its last reply still waits for the app, and the app sends one
// more datagram in that moment. The reply is handed over all the same, and the datagrams after it go
// by a new link.
func TestTheLastReplyOfAnEndedLinkOutlivesASend(t *testing.T) {
	peer := &endingPeer{links: make(chan endingLink, 4)}
	replies, busy, resume := make(chan string, 4), make(chan struct{}), make(chan struct{})
	dispatcher := NewDispatcher(peer, func(_ context.Context, packet *udp.Packet) {
		text := packet.Payload.String()
		packet.Payload.Release()
		if text == "first" {
			close(busy)
			<-resume
		}
		replies <- text
	})
	defer dispatcher.RemoveRay()
	dest := net.UDPDestination(net.LocalHostIP, 9)
	send := func() { dispatcher.Dispatch(context.Background(), dest, datagram("x")) }

	send()
	old := peer.link(t)
	reply(t, old, "first")
	<-busy
	reply(t, old, "last")
	common.Interrupt(old.Reader)
	common.Close(old.Writer)
	send()
	send()
	next := peer.link(t)
	reply(t, next, "next")
	close(resume)

	got := make(map[string]bool)
	for range 3 {
		select {
		case text := <-replies:
			got[text] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("only the replies %v came, want first, last and next", got)
		}
	}
	if !got["first"] || !got["last"] || !got["next"] {
		t.Fatalf("the replies %v came, want first, last and next", got)
	}
}

// A link that takes no more datagrams and whose outbound never ends its downlink goes with the idle
// time, however long the app sends by the next one.
func TestAnEndedLinkGoesWithTheIdleTime(t *testing.T) {
	defer func(previous time.Duration) { idleTimeout = previous }(idleTimeout)
	idleTimeout = 300 * time.Millisecond
	peer := &endingPeer{links: make(chan endingLink, 4)}
	dispatcher := NewDispatcher(peer, func(_ context.Context, packet *udp.Packet) { packet.Payload.Release() })
	defer dispatcher.RemoveRay()
	dest := net.UDPDestination(net.LocalHostIP, 9)
	send := func() { dispatcher.Dispatch(context.Background(), dest, datagram("x")) }

	send()
	old := peer.link(t)
	common.Interrupt(old.Reader)
	send()
	send()
	next := peer.link(t)
	for start := time.Now(); old.ctx.Err() == nil; time.Sleep(20 * time.Millisecond) {
		if time.Since(start) > 10*idleTimeout {
			t.Fatal("the ended link outlived the idle time")
		}
		send()
	}
	reply(t, next, "the link in use stays")
}
