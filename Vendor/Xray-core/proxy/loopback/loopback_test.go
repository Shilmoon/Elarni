package loopback

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type contentDispatcher struct {
	routing.Dispatcher
	content *session.Content
}

func (d *contentDispatcher) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	d.content = session.ContentFromContext(ctx)
	return nil
}

// Elarni: per-app and routing configs reach the proxy through this loopback. Without the first
// pass's silent-client mark, a server-first protocol on an unlisted port waited 500 ms more.
func TestSecondPassKeepsTheSilentClientMark(t *testing.T) {
	for _, silent := range []bool{true, false} {
		dispatcher := &contentDispatcher{}
		l := &Loopback{inboundTag: "provider", dispatcherInstance: dispatcher}
		target := net.TCPDestination(net.DomainAddress("mail.example"), 2525)
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
		ctx = session.ContextWithContent(ctx, &session.Content{ClientSilent: silent})
		if err := l.Process(ctx, &transport.Link{}, nil); err != nil {
			t.Fatal(err)
		}
		if dispatcher.content == nil || dispatcher.content.ClientSilent != silent {
			t.Fatalf("second pass ClientSilent = %v, want %v", dispatcher.content != nil && dispatcher.content.ClientSilent, silent)
		}
	}
}

type inboundDispatcher struct {
	routing.Dispatcher
	inbound *session.Inbound
}

func (d *inboundDispatcher) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	d.inbound = session.InboundFromContext(ctx)
	return nil
}

// Elarni: per-app routing re-enters the ordinary rules through a loopback, so the DNS outbound
// saw the loopback's tag and could not route an asker's own traffic from the TUN, where per-app
// rules match programs. The first loopback keeps the tag it replaces, a second one keeps that
// first tag, and the connection's source stays as it was.
func TestLoopbacksKeepTheTagTheConnectionFirstCameInBy(t *testing.T) {
	source := net.UDPDestination(net.LocalHostIP, 50001)
	origin := &session.Inbound{Tag: "tun", Source: source}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
	ctx = session.ContextWithInbound(ctx, origin)
	first := &inboundDispatcher{}
	if err := (&Loopback{inboundTag: "apps", dispatcherInstance: first}).Process(ctx, &transport.Link{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := first.inbound; got == nil || got.Tag != "apps" || got.OriginTag != "tun" || got.Source != source {
		t.Fatalf("after the first loopback the inbound is %+v, want tag apps, origin tun, source %v", got, source)
	}
	second := &inboundDispatcher{}
	if err := (&Loopback{inboundTag: "provider", dispatcherInstance: second}).Process(session.ContextWithInbound(ctx, first.inbound), &transport.Link{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := second.inbound; got == nil || got.Tag != "provider" || got.OriginTag != "tun" || got.Source != source {
		t.Fatalf("after the second loopback the inbound is %+v, want tag provider, origin tun, source %v", got, source)
	}
	if origin.Tag != "tun" || origin.OriginTag != "" || first.inbound.Tag != "apps" {
		t.Fatalf("the loopbacks changed the inbounds they came from: %+v, %+v", origin, first.inbound)
	}
}

type cyclicDispatcher struct {
	routing.Dispatcher
	loop *Loopback
	hops int
}

func (d *cyclicDispatcher) DispatchLink(ctx context.Context, _ net.Destination, link *transport.Link) error {
	d.hops++
	if d.hops > maxLoopbackHops+4 {
		panic("loopback recursion was not capped")
	}
	return d.loop.Process(ctx, link, nil)
}

func TestCyclicLoopbackStopsAtHopLimit(t *testing.T) {
	d := &cyclicDispatcher{}
	l := &Loopback{inboundTag: "self", dispatcherInstance: d}
	d.loop = l

	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.LocalHostIP, 80)},
	})
	err := l.Process(ctx, &transport.Link{}, nil)
	if err == nil {
		t.Fatal("expected cyclic loopback to fail at hop limit")
	}
	if d.hops != maxLoopbackHops {
		t.Fatalf("hops = %d, want %d", d.hops, maxLoopbackHops)
	}
}
