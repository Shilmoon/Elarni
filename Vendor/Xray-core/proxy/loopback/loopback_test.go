package loopback

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type contextDispatcher struct {
	routing.Dispatcher
	ctx context.Context
}

func (d *contextDispatcher) DispatchLink(ctx context.Context, _ net.Destination, _ *transport.Link) error {
	d.ctx = ctx
	return nil
}

// Elarni: per-app and routing configs reach the proxy through this loopback. Without the first
// pass's silent-client mark, a server-first protocol on an unlisted port waited 500 ms more.
func TestSecondPassKeepsTheSilentClientMark(t *testing.T) {
	for _, silent := range []bool{true, false} {
		dispatcher := &contextDispatcher{}
		l := &Loopback{inboundTag: "provider", dispatcherInstance: dispatcher}
		target := net.TCPDestination(net.DomainAddress("mail.example"), 2525)
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
		ctx = session.ContextWithContent(ctx, &session.Content{ClientSilent: silent})
		if err := l.Process(ctx, &transport.Link{}, nil); err != nil {
			t.Fatal(err)
		}
		if content := session.ContentFromContext(dispatcher.ctx); content == nil || content.ClientSilent != silent {
			t.Fatalf("second pass ClientSilent = %v, want %v", content != nil && content.ClientSilent, silent)
		}
	}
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
	first := &contextDispatcher{}
	if err := (&Loopback{inboundTag: "apps", dispatcherInstance: first}).Process(ctx, &transport.Link{}, nil); err != nil {
		t.Fatal(err)
	}
	kept := session.InboundFromContext(first.ctx)
	if got := kept; got == nil || got.Tag != "apps" || got.OriginTag != "tun" || got.Source != source {
		t.Fatalf("after the first loopback the inbound is %+v, want tag apps, origin tun, source %v", got, source)
	}
	second := &contextDispatcher{}
	if err := (&Loopback{inboundTag: "provider", dispatcherInstance: second}).Process(session.ContextWithInbound(ctx, kept), &transport.Link{}, nil); err != nil {
		t.Fatal(err)
	}
	if got := session.InboundFromContext(second.ctx); got == nil || got.Tag != "provider" || got.OriginTag != "tun" || got.Source != source {
		t.Fatalf("after the second loopback the inbound is %+v, want tag provider, origin tun, source %v", got, source)
	}
	if origin.Tag != "tun" || origin.OriginTag != "" || kept.Tag != "apps" {
		t.Fatalf("the loopbacks changed the inbounds they came from: %+v, %+v", origin, kept)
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
