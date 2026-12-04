package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func (h *reentryHandler) NextInbound() (string, bool) { return h.tag, true }

// forName is a rule of an inbound for one name.
func forName(t *testing.T, inbound, name, outboundTag string) *router.RoutingRule {
	rule, err := geodata.ParseDomainRule(name, geodata.Domain_Full)
	if err != nil {
		t.Fatal(err)
	}
	return &router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: outboundTag}, InboundTag: []string{inbound}, Domain: []*geodata.DomainRule{rule}}
}

// openFlow opens a UDP flow from the app's socket at port, as the TUN does, and returns where its
// route is noted once its outbound holds it.
func (f *openFixture) openFlow(t *testing.T, port net.Port) *routing_session.FlowRoute {
	t.Helper()
	flow := routing_session.NewFlowRoute()
	ctx := routing_session.ContextWithFlowRoute(context.Background(), flow)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, port)})
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = f.d.DispatchLink(ctx, net.UDPDestination(net.ParseAddress("192.0.2.1"), 3478), &transport.Link{Reader: uplinkReader, Writer: downlinkWriter})
	}()
	select {
	case <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatalf("no outbound took the flow from port %d", port)
	}
	t.Cleanup(func() {
		common.Interrupt(uplinkWriter)
		common.Interrupt(downlinkReader)
		<-returned
	})
	return flow
}

// A socket's flow is routed once. Whether another name of that socket may ride it is what the
// rules say of that name for the same socket: through a per-app rule that follows normal routing
// to the outbound the name ends at, not the loopback outbound every name of the app shares.
func TestANameSharesAFlowOnlyWhenTheRulesSendItTheSameWay(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.fallback = "elarni-direct"
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	f.rules(t,
		// the app at port 50001 follows normal routing, which the loopback's inbound takes
		fromPort("elarni-per-app-listed-0", 50001, "elarni-apps-0"),
		forName(t, "elarni-apps-0", "blocked.test", "elarni-block"),
		forName(t, "elarni-apps-0", "server.test", "elarni-app-1"),
		fromInbound("", "elarni-apps-0", "elarni-app-0"),
		// the app at port 50002 is sent to a server, whatever it talks to
		fromPort("elarni-per-app-listed-1", 50002, "elarni-app-1"),
		// every other app: normal routing
		forName(t, "elarni-tun", "blocked.test", "elarni-block"),
		forName(t, "elarni-tun", "server.test", "elarni-app-1"),
	)
	fake := net.UDPDestination(net.ParseAddress("198.18.0.9"), 3478)
	name := func(name string) net.Destination { return net.UDPDestination(net.DomainAddress(name), 3478) }
	for _, c := range []struct {
		port   net.Port
		name   string
		shares bool
	}{
		{50001, "plain.test", true}, // ends at elarni-app-0, as the flow did
		{50001, "blocked.test", false},
		{50001, "server.test", false},
		{50002, "plain.test", true}, // the per-app rule takes every name
		{50002, "blocked.test", true},
		{50003, "plain.test", true}, // no rule: the default outbound, as the flow
		{50003, "blocked.test", false},
		{50003, "server.test", false},
	} {
		if got := f.d.SharesOutbound(context.Background(), f.openFlow(t, c.port), fake, name(c.name)); got != c.shares {
			t.Errorf("%s from the socket at port %d shares its flow: %v, want %v", c.name, c.port, got, c.shares)
		}
	}
}

// The question waits for the flow's own routing, and a flow that ended before it was routed
// shares nothing: its names start flows of their own.
func TestANameWaitsForItsFlowToBeRouted(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.fallback = "elarni-direct"
	flow := routing_session.NewFlowRoute()
	answered := make(chan bool, 1)
	go func() {
		answered <- f.d.SharesOutbound(context.Background(), flow, net.UDPDestination(net.ParseAddress("198.18.0.9"), 3478), net.UDPDestination(net.DomainAddress("plain.test"), 3478))
	}()
	select {
	case <-answered:
		t.Fatal("answered for a flow that is not routed yet")
	case <-time.After(20 * time.Millisecond):
	}
	flow.End()
	select {
	case shares := <-answered:
		if shares {
			t.Error("a name shares a flow that ended before it was routed")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer after the flow ended")
	}
}
