package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/router"
	routing_session "github.com/xtls/xray-core/app/router/session"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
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
// route is noted once its outbound holds it. Its inbound sniffs as content says, when there is one.
func (f *openFixture) openFlow(t *testing.T, port net.Port, content ...*session.Content) *routing.FlowRoute {
	t.Helper()
	flow := routing.NewFlowRoute()
	ctx := routing.ContextWithFlowRoute(context.Background(), flow)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, port)})
	for _, content := range content {
		ctx = session.ContextWithContent(ctx, content)
	}
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = f.d.DispatchLink(ctx, net.UDPDestination(net.ParseAddress("192.0.2.1"), 3478), &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
	}()
	soon(t, f.opened, "no outbound took the flow from port %d", port)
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
	flow := routing.NewFlowRoute()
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

// A rules-only router (before any Recovery Select or InstallPolicyGroups) still advances F5
// routeGeneration on ReloadRules, so InUseRoute must return the matching generation rather than 0.
func TestInUseRouteTracksReloadRulesGenerationWithoutSnapshot(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.fallback = "elarni-direct"
	if _, gen := f.d.InUseRoute(context.Background()); gen != f.d.RouteGeneration() {
		t.Fatalf("initial InUseRoute gen = %d, RouteGeneration = %d", gen, f.d.RouteGeneration())
	}
	f.rules(t, forName(t, "elarni-tun", "blocked.test", "elarni-block"))
	want := f.d.RouteGeneration()
	if want == 0 {
		t.Fatal("ReloadRules did not advance RouteGeneration")
	}
	if _, gen := f.d.InUseRoute(context.Background()); gen != want {
		t.Fatalf("after ReloadRules InUseRoute gen = %d, want RouteGeneration %d", gen, want)
	}
}

// When FakeDNS sniffing is enabled on a flow, EvaluateFlowDecision resolves FakeDNS IPs to their
// domain names even if a caller passes original==target, while SharesOutbound refuses to let a
// non-translating caller (original==target) ride an existing link for a different FakeDNS target.
func TestFlowRouteFakeDNSEvaluationAndNonTranslatingGuard(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.fallback = "elarni-direct"
	fdns, err := fakedns.NewFakeDNSHolderConfigOnly(&fakedns.FakeDnsPool{IpPool: "198.18.0.0/15", LruSize: 256})
	if err != nil {
		t.Fatal(err)
	}
	if err := fdns.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fdns.Close() })
	f.d.fdns = fdns
	f.rules(t,
		forName(t, "elarni-tun", "blocked.test", "elarni-block"),
		forName(t, "elarni-tun", "other.test", "elarni-app-1"),
	)

	firstFake := net.UDPDestination(fdns.GetFakeIPForDomain("first.test")[0], 443)
	secondFake := net.UDPDestination(fdns.GetFakeIPForDomain("second.test")[0], 443)
	blockedFake := net.UDPDestination(fdns.GetFakeIPForDomain("blocked.test")[0], 443)

	flow := routing.NewFlowRoute()
	ctx := routing.ContextWithFlowRoute(context.Background(), flow)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, 51000)})
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: session.SniffingRequest{
			Enabled:                        true,
			MetadataOnly:                   true,
			OverrideDestinationForProtocol: []string{"fakedns"},
			RouteOnly:                      true,
		},
	})
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = f.d.DispatchLink(ctx, firstFake, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
	}()
	soon(t, f.opened, "flow was not dispatched")
	t.Cleanup(func() {
		common.Interrupt(uplinkWriter)
		common.Interrupt(downlinkReader)
		<-returned
	})

	first, _, _, ok := flow.WaitOwnership()
	link, kept := first.(*routing_session.Context)
	if !ok || !kept {
		t.Fatal("flow did not settle")
	}
	// EvaluateFlowDecision resolves FakeDNS IP -> domain even when original == target.
	decision, ok := f.d.EvaluateFlowDecision(context.Background(), link, blockedFake, blockedFake)
	if !ok || decision.SelectedTag != "elarni-block" {
		t.Fatalf("EvaluateFlowDecision(blockedFake) = (%+v, %v), want elarni-block", decision, ok)
	}
	// Translating caller (proxy/tun, original != target) shares flow for compatible FakeDNS name.
	if !f.d.SharesOutbound(context.Background(), flow, secondFake, net.UDPDestination(net.DomainAddress("second.test"), 443)) {
		t.Fatal("translating caller should share flow for compatible FakeDNS name")
	}
	// Non-translating caller (routing.UDPDispatcher, original == target) must not share flow for a different FakeDNS destination.
	if f.d.SharesOutbound(context.Background(), flow, secondFake, secondFake) {
		t.Fatal("non-translating caller must not share flow for a distinct FakeDNS destination")
	}
	// Same FakeDNS destination still shares.
	if !f.d.SharesOutbound(context.Background(), flow, firstFake, firstFake) {
		t.Fatal("same FakeDNS destination should share its own flow")
	}
	// FakeDNSDomain exposes pool membership and mapped domain only when FakeDNS sniffing is enabled.
	if domain, inPool := f.d.FakeDNSDomain(ctx, secondFake.Address); !inPool || domain != "second.test" {
		t.Fatalf("FakeDNSDomain(secondFake) = (%q, %v), want (\"second.test\", true)", domain, inPool)
	}
	if domain, inPool := f.d.FakeDNSDomain(context.Background(), secondFake.Address); inPool || domain != "" {
		t.Fatalf("FakeDNSDomain without sniffing ctx = (%q, %v), want (\"\", false)", domain, inPool)
	}
	if domain, inPool := f.d.FakeDNSDomain(ctx, net.ParseAddress("203.0.113.1")); inPool || domain != "" {
		t.Fatalf("FakeDNSDomain(literal IP) = (%q, %v), want (\"\", false)", domain, inPool)
	}
}

// A core without routing has a router that is not configured: it has no rules, no outbounds to ask and no moves, so
// every connection goes to the default outbound, and is kept until it ends as any other.
func TestACoreWithoutRoutingSendsEverythingToTheDefaultOutbound(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.fallback = "elarni-direct"
	f.d.router = new(router.Router)
	held := f.open(t, "elarni-tun", 50001)
	if got := session.OutboundsFromContext(held.outbound.ctx)[0].Tag; got != "elarni-direct" {
		t.Fatalf("a connection went to %q, want the default outbound", got)
	}
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked, want 1", n)
	}
	if n := f.d.CloseMovedPerAppConnections(); n != 0 || held.ended() {
		t.Fatalf("a change of rules there are none of ended %d connections", n)
	}
	ctx := context.Background()
	inUse, move := f.d.InUse(ctx)
	inUseRoute, generation := f.d.InUseRoute(ctx)
	if inUse != ctx || inUseRoute != ctx || move != 0 || generation != 0 || f.d.Moves() != 0 || f.d.RouteGeneration() != 0 {
		t.Fatalf("a router without a configuration tells of move %d and generation %d", move, generation)
	}
	site := net.UDPDestination(net.ParseAddress("192.0.2.1"), 3478)
	if !f.d.SharesOutbound(ctx, f.openFlow(t, 50002), site, site) {
		t.Fatal("a peer does not share the flow to the only outbound there is")
	}
}
