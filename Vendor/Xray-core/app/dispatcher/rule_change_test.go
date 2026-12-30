package dispatcher

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/session"
)

// Elarni: a live edit of the ordinary rules ends the open connections that it sends elsewhere or blocks,
// whichever rule decides, and leaves the others open (CloseMovedConnections).

func toAddress(inbound, address, outboundTag string) *router.RoutingRule {
	ips, err := geodata.ParseIPRules([]string{address})
	common.Must(err)
	return &router.RoutingRule{TargetTag: &router.RoutingRule_Tag{Tag: outboundTag}, InboundTag: []string{inbound}, Ip: ips}
}

// change puts the rules in use and ends what they move, as a reload does.
func (f *openFixture) change(t *testing.T, want int, rules ...*router.RoutingRule) {
	t.Helper()
	f.rules(t, rules...)
	ended, wait := f.d.CloseMovedConnections()
	wait()
	if ended != want {
		t.Fatalf("the change ended %d connections, want %d", ended, want)
	}
}

func TestAChangeOfTheOrdinaryRulesEndsWhatItMoves(t *testing.T) {
	f := newOpenFixture(t, fromPort("", 50001, "elarni-direct"), fromPort("", 50002, "elarni-direct"), fromInbound("", "elarni-tun", "elarni-app-0"))
	moved := f.open(t, "elarni-tun", 50001)
	blocked := f.open(t, "elarni-tun", 50002)
	other := f.open(t, "elarni-tun", 50003)
	f.change(t, 0, fromPort("", 50001, "elarni-direct"), fromPort("", 50002, "elarni-direct"), fromInbound("", "elarni-tun", "elarni-app-0"))
	f.change(t, 2, fromPort("", 50001, "elarni-app-1"), fromPort("", 50002, "elarni-block"), fromInbound("", "elarni-tun", "elarni-app-0"))
	// Their outbounds are done with them as the change returns, not some time later.
	for name, connection := range map[string]*heldOpen{"the moved connection": moved, "the blocked connection": blocked} {
		select {
		case <-connection.returned:
		case <-time.After(100 * time.Millisecond):
			t.Errorf("%s was still held after the change", name)
		}
		connection.endedAndGone(t, name)
	}
	if other.ended() {
		t.Fatal("a connection whose route is the same was ended")
	}
	common.Must(f.handlers.RemoveHandler(context.Background(), "elarni-app-0"))
	f.change(t, 1, fromInbound("", "elarni-tun", "elarni-app-0"))
	other.endedAndGone(t, "the connection through an outbound that is gone")
}

// With per-app routing on, the first decision sends every app that follows the ordinary rules to a loopback, and
// the second one is by those rules.
func TestAChangeOfTheOrdinaryRulesEndsWhatItMovesBehindALoopback(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	gate := fromInbound("elarni-per-app-other", "elarni-tun", "elarni-apps-0")
	f.rules(t, gate, fromPort2("elarni-apps-0", 50001, "elarni-direct"), fromInbound("", "elarni-apps-0", "elarni-app-0"))
	moved := f.open(t, "elarni-tun", 50001)
	other := f.open(t, "elarni-tun", 50002)
	f.change(t, 1, gate, fromPort2("elarni-apps-0", 50001, "elarni-block"), fromInbound("", "elarni-apps-0", "elarni-app-0"))
	moved.endedAndGone(t, "the re-entered connection that the rules block")
	if other.ended() {
		t.Fatal("a re-entered connection whose route is the same was ended")
	}

	// The change comes between the first decision and the second one, which is by the rules of the first.
	f.handlers.afterDecision("elarni-app-0", func() {
		f.rules(t, gate, fromInbound("", "elarni-apps-0", "elarni-block"))
		f.d.CloseMovedConnections()
	})
	late := f.dispatch("elarni-tun", 50003)
	soon(t, late.returned, "the dispatch did not return")
	select {
	case <-f.opened:
		t.Fatal("a connection reached the outbound that a change took it from before it was there")
	default:
	}
}

// fromPort2 is a rule of normal routing for what comes from port and enters by inbound.
func fromPort2(inbound string, port uint32, outboundTag string) *router.RoutingRule {
	rule := fromPort("", port, outboundTag)
	rule.InboundTag = []string{inbound}
	return rule
}

// A connection routed by the old rules, which the change missed as it was not on the list yet, is asked as the
// change would have asked it, also when a change of the per-app rules alone came after that one.
func TestAChangeOfTheOrdinaryRulesReachesAConnectionBeforeItIsListed(t *testing.T) {
	for _, perAppAfter := range []bool{false, true} {
		f := newOpenFixture(t, fromInbound("", "elarni-tun", "elarni-direct"))
		f.handlers.afterDecision("elarni-direct", func() {
			f.rules(t, fromInbound("", "elarni-tun", "elarni-block"))
			f.d.CloseMovedConnections()
			if perAppAfter {
				f.d.CloseMovedPerAppConnections()
			}
		})
		held := f.dispatch("elarni-tun", 50001)
		soon(t, held.returned, "the dispatch did not return")
		select {
		case <-f.opened:
			t.Fatal("the connection that the change blocked reached the outbound of its old route")
		default:
		}
	}
}

// An app's UDP socket is one flow for every peer that the rules send alike. A change of the rules ends it when it moves
// one of them, by its address or its name, and leaves it alone otherwise: the app keeps its port.
func TestAChangeOfTheOrdinaryRulesEndsAUDPFlowWhenItMovesOneOfItsPeers(t *testing.T) {
	second := net.UDPDestination(net.ParseAddress("192.0.2.2"), 3478)
	fake, game := net.UDPDestination(net.ParseAddress("198.18.0.9"), 3478), net.UDPDestination(net.DomainAddress("game.test"), 3478)
	for _, gate := range []bool{false, true} {
		inbound := "elarni-tun"
		var before []*router.RoutingRule
		if gate {
			inbound = "elarni-apps-0"
			before = append(before, fromInbound("elarni-per-app-other", "elarni-tun", inbound))
		}
		rest := fromInbound("", inbound, "elarni-app-0")
		for _, c := range []struct {
			name string
			rule *router.RoutingRule
			want int
		}{
			{"an address it does not send to", toAddress(inbound, "203.0.113.0/24", "elarni-block"), 0},
			{"a name it does not send to", forName(t, inbound, "other.test", "elarni-block"), 0},
			{"a peer that goes the same way by a rule of its own", toAddress(inbound, "192.0.2.2/32", "elarni-app-0"), 0},
			{"its first peer", toAddress(inbound, "192.0.2.1/32", "elarni-block"), 1},
			{"a later peer", toAddress(inbound, "192.0.2.2/32", "elarni-direct"), 1},
			{"a later peer by its name", forName(t, inbound, "game.test", "elarni-block"), 1},
			{"a later peer to an outbound that is gone", toAddress(inbound, "192.0.2.2/32", "elarni-gone"), 1},
		} {
			f := newOpenFixture(t)
			f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
			f.rules(t, append(slices.Clone(before), rest)...)
			flow := f.openFlow(t, 50001)
			if !f.d.SharesOutbound(context.Background(), flow, second, second) || !f.d.SharesOutbound(context.Background(), flow, fake, game) {
				t.Fatal("peers that the rules send the same way do not share the flow")
			}
			f.rules(t, append(slices.Clone(before), c.rule, rest)...)
			ended, wait := f.d.CloseMovedConnections()
			if wait(); ended != c.want {
				t.Errorf("a change of the route of %s ended %d flows, want %d (behind a loopback: %t)", c.name, ended, c.want, gate)
			}
		}
	}
}

// A peer whose answer is by rules that have changed since does not join the flow, and leaves nothing on it.
func TestAChangeOfTheOrdinaryRulesKeepsALatePeerOffAUDPFlow(t *testing.T) {
	second := net.UDPDestination(net.ParseAddress("192.0.2.2"), 3478)
	rest := fromInbound("", "elarni-tun", "elarni-app-0")
	after := []*router.RoutingRule{toAddress("elarni-tun", "192.0.2.2/32", "elarni-block"), rest}
	f := newOpenFixture(t, rest)
	late := f.openFlow(t, 50003)
	f.handlers.afterDecision("elarni-app-0", func() {
		f.rules(t, after...)
		f.d.CloseMovedConnections()
	})
	if f.d.SharesOutbound(context.Background(), late, second, second) {
		t.Fatal("a peer joined a flow by the rules from before the change")
	}
	f.change(t, 0, after...)
	if f.d.SharesOutbound(context.Background(), late, second, second) {
		t.Fatal("a blocked peer shares the flow")
	}
}

// A later peer of a flow is asked again with what it was let in by: the addresses its name had then, and the name of
// its QUIC connection, which is remembered again for its next packet when the change ends the flow. An address that
// was not looked up then tells no route, and the flow is ended.
func TestAChangeOfTheOrdinaryRulesAsksALaterPeerAsItWasLetIn(t *testing.T) {
	site := net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	fake, game := net.UDPDestination(net.ParseAddress("198.18.0.9"), 3478), net.UDPDestination(net.DomainAddress("game.test"), 3478)
	rest := fromInbound("", "elarni-tun", "elarni-app-0")
	rest.Fallback = true
	named := forName(t, "elarni-tun", "game.test", "elarni-app-0")
	other := toAddress("elarni-tun", "198.51.100.200/32", "elarni-block")
	for _, c := range []struct {
		name          string
		before, after []*router.RoutingRule
		want          int
	}{
		{"nothing it goes to", []*router.RoutingRule{other, rest}, []*router.RoutingRule{toAddress("elarni-tun", "192.0.2.99/32", "elarni-block"), other, rest}, 0},
		{"the address the name has now", []*router.RoutingRule{other, rest}, []*router.RoutingRule{toAddress("elarni-tun", "192.0.2.9/32", "elarni-block"), other, rest}, 0},
		{"the address the name had", []*router.RoutingRule{other, rest}, []*router.RoutingRule{toAddress("elarni-tun", "198.51.100.7/32", "elarni-block"), other, rest}, 1},
		{"an address that was not looked up", []*router.RoutingRule{named, other, rest}, []*router.RoutingRule{other, rest}, 1},
		{"the name of its QUIC connection", []*router.RoutingRule{other, rest}, []*router.RoutingRule{forName(t, "elarni-tun", "video.test", "elarni-block"), other, rest}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			resolver := &countingDNS{hosts: map[string]net.IP{"game.test": net.ParseIP("198.51.100.7")}}
			f := newOpenFixture(t)
			config := func(rules []*router.RoutingRule) *router.Config {
				return &router.Config{DomainStrategy: router.Config_IpIfNonMatch, Rule: rules}
			}
			f.router = new(router.Router)
			common.Must(f.router.Init(context.Background(), config(c.before), resolver, f.handlers, nil))
			f.d.router, f.d.fdns = f.router, fakePool{}
			flow := f.openFlow(t, 50001, &session.Content{SniffingRequest: session.SniffingRequest{Enabled: true, RouteOnly: true, MetadataOnly: true, OverrideDestinationForProtocol: []string{"quic"}}})
			source := net.UDPDestination(net.LocalHostIP, 50001)
			f.d.quic.remember(source, site, "video.test")
			if !f.d.SharesOutbound(context.Background(), flow, site, site) || !f.d.SharesOutbound(context.Background(), flow, fake, game) {
				t.Fatal("peers that the rules send the same way do not share the flow")
			}
			f.d.quic.reset()
			lookups := resolver.lookups
			resolver.hosts["game.test"] = net.ParseIP("192.0.2.9")
			common.Must(f.router.ReloadRules(config(c.after), false))
			ended, wait := f.d.CloseMovedConnections()
			wait()
			if ended != c.want || resolver.lookups != lookups {
				t.Fatalf("the change ended %d flows with %d lookups, want %d with none", ended, resolver.lookups-lookups, c.want)
			}
			if name := f.d.quic.recall(source, site); c.want == 1 && name != "video.test" {
				t.Fatalf("the ended flow's QUIC connection is remembered as %q", name)
			}
		})
	}
}

// All peers of a socket are one program's. Rules that ask for it only now look it up once for the flow.
func TestAChangeOfTheOrdinaryRulesLooksUpTheProgramOfAUDPFlowOnce(t *testing.T) {
	f := newOpenFixture(t, fromInbound("", "elarni-tun", "elarni-app-0"))
	flow := f.openFlow(t, 50001)
	for last := byte(2); last < 6; last++ {
		peer := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, last}), 3478)
		if !f.d.SharesOutbound(context.Background(), flow, peer, peer) {
			t.Fatal("a peer that the rules send the same way does not share the flow")
		}
	}
	open := f.d.open.list()[0]
	if kept := f.d.keepsRoute(open); !kept {
		t.Fatal("the rules did not change, and the flow does not keep its route")
	}
	open.link.LookupProcess(func() (int, string, string, error) { return 42, "game", "/opt/game", nil })
	program := fromInbound("", "elarni-tun", "elarni-app-0")
	program.Process = []string{"game"}
	// Asked for each peer by itself the program would not be found: no socket of this process is at the port.
	f.change(t, 0, program, fromInbound("", "elarni-tun", "elarni-block"))
	program.TargetTag = &router.RoutingRule_Tag{Tag: "elarni-direct"}
	f.change(t, 1, program, fromInbound("", "elarni-tun", "elarni-app-0"))
}

// A group's connection stays while the rules leave it to that group, also on the server the group has left since, and
// ends when they give it to another owner, also when both use one server: a dead server or a choice of the new group
// would not reach it.
func TestAChangeOfTheOrdinaryRulesEndsWhatItGivesAnotherGroup(t *testing.T) {
	f := newOpenFixture(t)
	for _, tag := range []string{"client-a", "client-b"} {
		f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
	}
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	gate := fromPort("elarni-per-app-listed-0", 50004, "elarni-apps-0")
	set := func(rules ...*router.RoutingRule) {
		t.Helper()
		common.Must(f.router.ReloadRules(&router.Config{Rule: append([]*router.RoutingRule{gate}, rules...), BalancingRule: []*router.BalancingRule{
			{Tag: "g1", OutboundSelector: []string{"none"}}, {Tag: "g2", OutboundSelector: []string{"none"}}}}, false))
	}
	set(fromPortBalancer("1", 50001, "g1"), fromPortBalancer("2", 50002, "g1"), fromPortBalancer("3", 50003, "g1"), fromPortBalancer("4", 50004, "g1"), fromPort("5", 50005, "client-a"))
	common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{Revision: 1, BlockTag: "elarni-block", Groups: []router.PolicyGroupConfig{
		{Balancer: "g1", Member: "client-a", Members: []string{"client-a", "client-b"}}, {Balancer: "g2", Member: "client-a", Members: []string{"client-a"}}}}))
	kept, toGroup, toServer, again, fixed := f.open(t, "elarni-tun", 50001), f.open(t, "elarni-tun", 50002), f.open(t, "elarni-tun", 50003), f.open(t, "elarni-tun", 50004), f.open(t, "elarni-tun", 50005)
	flow := f.openFlow(t, 50001)
	peer := net.UDPDestination(net.ParseAddress("192.0.2.2"), 3478)
	if ctx, _ := f.d.InUseRoute(context.Background()); !f.d.SharesOutbound(ctx, flow, peer, peer) {
		t.Fatal("a peer of the same group does not share the flow")
	}
	common.Must2(f.router.UpdatePolicySelections([]router.PolicySelectionUpdate{{Balancer: "g1", Member: "client-b"}}))
	if ended, _ := f.d.CloseMovedConnections(); ended != 0 {
		t.Fatalf("a change that moves nothing ended %d connections", ended)
	}
	toPeer := fromPortBalancer("6", 50001, "g2")
	toPeer.Ip = toAddress("", "192.0.2.2/32", "").Ip
	set(toPeer, fromPortBalancer("1", 50001, "g1"), fromPortBalancer("2", 50002, "g2"), fromPort("3", 50003, "client-a"), fromPortBalancer("4", 50004, "g2"), fromPort("5", 50005, "client-a"))
	if ended, _ := f.d.CloseMovedConnections(); ended != 4 {
		t.Errorf("the change ended %d connections, want 4", ended)
	}
	for name, connection := range map[string]*heldOpen{"another group's": toGroup, "a server's": toServer, "another group's after a loopback": again} {
		connection.endedAndGone(t, "the connection that is "+name+" now")
	}
	if kept.ended() || fixed.ended() {
		t.Error("a connection whose owner is the same was ended")
	}
}

// What an open connection is asked again with is what it was routed by. Its name's addresses then are looked up no
// second time: a lookup may fail, wait, or give addresses that the connection does not go to. When the new rules ask
// for addresses that were never looked up, nothing tells its route, and it is ended.
func TestAChangeOfTheOrdinaryRulesLooksUpNoNameAgain(t *testing.T) {
	resolver := &countingDNS{hosts: map[string]net.IP{"site.test": net.ParseIP("198.51.100.7")}}
	f := newOpenFixture(t)
	name := func(name, tag string) *router.RoutingRule { return forName(t, "elarni-tun", name, tag) }
	// As the app compiles its last rule: the rules by address come before it, and only then is a name looked up.
	rest := fromInbound("", "elarni-tun", "elarni-app-0")
	rest.Fallback = true
	set := func(rules ...*router.RoutingRule) {
		if err := f.router.ReloadRules(&router.Config{DomainStrategy: router.Config_IpIfNonMatch, Rule: rules}, false); err != nil {
			t.Fatal(err)
		}
	}
	f.router = new(router.Router)
	common.Must(f.router.Init(context.Background(), &router.Config{DomainStrategy: router.Config_IpIfNonMatch,
		Rule: []*router.RoutingRule{name("named.test", "elarni-app-0"), toAddress("elarni-tun", "203.0.113.0/24", "elarni-direct"), rest}}, resolver, f.handlers, nil))
	f.d.router = f.router
	open := func(host string, port net.Port) *heldOpen {
		ctx := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, port)})
		uplink, app := pipe.New(pipe.WithoutSizeLimit())
		replies, downlink := pipe.New(pipe.WithoutSizeLimit())
		held := &heldOpen{returned: make(chan struct{}), app: app, replies: replies}
		go func() {
			defer close(held.returned)
			_ = f.d.DispatchLink(ctx, net.TCPDestination(net.DomainAddress(host), 443), &buf.Link{Reader: uplink, Writer: downlink})
		}()
		held.outbound = soon(t, f.opened, "no outbound took the connection to %s", host)
		t.Cleanup(func() { common.Interrupt(app); common.Interrupt(replies); <-held.returned })
		return held
	}
	looked, named := open("site.test", 50001), open("named.test", 50002)
	if resolver.lookups != 1 {
		t.Fatalf("%d lookups to route the two connections, want 1", resolver.lookups)
	}
	// The name has another address by now, which the connection does not go to.
	resolver.hosts["site.test"] = net.ParseIP("203.0.113.9")
	// A per-app change looks the name up again, and leaves the connection its own address.
	if ended := f.d.CloseMovedPerAppConnections(); ended != 0 || resolver.lookups != 2 {
		t.Fatalf("a per-app change ended %d connections with %d lookups", ended, resolver.lookups)
	}

	set(name("named.test", "elarni-app-0"), toAddress("elarni-tun", "203.0.113.0/24", "elarni-block"), rest)
	if ended, _ := f.d.CloseMovedConnections(); ended != 0 {
		t.Fatalf("a rule for an address that no connection goes to ended %d", ended)
	}
	// Its own rule is gone, and the rule ahead of the one it would get asks for an address never looked up.
	set(toAddress("elarni-tun", "203.0.113.0/24", "elarni-block"), rest)
	if ended, _ := f.d.CloseMovedConnections(); ended != 1 {
		t.Fatalf("the rules do not tell the route of 1 connection, and %d were ended", ended)
	}
	named.endedAndGone(t, "the connection whose route cannot be told")
	set(toAddress("elarni-tun", "198.51.100.0/24", "elarni-block"), rest)
	if ended, _ := f.d.CloseMovedConnections(); ended != 1 {
		t.Fatalf("blocking the address of a connection ended %d", ended)
	}
	looked.endedAndGone(t, "the connection to the blocked address")
	if resolver.lookups != 2 {
		t.Fatalf("the changes of the ordinary rules made %d lookups", resolver.lookups-2)
	}
}

// Automatic switching can move the tunnel to a server with rules of its own. An open connection stays under the rules
// and on the server it was routed by, so only a change of those rules moves it.
func TestAChangeOfTheOrdinaryRulesAsksAConnectionByItsOwnRuleSet(t *testing.T) {
	rules := func(outboundTag string) *router.Config {
		rest := &router.RoutingRule{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "servers"}}
		if outboundTag != "" {
			rest.TargetTag = &router.RoutingRule_Tag{Tag: outboundTag}
		}
		return &router.Config{BalancingRule: []*router.BalancingRule{{Tag: "servers", OutboundSelector: []string{"none"}}}, Rule: []*router.RoutingRule{rest}}
	}
	sets := &flowSets{router: new(router.Router), ctx: context.Background(),
		handlers: &flowHandlers{arrived: make(chan arrival, 4), again: map[string]func(context.Context, *buf.Link){}}}
	common.Must(sets.router.Init(sets.ctx, rules(""), &viewDNS{answer: "10.0.0.1"}, sets.handlers, nil))
	common.Must(sets.router.InstallRuleSet("other", rules(""), &viewDNS{answer: "192.0.2.1"}))
	t.Cleanup(func() { sets.router.Close() })
	selected := func(member, set string) {
		if _, err := sets.router.Select("servers", member, set); err != nil {
			t.Fatal(err)
		}
	}
	selected("a1", "")
	sets.dispatcher = &DefaultDispatcher{ohm: sets.handlers, router: sets.router, fdns: fakePool{}}
	held, ended := make(chan struct{}, 1), make(chan struct{}, 1)
	sets.handlers.again["a1"] = func(ctx context.Context, _ *buf.Link) {
		held <- struct{}{}
		<-ctx.Done()
		ended <- struct{}{}
	}
	go sets.enter(sets.ctx, "app")
	soon(t, held, "the app's connection did not reach the server in use")
	selected("b1", "other")
	for _, change := range []struct {
		name       string
		own, other string
		want       int
	}{
		{"the rules of the server in use", "", "other-direct", 0},
		{"the rules it was routed by", "own-direct", "other-direct", 1},
	} {
		common.Must(sets.router.ReloadPublishing(rules(change.own), map[string]*router.Config{"other": rules(change.other)}, nil))
		if n, _ := sets.dispatcher.CloseMovedConnections(); n != change.want {
			t.Fatalf("a change of %s ended %d connections, want %d", change.name, n, change.want)
		}
	}
	soon(t, ended, "the connection its rules now send elsewhere stayed open")
}

// A connection that an outbound handed on (Mux.Cool) is over once its link is cut, and the change does not wait
// longer than that; for an outbound that does not return it waits a bounded time.
func TestAChangeOfTheOrdinaryRulesWaitsForItsOutboundsABoundedTime(t *testing.T) {
	f := newOpenFixture(t, fromInbound("", "elarni-tun", "elarni-app-0"))
	f.handlers.handlers["elarni-app-0"] = &earlyHandler{tag: "elarni-app-0", opened: f.opened}
	f.routeNow(t, context.Background(), 50001)
	f.change(t, 1, fromInbound("", "elarni-tun", "elarni-block"))
	f.trackedSoon(t, 0)

	bound := movedOutboundWait
	movedOutboundWait = 20 * time.Millisecond
	defer func() { movedOutboundWait = bound }()
	release := make(chan struct{})
	defer close(release)
	f.handlers.handlers["elarni-app-1"] = &stuckHandler{tag: "elarni-app-1", opened: f.opened, release: release}
	f.rules(t, fromInbound("", "elarni-tun", "elarni-app-1"))
	f.dispatch("elarni-tun", 50002)
	soon(t, f.opened, "no outbound took the connection")
	began := time.Now()
	f.change(t, 1, fromInbound("", "elarni-tun", "elarni-block"))
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the change waited %v for an outbound that does not return", took)
	}
}

// stuckHandler is an outbound that returns only when it is released, whatever ends.
type stuckHandler struct {
	idleHandler
	tag     string
	opened  chan<- openedOutbound
	release <-chan struct{}
}

func (h *stuckHandler) Tag() string { return h.tag }
func (h *stuckHandler) Dispatch(ctx context.Context, link *buf.Link) {
	h.opened <- openedOutbound{ctx, link}
	<-h.release
}

// The name of a QUIC connection is kept for ten minutes from its first packet, and the connection may be open longer.
// Its next packet after a change ended its flow has a short header, and the rules still have to know it by its name.
func TestAChangeOfTheOrdinaryRulesKeepsTheNameOfAQUICConnection(t *testing.T) {
	rest := fromInbound("", "elarni-tun", "elarni-app-0")
	f := newOpenFixture(t, rest)
	f.d.fdns = fakePool{}
	blocked := make(chan openedOutbound, 1)
	f.handlers.handlers["elarni-block"] = &openHandler{tag: "elarni-block", opened: blocked}
	app := session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, 50001)}
	site := net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	go enterSniffed(f.d, app, site, []string{"quic"}, quicInitial(t, "video.test"))
	soon(t, f.opened, "no outbound took the QUIC connection")
	f.d.quic.Lock()
	f.d.quic.names[quicNameKey{app.Source, site}] = quicName{"video.test", time.Now().Add(-time.Second)}
	f.d.quic.Unlock()

	f.change(t, 1, forName(t, "elarni-tun", "video.test", "elarni-block"), rest)
	go enterSniffed(f.d, app, site, []string{"quic"}, append([]byte{0x40}, make([]byte, 23)...))
	select {
	case <-blocked:
	case <-f.opened:
		t.Fatal("the blocked QUIC connection went on by its address")
	case <-time.After(5 * time.Second):
		t.Fatal("no outbound took the connection's next packet")
	}
}
