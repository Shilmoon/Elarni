package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// startedDispatcher is the started dispatcher of a core with these rules, whose outbounds tell which one picked
// a flow.
func startedDispatcher(t *testing.T, picked *string, rules ...*router.RoutingRule) *DefaultDispatcher {
	handlers := taggedHandlers{picked: picked}
	r := new(router.Router)
	common.Must(r.Init(context.Background(), &router.Config{Rule: rules}, &countingDNS{}, handlers, nil))
	d := &DefaultDispatcher{ohm: handlers, router: r, fdns: fakePool{}}
	common.Must(d.Start())
	return d
}

// Elarni: a switch of the tunnel's core keeps the apps' QUIC connections, whose next packets have a short header
// and no name. The new core takes the names of the old one, those whose time ran out too, as their connections
// may still run, and routes such a packet by its name as the old core did, also by a rule that asks for QUIC.
func TestQUICNamesOutliveASwitchOfTheCore(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	listed, err := geodata.ParseDomainRules([]string{"full:video.test"}, geodata.Domain_Substr)
	common.Must(err)
	initial := quicInitial(t, "video.test")
	short := []byte{0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23}
	var picked string
	routedBy := func(d *DefaultDispatcher, source, target net.Destination, payload []byte) string {
		picked = ""
		ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "tun", Source: source})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
		ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
			Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls", "quic"},
		}})
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, payload)))
		_, downlink := pipe.New(pipe.WithoutSizeLimit())
		common.Must(d.DispatchLink(ctx, target, &transport.Link{Reader: reader, Writer: downlink}))
		return picked
	}
	pairs := [][2]net.Destination{
		{net.UDPDestination(net.ParseAddress("172.19.0.1"), 50000), net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)},
		{net.UDPDestination(net.ParseAddress("fdfe:dcba:9876::1"), 50000), net.UDPDestination(net.ParseAddress("2001:db8::10"), 443)},
		{net.UDPDestination(net.ParseAddress("172.19.0.1"), 50001), net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)},
	}
	for name, proxied := range map[string]*router.RoutingRule{
		"domain":       {TargetTag: &router.RoutingRule_Tag{Tag: "proxy"}, Domain: listed},
		"domain, QUIC": {TargetTag: &router.RoutingRule_Tag{Tag: "proxy"}, Domain: listed, Protocol: []string{"quic"}},
	} {
		rules := []*router.RoutingRule{proxied, {TargetTag: &router.RoutingRule_Tag{Tag: "direct"}, Networks: []net.Network{net.Network_UDP}}}
		before := startedDispatcher(t, &picked, rules...)
		for _, pair := range pairs {
			if got := routedBy(before, pair[0], pair[1], initial); got != "proxy" {
				t.Fatalf("%s: the Initial went to %q", name, got)
			}
		}
		// the last connection's name ran out before the switch, while it went on
		before.quic.Lock()
		before.quic.names[quicNameKey{pairs[2][0], pairs[2][1]}] = quicName{"video.test", time.Now().Add(-time.Second)}
		before.quic.Unlock()
		common.Must(before.Close())

		after := startedDispatcher(t, &picked, rules...)
		after.TakeQUICNames(before)
		for i, pair := range pairs {
			if got := routedBy(after, pair[0], pair[1], short); got != "proxy" {
				t.Errorf("%s: a short header of connection %d went to %q after the switch", name, i, got)
			}
		}
		other := net.UDPDestination(net.ParseAddress("172.19.0.1"), 50002)
		if got := routedBy(after, other, pairs[0][1], short); got != "direct" {
			t.Errorf("%s: a packet no name was known for went to %q", name, got)
		}
	}
}

// The new core's listeners serve before it takes over the names, so it may know some already. Every name of the
// old core is kept all the same, with a new lifetime, also when its table is full: what the new core learnt of
// the same sockets is newer and stays, its other names only while there is room.
func TestAFullTableOfQUICNamesIsHandedOverWhole(t *testing.T) {
	target := net.UDPDestination(net.ParseAddress("203.0.113.10"), 443)
	source := func(i int) net.Destination {
		return net.UDPDestination(net.ParseAddress("172.19.0.1"), net.Port(10000+i))
	}
	var before, after, roomy, empty DefaultDispatcher
	for i := range quicNameLimit {
		before.quic.remember(source(i), target, "video.test")
	}
	before.quic.names[quicNameKey{source(0), target}] = quicName{"video.test", time.Now().Add(-time.Second)}
	after.quic.remember(source(quicNameLimit), target, "other.test")
	after.quic.remember(source(1), target, "newer.test")
	after.TakeQUICNames(&before)
	if n := len(after.quic.names); n != quicNameLimit {
		t.Fatal("the new core knows ", n, " names")
	}
	for i := range quicNameLimit {
		want := "video.test"
		if i == 1 {
			want = "newer.test"
		}
		if name := after.quic.names[quicNameKey{source(i), target}]; name.domain != want || time.Until(name.expires) < quicNameLifetime-time.Minute {
			t.Fatalf("connection %d is known as %q for %v", i, name.domain, time.Until(name.expires))
		}
	}

	roomy.quic.remember(source(quicNameLimit), target, "other.test")
	roomy.TakeQUICNames(&after)
	roomy.TakeQUICNames(&empty)
	if n := len(roomy.quic.names); n != quicNameLimit || roomy.quic.recall(source(1), target) != "newer.test" {
		t.Fatal("a full table took over left ", n, " names")
	}
	empty.quic.remember(source(quicNameLimit), target, "other.test")
	empty.TakeQUICNames(&DefaultDispatcher{})
	if empty.quic.recall(source(quicNameLimit), target) != "other.test" {
		t.Fatal("a name of the new core was lost where there is room")
	}
}
