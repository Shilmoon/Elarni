package dispatcher

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// Elarni: the server in use, its rules and its DNS belong to a flow from where it enters the
// dispatcher (app/router/rule_sets.go). These tests hold the two rule sets of the router's own
// tests behind a real dispatcher: what enters by the inbound "tun" goes to the outbound "again",
// which sends it back in as a loopback does, and from there the address the set's DNS gives
// "site.test" leads to the servers.

// viewDNS answers every name with one address and counts what it was asked.
type viewDNS struct {
	answer string
	asked  atomic.Int32
}

func (*viewDNS) Type() interface{} { return dns.ClientType() }
func (*viewDNS) Start() error      { return nil }
func (*viewDNS) Close() error      { return nil }
func (d *viewDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	d.asked.Add(1)
	return []net.IP{net.ParseIP(d.answer)}, 60, nil
}

// arrival is what an outbound was handed: its tag, and the DNS its later lookups ask.
type arrival struct {
	tag    string
	client dns.Client
}

// flowHandlers hands every flow to arrived, but for the outbounds in again, which run their own
// work with it first.
type flowHandlers struct {
	arrived chan arrival
	again   map[string]func(ctx context.Context, link *transport.Link)
}

type flowHandler struct {
	tag      string
	handlers *flowHandlers
}

func (h flowHandler) Tag() string { return h.tag }
func (h flowHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if again := h.handlers.again[h.tag]; again != nil {
		again(ctx, link)
		return
	}
	h.handlers.arrived <- arrival{tag: h.tag, client: dns.FlowClient(ctx, nil)}
	common.Interrupt(link.Reader)
	common.Close(link.Writer)
}
func (flowHandler) Start() error                         { return nil }
func (flowHandler) Close() error                         { return nil }
func (flowHandler) SenderSettings() *serial.TypedMessage { return nil }
func (flowHandler) ProxySettings() *serial.TypedMessage  { return nil }

func (*flowHandlers) Type() interface{} { return outbound.ManagerType() }
func (*flowHandlers) Start() error      { return nil }
func (*flowHandlers) Close() error      { return nil }
func (m *flowHandlers) GetHandler(tag string) outbound.Handler {
	return flowHandler{tag: tag, handlers: m}
}
func (m *flowHandlers) GetDefaultHandler() outbound.Handler              { return m.GetHandler("default") }
func (*flowHandlers) AddHandler(context.Context, outbound.Handler) error { return nil }
func (*flowHandlers) RemoveHandler(context.Context, string) error        { return nil }
func (*flowHandlers) ListHandlers(context.Context) []outbound.Handler    { return nil }

func flowRules(proxied, direct string) *router.Config {
	servers, err := geodata.ParseIPRules([]string{proxied})
	common.Must(err)
	return &router.Config{
		DomainStrategy: router.Config_IpOnDemand,
		BalancingRule:  []*router.BalancingRule{{Tag: "servers", OutboundSelector: []string{"none"}}},
		Rule: []*router.RoutingRule{
			{RuleTag: "in", InboundTag: []string{"tun"}, TargetTag: &router.RoutingRule_Tag{Tag: "again"}},
			{RuleTag: "servers", Ip: servers, TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "servers"}},
			{RuleTag: "rest", Networks: []net.Network{net.Network_TCP}, TargetTag: &router.RoutingRule_Tag{Tag: direct}},
		},
	}
}

type flowSets struct {
	router     *router.Router
	dispatcher *DefaultDispatcher
	handlers   *flowHandlers
	own, other *viewDNS
	ctx        context.Context
}

// newFlowSets starts on the server "a1" under the tunnel's own rules.
func newFlowSets(t *testing.T) *flowSets {
	t.Helper()
	instance, err := core.New(&core.Config{})
	common.Must(err)
	sets := &flowSets{
		router:   new(router.Router),
		handlers: &flowHandlers{arrived: make(chan arrival, 4), again: map[string]func(context.Context, *transport.Link){}},
		own:      &viewDNS{answer: "10.0.0.1"},
		other:    &viewDNS{answer: "192.0.2.1"},
		ctx:      context.WithValue(context.Background(), core.XrayKey(1), instance),
	}
	common.Must(sets.router.Init(context.Background(), flowRules("10.0.0.0/8", "own-direct"), sets.own, sets.handlers, nil))
	common.Must(sets.router.InstallRuleSet("other", flowRules("192.0.2.0/24", "other-direct"), sets.other))
	if _, err := sets.router.Select("servers", "a1", ""); err != nil {
		t.Fatal(err)
	}
	sets.dispatcher = &DefaultDispatcher{ohm: sets.handlers, router: sets.router, fdns: fakePool{}}
	// As a loopback outbound sends a flow back in.
	sets.handlers.again["again"] = func(ctx context.Context, link *transport.Link) {
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "again"})
		common.Must(sets.dispatcher.DispatchLink(ctx, siteDestination(), link))
	}
	t.Cleanup(func() { sets.router.Close() })
	return sets
}

func siteDestination() net.Destination {
	return net.TCPDestination(net.DomainAddress("site.test"), 443)
}

func (s *flowSets) arrival(t *testing.T) arrival {
	t.Helper()
	select {
	case got := <-s.handlers.arrived:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("the flow reached no outbound")
		return arrival{}
	}
}

// enter sends a flow in by inbound, as one that has no first bytes to wait for.
func (s *flowSets) enter(ctx context.Context, inbound string) {
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: inbound})
	reader, _ := pipe.New(pipe.WithoutSizeLimit())
	_, writer := pipe.New(pipe.WithoutSizeLimit())
	common.Must(s.dispatcher.DispatchLink(ctx, siteDestination(), &transport.Link{Reader: reader, Writer: writer}))
}

// firstRead tells when the dispatcher asks a flow for its first bytes, and gives none until released.
type firstRead struct {
	buf.TimeoutReader
	once    sync.Once
	asked   chan struct{}
	release chan struct{}
}

func (r *firstRead) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBufferTimeout(timeout)
}

func (r *firstRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.asked) })
	<-r.release
	return r.TimeoutReader.ReadMultiBuffer()
}

// A flow that entered before a move is routed as it would have been without it: the dispatcher
// was still waiting for its first bytes, to read the name in them, when the tunnel moved to a
// server with other rules and another DNS. And what the outbound does later, a lookup at dial
// time, asks the DNS the flow began with.
func TestAFlowThatBeganBeforeAMoveIsRoutedByTheRulesItBeganUnder(t *testing.T) {
	sets := newFlowSets(t)
	ctx := session.ContextWithInbound(sets.ctx, &session.Inbound{Tag: "app"})
	ctx = session.ContextWithContent(ctx, &session.Content{SniffingRequest: session.SniffingRequest{
		Enabled: true, RouteOnly: true, OverrideDestinationForProtocol: []string{"http", "tls"},
	}})
	uplink, toUplink := pipe.New(pipe.WithoutSizeLimit())
	_, downlink := pipe.New(pipe.WithoutSizeLimit())
	reader := &firstRead{TimeoutReader: uplink, asked: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		done <- sets.dispatcher.DispatchLink(ctx, siteDestination(), &transport.Link{Reader: reader, Writer: downlink})
	}()
	<-reader.asked
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	common.Must(toUplink.WriteMultiBuffer(buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: site.test\r\n\r\n"))))
	close(reader.release)
	got := sets.arrival(t)
	common.Must(<-done)
	if got.tag != "a1" {
		t.Fatalf("a flow that entered on \"a1\" went to %q", got.tag)
	}
	if sets.other.asked.Load() != 0 {
		t.Fatal("a flow that entered under the tunnel's own rules asked the other rule set's DNS")
	}
	if got.client != dns.Client(sets.own) {
		t.Fatalf("the outbound of a flow that entered under the tunnel's own rules asks %T %p, their DNS is %p", got.client, got.client, sets.own)
	}
	// A flow that enters now takes the server in use, its rules and its DNS.
	sets.enter(sets.ctx, "app")
	if got := sets.arrival(t); got.tag != "b1" || got.client != dns.Client(sets.other) {
		t.Fatalf("a flow that entered after the move went to %q and asks %p, the server in use is \"b1\" with the DNS %p", got.tag, got.client, sets.other)
	}
}

// A flow that an outbound sends back in, as a loopback does, is routed again by the rules it began
// under, to the server it began with.
func TestAFlowSentBackInIsRoutedByTheRulesItBeganUnder(t *testing.T) {
	sets := newFlowSets(t)
	again := sets.handlers.again["again"]
	sets.handlers.again["again"] = func(ctx context.Context, link *transport.Link) {
		// Between the two decisions of one flow.
		if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
			t.Error(err)
		}
		again(ctx, link)
	}
	sets.enter(sets.ctx, "tun")
	if got := sets.arrival(t); got.tag != "a1" {
		t.Fatalf("a flow that entered on \"a1\" and was sent back in went to %q", got.tag)
	}
	if sets.other.asked.Load() != 0 {
		t.Fatal("a flow that entered under the tunnel's own rules asked the other rule set's DNS")
	}
}

// What a rule set's own DNS sends, its queries to its name servers, is routed by that rule set
// whether it is in use or not: by the rules in use a query would leave by another server's path,
// or not by a server at all.
func TestWhatARuleSetSendsItselfIsRoutedByThatRuleSet(t *testing.T) {
	sets := newFlowSets(t)
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	if _, err := sets.router.Select("servers", "a2", ""); err != nil {
		t.Fatal(err)
	}
	sets.enter(routing.ContextWithRuleSet(sets.ctx, "other"), "dns")
	if got := sets.arrival(t); got.tag != "b1" || got.client != dns.Client(sets.other) {
		t.Fatalf("what the rule set \"other\" sent went to %q and asks %p, its server is \"b1\" and its DNS %p", got.tag, got.client, sets.other)
	}
	if sets.own.asked.Load() != 0 {
		t.Fatal("what the rule set \"other\" sent asked the DNS of the tunnel's own rules")
	}
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	asked := sets.other.asked.Load()
	sets.enter(routing.ContextWithRuleSet(sets.ctx, ""), "dns")
	if got := sets.arrival(t); got.tag != "a2" || got.client != dns.Client(sets.own) {
		t.Fatalf("what the tunnel's own rules sent went to %q and asks %p, their server is \"a2\" and their DNS %p", got.tag, got.client, sets.own)
	}
	if sets.other.asked.Load() != asked {
		t.Fatal("what the tunnel's own rules sent asked the DNS of the rule set in use")
	}
}

// A UDP socket that was open over a move asks, for the first peer it sends to after it, whether
// the rules send that peer the way its flow went (flow_route.go). The question is one decision
// by what was in use when it was put: those rules, that server and that DNS, also when the
// tunnel moves again before it is answered.
func TestAQuestionAboutAPeerIsAnsweredByWhatItsContextIsPinnedTo(t *testing.T) {
	sets := newFlowSets(t)
	flow := routing_session.NewFlowRoute()
	flow.Read(func() *routing_session.Context {
		return &routing_session.Context{Inbound: &session.Inbound{Tag: "again"}}
	})
	flow.Settle("a1")
	site := siteDestination()
	before, began := sets.dispatcher.InUse(sets.ctx)
	if began == 0 || began != sets.dispatcher.Moves() {
		t.Fatalf("what is in use is of the move %d, the last one is %d", began, sets.dispatcher.Moves())
	}
	if !sets.dispatcher.SharesOutbound(before, flow, site, site) {
		t.Fatal("under the rules the flow was routed by, the name does not go its way")
	}
	moved, err := sets.router.Select("servers", "b1", "other")
	if err != nil {
		t.Fatal(err)
	}
	if !sets.dispatcher.SharesOutbound(before, flow, site, site) {
		t.Fatal("a question put before the move was answered by the rules moved to")
	}
	now, at := sets.dispatcher.InUse(sets.ctx)
	if at != moved || sets.dispatcher.Moves() != moved {
		t.Fatalf("what is in use is of the move %d, the last one is %d", at, moved)
	}
	if dns.FlowClient(now, nil) != dns.Client(sets.other) || dns.FlowClient(before, nil) != dns.Client(sets.own) {
		t.Fatal("a decision's context does not carry the DNS of the rules it is made by")
	}
	// The rules in use send the name to the server in use, not to the one the flow went to.
	if sets.dispatcher.SharesOutbound(now, flow, site, site) {
		t.Fatal("a flow that went to the server left shares its outbound with a name the rules in use send to another")
	}
}

// A change of the per-app rules asks each open connection where its rules send it now, and ends
// the one they send elsewhere (open_connections.go). Its rules are the ones it was routed by: a
// connection that stayed on the server before a move, or under the rule set before it, is not
// ended for what the server and the rules in use would do with it, and is ended when its own
// rule set gets another rule for it.
func TestAPerAppChangeAsksAnOpenConnectionByTheRulesItWasRoutedBy(t *testing.T) {
	rules := func(perApp string) *router.Config {
		rule := &router.RoutingRule{RuleTag: perAppRulePrefix + "1", InboundTag: []string{"app"},
			TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "servers"}}
		if perApp != "" {
			rule.TargetTag = &router.RoutingRule_Tag{Tag: perApp}
		}
		return &router.Config{
			BalancingRule: []*router.BalancingRule{{Tag: "servers", OutboundSelector: []string{"none"}}},
			Rule: []*router.RoutingRule{rule, {RuleTag: "rest", Networks: []net.Network{net.Network_TCP},
				TargetTag: &router.RoutingRule_BalancingTag{BalancingTag: "servers"}}},
		}
	}
	instance, err := core.New(&core.Config{})
	common.Must(err)
	sets := &flowSets{
		router:   new(router.Router),
		handlers: &flowHandlers{arrived: make(chan arrival, 4), again: map[string]func(context.Context, *transport.Link){}},
		ctx:      context.WithValue(context.Background(), core.XrayKey(1), instance),
	}
	common.Must(sets.router.Init(context.Background(), rules(""), &viewDNS{answer: "10.0.0.1"}, sets.handlers, nil))
	common.Must(sets.router.InstallRuleSet("other", rules("other-direct"), &viewDNS{answer: "192.0.2.1"}))
	t.Cleanup(func() { sets.router.Close() })
	if _, err := sets.router.Select("servers", "a1", ""); err != nil {
		t.Fatal(err)
	}
	sets.dispatcher = &DefaultDispatcher{ohm: sets.handlers, router: sets.router, fdns: fakePool{}}
	held, ended := make(chan struct{}, 1), make(chan struct{}, 1)
	sets.handlers.again["a1"] = func(ctx context.Context, _ *transport.Link) {
		held <- struct{}{}
		<-ctx.Done()
		ended <- struct{}{}
	}
	go sets.enter(sets.ctx, "app")
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("the app's connection did not reach the server in use")
	}
	asked := func(what string, want int) {
		t.Helper()
		if n := sets.dispatcher.CloseMovedPerAppConnections(); n != want {
			t.Fatalf("%s: the change ended %d connections, want %d", what, n, want)
		}
	}
	if _, err := sets.router.Select("servers", "a2", ""); err != nil {
		t.Fatal(err)
	}
	asked("after a move to another server", 0)
	if _, err := sets.router.Select("servers", "b1", "other"); err != nil {
		t.Fatal(err)
	}
	asked("after a move to a server with other rules", 0)
	common.Must(sets.router.ReloadPublishingWithPolicy(rules(""), map[string]*router.Config{"other": rules("other-block")}, nil, nil))
	asked("after a change of the rules of another rule set", 0)
	select {
	case <-ended:
		t.Fatal("the connection was ended")
	default:
	}
	common.Must(sets.router.ReloadPublishingWithPolicy(rules("own-direct"), map[string]*router.Config{"other": rules("other-block")}, nil, nil))
	asked("after a change of the rule it was routed by", 1)
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection its rules now send elsewhere stayed open")
	}
}
