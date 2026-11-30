package dispatcher

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// openedOutbound is what an outbound got of a connection: its context and its link.
type openedOutbound struct {
	ctx  context.Context
	link *transport.Link
}

// openHandler is an outbound that holds each connection until it ends: until its context is
// cancelled, as task.Run returns in a real outbound, or the app's side of the link stops. Like
// the outbound handler of a server, it changes the session's target once it has the connection.
type openHandler struct {
	tag    string
	opened chan<- openedOutbound // nil: nothing waits for it
}

func (h *openHandler) Start() error                         { return nil }
func (h *openHandler) Close() error                         { return nil }
func (h *openHandler) Tag() string                          { return h.tag }
func (h *openHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *openHandler) ProxySettings() *serial.TypedMessage  { return nil }
func (h *openHandler) Dispatch(ctx context.Context, link *transport.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	ob.Target.Address = net.DomainAddress("server-side.test")
	ob.RouteTarget = ob.Target
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	if h.opened != nil {
		h.opened <- openedOutbound{ctx, link}
	}
	select {
	case <-ctx.Done():
	case <-stopped:
	}
}

// reentryHandler sends a connection through routing again under another inbound tag, as the
// loopback outbound that a per-app rule following normal routing names does.
type reentryHandler struct {
	tag string
	d   *DefaultDispatcher
}

func (h *reentryHandler) Start() error                         { return nil }
func (h *reentryHandler) Close() error                         { return nil }
func (h *reentryHandler) Tag() string                          { return h.tag }
func (h *reentryHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *reentryHandler) ProxySettings() *serial.TypedMessage {
	return &serial.TypedMessage{Type: "xray.proxy.loopback.Config"}
}
func (h *reentryHandler) Dispatch(ctx context.Context, link *transport.Link) {
	outbounds := session.OutboundsFromContext(ctx)
	ob := outbounds[len(outbounds)-1]
	inbound := *session.InboundFromContext(ctx)
	inbound.Tag = h.tag
	ctx = session.ContextWithInbound(ctx, &inbound)
	ctx = session.ContextWithContent(ctx, new(session.Content))
	_ = h.d.DispatchLink(ctx, ob.Target, link)
}

type openHandlers struct {
	sync.Mutex
	handlers map[string]outbound.Handler
}

func (*openHandlers) Type() interface{} { return outbound.ManagerType() }
func (*openHandlers) Start() error      { return nil }
func (*openHandlers) Close() error      { return nil }
func (m *openHandlers) GetHandler(tag string) outbound.Handler {
	m.Lock()
	defer m.Unlock()
	return m.handlers[tag]
}
func (*openHandlers) GetDefaultHandler() outbound.Handler                { return nil }
func (*openHandlers) AddHandler(context.Context, outbound.Handler) error { return nil }
func (*openHandlers) ListHandlers(context.Context) []outbound.Handler    { return nil }
func (m *openHandlers) RemoveHandler(_ context.Context, tag string) error {
	m.Lock()
	defer m.Unlock()
	delete(m.handlers, tag)
	return nil
}

type openFixture struct {
	d        *DefaultDispatcher
	router   *router.Router
	handlers *openHandlers
	opened   chan openedOutbound
}

func newOpenFixture(t *testing.T, rules ...*router.RoutingRule) *openFixture {
	t.Helper()
	f := &openFixture{opened: make(chan openedOutbound, 16), handlers: &openHandlers{handlers: map[string]outbound.Handler{}}}
	for _, tag := range []string{"elarni-direct", "elarni-app-0", "elarni-app-1", "elarni-block"} {
		f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
	}
	f.router = new(router.Router)
	common.Must(f.router.Init(context.Background(), &router.Config{Rule: rules}, &countingDNS{}, f.handlers, nil))
	f.d = &DefaultDispatcher{ohm: f.handlers, router: f.router}
	common.Must(f.d.Start())
	t.Cleanup(func() { _ = f.d.Close() })
	return f
}

func (f *openFixture) rules(t *testing.T, rules ...*router.RoutingRule) {
	t.Helper()
	if err := f.router.ReloadRules(&router.Config{Rule: rules}, false); err != nil {
		t.Fatal(err)
	}
}

func (f *openFixture) tracked() int {
	f.d.open.Lock()
	defer f.d.open.Unlock()
	return len(f.d.open.entries)
}

// fromPort is a per-app rule for the app whose connections come from port, as process rules
// tell apps apart; a tag without the per-app prefix makes it a rule of normal routing.
func fromPort(tag string, port uint32, outboundTag string) *router.RoutingRule {
	return &router.RoutingRule{RuleTag: tag, TargetTag: &router.RoutingRule_Tag{Tag: outboundTag}, InboundTag: []string{"elarni-tun"},
		SourcePortList: &net.PortList{Range: []*net.PortRange{{From: port, To: port}}}}
}

// fromInbound is a rule for every connection of an inbound.
func fromInbound(tag, inbound, outboundTag string) *router.RoutingRule {
	return &router.RoutingRule{RuleTag: tag, TargetTag: &router.RoutingRule_Tag{Tag: outboundTag}, InboundTag: []string{inbound}}
}

var openTarget = net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)

// heldOpen is a connection the TUN inbound dispatched, as it does: DispatchLink holds it until
// the outbound returns.
type heldOpen struct {
	outbound openedOutbound
	returned chan struct{}
	app      *pipe.Writer // what the app sends
	replies  *pipe.Reader // what the app receives
}

// dispatch opens a connection from the app at port, without waiting for its outbound.
func (f *openFixture) dispatch(inbound string, port net.Port) *heldOpen {
	ctx := c.ContextWithID(context.Background(), session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: inbound, Source: net.TCPDestination(net.LocalHostIP, port)})
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	held := &heldOpen{returned: make(chan struct{}), app: uplinkWriter, replies: downlinkReader}
	go func() {
		defer close(held.returned)
		_ = f.d.DispatchLink(ctx, openTarget, &transport.Link{Reader: uplinkReader, Writer: downlinkWriter})
	}()
	return held
}

// open opens a connection from the app at port and waits until its outbound holds it.
func (f *openFixture) open(t *testing.T, inbound string, port net.Port) *heldOpen {
	t.Helper()
	held := f.dispatch(inbound, port)
	select {
	case held.outbound = <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatalf("no outbound took the connection from port %d", port)
	}
	t.Cleanup(func() {
		common.Interrupt(held.app)
		common.Interrupt(held.replies)
		<-held.returned
	})
	return held
}

func (h *heldOpen) ended() bool { return h.outbound.ctx.Err() != nil }

// endedAndGone checks that the connection was ended: its outbound stopped, its dispatch returned
// and what the app receives was cut.
func (h *heldOpen) endedAndGone(t *testing.T, name string) {
	t.Helper()
	if !h.ended() {
		t.Fatalf("%s was not ended", name)
	}
	select {
	case <-h.returned:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: the dispatch did not return", name)
	}
	if _, err := h.replies.ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("%s: the app's side was not cut: %v", name, err)
	}
}

// A live per-app change ends the open connections of the apps whose target it changes, so they
// reconnect by the new rule. The other apps' connections stay, and so do connections that no
// per-app rule routed, whatever the change does to their route.
func TestAPerAppChangeEndsTheConnectionsItMoves(t *testing.T) {
	f := newOpenFixture(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"),
		fromPort("elarni-per-app-listed-1", 50002, "elarni-direct"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		fromInbound("", "elarni-socks", "elarni-direct"),
	)
	moved := f.open(t, "elarni-tun", 50001)
	blocked := f.open(t, "elarni-tun", 50002)
	other := f.open(t, "elarni-tun", 50003)
	unlisted := f.open(t, "elarni-socks", 50004)
	if n := f.tracked(); n != 3 {
		t.Fatalf("%d open connections tracked, want the 3 that per-app rules routed", n)
	}
	if n := f.d.CloseMovedPerAppConnections(); n != 0 {
		t.Fatalf("unchanged rules ended %d connections", n)
	}

	// The first app goes from Direct to a server. Normal routing changes too, which per-app
	// routing does not, and its connection stays.
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-app-1"),
		fromPort("elarni-per-app-listed-1", 50002, "elarni-direct"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		fromInbound("", "elarni-socks", "elarni-block"),
	)
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("a change of one app's target ended %d connections", n)
	}
	moved.endedAndGone(t, "the moved app's connection")
	if blocked.ended() || other.ended() || unlisted.ended() {
		t.Fatalf("connections whose per-app decision is the same were ended: %v %v %v", blocked.ended(), other.ended(), unlisted.ended())
	}

	// The second app is blocked; the rules are numbered anew, which changes no decision.
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50002, "elarni-block"),
		fromPort("elarni-per-app-listed-1", 50001, "elarni-app-1"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		fromInbound("", "elarni-socks", "elarni-block"),
	)
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("blocking one app ended %d connections", n)
	}
	blocked.endedAndGone(t, "the blocked app's connection")
	if other.ended() || unlisted.ended() {
		t.Fatal("blocking one app ended another's connection")
	}
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked after two ended, want 1", n)
	}
}

// A connection whose per-app rule now names an outbound that is gone, or that no rule takes any
// more, is ended too: the dispatcher would not send a new one where the old one goes.
func TestAConnectionWithoutItsRouteOrOutboundIsEnded(t *testing.T) {
	f := newOpenFixture(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-app-1"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
	)
	server := f.open(t, "elarni-tun", 50001)
	other := f.open(t, "elarni-tun", 50002)

	common.Must(f.handlers.RemoveHandler(context.Background(), "elarni-app-1"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("an outbound taken away ended %d connections", n)
	}
	server.endedAndGone(t, "the connection through the removed outbound")
	if other.ended() {
		t.Fatal("the other apps' connection was ended")
	}

	f.rules(t, fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("rules that take the connection no more ended %d connections", n)
	}
	other.endedAndGone(t, "the connection no rule takes")
}

// An inbound that hands the dispatcher no link of its own gets one made of two pipes; ending the
// connection cuts both, so the inbound stops reading the app and stops waiting for a reply.
func TestAnEndedConnectionIsCutBothWays(t *testing.T) {
	f := newOpenFixture(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-direct"))
	ctx := c.ContextWithID(context.Background(), session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, 50001)})
	inbound, err := f.d.Dispatch(ctx, openTarget)
	common.Must(err)
	defer common.Interrupt(inbound.Writer)
	var outbound openedOutbound
	select {
	case outbound = <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no outbound took the connection")
	}
	f.rules(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-block"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 || outbound.ctx.Err() == nil {
		t.Fatalf("the change ended %d connections", n)
	}
	if err := inbound.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("more"))); err == nil {
		t.Fatal("the app can still send")
	}
	if _, err := inbound.Reader.(*pipe.Reader).ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("the app still waits for a reply: %v", err)
	}
}

// A connection is tracked while its dispatch runs: one that the app ends, or that a change ended,
// leaves the list when its outbound returns.
func TestAnEndedConnectionLeavesTheList(t *testing.T) {
	f := newOpenFixture(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-direct"))
	closedByApp := f.open(t, "elarni-tun", 50001)
	endedByChange := f.open(t, "elarni-tun", 50002)
	if n := f.tracked(); n != 2 {
		t.Fatalf("%d connections tracked, want 2", n)
	}
	common.Must(closedByApp.app.Close())
	select {
	case <-closedByApp.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return when the app closed its connection")
	}
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked after the app closed one, want 1", n)
	}
	f.rules(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-block"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("the change ended %d connections", n)
	}
	endedByChange.endedAndGone(t, "the connection the change moved")
	if n := f.tracked(); n != 0 {
		t.Fatalf("%d connections tracked after both ended", n)
	}
	if n := f.d.CloseMovedPerAppConnections(); n != 0 {
		t.Fatalf("a connection that is gone was ended again: %d", n)
	}
}

// A per-app rule that follows normal routing sends the connection through a loopback outbound
// and routes it again. That is the same connection, tracked once by its first decision: what
// normal routing does with it is not the per-app decision.
func TestAReenteredConnectionIsTrackedByItsFirstDecision(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	// The re-entered decision carries a per-app tag here, which compiled rules never give it, so
	// that tracking it again would show.
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-apps-0"),
		fromInbound("elarni-per-app-again", "elarni-apps-0", "elarni-app-0"),
	)
	held := f.open(t, "elarni-tun", 50001)
	if n := f.tracked(); n != 1 {
		t.Fatalf("a re-entered connection is tracked %d times", n)
	}
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-apps-0"),
		fromInbound("elarni-per-app-again", "elarni-apps-0", "elarni-app-1"),
	)
	if n := f.d.CloseMovedPerAppConnections(); n != 0 || held.ended() {
		t.Fatalf("a change of normal routing ended %d connections", n)
	}
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"),
		fromInbound("elarni-per-app-again", "elarni-apps-0", "elarni-app-1"),
	)
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("a change of the per-app decision ended %d connections", n)
	}
	held.endedAndGone(t, "the re-entered connection")
}

// A connection is asked about again with what its first decision saw, and the process its rules
// looked up then: a process lookup scans the system's sockets, and the outbounds change the
// session's target as they go.
func TestTheFirstDecisionIsKeptWithItsLookup(t *testing.T) {
	link := &routing_session.Context{
		Inbound: &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, 50001)},
		Outbound: &session.Outbound{OriginalTarget: openTarget, Target: openTarget,
			RouteTarget: net.TCPDestination(net.DomainAddress("named.test"), 443)},
		Content: &session.Content{Protocol: "tls", Attributes: map[string]string{":path": "/"}},
	}
	link.LookupProcess(func() (int, string, string, error) { return 42, "app", "/opt/app/app", nil })
	kept := firstDecision(link)

	link.Inbound.Tag = "elarni-apps-0"
	link.Outbound.Target.Address = net.DomainAddress("server-side.test")
	link.Outbound.RouteTarget = link.Outbound.Target
	link.Content.Protocol = "quic"
	link.Content.Attributes[":path"] = "/other"

	if kept.GetInboundTag() != "elarni-tun" || kept.GetSourcePort() != 50001 || kept.GetTargetDomain() != "named.test" ||
		len(kept.GetTargetIPs()) != 1 || kept.GetProtocol() != "tls" || kept.GetAttributes()[":path"] != "/" {
		t.Fatalf("the kept decision changed with the session: %+v %+v %+v", kept.Inbound, kept.Outbound, kept.Content)
	}
	pid, name, path, err := kept.LookupProcess(func() (int, string, string, error) {
		t.Error("the process was looked up again")
		return 0, "", "", nil
	})
	if pid != 42 || name != "app" || path != "/opt/app/app" || err != nil {
		t.Fatalf("kept lookup %d %q %q %v", pid, name, path, err)
	}

	// A decision that looked nothing up keeps nothing: a rule asked later looks it up then.
	if _, _, _, _, looked := firstDecision(&routing_session.Context{Inbound: link.Inbound}).LookedUpProcess(); looked {
		t.Fatal("a lookup that was never made was kept")
	}
}

// Connections open and close while changes are checked against them, and their outbounds change
// the session as they go; run with -race.
func TestReroutingRacesNoDispatch(t *testing.T) {
	f := newOpenFixture(t)
	for tag, handler := range f.handlers.handlers {
		f.handlers.handlers[tag] = &openHandler{tag: handler.Tag()}
	}
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	sets := [][]*router.RoutingRule{{
		fromPort("elarni-per-app-listed-0", 40001, "elarni-direct"),
		fromPort("elarni-per-app-listed-1", 40002, "elarni-apps-0"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		fromInbound("", "elarni-apps-0", "elarni-app-1"),
		fromInbound("", "elarni-socks", "elarni-direct"),
	}, {
		fromPort("elarni-per-app-listed-0", 40001, "elarni-app-1"),
		fromPort("elarni-per-app-listed-1", 40002, "elarni-apps-0"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-block"),
		fromInbound("", "elarni-apps-0", "elarni-direct"),
		fromInbound("", "elarni-socks", "elarni-block"),
	}}
	f.rules(t, sets[0]...)

	stop := make(chan struct{})
	rerouted := make(chan struct{})
	go func() {
		defer close(rerouted)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if err := f.router.ReloadRules(&router.Config{Rule: sets[i%2]}, false); err != nil {
				t.Error(err)
				return
			}
			f.d.CloseMovedPerAppConnections()
		}
	}()
	var apps sync.WaitGroup
	for app := 0; app < 8; app++ {
		apps.Add(1)
		go func() {
			defer apps.Done()
			for i := 0; i < 40; i++ {
				inbound, port := "elarni-tun", net.Port(40001+(app+i)%3)
				if i%4 == 3 {
					inbound = "elarni-socks"
				}
				held := f.dispatch(inbound, port)
				if i%2 == 0 {
					_ = held.app.Close()
				}
				select {
				case <-held.returned:
				case <-time.After(10 * time.Millisecond):
					_ = held.app.Close()
					<-held.returned
				}
				common.Interrupt(held.replies)
			}
		}()
	}
	apps.Wait()
	close(stop)
	<-rerouted
	if n := f.tracked(); n != 0 {
		t.Fatalf("%d connections tracked after all ended", n)
	}
}
