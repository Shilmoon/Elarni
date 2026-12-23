package dispatcher

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	c "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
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

// earlyHandler hands each connection to a session of its own and returns at once when the link
// is made of pipes, as Mux.Cool does. The session holds the connection until the link's reader
// stops, whatever the context does, and then closes the link, as a mux session does when it ends.
type earlyHandler struct {
	tag    string
	opened chan<- openedOutbound
}

func (h *earlyHandler) Start() error                         { return nil }
func (h *earlyHandler) Close() error                         { return nil }
func (h *earlyHandler) Tag() string                          { return h.tag }
func (h *earlyHandler) SenderSettings() *serial.TypedMessage { return nil }
func (h *earlyHandler) ProxySettings() *serial.TypedMessage  { return nil }
func (h *earlyHandler) Dispatch(ctx context.Context, link *transport.Link) {
	reader, writer := link.Reader, link.Writer
	hold := func() {
		for {
			mb, err := reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				break
			}
		}
		common.Interrupt(reader)
		common.Close(writer)
	}
	h.opened <- openedOutbound{ctx, link}
	if _, ok := link.Reader.(*pipe.Reader); ok {
		go hold()
		return
	}
	hold()
}

// reloadingRouter is the fixture's router with a change of the rules that comes in right after its
// next decision, before the dispatcher has the connection on its list.
type reloadingRouter struct {
	*router.Router
	between func()
}

func (r *reloadingRouter) PickRouteHandler(ctx routing.Context) (routing.Route, outbound.Handler, error) {
	route, handler, err := r.Router.PickRouteHandler(ctx)
	if between := r.between; between != nil {
		r.between = nil
		between()
	}
	return route, handler, err
}

type openHandlers struct {
	sync.Mutex
	handlers map[string]outbound.Handler
	fallback string // the tag of the default outbound, if any
}

func (*openHandlers) Type() interface{} { return outbound.ManagerType() }
func (*openHandlers) Start() error      { return nil }
func (*openHandlers) Close() error      { return nil }
func (m *openHandlers) GetHandler(tag string) outbound.Handler {
	m.Lock()
	defer m.Unlock()
	return m.handlers[tag]
}
func (m *openHandlers) GetDefaultHandler() outbound.Handler {
	m.Lock()
	defer m.Unlock()
	return m.handlers[m.fallback]
}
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

// trackedSoon waits until want connections are tracked: a connection that an outbound handed on
// leaves the list once its link ends, which the dispatcher learns in a goroutine of its own.
func (f *openFixture) trackedSoon(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for f.tracked() != want {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections tracked, want %d", f.tracked(), want)
		}
		time.Sleep(time.Millisecond)
	}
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

// routeNow routes a connection from the app at port as Dispatch does, on a link of two pipes,
// but in this goroutine: its dispatch has returned when routeNow does. It returns the app's side
// and what the outbound got.
func (f *openFixture) routeNow(t *testing.T, ctx context.Context, port net.Port) (*transport.Link, openedOutbound) {
	t.Helper()
	ctx = c.ContextWithID(ctx, session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, port)})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{OriginalTarget: openTarget, Target: openTarget}})
	ctx = session.ContextWithContent(ctx, new(session.Content))
	app, outbound := f.d.getLink(ctx)
	t.Cleanup(func() {
		common.Interrupt(app.Writer)
		common.Interrupt(app.Reader)
	})
	f.d.routedDispatch(ctx, outbound, openTarget)
	select {
	case opened := <-f.opened:
		return app, opened
	case <-time.After(5 * time.Second):
		t.Fatalf("no outbound took the connection from port %d", port)
		return nil, openedOutbound{}
	}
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
// per-app rule routes before or after the change, whatever it does to their route.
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
	if n := f.tracked(); n != 4 {
		t.Fatalf("%d open connections tracked, want the 4 that the rules routed", n)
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
	if n := f.tracked(); n != 2 {
		t.Fatalf("%d connections tracked after two ended, want 2", n)
	}
}

// 178.1: every connection the router routes is tracked, not only those a per-app rule routed:
// turning per-app routing on with an app set to Block ends what that app had open, which normal
// routing, here its default outbound, sent to a server. The other apps' connections in the tunnel
// are ended too, as their first route is now the per-app rule that sends them on to normal
// routing; a connection of another inbound stays, as no per-app rule routes it.
func TestTurningPerAppRoutingOnEndsWhatItMoves(t *testing.T) {
	f := newOpenFixture(t, fromInbound("", "elarni-socks", "elarni-direct"))
	f.handlers.fallback = "elarni-app-0"
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
	blocked := f.open(t, "elarni-tun", 50001)
	other := f.open(t, "elarni-tun", 50002)
	socks := f.open(t, "elarni-socks", 50003)
	if n := f.tracked(); n != 3 {
		t.Fatalf("%d open connections tracked, want all 3", n)
	}
	f.rules(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-block"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-apps-0"),
		fromInbound("", "elarni-socks", "elarni-direct"),
	)
	if n := f.d.CloseMovedPerAppConnections(); n != 2 {
		t.Fatalf("turning per-app routing on ended %d connections, want the 2 in the tunnel", n)
	}
	blocked.endedAndGone(t, "the blocked app's connection")
	other.endedAndGone(t, "the unlisted app's connection")
	if socks.ended() {
		t.Fatal("a connection that no per-app rule routes was ended")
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

// A connection is tracked until its link ends: one that the app ends, or that a change ended,
// leaves the list when its outbound returns, as DispatchLink's caller holds the link until then.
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

// 178.2: an outbound that hands the connection on returns before the connection ends, as Mux.Cool
// does with a link of pipes. The connection stays on the list, so a change still ends it, and
// leaves it when both ends of its link are closed or its inbound's context ends.
func TestAConnectionAnOutboundHandedOnIsKeptUntilItsLinkEnds(t *testing.T) {
	f := newOpenFixture(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-mux"))
	f.handlers.handlers["elarni-mux"] = &earlyHandler{tag: "elarni-mux", opened: f.opened}

	moved, _ := f.routeNow(t, context.Background(), 50001)
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked after the outbound handed one on", n)
	}
	f.rules(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-block"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("the change ended %d connections that an outbound handed on", n)
	}
	if _, err := moved.Reader.(*pipe.Reader).ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("the app still waits for a reply: %v", err)
	}
	f.trackedSoon(t, 0)

	// The app closes its side, and the session then closes the link.
	f.rules(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-mux"))
	closedByApp, _ := f.routeNow(t, context.Background(), 50002)
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked after the outbound handed one on", n)
	}
	common.Must(common.Close(closedByApp.Writer))
	f.trackedSoon(t, 0)

	// The inbound's context ends while the link is still open.
	ctx, cancel := context.WithCancel(context.Background())
	f.routeNow(t, ctx, 50003)
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked after the outbound handed one on", n)
	}
	cancel()
	f.trackedSoon(t, 0)
}

// The context a kept connection's outbound gets ends with the connection. The inbound's context
// may outlive it by far, as the context of core.Dial's caller does, and a context made from it
// that is never cancelled stays in it, and keeps its values, among them the core, until it ends.
func TestAConnectionThatEndedLeavesNoContextInItsInbounds(t *testing.T) {
	f := newOpenFixture(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-mux"), fromInbound("", "elarni-socks", "elarni-direct"))
	f.handlers.handlers["elarni-mux"] = &earlyHandler{tag: "elarni-mux", opened: f.opened}
	inbound, cancel := context.WithCancel(context.Background())
	defer cancel()
	endsSoon := func(name string, outbound openedOutbound) {
		t.Helper()
		select {
		case <-outbound.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("%s ended, and its outbound's context did not", name)
		}
	}

	// An outbound handed the connection on, and the link ends after the dispatch returned.
	handedOn, outbound := f.routeNow(t, inbound, 50001)
	common.Must(common.Close(handedOn.Writer))
	f.trackedSoon(t, 0)
	endsSoon("a connection an outbound handed on", outbound)

	// The outbound held the connection until it ended, on a link that is not made of pipes: the
	// inbound holds such a link until the dispatch returns.
	ctx := c.ContextWithID(inbound, session.NewID())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-socks", Source: net.TCPDestination(net.LocalHostIP, 50002)})
	uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
	downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
	defer common.Interrupt(downlinkReader)
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		_ = f.d.DispatchLink(ctx, openTarget, &transport.Link{Reader: struct{ *pipe.Reader }{uplinkReader}, Writer: downlinkWriter})
	}()
	select {
	case outbound = <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no outbound took the connection")
	}
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked, want 1", n)
	}
	common.Must(uplinkWriter.Close())
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return when the app closed its connection")
	}
	if n := f.tracked(); n != 0 {
		t.Fatalf("%d connections tracked after the only one ended", n)
	}
	endsSoon("a connection its outbound held", outbound)
}

// Stopping the core ends the connections it keeps, and they leave the list. Its outbounds stop
// with it, but an inbound may hold its side of a link open after that, as core.Dial's caller
// holds its connection, and an entry would keep the stopped core.
func TestStoppingTheCoreEndsTheConnectionsItKeeps(t *testing.T) {
	f := newOpenFixture(t, fromInbound("elarni-per-app-other", "elarni-tun", "elarni-mux"), fromInbound("", "elarni-socks", "elarni-direct"))
	f.handlers.handlers["elarni-mux"] = &earlyHandler{tag: "elarni-mux", opened: f.opened}
	handedOn, outbound := f.routeNow(t, context.Background(), 50001)
	held := f.open(t, "elarni-socks", 50002)
	if n := f.tracked(); n != 2 {
		t.Fatalf("%d connections tracked, want 2", n)
	}
	common.Must(f.d.Close())
	held.endedAndGone(t, "the connection its outbound held")
	if outbound.ctx.Err() == nil {
		t.Fatal("the connection an outbound handed on was not ended")
	}
	if _, err := handedOn.Reader.(*pipe.Reader).ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("the app still waits for a reply from a stopped core: %v", err)
	}
	f.trackedSoon(t, 0)
}

// 178.3: a change of the rules that comes in after a connection's decision, and reads the list
// before the connection is on it, still ends it: the connection checks itself before its outbound
// has it. A change that leaves its route as it is lets it through.
func TestAChangeBeforeAConnectionIsListedStillEndsIt(t *testing.T) {
	f := newOpenFixture(t,
		fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
	)
	between := &reloadingRouter{Router: f.router}
	f.d.router = between
	change := func(rules ...*router.RoutingRule) func() {
		return func() {
			if err := f.router.ReloadRules(&router.Config{Rule: rules}, false); err != nil {
				t.Error(err)
			}
			f.d.CloseMovedPerAppConnections()
		}
	}

	between.between = change(
		fromPort("elarni-per-app-listed-0", 50001, "elarni-block"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
	)
	held := f.dispatch("elarni-tun", 50001)
	select {
	case <-f.opened:
		t.Fatal("the connection that the change blocked reached the outbound of its old route")
	case <-held.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("the dispatch did not return")
	}
	if _, err := held.replies.ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("the app's side was not cut: %v", err)
	}
	if n := f.tracked(); n != 0 {
		t.Fatalf("%d connections tracked after the change ended the only one", n)
	}

	between.between = change(
		fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"),
		fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
	)
	if kept := f.open(t, "elarni-tun", 50002); kept.ended() {
		t.Fatal("a change that left the connection's route as it is ended it")
	}
	if n := f.tracked(); n != 1 {
		t.Fatalf("%d connections tracked, want 1", n)
	}
}

// 178.4: asking the rules again about an open connection routes no connection, so a rule's
// webhook is told only of the connection's own routing, not of the checks after each change.
func TestACheckAfterAChangeTellsNoWebhook(t *testing.T) {
	var posts atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { posts.Add(1) }))
	defer hook.Close()
	hooked := func(outboundTag string) *router.RoutingRule {
		rule := fromPort("elarni-per-app-listed-0", 50001, outboundTag)
		rule.Webhook = &router.WebhookConfig{Url: hook.URL}
		return rule
	}
	f := newOpenFixture(t, hooked("elarni-direct"))
	held := f.open(t, "elarni-tun", 50001)
	// Replacing the rules closes their webhooks, which waits for what they are still telling.
	f.rules(t, hooked("elarni-direct"))
	if n := posts.Load(); n != 1 {
		t.Fatalf("routing the connection told the webhook %d times", n)
	}
	if n := f.d.CloseMovedPerAppConnections(); n != 0 {
		t.Fatalf("unchanged rules ended %d connections", n)
	}
	f.rules(t, hooked("elarni-block"))
	if n := f.d.CloseMovedPerAppConnections(); n != 1 {
		t.Fatalf("blocking the app ended %d connections", n)
	}
	held.endedAndGone(t, "the blocked app's connection")
	f.rules(t)
	if n := posts.Load(); n != 1 {
		t.Fatalf("the webhook was told %d times, want only the 1 of the connection's routing", n)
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

type blockingSniffReader struct {
	buf.TimeoutReader
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (r *blockingSniffReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return r.TimeoutReader.ReadMultiBufferTimeout(timeout)
}

func (r *blockingSniffReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	r.once.Do(func() { close(r.entered) })
	<-r.release
	return r.TimeoutReader.ReadMultiBuffer()
}

// Round 2 Finding 2 regression: when a flow pins the router snapshot before sniffing (e.g., policy
// groups installed or Recovery active) and a per-app Direct -> Block reload + CloseMovedPerAppConnections
// completes while sniffing is waiting for the first bytes, DispatchLink's pre-pin generation must
// trigger dispatchTracked's recheck so the connection is caught and never reaches the old Direct outbound.
func TestPerAppRuleChangeDuringSniffingBlocksPinnedFlow(t *testing.T) {
	instance, err := core.New(&core.Config{})
	common.Must(err)
	t.Cleanup(func() { _ = instance.Close() })
	baseCtx := context.WithValue(context.Background(), core.XrayKey(1), instance)

	initialCfg := &router.Config{
		BalancingRule: []*router.BalancingRule{{Tag: "g1", OutboundSelector: []string{"none"}}},
		Rule: []*router.RoutingRule{
			fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"),
			fromPort("elarni-per-app-listed-1", 50002, "elarni-direct"),
			fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		},
	}
	f := newOpenFixture(t)
	common.Must(f.router.ReloadRules(initialCfg, false))
	common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
		Revision: 1, BlockTag: "elarni-block",
		Groups: []router.PolicyGroupConfig{{Balancer: "g1", Member: "elarni-app-0", Members: []string{"elarni-app-0"}}},
	}))

	dispatchSniffing := func(port net.Port) (*heldOpen, *blockingSniffReader) {
		ctx := c.ContextWithID(baseCtx, session.NewID())
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, port)})
		ctx = session.ContextWithContent(ctx, &session.Content{
			SniffingRequest: session.SniffingRequest{
				Enabled:                        true,
				RouteOnly:                      true,
				OverrideDestinationForProtocol: []string{"http", "tls"},
			},
		})
		uplinkReader, uplinkWriter := pipe.New(pipe.WithoutSizeLimit())
		downlinkReader, downlinkWriter := pipe.New(pipe.WithoutSizeLimit())
		blocker := &blockingSniffReader{
			TimeoutReader: uplinkReader,
			entered:       make(chan struct{}),
			release:       make(chan struct{}),
		}
		held := &heldOpen{returned: make(chan struct{}), app: uplinkWriter, replies: downlinkReader}
		go func() {
			defer close(held.returned)
			_ = f.d.DispatchLink(ctx, openTarget, &transport.Link{Reader: blocker, Writer: downlinkWriter})
		}()
		return held, blocker
	}

	// Sub-case 1: per-app Direct -> Block reload runs during sniffing (before d.open registration).
	held, blocker := dispatchSniffing(50001)
	select {
	case <-blocker.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("sniffing reader was never entered")
	}

	blockedCfg := &router.Config{
		BalancingRule: []*router.BalancingRule{{Tag: "g1", OutboundSelector: []string{"none"}}},
		Rule: []*router.RoutingRule{
			fromPort("elarni-per-app-listed-0", 50001, "elarni-block"),
			fromPort("elarni-per-app-listed-1", 50002, "elarni-direct"),
			fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		},
	}
	common.Must(f.router.ReloadRules(blockedCfg, false))
	if ended := f.d.CloseMovedPerAppConnections(); ended != 0 {
		t.Fatalf("CloseMovedPerAppConnections ended %d connections while sniffing, want 0", ended)
	}
	common.Must(held.app.WriteMultiBuffer(buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))))
	close(blocker.release)

	select {
	case opened := <-f.opened:
		t.Fatalf("connection blocked during sniffing still reached old outbound %q", session.OutboundsFromContext(opened.ctx)[0].Tag)
	case <-held.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("blocked sniffing dispatch did not return")
	}
	if _, err := held.replies.ReadMultiBufferTimeout(5 * time.Second); err == nil || err == buf.ErrReadTimeout {
		t.Fatalf("blocked sniffing flow's replies were not cut: %v", err)
	}
	if n := f.tracked(); n != 0 {
		t.Fatalf("%d connections tracked after blocked sniffing flow, want 0", n)
	}

	// Sub-case 2: reload changing only an unrelated app during sniffing lets port 50002 proceed to elarni-direct.
	held2, blocker2 := dispatchSniffing(50002)
	select {
	case <-blocker2.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("second sniffing reader was never entered")
	}
	unrelatedCfg := &router.Config{
		BalancingRule: []*router.BalancingRule{{Tag: "g1", OutboundSelector: []string{"none"}}},
		Rule: []*router.RoutingRule{
			fromPort("elarni-per-app-listed-0", 50001, "elarni-app-0"),
			fromPort("elarni-per-app-listed-1", 50002, "elarni-direct"),
			fromInbound("elarni-per-app-other", "elarni-tun", "elarni-app-0"),
		},
	}
	common.Must(f.router.ReloadRules(unrelatedCfg, false))
	if ended := f.d.CloseMovedPerAppConnections(); ended != 0 {
		t.Fatalf("CloseMovedPerAppConnections ended %d connections, want 0", ended)
	}
	common.Must(held2.app.WriteMultiBuffer(buf.MergeBytes(nil, []byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))))
	close(blocker2.release)

	select {
	case held2.outbound = <-f.opened:
		if got := session.OutboundsFromContext(held2.outbound.ctx)[0].Tag; got != "elarni-direct" {
			t.Fatalf("unchanged sniffing flow routed to %q, want elarni-direct", got)
		}
	case <-held2.returned:
		t.Fatal("unrelated reload during sniffing ended an unchanged connection")
	case <-time.After(5 * time.Second):
		t.Fatal("unchanged sniffing flow never reached outbound")
	}
	t.Cleanup(func() {
		common.Interrupt(held2.app)
		common.Interrupt(held2.replies)
		<-held2.returned
	})
}

func fromPortBalancer(tag string, port uint32, balancerTag string) *router.RoutingRule {
	return &router.RoutingRule{
		RuleTag:        tag,
		TargetTag:      &router.RoutingRule_BalancingTag{BalancingTag: balancerTag},
		InboundTag:     []string{"elarni-tun", "elarni-apps-0"},
		SourcePortList: &net.PortList{Range: []*net.PortRange{{From: port, To: port}}},
	}
}

// Logical flow ownership is captured immutably at dispatch time (including after loopback
// re-entry) so Recovery reaping never closes Per-App, policy-group, or Direct flows; policy-group
// switches keep existing healthy flows open; and owner-scoped reaping of G1 closes only G1's
// matching generation while sparing G2 even when G1 and G2 share the same client outbound tag.
func TestLogicalFlowOwnershipAndOwnerScopedReaping(t *testing.T) {
	f := newOpenFixture(t)
	for _, tag := range []string{"b", "elarni-app-b", "elarni-policy-client-a", "elarni-policy-client-b"} {
		f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
	}
	f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}

	cfg := &router.Config{
		BalancingRule: []*router.BalancingRule{
			{Tag: "elarni-failover", OutboundSelector: []string{"none"}},
			{Tag: "elarni-policy-g1", OutboundSelector: []string{"none"}},
			{Tag: "elarni-policy-g2", OutboundSelector: []string{"none"}},
		},
		Rule: []*router.RoutingRule{
			fromPort("elarni-per-app-listed-0", 51001, "b"),            // non-F1 defense-in-depth: static Per-App hitting Recovery tag
			fromPort("elarni-per-app-listed-1", 51002, "elarni-app-b"), // F1 Per-App tag
			fromPort("elarni-per-app-listed-2", 51003, "elarni-apps-0"),
			fromPort("elarni-direct-rule", 51004, "elarni-direct"),
			fromPortBalancer("r-g1-loop", 51003, "elarni-policy-g1"),
			fromPortBalancer("r-g1", 51005, "elarni-policy-g1"),
			fromPortBalancer("r-g2", 51006, "elarni-policy-g2"),
			fromPortBalancer("r-rec", 51007, "elarni-failover"),
		},
	}
	common.Must(f.router.ReloadRules(cfg, false))
	common.Must2(f.router.Select("elarni-failover", "b", ""))
	common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
		Revision: 42,
		BlockTag: "elarni-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "elarni-policy-g1", Member: "elarni-policy-client-b", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
			{Balancer: "elarni-policy-g2", Member: "elarni-policy-client-b", Members: []string{"elarni-policy-client-b"}},
		},
	}))

	perAppSameTag := f.open(t, "elarni-tun", 51001)
	perAppOwnTag := f.open(t, "elarni-tun", 51002)
	loopG1 := f.open(t, "elarni-tun", 51003)
	direct := f.open(t, "elarni-tun", 51004)
	g1Gen1 := f.open(t, "elarni-tun", 51005)
	g2Flow := f.open(t, "elarni-tun", 51006)
	recFlow := f.open(t, "elarni-tun", 51007)

	// Probe traffic must not be tracked in open connections even with a valid inbound source.
	probeCtx := session.ContextWithProbe(c.ContextWithID(context.Background(), session.NewID()))
	probeCtx = session.ContextWithInbound(probeCtx, &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, 51005)})
	probeUpR, probeUpW := pipe.New(pipe.WithoutSizeLimit())
	probeDnR, probeDnW := pipe.New(pipe.WithoutSizeLimit())
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		_ = f.d.DispatchLink(probeCtx, openTarget, &transport.Link{Reader: probeUpR, Writer: probeDnW})
	}()
	select {
	case <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("probe never reached outbound")
	}
	if n := f.tracked(); n != 7 {
		t.Fatalf("tracked %d connections with probe active, want 7 (probe excluded)", n)
	}
	common.Interrupt(probeUpW)
	common.Interrupt(probeDnR)
	<-probeDone

	// Switch G1 (client-b gen 1 -> client-a gen 2 -> client-b gen 3): existing healthy flows survive.
	common.Must2(f.router.SelectPolicyGroup("elarni-policy-g1", "elarni-policy-client-a"))
	common.Must2(f.router.SelectPolicyGroup("elarni-policy-g1", "elarni-policy-client-b"))
	if g1Gen1.ended() || loopG1.ended() {
		t.Fatal("switching policy group closed existing healthy connections")
	}
	g1Gen3 := f.open(t, "elarni-tun", 51005)

	// Verify immutable dispatch-time ownership snapshot before reaping.
	snap := f.d.OpenConnectionsSnapshot()
	if len(snap) != 8 {
		t.Fatalf("snapshot len = %d, want 8", len(snap))
	}
	var sawLoopG1, sawG1Gen3, sawG2, sawRec bool
	for _, o := range snap {
		switch {
		case o.Role == routing.FlowOwnerPolicyGroup && o.PolicyGroup == "elarni-policy-g1" && o.RuleTag == "r-g1-loop" && o.GroupGeneration == 1 && o.ManifestRevision == 42 && o.SelectedTag == "elarni-policy-client-b":
			sawLoopG1 = true
		case o.Role == routing.FlowOwnerPolicyGroup && o.PolicyGroup == "elarni-policy-g1" && o.RuleTag == "r-g1" && o.GroupGeneration == 3 && o.SelectedTag == "elarni-policy-client-b":
			sawG1Gen3 = true
		case o.Role == routing.FlowOwnerPolicyGroup && o.PolicyGroup == "elarni-policy-g2" && o.GroupGeneration == 1 && o.SelectedTag == "elarni-policy-client-b":
			sawG2 = true
		case o.Role == routing.FlowOwnerRecovery && o.Balancer == "elarni-failover" && o.SelectedTag == "b":
			sawRec = true
		}
	}
	if !sawLoopG1 || !sawG1Gen3 || !sawG2 || !sawRec {
		t.Fatalf("missing expected ownership records (loopG1=%v g1Gen3=%v g2=%v rec=%v): %+v", sawLoopG1, sawG1Gen3, sawG2, sawRec, snap)
	}

	// Empty filter / empty balancer must close nothing.
	if n := f.d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{}); n != 0 {
		t.Fatalf("empty filter closed %d connections", n)
	}
	if n := f.d.ClosePolicyGroupConnections("", "elarni-policy-client-b", 0); n != 0 {
		t.Fatalf("empty balancer closed %d connections", n)
	}

	// Recovery reap on "b" closes ONLY Recovery's flow, sparing Per-App (even sharing tag "b"),
	// G1, G2, and Direct.
	if n := f.d.CloseRecoveryConnections("elarni-failover", "b"); n != 1 {
		t.Fatalf("CloseRecoveryConnections closed %d, want 1", n)
	}
	recFlow.endedAndGone(t, "recovery flow")
	for name, h := range map[string]*heldOpen{
		"perAppSameTag": perAppSameTag, "perAppOwnTag": perAppOwnTag,
		"loopG1": loopG1, "direct": direct, "g1Gen1": g1Gen1, "g1Gen3": g1Gen3, "g2": g2Flow,
	} {
		if h.ended() {
			t.Fatalf("Recovery reap closed unrelated flow %s", name)
		}
	}

	// Owner-scoped reap of G1 at maxGroupGen=1 closes ONLY G1 gen 1 (direct + loopback re-entry),
	// sparing G1 gen 3 and G2 even though all share outbound tag elarni-policy-client-b.
	if n := f.d.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-b", 1); n != 2 {
		t.Fatalf("ClosePolicyGroupConnections(g1, maxGen=1) closed %d, want 2", n)
	}
	g1Gen1.endedAndGone(t, "g1 gen 1")
	loopG1.endedAndGone(t, "loopback g1 gen 1")
	for name, h := range map[string]*heldOpen{
		"perAppSameTag": perAppSameTag, "perAppOwnTag": perAppOwnTag,
		"direct": direct, "g1Gen3": g1Gen3, "g2": g2Flow,
	} {
		if h.ended() {
			t.Fatalf("G1 gen 1 reap closed unrelated flow %s", name)
		}
	}

	// FlowRoute & SharesOutbound respect logical ownership: G1 and G2 resolving to the same tag
	// do not share a UDP flow, and InUseRoute reports F5 routeGeneration.
	flow := routing_session.NewFlowRoute()
	flowCtx := routing_session.ContextWithFlowRoute(context.Background(), flow)
	flowCtx = session.ContextWithInbound(flowCtx, &session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, 51005)})
	uR, uW := pipe.New(pipe.WithoutSizeLimit())
	dR, dW := pipe.New(pipe.WithoutSizeLimit())
	flowDone := make(chan struct{})
	go func() {
		defer close(flowDone)
		_ = f.d.DispatchLink(flowCtx, net.UDPDestination(net.ParseAddress("192.0.2.1"), 3478), &transport.Link{Reader: uR, Writer: dW})
	}()
	select {
	case <-f.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("flow never reached outbound")
	}
	t.Cleanup(func() { common.Interrupt(uW); common.Interrupt(dR); <-flowDone })
	settledOwner, ok := flow.Ownership()
	if !ok || settledOwner.PolicyGroup != "elarni-policy-g1" || settledOwner.GroupGeneration != 3 {
		t.Fatalf("settled flow ownership = (%+v, %v)", settledOwner, ok)
	}
	pinnedCtx, routeGen := f.d.InUseRoute(context.Background())
	if routeGen == 0 || routeGen != f.d.RouteGeneration() {
		t.Fatalf("InUseRoute gen = %d, RouteGeneration = %d", routeGen, f.d.RouteGeneration())
	}
	g2FlowLink := &routing_session.Context{Inbound: &session.Inbound{Tag: "elarni-tun", Source: net.UDPDestination(net.LocalHostIP, 51006)}}
	g2Decision, ok := f.d.EvaluateFlowDecision(pinnedCtx, g2FlowLink, openTarget, openTarget)
	if !ok || g2Decision.PolicyGroup != "elarni-policy-g2" || g2Decision.SelectedTag != "elarni-policy-client-b" {
		t.Fatalf("EvaluateFlowDecision for G2 = (%+v, %v)", g2Decision, ok)
	}
	if settledOwner.SameOwner(g2Decision) {
		t.Fatal("G1 and G2 sharing an outbound tag must not report SameOwner")
	}
}

// Elarni: an owner-scoped reap that races an already-routed dispatch (paused before open-connection
// registration) or a loopback re-entry (paused before terminal-owner publication) must prevent the
// revoked dispatch from reaching its outbound while letting newer generations and other owners run.
func TestConcurrentOwnerReapCatchesInFlightAndLoopbackDispatches(t *testing.T) {
	setup := func(t *testing.T) *openFixture {
		t.Helper()
		f := newOpenFixture(t)
		for _, tag := range []string{"elarni-policy-client-a", "elarni-policy-client-b"} {
			f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
		}
		f.handlers.handlers["elarni-apps-0"] = &reentryHandler{tag: "elarni-apps-0", d: f.d}
		cfg := &router.Config{
			BalancingRule: []*router.BalancingRule{
				{Tag: "elarni-policy-g1", OutboundSelector: []string{"none"}},
				{Tag: "elarni-policy-g2", OutboundSelector: []string{"none"}},
			},
			Rule: []*router.RoutingRule{
				fromPort("elarni-per-app-listed-2", 52002, "elarni-apps-0"),
				fromPortBalancer("r-g1-loop", 52002, "elarni-policy-g1"),
				fromPortBalancer("r-g1", 52001, "elarni-policy-g1"),
				fromPortBalancer("r-g2", 52003, "elarni-policy-g2"),
			},
		}
		common.Must(f.router.ReloadRules(cfg, false))
		common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
			Revision: 42,
			BlockTag: "elarni-block",
			Groups: []router.PolicyGroupConfig{
				{Balancer: "elarni-policy-g1", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
				{Balancer: "elarni-policy-g2", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a"}},
			},
		}))
		return f
	}

	t.Run("normal_dispatch_paused_before_registration", func(t *testing.T) {
		f := setup(t)
		paused := make(chan struct{})
		release := make(chan struct{})
		hook := func(o routing.FlowOwnership) {
			if o.PolicyGroup == "elarni-policy-g1" && o.SelectedTag == "elarni-policy-client-a" && o.GroupGeneration == 1 {
				close(paused)
				<-release
			}
		}
		beforeTrackOpen.Store(&hook)
		t.Cleanup(func() { beforeTrackOpen.Store(nil) })

		inFlight := f.dispatch("elarni-tun", 52001)
		select {
		case <-paused:
		case <-time.After(5 * time.Second):
			t.Fatal("dispatch never reached beforeTrackOpen hook")
		}

		// Switch G1 A -> B (gen 2) and reap gen 1 on A while the gen-1 flow is paused.
		common.Must2(f.router.SelectPolicyGroup("elarni-policy-g1", "elarni-policy-client-b"))
		if n := f.d.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-a", 1); n != 0 {
			t.Fatalf("reap before registration returned %d, want 0", n)
		}
		close(release)

		select {
		case <-inFlight.returned:
		case <-time.After(5 * time.Second):
			t.Fatal("revoked in-flight dispatch did not abort")
		}
		select {
		case leaked := <-f.opened:
			t.Fatalf("revoked gen-1 dispatch leaked to outbound: %+v", session.OutboundsFromContext(leaked.ctx))
		default:
		}
		if n := f.tracked(); n != 0 {
			t.Fatalf("tracked = %d after revoked dispatch aborted, want 0", n)
		}

		// Subsequent gen-2 G1 flow and G2 flow on client-a proceed normally.
		g1Gen2 := f.open(t, "elarni-tun", 52001)
		g2Flow := f.open(t, "elarni-tun", 52003)
		g1Tag := session.OutboundsFromContext(g1Gen2.outbound.ctx)[0].Tag
		g2Tag := session.OutboundsFromContext(g2Flow.outbound.ctx)[0].Tag
		if g1Tag != "elarni-policy-client-b" || g2Tag != "elarni-policy-client-a" {
			t.Fatalf("post-reap dispatches = (%q, %q)", g1Tag, g2Tag)
		}
	})

	t.Run("loopback_reentry_paused_before_terminal_owner_publication", func(t *testing.T) {
		f := setup(t)
		paused := make(chan struct{})
		release := make(chan struct{})
		hook := func(o routing.FlowOwnership) {
			if o.PolicyGroup == "elarni-policy-g1" && o.SelectedTag == "elarni-policy-client-a" && o.GroupGeneration == 1 {
				close(paused)
				<-release
			}
		}
		beforePublishTerminal.Store(&hook)
		t.Cleanup(func() { beforePublishTerminal.Store(nil) })

		inFlight := f.dispatch("elarni-tun", 52002)
		select {
		case <-paused:
		case <-time.After(5 * time.Second):
			t.Fatal("loopback re-entry never reached beforePublishTerminal hook")
		}

		// Switch G1 A -> B (gen 2) and reap gen 1 on A before loopback publishes terminal owner.
		common.Must2(f.router.SelectPolicyGroup("elarni-policy-g1", "elarni-policy-client-b"))
		if n := f.d.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-a", 1); n != 0 {
			t.Fatalf("reap before loopback terminal publication returned %d, want 0", n)
		}
		close(release)

		select {
		case <-inFlight.returned:
		case <-time.After(5 * time.Second):
			t.Fatal("revoked loopback dispatch did not abort")
		}
		select {
		case leaked := <-f.opened:
			t.Fatalf("revoked loopback gen-1 dispatch leaked to outbound: %+v", session.OutboundsFromContext(leaked.ctx))
		default:
		}
		if n := f.tracked(); n != 0 {
			t.Fatalf("tracked = %d after revoked loopback dispatch aborted, want 0", n)
		}
	})
}

// Elarni: EvaluateFlowDecision must evaluate both rules and selections coherently from the pinned
// snapshot (revision N) even after revision N+1 has been installed with different rules.
func TestEvaluateFlowDecisionUsesCoherentPinnedRevisionAcrossReload(t *testing.T) {
	f := newOpenFixture(t)
	for _, tag := range []string{"elarni-policy-client-a", "elarni-policy-client-b"} {
		f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
	}
	rev42Rules := &router.Config{
		BalancingRule: []*router.BalancingRule{{Tag: "elarni-policy-g1", OutboundSelector: []string{"none"}}},
		Rule:          []*router.RoutingRule{fromPortBalancer("r-g1", 53001, "elarni-policy-g1")},
	}
	common.Must(f.router.ReloadRules(rev42Rules, false))
	common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
		Revision: 42,
		BlockTag: "elarni-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "elarni-policy-g1", Member: "elarni-policy-client-b", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
		},
	}))
	// Switch G1 to client-a (generation 2), then pin revision 42.
	common.Must2(f.router.SelectPolicyGroup("elarni-policy-g1", "elarni-policy-client-a"))
	pinned42, gen42 := f.d.InUseRoute(context.Background())

	// Reload revision 43 changing port 53001 from policy group G1 to Direct.
	rev43Rules := &router.Config{
		BalancingRule: []*router.BalancingRule{{Tag: "elarni-policy-g1", OutboundSelector: []string{"none"}}},
		Rule:          []*router.RoutingRule{fromPort("direct-53001", 53001, "elarni-direct")},
	}
	common.Must(f.router.ReloadRuleSetsWithPolicy(rev43Rules, nil, &router.PolicyConfig{
		Revision: 43,
		BlockTag: "elarni-block",
		Groups: []router.PolicyGroupConfig{
			{Balancer: "elarni-policy-g1", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
		},
	}))
	pinned43, gen43 := f.d.InUseRoute(context.Background())
	if gen43 <= gen42 {
		t.Fatalf("routeGeneration did not advance across reload: %d -> %d", gen42, gen43)
	}

	link := &routing_session.Context{Inbound: &session.Inbound{Tag: "elarni-tun", Source: net.TCPDestination(net.LocalHostIP, 53001)}}
	got42, ok := f.d.EvaluateFlowDecision(pinned42, link, openTarget, openTarget)
	if !ok {
		t.Fatal("EvaluateFlowDecision(pinned42) returned ok=false")
	}
	if got42.ManifestRevision != 42 || got42.RouteGeneration != gen42 || got42.Role != routing.FlowOwnerPolicyGroup ||
		got42.PolicyGroup != "elarni-policy-g1" || got42.SelectedTag != "elarni-policy-client-a" || got42.GroupGeneration != 2 {
		t.Fatalf("EvaluateFlowDecision(pinned42) mixed revisions: got %+v, want rev=42 gen=%d G1/client-a/groupGen=2", got42, gen42)
	}

	got43, ok := f.d.EvaluateFlowDecision(pinned43, link, openTarget, openTarget)
	if !ok {
		t.Fatal("EvaluateFlowDecision(pinned43) returned ok=false")
	}
	if got43.ManifestRevision != 43 || got43.RouteGeneration != gen43 || got43.Role != routing.FlowOwnerDirect || got43.SelectedTag != "elarni-direct" {
		t.Fatalf("EvaluateFlowDecision(pinned43) unexpected: got %+v, want rev=43 gen=%d Direct/elarni-direct", got43, gen43)
	}
}

// Elarni: Direct traffic is classified as FlowOwnerDirect rather than FlowOwnerFixed so closing
// FlowOwnerFixed never closes live Direct flows and vice versa.
func TestDirectAndFixedFlowOwnersAreSeparate(t *testing.T) {
	f := newOpenFixture(t)
	f.handlers.handlers["fixed-proxy"] = &openHandler{tag: "fixed-proxy", opened: f.opened}
	f.rules(t,
		fromPort("r-direct", 54001, "elarni-direct"),
		fromPort("r-fixed", 54002, "fixed-proxy"),
	)
	directFlow := f.open(t, "elarni-tun", 54001)
	fixedFlow := f.open(t, "elarni-tun", 54002)

	snap := f.d.OpenConnectionsSnapshot()
	var sawDirect, sawFixed bool
	for _, o := range snap {
		if o.SelectedTag == "elarni-direct" && o.Role == routing.FlowOwnerDirect {
			sawDirect = true
		}
		if o.SelectedTag == "fixed-proxy" && o.Role == routing.FlowOwnerFixed {
			sawFixed = true
		}
	}
	if !sawDirect || !sawFixed {
		t.Fatalf("unexpected Direct/Fixed ownership roles: %+v", snap)
	}

	// Closing FlowOwnerFixed must close ONLY fixed-proxy and spare the live Direct flow.
	if n := f.d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{Role: routing.FlowOwnerFixed}); n != 1 {
		t.Fatalf("ClosePolicyOwnerConnections(FlowOwnerFixed) = %d, want 1", n)
	}
	fixedFlow.endedAndGone(t, "fixed flow")
	if directFlow.ended() {
		t.Fatal("ClosePolicyOwnerConnections(FlowOwnerFixed) unexpectedly closed Direct flow")
	}

	// Closing FlowOwnerDirect closes ONLY the Direct flow.
	if n := f.d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{Role: routing.FlowOwnerDirect}); n != 1 {
		t.Fatalf("ClosePolicyOwnerConnections(FlowOwnerDirect) = %d, want 1", n)
	}
	directFlow.endedAndGone(t, "direct flow")
}

// Elarni: >1,024 revocations (both repeated single-owner reaps and >1,024 distinct-owner reaps)
// must never overflow into a global revocation that kills an unrelated owner's paused dispatch,
// and revocations are pruned back to empty once active in-flight dispatches finish registration.
func TestOwnerRevocationsNeverOverflowIntoGlobalRevocation(t *testing.T) {
	setup := func(t *testing.T) *openFixture {
		t.Helper()
		f := newOpenFixture(t)
		for _, tag := range []string{"elarni-policy-client-a", "elarni-policy-client-b"} {
			f.handlers.handlers[tag] = &openHandler{tag: tag, opened: f.opened}
		}
		cfg := &router.Config{
			BalancingRule: []*router.BalancingRule{
				{Tag: "elarni-policy-g1", OutboundSelector: []string{"none"}},
				{Tag: "elarni-policy-g2", OutboundSelector: []string{"none"}},
			},
			Rule: []*router.RoutingRule{
				fromPortBalancer("r-g1", 55001, "elarni-policy-g1"),
				fromPortBalancer("r-g2", 55002, "elarni-policy-g2"),
			},
		}
		common.Must(f.router.ReloadRules(cfg, false))
		common.Must2(f.router.InstallPolicyGroups(router.PolicyConfig{
			Revision: 42,
			BlockTag: "elarni-block",
			Groups: []router.PolicyGroupConfig{
				{Balancer: "elarni-policy-g1", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a", "elarni-policy-client-b"}},
				{Balancer: "elarni-policy-g2", Member: "elarni-policy-client-a", Members: []string{"elarni-policy-client-a"}},
			},
		}))
		return f
	}

	revocationCount := func(d *DefaultDispatcher) int {
		d.rerouting.Lock()
		defer d.rerouting.Unlock()
		return len(d.revocations)
	}

	t.Run("1025_g1_reaps_coalesce_and_spare_paused_g2", func(t *testing.T) {
		f := setup(t)
		g2Paused := make(chan struct{})
		releaseG2 := make(chan struct{})
		hook := func(o routing.FlowOwnership) {
			if o.PolicyGroup == "elarni-policy-g2" {
				close(g2Paused)
				<-releaseG2
			}
		}
		beforeTrackOpen.Store(&hook)
		t.Cleanup(func() { beforeTrackOpen.Store(nil) })

		g2 := f.dispatch("elarni-tun", 55002)
		select {
		case <-g2Paused:
		case <-time.After(5 * time.Second):
			t.Fatal("G2 never reached beforeTrackOpen")
		}

		// Issue 1,025 G1-only reaps while G2 is paused before registration.
		for i := range 1025 {
			if n := f.d.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-a", uint64(i+1)); n != 0 {
				t.Fatalf("G1 reap %d closed %d, want 0", i, n)
			}
		}
		if got := revocationCount(f.d); got != 1 {
			t.Fatalf("1,025 identical-scope G1 reaps left %d revocations, want coalesced 1", got)
		}

		close(releaseG2)
		select {
		case g2.outbound = <-f.opened:
		case <-time.After(5 * time.Second):
			t.Fatal("G2 was falsely rejected after 1,025 G1-only reaps")
		}
		t.Cleanup(func() {
			common.Interrupt(g2.app)
			common.Interrupt(g2.replies)
			<-g2.returned
		})
		if got := revocationCount(f.d); got != 0 {
			t.Fatalf("revocations not pruned after in-flight G2 registered: len=%d", got)
		}
	})

	t.Run("1050_distinct_owner_reaps_preserve_isolation_and_reject_revoked_g1", func(t *testing.T) {
		f := setup(t)
		g1Paused := make(chan struct{})
		g2Paused := make(chan struct{})
		releaseG1 := make(chan struct{})
		releaseG2 := make(chan struct{})
		hook := func(o routing.FlowOwnership) {
			switch o.PolicyGroup {
			case "elarni-policy-g1":
				close(g1Paused)
				<-releaseG1
			case "elarni-policy-g2":
				close(g2Paused)
				<-releaseG2
			}
		}
		beforeTrackOpen.Store(&hook)
		t.Cleanup(func() { beforeTrackOpen.Store(nil) })

		g1 := f.dispatch("elarni-tun", 55001)
		g2 := f.dispatch("elarni-tun", 55002)
		for _, ch := range []chan struct{}{g1Paused, g2Paused} {
			select {
			case <-ch:
			case <-time.After(5 * time.Second):
				t.Fatal("dispatch never reached beforeTrackOpen")
			}
		}

		// Issue >1,024 distinct-owner reaps PLUS one G1 reap.
		for i := range 1050 {
			f.d.ClosePolicyGroupConnections("elarni-policy-other-"+strconv.Itoa(i), "elarni-policy-client-b", 1)
		}
		f.d.ClosePolicyGroupConnections("elarni-policy-g1", "elarni-policy-client-a", 1)

		// Release G2 first: it MUST dispatch cleanly despite >1,024 distinct-owner revocations.
		close(releaseG2)
		select {
		case g2.outbound = <-f.opened:
		case <-time.After(5 * time.Second):
			t.Fatal("G2 was falsely rejected after 1,050 distinct-owner reaps")
		}
		t.Cleanup(func() {
			common.Interrupt(g2.app)
			common.Interrupt(g2.replies)
			<-g2.returned
		})

		// Release G1: it MUST be rejected by its matching revocation.
		close(releaseG1)
		select {
		case <-g1.returned:
		case <-time.After(5 * time.Second):
			t.Fatal("revoked G1 dispatch did not abort")
		}
		select {
		case leaked := <-f.opened:
			t.Fatalf("revoked G1 dispatch leaked to outbound: %+v", session.OutboundsFromContext(leaked.ctx))
		default:
		}
		if got := revocationCount(f.d); got != 0 {
			t.Fatalf("revocations not pruned after all in-flight dispatches completed: len=%d", got)
		}
	})
}

// Elarni: CloseConnectionsThrough("") must catch paused untagged default-outbound dispatches
// with the same matching semantics as already-registered untagged connections, while sparing
// tagged outbounds.
func TestConcurrentCloseConnectionsThroughUntaggedDefaultOutbound(t *testing.T) {
	f := newOpenFixture(t, fromPort("r-direct", 56002, "elarni-direct"))
	f.handlers.handlers[""] = &openHandler{tag: "", opened: f.opened}
	f.handlers.fallback = ""

	untaggedPaused := make(chan struct{})
	taggedPaused := make(chan struct{})
	release := make(chan struct{})
	hook := func(o routing.FlowOwnership) {
		switch o.SelectedTag {
		case "":
			close(untaggedPaused)
			<-release
		case "elarni-direct":
			close(taggedPaused)
			<-release
		}
	}
	beforeTrackOpen.Store(&hook)
	t.Cleanup(func() { beforeTrackOpen.Store(nil) })

	// Port 56001 matches no rule and falls through to the untagged default outbound ("").
	untagged := f.dispatch("elarni-tun", 56001)
	tagged := f.dispatch("elarni-tun", 56002)
	for _, ch := range []chan struct{}{untaggedPaused, taggedPaused} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("dispatch never reached beforeTrackOpen")
		}
	}

	if n := f.d.CloseConnectionsThrough(""); n != 0 {
		t.Fatalf("CloseConnectionsThrough(\"\") before registration = %d, want 0", n)
	}
	close(release)

	// Untagged default outbound dispatch MUST abort without dialing.
	select {
	case <-untagged.returned:
	case <-time.After(5 * time.Second):
		t.Fatal("revoked untagged default dispatch did not abort")
	}
	// Tagged outbound dispatch MUST proceed cleanly.
	select {
	case tagged.outbound = <-f.opened:
		if gotTag := session.OutboundsFromContext(tagged.outbound.ctx)[0].Tag; gotTag != "elarni-direct" {
			t.Fatalf("opened tag = %q, want elarni-direct (untagged dispatch leaked)", gotTag)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tagged elarni-direct dispatch was unexpectedly rejected by CloseConnectionsThrough(\"\")")
	}
	t.Cleanup(func() {
		common.Interrupt(tagged.app)
		common.Interrupt(tagged.replies)
		<-tagged.returned
	})
	select {
	case leaked := <-f.opened:
		t.Fatalf("revoked untagged default dispatch leaked to outbound: %+v", session.OutboundsFromContext(leaked.ctx))
	default:
	}
}

// Elarni: incomparable generation caps (e.g. MaxGroupGeneration: 1 and MaxRouteGeneration: 1)
// on the same owner scope must remain separate so a dispatch with (groupGen=2, routeGen=3) is
// never rejected, and a global revocation must not have its sequence bumped by a narrow reap.
func TestIncomparableGenerationCapsAndGlobalSeqRemainExact(t *testing.T) {
	d := new(DefaultDispatcher)

	// Start an in-flight dispatch before both incomparable reaps.
	seq1, done1 := d.beginInFlightDispatch()
	defer done1()

	d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
		Role:               routing.FlowOwnerPolicyGroup,
		PolicyGroup:        "elarni-policy-g1",
		SelectedTag:        "elarni-policy-client-a",
		MaxGroupGeneration: 1,
	})
	d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
		Role:               routing.FlowOwnerPolicyGroup,
		PolicyGroup:        "elarni-policy-g1",
		SelectedTag:        "elarni-policy-client-a",
		MaxRouteGeneration: 1,
	})

	unmatched := routing.FlowOwnership{
		Role:            routing.FlowOwnerPolicyGroup,
		PolicyGroup:     "elarni-policy-g1",
		SelectedTag:     "elarni-policy-client-a",
		GroupGeneration: 2,
		RouteGeneration: 3,
	}
	matchedByGroup := routing.FlowOwnership{
		Role:            routing.FlowOwnerPolicyGroup,
		PolicyGroup:     "elarni-policy-g1",
		SelectedTag:     "elarni-policy-client-a",
		GroupGeneration: 1,
		RouteGeneration: 3,
	}
	matchedByRoute := routing.FlowOwnership{
		Role:            routing.FlowOwnerPolicyGroup,
		PolicyGroup:     "elarni-policy-g1",
		SelectedTag:     "elarni-policy-client-a",
		GroupGeneration: 2,
		RouteGeneration: 1,
	}

	d.rerouting.Lock()
	if d.matchesRevocationLocked(unmatched, seq1) {
		d.rerouting.Unlock()
		t.Fatal("incomparable MaxGroupGeneration=1 and MaxRouteGeneration=1 were combined and rejected (group=2, route=3)")
	}
	if !d.matchesRevocationLocked(matchedByGroup, seq1) {
		d.rerouting.Unlock()
		t.Fatal("MaxGroupGeneration=1 failed to match (group=1, route=3)")
	}
	if !d.matchesRevocationLocked(matchedByRoute, seq1) {
		d.rerouting.Unlock()
		t.Fatal("MaxRouteGeneration=1 failed to match (group=2, route=1)")
	}
	if len(d.revocations) != 2 {
		n := len(d.revocations)
		d.rerouting.Unlock()
		t.Fatalf("expected 2 separate incomparable revocations, got %d", n)
	}
	d.rerouting.Unlock()

	// Also verify a narrow G1 reap after a global endOpenConnections does not advance the global
	// barrier's sequence to affect a newer G2 dispatch pinned after endOpenConnections.
	d.endOpenConnections()
	seq2, done2 := d.beginInFlightDispatch()
	defer done2()
	d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
		Role:        routing.FlowOwnerPolicyGroup,
		PolicyGroup: "elarni-policy-g1",
		SelectedTag: "elarni-policy-client-a",
	})
	g2 := routing.FlowOwnership{
		Role:            routing.FlowOwnerPolicyGroup,
		PolicyGroup:     "elarni-policy-g2",
		SelectedTag:     "elarni-policy-client-b",
		GroupGeneration: 1,
		RouteGeneration: 1,
	}
	d.rerouting.Lock()
	if d.matchesRevocationLocked(g2, seq2) {
		d.rerouting.Unlock()
		t.Fatal("narrow G1 reap bumped prior global revocation seq onto newer G2 dispatch")
	}
	d.rerouting.Unlock()
}

// Elarni: racing the last in-flight dispatch completion against a concurrent owner revocation
// must never leave a stale retained revocation after active buckets drop to zero.
func TestConcurrentInFlightCompletionNeverLeavesStaleRevocation(t *testing.T) {
	d := new(DefaultDispatcher)
	const iterations = 2000
	for i := 0; i < iterations; i++ {
		_, done := d.beginInFlightDispatch()
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			done()
		}()
		go func() {
			defer wg.Done()
			<-start
			d.ClosePolicyOwnerConnections(routing.FlowOwnerFilter{
				Role:        routing.FlowOwnerPolicyGroup,
				PolicyGroup: "elarni-policy-g1",
				SelectedTag: "elarni-policy-client-a",
			})
		}()
		close(start)
		wg.Wait()

		d.rerouting.Lock()
		d.inFlightMu.Lock()
		activeBuckets := len(d.inFlight)
		hasRev := d.hasRevocations
		d.inFlightMu.Unlock()
		retained := len(d.revocations)
		d.rerouting.Unlock()

		if activeBuckets != 0 || retained != 0 || hasRev {
			t.Fatalf("iteration %d: activeBuckets=%d retained=%d hasRevocations=%v, want all zero",
				i, activeBuckets, retained, hasRev)
		}
	}
}

// failedHandler is an outbound that delivers a reply and then fails, with the app yet to read it.
type failedHandler struct{ openHandler }

func (h *failedHandler) Dispatch(ctx context.Context, link *transport.Link) {
	reader, writer := link.Reader, link.Writer
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply"))))
	h.opened <- openedOutbound{ctx, link}
	pipe.Fail(writer)
	common.Interrupt(reader)
}

// A connection whose outbound failed with a reply still to be read stays on the list until the app has read
// it, so a cut discards that reply as it does any other.
func TestACutDiscardsTheReplyThatAFailedOutboundLeft(t *testing.T) {
	f := newOpenFixture(t, fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"))
	f.handlers.handlers["elarni-direct"] = &failedHandler{openHandler{tag: "elarni-direct", opened: f.opened}}

	read, _ := f.routeNow(t, context.Background(), 50001)
	f.trackedSoon(t, 1)
	if got, err := read.Reader.ReadMultiBuffer(); got.String() != "reply" || err != nil {
		t.Fatalf("read %q, %v", got, err)
	}
	f.trackedSoon(t, 0)

	for _, cut := range []struct {
		name string
		do   func()
	}{
		{"a rule change", func() {
			f.rules(t, fromPort("elarni-per-app-listed-0", 50001, "elarni-block"))
			f.d.CloseMovedPerAppConnections()
		}},
		{"a server change", func() { f.d.CloseConnectionsThrough("elarni-direct") }},
		{"Stop", func() { _ = f.d.Close() }},
	} {
		f.rules(t, fromPort("elarni-per-app-listed-0", 50001, "elarni-direct"))
		app, _ := f.routeNow(t, context.Background(), 50001)
		cut.do()
		if got, err := app.Reader.ReadMultiBuffer(); got != nil || err != io.ErrClosedPipe {
			t.Errorf("%s: read %q, %v after the cut", cut.name, got, err)
		}
		f.trackedSoon(t, 0)
	}
}
