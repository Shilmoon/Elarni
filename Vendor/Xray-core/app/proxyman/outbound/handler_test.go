package outbound_test

import (
	"context"
	"crypto/x509"
	goerrors "errors"
	"io"
	stdnet "net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman"
	. "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/pipe"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/internal/outboundtest"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

// handlerOf is an outbound with this proxy.
func handlerOf(t *testing.T, carrier proxy.Outbound) *Handler {
	t.Helper()
	return outboundtest.New(t, outboundtest.Outbound{}, func(context.Context) (proxy.Outbound, error) { return carrier, nil })
}

type fixedDNS struct{ ip net.IP }

func (d fixedDNS) LookupIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	return []net.IP{d.ip}, 60, nil
}

type targetRecorder struct{ target net.Destination }

func (r *targetRecorder) Process(ctx context.Context, _ *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	r.target = outbounds[len(outbounds)-1].Target
	return nil
}

// Android runs server tests in the VPN process: the process-wide DNS belongs to
// whichever core started last, so a target strategy must use its own core's DNS.
func TestTargetStrategyResolvesWithTheCoresOwnDNS(t *testing.T) {
	internet.InitSystemDialerOf(nil, fixedDNS{net.IPAddress([]byte{127, 0, 0, 2}).IP()}, nil)
	t.Cleanup(func() { internet.InitSystemDialerOf(nil, nil, nil) })
	recorder := &targetRecorder{}
	h := outboundtest.New(t, outboundtest.Outbound{Settings: &proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_FORCE_IP4}},
		func(context.Context) (proxy.Outbound, error) { return recorder, nil })
	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return fixedDNS{net.IPAddress([]byte{127, 0, 0, 1}).IP()}, nil
	})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.DomainAddress("direct.test"), 443)}})
	reader, writer := pipe.New()
	h.Dispatch(ctx, &buf.Link{Reader: reader, Writer: writer})
	if got := recorder.target.Address.String(); got != "127.0.0.1" {
		t.Fatalf("resolved with another core's DNS: %s", got)
	}
}

// Routing asks the handler, not its proxy, whether an outbound is a proxy on this device: the
// router may not import the proxy packages.
func TestHandlerAnswersItsProxysLoopbackServer(t *testing.T) {
	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{
			{Tag: "local-proxy", ProxySettings: serial.ToTypedMessage(&socks.ClientConfig{
				Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 1080},
			})},
			{Tag: "direct", ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
		},
	})
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	handlers := instance.Outbound
	answer := func(tag string) (net.Destination, bool) {
		handler, ok := handlers.GetHandler(tag).(interface {
			LoopbackServer() (net.Destination, bool)
		})
		if !ok {
			t.Fatalf("the %s handler (%T) does not answer LoopbackServer", tag, handlers.GetHandler(tag))
		}
		return handler.LoopbackServer()
	}
	if server, ok := answer("local-proxy"); !ok || server != net.TCPDestination(net.LocalHostIP, 1080) {
		t.Errorf("SOCKS client to 127.0.0.1:1080: LoopbackServer() = %v, %v; want 127.0.0.1:1080, true", server, ok)
	}
	if server, ok := answer("direct"); ok {
		t.Errorf("freedom: LoopbackServer() = %v, true; want false", server)
	}
}

// The dispatcher asks the handler, not its settings, whether an outbound blocks: a blackhole outbound is a freedom
// one with a firewall, and must not count as a direct one.
func TestHandlerTellsThatItsProxyBlocks(t *testing.T) {
	block := func(rule *freedom.FirewallConfig) *freedom.Config {
		rule.Action = freedom.RuleAction_Block
		return &freedom.Config{Firewall: []*freedom.FirewallConfig{rule}}
	}
	chained := serial.ToTypedMessage(&proxyman.SenderConfig{StreamSettings: &internet.StreamConfig{SocketSettings: &internet.SocketConfig{DialerProxy: "other"}}})
	for _, tc := range []struct {
		name   string
		config *freedom.Config
		sender *serial.TypedMessage
		want   bool
	}{
		{"a direct outbound", &freedom.Config{}, nil, false},
		{"a blackhole outbound", block(&freedom.FirewallConfig{Delay: &freedom.Range{}}), nil, true},
		{"a rule for TCP alone", block(&freedom.FirewallConfig{Networks: []net.Network{net.Network_TCP}}), nil, false},
		{"rules that another outbound's dial skips", block(&freedom.FirewallConfig{}), chained, false},
	} {
		instance, err := core.New(&core.Config{
			App:      []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
			Outbound: []*core.OutboundHandlerConfig{{Tag: "out", SenderSettings: tc.sender, ProxySettings: serial.ToTypedMessage(tc.config)}},
		})
		if err != nil {
			t.Fatalf("%s: core.New: %v", tc.name, err)
		}
		t.Cleanup(func() { _ = instance.Close() })
		handler := instance.Outbound.GetHandler("out")
		if got := handler.(interface{ Blocks() bool }).Blocks(); got != tc.want {
			t.Errorf("%s: Blocks() = %v; want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseRandomIPHandlesInvalidInputsWithoutPanicking(t *testing.T) {
	if got := ParseRandomIP(nil, "24"); got != nil {
		t.Fatalf("ParseRandomIP(nil) = %v, want nil", got)
	}
	if got := ParseRandomIP(net.DomainAddress("example.com"), "24"); got != nil {
		t.Fatalf("ParseRandomIP(domain) = %v, want nil", got)
	}
	if got := ParseRandomIP(net.ParseAddress("10.0.0.1"), "not-a-prefix"); got != nil {
		t.Fatalf("ParseRandomIP(bad prefix) = %v, want nil", got)
	}
	if got := ParseRandomIP(net.ParseAddress("10.0.0.1"), "99"); got != nil {
		t.Fatalf("ParseRandomIP(out-of-range prefix) = %v, want nil", got)
	}
	got := ParseRandomIP(net.ParseAddress("10.1.2.3"), "24")
	if got == nil || !got.Family().IsIPv4() {
		t.Fatalf("ParseRandomIP(valid v4) = %v, want valid IPv4", got)
	}
	got6 := ParseRandomIP(net.ParseAddress("2001:db8::1"), "112")
	if got6 == nil || !got6.Family().IsIPv6() {
		t.Fatalf("ParseRandomIP(valid v6) = %v, want valid IPv6", got6)
	}
}

func TestHandlerRejectsInvalidSendThroughCIDRInsteadOfDialingUnbound(t *testing.T) {
	// 1. core.New / NewHandler rejects invalid ViaCidr at configuration build time.
	_, err := core.New(&core.Config{
		App: []*serial.TypedMessage{serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{{
			Tag: "bad-cidr",
			SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
				Via:     net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
				ViaCidr: "99",
			}),
			ProxySettings: serial.ToTypedMessage(&freedom.Config{}),
		}},
	})
	if err == nil {
		t.Fatal("NewHandler accepted invalid sendThrough CIDR prefix /99")
	}

	// 2. Handler.Dial also propagates setOutboundGateway error instead of silently dialing unbound.
	h := outboundtest.New(t, outboundtest.Outbound{Dial: func(context.Context, net.Destination) (net.Conn, error) {
		conn, _ := stdnet.Pipe()
		return conn, nil
	}}, func(context.Context) (proxy.Outbound, error) { return cancelProxy{}, nil })
	h.SetSenderSettings(&proxyman.SenderConfig{
		Via:     net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
		ViaCidr: "not-a-cidr",
	})
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.LocalHostIP, 80),
	}})
	if conn, err := h.Dial(ctx, net.TCPDestination(net.LocalHostIP, 80)); err == nil {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatal("Handler.Dial dialed unbound despite invalid sendThrough CIDR")
	}
}

type cancelProxy struct{}

func (cancelProxy) Process(context.Context, *buf.Link) error {
	return context.Canceled
}

type cancelTrackingWriter struct {
	canceled int
	closed   int
}

func (w *cancelTrackingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}
func (w *cancelTrackingWriter) Close() error { w.closed++; return nil }
func (w *cancelTrackingWriter) Cancel()      { w.canceled++ }

func TestHandlerCancelCallsWriterCancelOnContextCanceled(t *testing.T) {
	h := handlerOf(t, cancelProxy{})
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.LocalHostIP, 80),
	}})

	direct := &cancelTrackingWriter{}
	reader1, _ := pipe.New()
	h.Dispatch(ctx, &buf.Link{Reader: reader1, Writer: direct})
	if direct.canceled != 1 || direct.closed != 0 {
		t.Fatalf("direct writer: canceled=%d closed=%d, want 1, 0", direct.canceled, direct.closed)
	}

	wrappedInner := &cancelTrackingWriter{}
	wrapped := &buf.SizeStatWriter{Writer: wrappedInner}
	reader2, _ := pipe.New()
	h.Dispatch(ctx, &buf.Link{Reader: reader2, Writer: wrapped})
	if wrappedInner.canceled != 1 || wrappedInner.closed != 0 {
		t.Fatalf("SizeStatWriter inner: canceled=%d closed=%d, want 1, 0", wrappedInner.canceled, wrappedInner.closed)
	}
}

// A UDP flow whose target the core replaced (FakeDNS, a sniffed name) passes its outbound through more wrappers
// than any other. When the outbound has ended, refused or done, the inbound must see both ends of the flow
// ended: the reply it waits for, and the datagrams it still sends, which filled the pipe and held up the sender.
func TestAnEndedOutboundEndsAUDPFlowWithAReplacedTarget(t *testing.T) {
	name, fake := net.DomainAddress("video.test"), net.ParseAddress("198.18.0.1")
	for what, outcome := range map[string]error{"refused": errors.New("rejected"), "canceled": context.Canceled, "done": nil} {
		t.Run(what, func(t *testing.T) {
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				OriginalTarget: net.UDPDestination(fake, 443), Target: net.UDPDestination(name, 443),
			}})
			uplinkReader, uplinkWriter := pipe.New(pipe.WithSizeLimit(1))
			downlinkReader, downlinkWriter := pipe.New()
			handlerOf(t, fixedErrProxy{outcome}).Dispatch(ctx, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
			if _, err := downlinkReader.ReadMultiBufferTimeout(0); err == nil || goerrors.Is(err, buf.ErrReadTimeout) {
				t.Errorf("the reply is still open: %v", err)
			}
			if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("datagram"))}); err == nil {
				t.Error("the flow still takes datagrams that nothing reads")
			}
		})
	}
}

// muxProxy carries its flows in Mux connections, as the VLESS and VMess outbounds do.
type muxProxy struct{ *multiplex.Client }

func (m muxProxy) Process(ctx context.Context, link *buf.Link) error {
	_, err := m.Dispatch(ctx, link)
	return err
}

// The server joins a UDP flow to the socket it had by the id in the flow's first Mux frame, which holds an id only
// if it also holds data. A flow whose target the core replaced had none: its reader did not say that it can wait
// for the first datagram, so the frame went out before that.
func TestTheFirstMuxFrameOfAUDPFlowWithAReplacedTargetHasItsDataAndID(t *testing.T) {
	for what, original := range map[string]net.Address{"kept": net.DomainAddress("video.test"), "replaced": net.ParseAddress("198.18.0.1")} {
		t.Run(what, func(t *testing.T) {
			target := net.UDPDestination(net.DomainAddress("video.test"), 443)
			flow, end := context.WithCancel(t.Context())
			ctx := session.ContextWithOutbounds(flow, []*session.Outbound{{
				OriginalTarget: net.UDPDestination(original, 443), Target: target,
			}})
			ctx = session.ContextWithInbound(ctx, &session.Inbound{Name: "tun", Source: net.UDPDestination(net.LocalHostIP, 1234)})
			uplinkReader, uplinkWriter := pipe.New()
			_, downlinkWriter := pipe.New()
			defer uplinkWriter.Close()
			datagram, to := buf.FromBytes([]byte("datagram")), net.UDPDestination(original, 443)
			datagram.UDP = &to
			if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
				t.Fatal(err)
			}
			carrierReader, carrierWriter := pipe.New() // the server's side of the Mux connection
			client := multiplex.NewClient(t.Context(), &vless.Multiplex{XudpMaxInnerConns: 8, XudpProxyUDP443: "allow"},
				func(ctx context.Context) (context.Context, *buf.Link, error) {
					fromServer, _ := pipe.New()
					return ctx, &buf.Link{Reader: fromServer, Writer: carrierWriter}, nil
				})
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				handlerOf(t, muxProxy{client}).Dispatch(ctx, &buf.Link{Reader: uplinkReader, Writer: downlinkWriter})
			}()
			defer func() { end(); <-ended }() // what it logs at its end is not for the next test
			frame, err := carrierReader.ReadMultiBufferTimeout(5 * time.Second)
			if err != nil {
				t.Fatal(err)
			}
			reader := &buf.BufferedReader{Buffer: frame}
			var meta multiplex.FrameMetadata
			if err := meta.Unmarshal(reader, false); err != nil {
				t.Fatal(err)
			}
			if id := xudp.GetGlobalID(ctx); meta.Target != target || !meta.Option.Has(multiplex.OptionData) || meta.GlobalID != id {
				t.Errorf("the first frame is for %v with data %t and the id %x; want %v, data and %x", meta.Target, meta.Option.Has(multiplex.OptionData), meta.GlobalID, target, id)
			}
		})
	}
}

type fixedErrProxy struct{ err error }

func (p fixedErrProxy) Process(context.Context, *buf.Link) error { return p.err }

type capturedErrTracker struct{ err error }

func (c *capturedErrTracker) SubmitError(err error) { c.err = err }

// Elarni: a logical-destination outbound handler hides raw error text from logs and submitted errors while
// keeping unwrapping and cancellation semantics; ordinary handlers log as before.
func TestHandlerLogicalDestinationHidesErrorAndKeepsCancel(t *testing.T) {
	var mu sync.Mutex
	var lines []string
	log.SetTap(func(m log.Message) { mu.Lock(); lines = append(lines, m.String()); mu.Unlock() }, func() log.Severity { return log.Severity_Debug })
	t.Cleanup(func() { log.SetTap(nil, nil) })
	takeLogs := func() string { mu.Lock(); defer mu.Unlock(); out := strings.Join(lines, "\n"); lines = nil; return out }

	hostErr := x509.HostnameError{Host: "handler-sni.invalid", Certificate: &x509.Certificate{DNSNames: []string{"handler-cert.invalid"}}}
	logicalMask := internet.NewFinalMask(nil, []internet.UDPMask{(&xdns.Config{}).Owned()}, nil)
	logical := func(err error) *Handler {
		h := handlerOf(t, fixedErrProxy{err})
		h.StreamSettings.FinalMask = logicalMask
		return h
	}
	tracker := &capturedErrTracker{}
	ctx := session.TrackedConnectionError(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}}), tracker)

	r1, w1 := pipe.New()
	logical(errors.New("connection ends").Base(hostErr)).Dispatch(ctx, &buf.Link{Reader: r1, Writer: w1})
	var got x509.HostnameError
	if logs := takeLogs(); !strings.Contains(logs, "failed to process outbound traffic") || strings.Contains(logs, "handler-sni.invalid") || strings.Contains(logs, "handler-cert.invalid") {
		t.Fatalf("logical handler log leaked names or missed failure:\n%s", logs)
	}
	if tracker.err == nil || strings.Contains(tracker.err.Error(), "handler-sni.invalid") || strings.Contains(tracker.err.Error(), "handler-cert.invalid") || !goerrors.As(tracker.err, &got) {
		t.Fatalf("tracked error leaked or lost cause: %v", tracker.err)
	}
	cw := &cancelTrackingWriter{}
	r2, _ := pipe.New()
	logical(errors.New("connection ends").Base(context.Canceled)).Dispatch(ctx, &buf.Link{Reader: r2, Writer: cw})
	if cw.canceled != 1 || cw.closed != 0 || strings.Contains(takeLogs(), "failed to process outbound traffic") {
		t.Fatalf("logical handler broke cancel handling: canceled=%d closed=%d", cw.canceled, cw.closed)
	}
	r3, w3 := pipe.New()
	handlerOf(t, fixedErrProxy{errors.New("connection ends").Base(hostErr)}).Dispatch(ctx, &buf.Link{Reader: r3, Writer: w3})
	if logs := takeLogs(); !strings.Contains(logs, "handler-sni.invalid") || !strings.Contains(logs, "handler-cert.invalid") {
		t.Fatalf("ordinary handler log lost TLS names:\n%s", logs)
	}
}

// repliedProxy delivers the reply it was given and then fails; cut ends its connection in between.
type repliedProxy struct {
	err error
	cut func()
}

func (p repliedProxy) Process(_ context.Context, link *buf.Link) error {
	if err := link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply"))); err != nil {
		return err
	}
	p.cut()
	return p.err
}

// An outbound that fails leaves what it delivered to be read, and then the error: a server that answers and
// closes with the upload unread resets the connection at once, and its answer was lost whenever the app's
// side had not read it by then. A connection that was cut keeps nothing.
func TestAFailedOutboundLeavesItsReplyToBeRead(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		err        error
		cut        bool
	}{
		{name: "reset", err: syscall.ECONNRESET, want: "reply"},
		{name: "closed below", err: io.ErrClosedPipe, want: "reply"},
		{name: "reset by a cut", err: syscall.ECONNRESET, cut: true},
		{name: "closed by a cut", err: io.ErrClosedPipe, cut: true},
	} {
		for _, through := range []string{"the pipe", "a counter", "a replaced UDP target"} {
			ob := &session.Outbound{Target: net.TCPDestination(net.LocalHostIP, 80)}
			if through == "a replaced UDP target" {
				ob = &session.Outbound{OriginalTarget: net.UDPDestination(net.ParseAddress("198.18.0.1"), 443), Target: net.UDPDestination(net.LocalHostIP, 443)}
			}
			ctx, cancel := context.WithCancel(session.ContextWithOutbounds(context.Background(), []*session.Outbound{ob}))
			cut := func() {}
			if tc.cut {
				cut = cancel
			}
			uplink, _ := pipe.New()
			reply, w := pipe.New()
			var writer buf.Writer = w
			if through == "a counter" {
				writer = &buf.SizeStatWriter{Counter: new(atomic.Int64), Writer: w}
			}
			handlerOf(t, repliedProxy{errors.New("connection ends").Base(tc.err), cut}).Dispatch(ctx, &buf.Link{Reader: uplink, Writer: writer})
			cancel()
			got, err := reply.ReadMultiBufferTimeout(5 * time.Second)
			if got.String() != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("%s, through %s: read %q, %v; want %q", tc.name, through, got, err, tc.want)
			}
			if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != io.ErrClosedPipe {
				t.Errorf("%s, through %s: the reply ended with %v; want %v", tc.name, through, err, io.ErrClosedPipe)
			}
		}
	}
}

// cutProxy fails once its connection was cut.
type cutProxy struct {
	fixedErrProxy
	cut func()
}

func (p cutProxy) Process(ctx context.Context, link *buf.Link) error {
	p.cut()
	return p.fixedErrProxy.Process(ctx, link)
}

// deferredEnd is what a Mux client returns while a reply write is still under way.
type deferredEnd struct{ failed bool }

func (deferredEnd) Error() string          { return "defer link writer close" }
func (deferredEnd) DeferWriterClose() bool { return true }
func (e deferredEnd) Failed() bool         { return e.failed }

// endedWriter tells how it was ended. Without a buffer its end waits until that is read, as Close waits for a write
// under way.
type endedWriter chan string

func (endedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error { buf.ReleaseMulti(mb); return nil }
func (w endedWriter) Close() error                            { w <- "closed"; return nil }
func (w endedWriter) Fail()                                   { w <- "failed" }
func (w endedWriter) Interrupt()                              { w <- "interrupted" }

// A reply that is still being written when its outbound returns ends as the outbound says, whole or cut. Dispatch does
// not wait for the end of a whole one, and returns only after that of a cut one: the inbound closes the app's
// connection next, with a FIN that would pass for the end of the reply.
func TestAReplyStillBeingWrittenEndsAsItsOutboundSays(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		failed     bool
		cut        bool
	}{
		{name: "whole", want: "closed"},
		{name: "the carrier failed", failed: true, want: "failed"},
		{name: "the connection was cut", failed: true, cut: true, want: "interrupted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}}))
			cut := func() {}
			if tc.cut {
				cut = cancel
			}
			uplinkReader, uplinkWriter := pipe.New()
			writer := make(endedWriter)
			if tc.failed {
				writer = make(endedWriter, 1)
			}
			handlerOf(t, cutProxy{fixedErrProxy{errors.New("ended").Base(deferredEnd{tc.failed})}, cut}).Dispatch(ctx, &buf.Link{Reader: uplinkReader, Writer: writer})
			if tc.failed && len(writer) == 0 {
				t.Error("Dispatch returned before the end of the cut reply")
			}
			cancel()
			select {
			case got := <-writer:
				if got != tc.want {
					t.Errorf("the reply was %s; want %s", got, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Error("the reply was not ended")
			}
			if err := uplinkWriter.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("more"))}); err == nil {
				t.Error("the upload is still open")
			}
		})
	}
}

// unreadConn is the connection of an app that reads nothing: a write to it waits until it is closed.
type unreadConn struct {
	stdnet.Conn
	writing, closed chan struct{}
	close           sync.Once
	reset           atomic.Bool // whether Close sends a reset instead of a FIN
}

func (c *unreadConn) Write([]byte) (int, error) {
	close(c.writing)
	<-c.closed
	return 0, stdnet.ErrClosed
}
func (c *unreadConn) SetLinger(seconds int) error {
	select {
	case <-c.closed:
	default:
		c.reset.Store(seconds == 0)
	}
	return nil
}
func (c *unreadConn) Close() error { c.close.Do(func() { close(c.closed) }); return nil }

// A Mux connection that breaks while a part of a reply waits for a slow app cuts that reply: the app behind the
// local proxy gets a reset, although its inbound closes the connection as soon as the outbound returns.
func TestAMuxConnectionThatBreaksUnderAWriteResetsTheApp(t *testing.T) {
	carrierReader, carrierWriter := pipe.New() // the server's side of the Mux connection
	fromServer, server := pipe.New(pipe.WithoutSizeLimit())
	defer server.Interrupt()
	client := multiplex.NewClient(t.Context(), &vless.Multiplex{MaxInnerConns: 8},
		func(ctx context.Context) (context.Context, *buf.Link, error) {
			return ctx, &buf.Link{Reader: fromServer, Writer: carrierWriter}, nil
		})
	app := &unreadConn{writing: make(chan struct{}), closed: make(chan struct{})}
	upload, uploadWriter := pipe.New()
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		handlerOf(t, muxProxy{client}).Dispatch(ctx, &buf.Link{Reader: upload, Writer: proxy.NewReplyWriter(app)})
		app.Close() // as the worker of the inbound does
	}()
	var opened multiplex.FrameMetadata
	if err := opened.Unmarshal(&buf.BufferedReader{Reader: carrierReader}, false); err != nil {
		t.Fatal(err)
	}
	part := []byte("part of the reply")
	frame := buf.New()
	common.Must(multiplex.FrameMetadata{SessionID: opened.SessionID, SessionStatus: multiplex.SessionStatusKeep, Option: multiplex.OptionData}.WriteTo(frame))
	common.Must2(serial.WriteUint16(frame, uint16(len(part))))
	common.Must(server.WriteMultiBuffer(append(buf.MultiBuffer{frame}, buf.FromBytes(part))))
	select {
	case <-app.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("the reply did not reach the app")
	}

	carrierReader.Interrupt()
	common.Must(uploadWriter.WriteMultiBuffer(buf.MergeBytes(nil, []byte("more")))) // finds it broken
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the outbound did not return")
	}
	if !app.reset.Load() {
		t.Error("the cut reply ended with a FIN; want a reset")
	}
}

// busyProxy carries a flow until its context ends.
type busyProxy struct{ carrying chan struct{} }

func (p busyProxy) Process(ctx context.Context, _ *buf.Link) error {
	close(p.carrying)
	<-ctx.Done()
	return ctx.Err()
}

// slowReader is an upload whose end takes a moment, as on a busy device.
type slowReader struct{ buf.Reader }

func (slowReader) Interrupt() { time.Sleep(100 * time.Millisecond) }

// An outbound removed while it carries a reply, as a change of the routing does, cuts that reply: Dispatch returns only
// after the app's connection was reset.
func TestAReplyCutByTheRemovalOfItsOutboundResetsTheApp(t *testing.T) {
	outbound := busyProxy{make(chan struct{})}
	h := handlerOf(t, outbound)
	app := &unreadConn{writing: make(chan struct{}), closed: make(chan struct{})}
	ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		h.Dispatch(ctx, &buf.Link{Reader: slowReader{}, Writer: proxy.NewReplyWriter(app)})
		app.Close() // as the worker of the inbound does
	}()
	<-outbound.carrying
	common.Must(h.Close())
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the outbound did not return")
	}
	if !app.reset.Load() {
		t.Error("the cut reply ended with a FIN; want a reset")
	}
}
