package outbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
)

type fixedDNS struct{ ip net.IP }

func (fixedDNS) Type() any    { return dns.ClientType() }
func (fixedDNS) Start() error { return nil }
func (fixedDNS) Close() error { return nil }
func (d fixedDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return []net.IP{d.ip}, 60, nil
}

type targetRecorder struct{ target net.Destination }

func (r *targetRecorder) Process(ctx context.Context, _ *transport.Link, _ internet.Dialer) error {
	outbounds := session.OutboundsFromContext(ctx)
	r.target = outbounds[len(outbounds)-1].Target
	return nil
}

// Android runs server tests in the VPN process: the process-wide DNS belongs to
// whichever core started last, so a target strategy must use its own core's DNS.
func TestTargetStrategyResolvesWithTheCoresOwnDNS(t *testing.T) {
	internet.InitSystemDialer(fixedDNS{net.IPAddress([]byte{127, 0, 0, 2}).IP()}, nil)
	t.Cleanup(func() { internet.InitSystemDialer(nil, nil) })
	recorder := &targetRecorder{}
	h := &Handler{senderSettings: &proxyman.SenderConfig{TargetStrategy: internet.DomainStrategy_FORCE_IP4}, proxy: recorder}
	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return fixedDNS{net.IPAddress([]byte{127, 0, 0, 1}).IP()}, nil
	})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.DomainAddress("direct.test"), 443)}})
	reader, writer := pipe.New()
	h.Dispatch(ctx, &transport.Link{Reader: reader, Writer: writer})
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
	handlers := instance.GetFeature(outbound.ManagerType()).(outbound.Manager)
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
	h := &Handler{
		senderSettings: &proxyman.SenderConfig{
			Via:     net.NewIPOrDomain(net.ParseAddress("127.0.0.1")),
			ViaCidr: "not-a-cidr",
		},
	}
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

func (cancelProxy) Process(context.Context, *transport.Link, internet.Dialer) error {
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
	h := &Handler{proxy: cancelProxy{}}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.LocalHostIP, 80),
	}})

	direct := &cancelTrackingWriter{}
	reader1, _ := pipe.New()
	h.Dispatch(ctx, &transport.Link{Reader: reader1, Writer: direct})
	if direct.canceled != 1 || direct.closed != 0 {
		t.Fatalf("direct writer: canceled=%d closed=%d, want 1, 0", direct.canceled, direct.closed)
	}

	wrappedInner := &cancelTrackingWriter{}
	wrapped := &dispatcher.SizeStatWriter{Writer: wrappedInner}
	reader2, _ := pipe.New()
	h.Dispatch(ctx, &transport.Link{Reader: reader2, Writer: wrapped})
	if wrappedInner.canceled != 1 || wrappedInner.closed != 0 {
		t.Fatalf("SizeStatWriter inner: canceled=%d closed=%d, want 1, 0", wrappedInner.canceled, wrappedInner.closed)
	}
}
