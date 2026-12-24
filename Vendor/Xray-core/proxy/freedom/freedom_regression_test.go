package freedom

import (
	"bytes"
	"context"
	"io"
	gonet "net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type stubDialer struct {
	dialed atomic.Int32
	connFn func() (stat.Connection, error)
}

func (d *stubDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.dialed.Add(1)
	if d.connFn != nil {
		return d.connFn()
	}
	a, b := gonet.Pipe()
	_ = b.Close()
	return a, nil
}
func (d *stubDialer) DestIpAddress() net.IP                                 { return nil }
func (d *stubDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

var _ internet.Dialer = (*stubDialer)(nil)

type stubHostsDNS struct {
	dns.Client
	hosts map[string][]net.IP
}

func (s *stubHostsDNS) LookupHosts(domain string) []net.IP {
	return s.hosts[domain]
}

func TestFreedomBlackholeCancelsOnContextDone(t *testing.T) {
	h := &Handler{config: &Config{}}
	rule := &FinalRule{
		action:   RuleAction_Block,
		network:  allNetworks,
		delay:    &Range{Min: 5, Max: 5},
		logLevel: log.Severity_Debug.Enum(),
	}
	inR, inW := pipe.New()
	defer inW.Close()
	outR, outW := pipe.New()
	defer outR.Interrupt()

	ctx, cancel := context.WithCancel(context.Background())
	dest := net.TCPDestination(net.ParseAddress("127.0.0.1"), 80)

	done := make(chan error, 1)
	go func() {
		done <- h.blackhole(ctx, inR, outW, rule, &dest)
	}()

	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("blackhole returned error: %v", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("blackhole did not cancel promptly: took %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("blackhole hung after context cancellation")
	}
}

func TestFreedomBlocksHostsResolvedPrivateIPBeforeDial(t *testing.T) {
	hostsDNS := &stubHostsDNS{
		hosts: map[string][]net.IP{
			"internal.test": {net.ParseIP("127.0.0.1")},
		},
	}

	blockPrivate := &FinalRule{
		action:   RuleAction_Block,
		network:  allNetworks,
		ip:       geodata.GetPrivateIPMatcher(),
		delay:    &Range{Min: 0, Max: 0},
		logLevel: log.Severity_Debug.Enum(),
	}
	h := &Handler{
		config:     &Config{},
		finalRules: []*FinalRule{blockPrivate},
	}

	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return hostsDNS, nil
	})
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{
		{Target: net.TCPDestination(net.DomainAddress("internal.test"), 80)},
	})
	inR, inW := pipe.New()
	_ = inW.Close()
	outR, outW := pipe.New()
	defer outR.Interrupt()

	dialer := &stubDialer{}
	if err := h.Process(ctx, &transport.Link{Reader: inR, Writer: outW}, dialer); err != nil {
		t.Fatalf("Process returned error: %v", err)
	}
	if dialer.dialed.Load() != 0 {
		t.Fatalf("hosts-resolved blocked IP was dialed %d times, want 0", dialer.dialed.Load())
	}
}

func TestFreedomProxyProtocolRejectsNilInboundWithoutPanic(t *testing.T) {
	h := &Handler{
		config: &Config{ProxyProtocol: 1},
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.ParseAddress("192.0.2.1"), 80)},
	})
	inR, inW := pipe.New()
	_ = inW.Close()
	outR, outW := pipe.New()
	defer outR.Interrupt()

	dialer := &stubDialer{}
	err := h.Process(ctx, &transport.Link{Reader: inR, Writer: outW}, dialer)
	if err == nil {
		t.Fatal("expected ProxyProtocol with nil inbound to return error")
	}
	if !strings.Contains(err.Error(), "PROXY protocol") {
		t.Fatalf("unexpected error: %v", err)
	}
}

// Go resolves an empty name to an address without an IP, which the packet writer kept for that name and
// then read: a DNS server with the address "" ended the core at the first lookup.
func TestFreedomRefusesAnEmptyNameWithoutPanic(t *testing.T) {
	for _, target := range []net.Destination{
		net.UDPDestination(net.DomainAddress(""), 53),
		net.TCPDestination(net.DomainAddress(""), 53),
	} {
		t.Run(target.Network.SystemString(), func(t *testing.T) {
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
			inR, inW := pipe.New()
			packet := buf.FromBytes([]byte("query"))
			if target.Network == net.Network_UDP {
				packet.UDP = &target
			}
			_ = inW.WriteMultiBuffer(buf.MultiBuffer{packet})
			_ = inW.Close()
			outR, outW := pipe.New()
			defer outR.Interrupt()
			dialer := &stubDialer{connFn: func() (stat.Connection, error) {
				socket, err := gonet.ListenPacket("udp", "127.0.0.1:0")
				if err != nil {
					return nil, err
				}
				dest, err := gonet.ResolveUDPAddr("udp", target.NetAddr())
				return &net.PacketConnWrapper{PacketConn: socket, Dest: dest}, err
			}}
			h := &Handler{config: &Config{}, policyManager: policy.DefaultManager{}}
			if err := h.Process(ctx, &transport.Link{Reader: inR, Writer: outW}, dialer); err == nil {
				t.Fatal("a target without a name was accepted")
			}
			if dialer.dialed.Load() != 0 {
				t.Fatal("a target without a name was dialed")
			}
		})
	}
}

func TestFreedomPacketWriterPrefersFlowContext(t *testing.T) {
	handlerCtx := context.WithValue(context.Background(), struct{}{}, "handler")
	flowCtx := context.WithValue(context.Background(), struct{}{}, "flow")
	pw := &PacketWriter{
		ctx:     flowCtx,
		Handler: &Handler{ctx: handlerCtx},
	}
	if pw.lookupCtx() != flowCtx {
		t.Fatal("PacketWriter.lookupCtx did not prefer flow context")
	}
	pwFallback := &PacketWriter{Handler: &Handler{ctx: handlerCtx}}
	if pwFallback.lookupCtx() != handlerCtx {
		t.Fatal("PacketWriter.lookupCtx did not fall back to handler context")
	}
}

func TestFreedomFragmentAndRandomBytesGuardBadBounds(t *testing.T) {
	// GenerateRandomBytes handles <=0 and huge values cleanly without panicking.
	if b, err := GenerateRandomBytes(0); err != nil || b != nil {
		t.Fatalf("GenerateRandomBytes(0) = (%v, %v)", b, err)
	}
	if b, err := GenerateRandomBytes(-10); err != nil || b != nil {
		t.Fatalf("GenerateRandomBytes(-10) = (%v, %v)", b, err)
	}
	if b, err := GenerateRandomBytes(1 << 20); err != nil || len(b) != 65535 {
		t.Fatalf("GenerateRandomBytes(1<<20) len = %d, err = %v", len(b), err)
	}

	// FragmentWriter with zero/inverted lengths must not panic or stall.
	var out bytes.Buffer
	fw := &FragmentWriter{
		fragment: &Fragment{PacketsFrom: 1, PacketsTo: 2, LengthMin: 0, LengthMax: 0},
		writer:   &out,
	}
	payload := []byte("fragment-safe-test")
	if n, err := fw.Write(payload); err != nil || n != len(payload) {
		t.Fatalf("FragmentWriter.Write = (%d, %v)", n, err)
	}
	if !bytes.Equal(out.Bytes(), payload) {
		t.Fatalf("got %q, want %q", out.Bytes(), payload)
	}
	_ = io.Discard
	_ = buf.Discard
}

type terminalOnceDNS struct {
	dns.Client
	firstErr error
	calls    atomic.Int32
}

func (s *terminalOnceDNS) LookupIPContext(_ context.Context, _ string, _ dns.IPOption) ([]net.IP, uint32, error) {
	if s.calls.Add(1) == 1 {
		return nil, 0, s.firstErr
	}
	return nil, 0, nil
}

func (s *terminalOnceDNS) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	return s.LookupIPContext(context.Background(), domain, option)
}

func TestFreedomDoesNotRetryTerminalDNSContextErrors(t *testing.T) {
	blockPrivate := &FinalRule{
		action:   RuleAction_Block,
		network:  allNetworks,
		ip:       geodata.GetPrivateIPMatcher(),
		delay:    &Range{Min: 0, Max: 0},
		logLevel: log.Severity_Debug.Enum(),
	}
	for _, tc := range []struct {
		name     string
		err      error
		strategy internet.DomainStrategy
	}{
		{"limit_exceeded_use_ip4", dns.ErrContextLimitExceeded, internet.DomainStrategy_USE_IP4},
		{"stale_context_use_ip4", dns.ErrStaleContext, internet.DomainStrategy_USE_IP4},
		{"limit_exceeded_use_ip", dns.ErrContextLimitExceeded, internet.DomainStrategy_USE_IP},
		{"stale_context_use_ip", dns.ErrStaleContext, internet.DomainStrategy_USE_IP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDNS := &terminalOnceDNS{firstErr: tc.err}
			h := &Handler{
				config:          &Config{},
				resolveStrategy: tc.strategy,
				finalRules:      []*FinalRule{blockPrivate},
			}
			ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
				return stubDNS, nil
			})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{
				{Target: net.TCPDestination(net.DomainAddress("site.test"), 80)},
			})
			inR, inW := pipe.New()
			_ = inW.Close()
			outR, outW := pipe.New()
			defer outR.Interrupt()

			dialer := &stubDialer{}
			err := h.Process(ctx, &transport.Link{Reader: inR, Writer: outW}, dialer)
			if err == nil {
				t.Fatalf("Process unexpectedly succeeded on terminal DNS error %v", tc.err)
			}
			if !dns.IsTerminalContextError(err) {
				t.Fatalf("Process error = %v, want terminal DNS context error %v", err, tc.err)
			}
			if got := stubDNS.calls.Load(); got != 1 {
				t.Fatalf("DNS lookup count = %d, want 1 (retry must stop immediately)", got)
			}
			if got := dialer.dialed.Load(); got != 0 {
				t.Fatalf("dialer count = %d, want 0 (must not fall back to system dial)", got)
			}
		})
	}
}

type terminalIPv6FallbackDNS struct {
	terminalOnceDNS
}

func (*terminalIPv6FallbackDNS) Answered(domain string, ip net.IP) bool {
	return domain == "dual.example" && ip.Equal(gonet.ParseIP("2001:db8::10"))
}

func (*terminalIPv6FallbackDNS) PinsHost(string) bool { return false }

func TestFreedomIPv6FallbackStopsImmediatelyOnTerminalDNSContextErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"limit_exceeded", dns.ErrContextLimitExceeded},
		{"stale_context", dns.ErrStaleContext},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDNS := &terminalIPv6FallbackDNS{terminalOnceDNS: terminalOnceDNS{firstErr: tc.err}}
			h := &Handler{config: &Config{}}
			ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
				return stubDNS, nil
			})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target:      net.TCPDestination(net.ParseAddress("2001:db8::10"), 443),
				RouteTarget: net.TCPDestination(net.DomainAddress("dual.example"), 443),
			}})
			inR, inW := pipe.New()
			_ = inW.Close()
			outR, outW := pipe.New()
			defer outR.Interrupt()

			dialer := &stubDialer{
				connFn: func() (stat.Connection, error) {
					return nil, syscall.ENETUNREACH
				},
			}
			err := h.Process(ctx, &transport.Link{Reader: inR, Writer: outW}, dialer)
			if err == nil {
				t.Fatalf("Process unexpectedly succeeded on terminal IPv4 fallback DNS error %v", tc.err)
			}
			if !dns.IsTerminalContextError(err) {
				t.Fatalf("Process error = %v, want terminal DNS context error %v", err, tc.err)
			}
			if got := stubDNS.calls.Load(); got != 1 {
				t.Fatalf("IPv4 fallback DNS lookup count = %d, want 1 (must stop retrying immediately)", got)
			}
			if got := dialer.dialed.Load(); got != 1 {
				t.Fatalf("dialer count = %d, want 1 (initial IPv6 dial only, zero retries)", got)
			}
		})
	}
}
