package freedom

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	gonet "net"
	"net/http"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type ipv4OnlyDialer struct {
	mu      sync.Mutex
	dials   []net.Destination
	ipv6Err error // how the IPv6 dial fails; unreachable by default
}

func (d *ipv4OnlyDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.mu.Lock()
	d.dials = append(d.dials, dest)
	d.mu.Unlock()
	if dest.Address.Family().IsIPv6() {
		if d.ipv6Err != nil {
			return nil, d.ipv6Err
		}
		return nil, errors.New("connect: network is unreachable")
	}
	conn, err := gonet.Dial("tcp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	return conn.(stat.Connection), nil
}
func (*ipv4OnlyDialer) DestIpAddress() net.IP                                 { return nil }
func (*ipv4OnlyDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

type loopbackResolver struct{ asked []dns.IPOption }

func (*loopbackResolver) Type() interface{} { return dns.ClientType() }
func (*loopbackResolver) Start() error      { return nil }
func (*loopbackResolver) Close() error      { return nil }
func (r *loopbackResolver) LookupIP(domain string, option dns.IPOption) ([]net.IP, uint32, error) {
	r.asked = append(r.asked, option)
	if domain == "dual.example" && option.IPv4Enable {
		return []net.IP{net.IP{127, 0, 0, 1}}, 60, nil
	}
	if domain == "decoy.example" && option.IPv4Enable {
		return []net.IP{net.IP{127, 0, 0, 1}}, 60, nil
	}
	return nil, 0, dns.ErrEmptyResponse
}

// The app got 2001:db8::10 from this resolver as the address of dual.example, and of no other name.
func (*loopbackResolver) Answered(domain string, ip net.IP) bool {
	return domain == "dual.example" && ip.Equal(gonet.ParseIP("2001:db8::10"))
}
func (*loopbackResolver) PinsHost(string) bool { return false }

// A TUN flow keeps its IPv6 destination when sniffing is route-only. On a host
// without IPv6 the direct dial must reach the sniffed domain over IPv4, when the
// domain is a name of that destination.
func TestDirectIPv6DialFallsBackToSniffedDomainOverIPv4(t *testing.T) {
	// A timed-out or refused attempt ends the retries, but not before the IPv4 one.
	for _, ipv6Err := range []error{nil, context.DeadlineExceeded, syscall.ECONNREFUSED} {
		t.Run(fmt.Sprint(ipv6Err), func(t *testing.T) { testDirectIPv6DialFallsBack(t, ipv6Err) })
	}
}

func testDirectIPv6DialFallsBack(t *testing.T, ipv6Err error) {
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// The session only ends after the uplink-only timeout, so read the payload rather than waiting for EOF.
		data := make([]byte, len("tls client hello"))
		if _, err := io.ReadFull(conn, data); err != nil {
			return
		}
		received <- string(data)
	}()
	port := net.Port(listener.Addr().(*gonet.TCPAddr).Port)

	h := new(Handler)
	if err := h.Init(&Config{}, policy.DefaultManager{}); err != nil {
		t.Fatal(err)
	}
	resolver := &loopbackResolver{}
	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return resolver, nil })
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
		Target:      net.TCPDestination(net.ParseAddress("2001:db8::10"), port),
		RouteTarget: net.TCPDestination(net.DomainAddress("dual.example"), port),
	}})
	upReader, upWriter := pipe.New()
	downReader, downWriter := pipe.New()
	defer downReader.Interrupt()
	payload := buf.New()
	payload.WriteString("tls client hello")
	if err := upWriter.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	upWriter.Close()
	dialer := &ipv4OnlyDialer{ipv6Err: ipv6Err}
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, dialer) }()
	select {
	case got := <-received:
		if got != "tls client hello" {
			t.Fatalf("server received %q", got)
		}
	case err := <-done:
		t.Fatalf("Process ended without reaching the IPv4 address: %v; dials %v", err, dialer.dials)
	case <-time.After(5 * time.Second):
		t.Fatalf("no connection; dials %v", dialer.dials)
	}
	dialer.mu.Lock()
	defer dialer.mu.Unlock()
	if len(dialer.dials) != 2 || !dialer.dials[0].Address.Family().IsIPv6() || dialer.dials[1].Address.String() != "127.0.0.1" {
		t.Fatalf("dials %v, want the IPv6 target then 127.0.0.1", dialer.dials)
	}
	if len(resolver.asked) != 1 || !resolver.asked[0].IPv4Enable || resolver.asked[0].IPv6Enable {
		t.Fatalf("resolver options %v, want one IPv4-only lookup", resolver.asked)
	}
}

// The sniffed domain can be another host's name: an app that disguises a connection to its own
// IPv6 server as TLS to a decoy site names the decoy. The failed dial must then stay failed, so
// the app moves on to its next address, instead of reaching the decoy over IPv4.
func TestDirectIPv6DialDoesNotReachANameOfAnotherHost(t *testing.T) {
	for _, name := range []string{"decoy.example", "unknown.example"} {
		t.Run(name, func(t *testing.T) {
			h := new(Handler)
			if err := h.Init(&Config{}, policy.DefaultManager{}); err != nil {
				t.Fatal(err)
			}
			resolver := &loopbackResolver{}
			ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return resolver, nil })
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
				Target:      net.TCPDestination(net.ParseAddress("2001:db8::10"), 443),
				RouteTarget: net.TCPDestination(net.DomainAddress(name), 443),
			}})
			upReader, upWriter := pipe.New()
			downReader, downWriter := pipe.New()
			defer downReader.Interrupt()
			upWriter.Close()
			// Refused: an error the dial is not repeated after, so the test does not wait out the retries.
			dialer := &ipv4OnlyDialer{ipv6Err: syscall.ECONNREFUSED}
			if err := h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, dialer); err == nil {
				t.Fatal("Process succeeded although the app's address is unreachable")
			}
			dialer.mu.Lock()
			defer dialer.mu.Unlock()
			for _, dial := range dialer.dials {
				if !dial.Address.Family().IsIPv6() {
					t.Fatalf("dials %v, want only the app's IPv6 address", dialer.dials)
				}
			}
		})
	}
}

// A redirect names the only destination: its failed IPv6 dial must not reach the sniffed domain.
func TestRedirectedIPv6DialKeepsItsDestination(t *testing.T) {
	h := new(Handler)
	redirect := &DestinationOverride{Server: &protocol.ServerEndpoint{Address: net.NewIPOrDomain(net.ParseAddress("2001:db8::99")), Port: 443}}
	if err := h.Init(&Config{DestinationOverride: redirect}, policy.DefaultManager{}); err != nil {
		t.Fatal(err)
	}
	resolver := &loopbackResolver{}
	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return resolver, nil })
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
		Target:      net.TCPDestination(net.ParseAddress("2001:db8::10"), 443),
		RouteTarget: net.TCPDestination(net.DomainAddress("dual.example"), 443),
	}})
	upReader, upWriter := pipe.New()
	_, downWriter := pipe.New()
	upWriter.Close()
	dialer := &ipv4OnlyDialer{}
	if err := h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, dialer); err == nil {
		t.Fatal("the redirect target is unreachable, yet Process succeeded")
	}
	for _, dial := range dialer.dials {
		if dial.Address != net.ParseAddress("2001:db8::99") {
			t.Fatalf("dials %v left the redirect target", dialer.dials)
		}
	}
}

// Apps fall back to their next address on a refused port, so report it at once: the
// retries used to hold the flow 1 s and dial 5 times.
func TestRefusedDirectDialFailsAtOnce(t *testing.T) {
	listener, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(listener.Addr().(*gonet.TCPAddr).Port)
	listener.Close()
	// Windows retries a refused SYN for about 2 s, so measure what the outbound adds to one dial.
	started := time.Now()
	if conn, err := gonet.Dial("tcp", listener.Addr().String()); err == nil {
		conn.Close()
		t.Skip("a closed loopback port accepted a connection")
	}
	oneDial := time.Since(started)
	h := new(Handler)
	if err := h.Init(&Config{}, policy.DefaultManager{}); err != nil {
		t.Fatal(err)
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, port)}})
	upReader, _ := pipe.New()
	_, downWriter := pipe.New()
	dialer := &ipv4OnlyDialer{}
	started = time.Now()
	if err := h.Process(ctx, &transport.Link{Reader: upReader, Writer: downWriter}, dialer); err == nil {
		t.Fatal("the port refused, yet Process succeeded")
	}
	if elapsed := time.Since(started); elapsed > oneDial+500*time.Millisecond {
		t.Fatalf("reported the refusal after %v; one dial takes %v", elapsed, oneDial)
	}
	if len(dialer.dials) != 1 {
		t.Fatalf("dialed %d times, want 1", len(dialer.dials))
	}
}

func TestUnconditionalBlockFastPath(t *testing.T) {
	for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
		t.Run(network.String(), func(t *testing.T) {
			const reply = "blocked"
			h := new(Handler)
			if err := h.Init(&Config{Firewall: []*FirewallConfig{{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  &Reply{Type: "custom", CustomResponseData: []byte(reply)},
			}}}, nil); err != nil {
				t.Fatal(err)
			}
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
				Target: net.Destination{Network: network, Address: net.DomainAddress("blocked.invalid"), Port: 443},
			}})
			var output bytes.Buffer
			link := &transport.Link{
				Reader: buf.NewReader(bytes.NewReader(nil)),
				Writer: &buf.BufferToBytesWriter{Writer: &output},
			}
			// An unconditional block must finish without touching the dialer or resolving the domain.
			if err := h.Process(ctx, link, nil); err != nil {
				t.Fatal(err)
			}
			if output.String() != reply {
				t.Fatalf("reply = %q, want %q", output.String(), reply)
			}
		})
	}
}

func TestFirewallReply(t *testing.T) {
	custom := bytes.Repeat([]byte("custom response"), buf.Size)
	for _, test := range []struct {
		name  string
		reply *Reply
		want  []byte
	}{
		{name: "default"},
		{name: "none", reply: &Reply{Type: "none"}},
		{name: "http", reply: &Reply{Type: "http"}},
		{name: "custom", reply: &Reply{Type: "custom", CustomResponseData: custom}, want: custom},
	} {
		t.Run(test.name, func(t *testing.T) {
			rule, err := buildRule(&FirewallConfig{
				Action: RuleAction_Block,
				Delay:  &Range{},
				Reply:  test.reply,
			})
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			dest := net.TCPDestination(net.LocalHostIP, 80)
			if err := new(Handler).blackhole(context.Background(), buf.NewReader(bytes.NewReader(nil)), &buf.BufferToBytesWriter{Writer: &output}, rule, &dest); err != nil {
				t.Fatal(err)
			}
			if test.name == "http" {
				response, err := http.ReadResponse(bufio.NewReader(&output), nil)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.StatusCode != http.StatusForbidden {
					t.Fatalf("HTTP status = %d, want 403", response.StatusCode)
				}
			} else if !bytes.Equal(output.Bytes(), test.want) {
				t.Fatalf("reply has %d bytes, want %d", output.Len(), len(test.want))
			}
		})
	}
}
