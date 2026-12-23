package internet

import (
	"context"
	"encoding/binary"
	"errors"
	gonet "net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
)

// flowDNS answers every name with one address, records "pinned.test" in its hosts and has given
// "sniffed.test" its address.
type flowDNS struct{ answer string }

func (*flowDNS) Type() interface{} { return dns.ClientType() }
func (*flowDNS) Start() error      { return nil }
func (*flowDNS) Close() error      { return nil }
func (d *flowDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return []net.IP{net.ParseIP(d.answer)}, 60, nil
}
func (d *flowDNS) LookupHosts(string) []net.IP { return []net.IP{net.ParseIP(d.answer)} }
func (d *flowDNS) Answered(name string, ip net.IP) bool {
	return name == "sniffed.test" && ip.Equal(net.ParseIP(d.answer))
}
func (d *flowDNS) PinsHost(domain string) bool { return domain == "pinned.test" }

// Elarni: a flow keeps the DNS it began with (features/dns/flow.go). What its outbound looks up
// when it dials, long after the flow was routed, is asked there and not in the DNS the core's
// tunnel has moved to since: the name's address, the static hosts, and whether a sniffed name is
// a name of the address the app dialed.
func TestTheLookupsOfADialAskTheDNSTheFlowBeganWith(t *testing.T) {
	inUse, began := &flowDNS{answer: "192.0.2.1"}, &flowDNS{answer: "10.0.0.1"}
	core := ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return inUse, nil })
	flow := dns.ContextWithFlowClient(core, began)
	for _, c := range []struct {
		name string
		ctx  context.Context
		want string
	}{{"a flow that began under another DNS", flow, "10.0.0.1"}, {"a flow that was given none", core, "192.0.2.1"}} {
		ips, err := LookupForIPContext(c.ctx, "site.test", DomainStrategy_USE_IP4, nil)
		if err != nil || len(ips) != 1 || ips[0].String() != c.want {
			t.Errorf("%s: the name resolved to %v (%v), its DNS gives %s", c.name, ips, err, c.want)
		}
		if hosts := LookupHostsContext(c.ctx, "pinned.test"); len(hosts) != 1 || hosts[0].String() != c.want {
			t.Errorf("%s: the static hosts gave %v, its DNS records %s", c.name, hosts, c.want)
		}
		if !SniffedNameIs(c.ctx, "sniffed.test", net.ParseIP(c.want)) {
			t.Errorf("%s: the address %s its DNS gave the sniffed name was not known", c.name, c.want)
		}
		if !HostsRecordContext(c.ctx, "pinned.test") {
			t.Errorf("%s: the record of its DNS was not found", c.name)
		}
	}
	if SniffedNameIs(flow, "sniffed.test", net.ParseIP("192.0.2.1")) {
		t.Error("a flow took an answer of the DNS in use for one of its own")
	}
}

type multiIPDNS struct{ answers []net.IP }

func (*multiIPDNS) Type() interface{} { return dns.ClientType() }
func (*multiIPDNS) Start() error      { return nil }
func (*multiIPDNS) Close() error      { return nil }
func (d *multiIPDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return d.answers, 60, nil
}

// Regression for PR 17 Round 2 Finding #3: multi-address Happy Eyeballs and UDP candidate fallback
// must not fire unpaced back-to-back physical dials on a scheduled probe context.
func TestScheduledProbeMultiAddressSinglePhysicalDial(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(ln.Addr().(*gonet.TCPAddr).Port)
	_ = ln.Close()

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.1")}
	sockopt := &SocketConfig{
		DomainStrategy: DomainStrategy_USE_IP,
		HappyEyeballs: &HappyEyeballsConfig{
			TryDelayMs:       5,
			MaxConcurrentTry: 3,
		},
	}

	t.Run("DialSystem_HappyEyeballs", func(t *testing.T) {
		var attempts atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = ContextWithSystemDialerFeatures(ctx, func() (dns.Client, outbound.Manager) {
			return &multiIPDNS{answers: ips}, nil
		})
		ctx = session.ContextWithProbeDialObserver(ctx, func(_ context.Context, _, _ string) error {
			attempts.Add(1)
			return nil
		})
		dest := net.TCPDestination(net.DomainAddress("multi.probe.test"), port)
		conn, dialErr := DialSystem(ctx, dest, sockopt)
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("DialSystem unexpectedly succeeded against closed port")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("DialSystem physical dial attempts under HappyEyeballs = %d, want 1", got)
		}
	})

	t.Run("TcpRaceDial_direct", func(t *testing.T) {
		var attempts atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbeDialObserver(ctx, func(_ context.Context, _, _ string) error {
			attempts.Add(1)
			return nil
		})
		conn, dialErr := TcpRaceDial(ctx, nil, ips, port, sockopt, "multi.probe.test")
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("TcpRaceDial unexpectedly succeeded against closed port")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("TcpRaceDial physical dial attempts on scheduled probe = %d, want 1", got)
		}
	})

	t.Run("DialUDPCandidates_single_attempt", func(t *testing.T) {
		var attempts atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbeDialObserver(ctx, func(_ context.Context, _, _ string) error {
			return nil
		})
		dest := net.UDPDestination(net.DomainAddress("udp.probe.test"), port)
		candidates := []net.Destination{
			net.UDPDestination(net.IPAddress(net.ParseIP("127.0.0.1")), port),
			net.UDPDestination(net.IPAddress(net.ParseIP("127.0.0.2")), port),
			net.UDPDestination(net.IPAddress(net.ParseIP("127.0.0.3")), port),
		}
		_, dialErr := DialUDPCandidates[net.Conn](ctx, dest, candidates, time.Second,
			func(_ context.Context, _ net.Destination) (net.Conn, error) {
				attempts.Add(1)
				return nil, context.DeadlineExceeded
			}, nil, nil)
		if dialErr == nil {
			t.Fatal("DialUDPCandidates unexpectedly succeeded")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("DialUDPCandidates attempts on scheduled probe = %d, want 1", got)
		}
	})
}

type stubSystemDialerAdapter struct {
	calls atomic.Int32
	last  atomic.Value
}

func (a *stubSystemDialerAdapter) Dial(_, address string) (net.Conn, error) {
	a.calls.Add(1)
	a.last.Store(address)
	return nil, context.DeadlineExceeded
}

// startMultiIPDNSStub answers every UDP DNS A query with two distinct loopback A records
// (127.0.0.1 and 127.0.0.2) and AAAA queries with NOERROR/0 answers so Go's net.Dialer
// exercises multi-IP serial address iteration deterministically without external DNS.
func startMultiIPDNSStub(t *testing.T) *gonet.Resolver {
	t.Helper()
	pc, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Find end of QNAME.
			qEnd := 12
			for qEnd < n && buf[qEnd] != 0 {
				qEnd += int(buf[qEnd]) + 1
			}
			if qEnd+5 > n {
				continue
			}
			qType := binary.BigEndian.Uint16(buf[qEnd+1 : qEnd+3])
			questionEnd := qEnd + 5

			resp := make([]byte, 0, questionEnd+32)
			resp = append(resp, buf[:questionEnd]...)
			// Standard response, recursion available, NOERROR.
			resp[2] = 0x81
			resp[3] = 0x80
			if qType == 1 { // Type A
				binary.BigEndian.PutUint16(resp[6:8], 2) // ANCOUNT = 2
				for _, ip := range [][4]byte{{127, 0, 0, 1}, {127, 0, 0, 2}} {
					resp = append(resp,
						0xc0, 0x0c, // pointer to QNAME at offset 12
						0x00, 0x01, // TYPE A
						0x00, 0x01, // CLASS IN
						0x00, 0x00, 0x00, 0x3c, // TTL 60s
						0x00, 0x04, // RDLENGTH 4
						ip[0], ip[1], ip[2], ip[3],
					)
				}
			} else {
				binary.BigEndian.PutUint16(resp[6:8], 0)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	stubAddr := pc.LocalAddr().String()
	return &gonet.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (gonet.Conn, error) {
			var d gonet.Dialer
			return d.DialContext(ctx, "udp", stubAddr)
		},
	}
}

// Regression for PR 17 Verify Edge Case #2a: with nil sockopt, Go's net.Dialer.DialContext
// iterates multi-IP hostnames serially after failure (dialSerial). DefaultSystemDialer.Dial
// MUST guard dialer.Control on all scheduled probes (even when sockopt == nil and
// probeDialObserver == nil) so at most one physical socket connect is attempted per Dial.
func TestDefaultSystemDialerNilSockoptMultiIPHostnameSingleAttempt(t *testing.T) {
	resolver := startMultiIPDNSStub(t)
	prevResolver := systemDialResolver
	systemDialResolver = resolver
	t.Cleanup(func() { systemDialResolver = prevResolver })

	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := net.Port(ln.Addr().(*gonet.TCPAddr).Port)
	_ = ln.Close()

	dest := net.TCPDestination(net.DomainAddress("multi.serial.test"), port)
	d := &DefaultSystemDialer{}

	t.Run("nil_sockopt_with_observer", func(t *testing.T) {
		var attempts atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbeDialObserver(ctx, func(_ context.Context, _, _ string) error {
			attempts.Add(1)
			return nil
		})
		conn, dialErr := d.Dial(ctx, nil, dest, nil)
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("DefaultSystemDialer.Dial unexpectedly succeeded against closed port")
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("DefaultSystemDialer.Dial serial multi-IP attempts with observer = %d, want 1", got)
		}
	})

	t.Run("nil_sockopt_probe_without_observer", func(t *testing.T) {
		var ctrlCalls atomic.Int32
		prevReq := RequiredSocketController
		RequiredSocketController = func(_, _ string, _ syscall.RawConn) error {
			ctrlCalls.Add(1)
			return nil
		}
		t.Cleanup(func() { RequiredSocketController = prevReq })

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbe(ctx)
		conn, dialErr := d.Dial(ctx, nil, dest, nil)
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("DefaultSystemDialer.Dial unexpectedly succeeded against closed port")
		}
		if got := ctrlCalls.Load(); got != 1 {
			t.Fatalf("DefaultSystemDialer.Dial serial multi-IP socket attempts without observer = %d, want 1", got)
		}
	})

	t.Run("simple_system_dialer_narrows_multi_ip_domain", func(t *testing.T) {
		adapter := &stubSystemDialerAdapter{}
		sd := WithAdapter(adapter)
		var obsAddr atomic.Value
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbe(ctx)
		ctx = session.ContextWithProbeDialObserver(ctx, func(_ context.Context, _, addr string) error {
			obsAddr.Store(addr)
			return nil
		})
		_, _ = sd.Dial(ctx, nil, dest, nil)
		if got := adapter.calls.Load(); got != 1 {
			t.Fatalf("SimpleSystemDialer adapter calls = %d, want 1", got)
		}
		gotObs, _ := obsAddr.Load().(string)
		gotAdapter, _ := adapter.last.Load().(string)
		host, _, herr := gonet.SplitHostPort(gotAdapter)
		if herr != nil || gonet.ParseIP(host) == nil {
			t.Fatalf("SimpleSystemDialer did not narrow domain to numeric IP: obs=%q adapter=%q", gotObs, gotAdapter)
		}
	})

	t.Run("simple_system_dialer_resolution_error_fails_before_adapter", func(t *testing.T) {
		prev := systemDialResolver
		systemDialResolver = &gonet.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (gonet.Conn, error) {
				return nil, errors.New("dns resolver unreachable")
			},
		}
		t.Cleanup(func() { systemDialResolver = prev })

		adapter := &stubSystemDialerAdapter{}
		sd := WithAdapter(adapter)
		var obsCalls atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbe(ctx)
		ctx = session.ContextWithProbeDialObserver(ctx, func(context.Context, string, string) error {
			obsCalls.Add(1)
			return nil
		})
		conn, dialErr := sd.Dial(ctx, nil, dest, nil)
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("SimpleSystemDialer.Dial succeeded despite DNS resolution error")
		}
		if got := adapter.calls.Load(); got != 0 {
			t.Fatalf("SimpleSystemDialer called adapter %d times on DNS error, want 0", got)
		}
		if got := obsCalls.Load(); got != 0 {
			t.Fatalf("SimpleSystemDialer invoked dial observer %d times on DNS error, want 0", got)
		}
	})

	t.Run("simple_system_dialer_empty_resolution_fails_before_adapter", func(t *testing.T) {
		pc, lerr := gonet.ListenPacket("udp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatal(lerr)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 1500)
			for {
				n, addr, rerr := pc.ReadFrom(buf)
				if rerr != nil {
					return
				}
				if n < 12 {
					continue
				}
				qEnd := 12
				for qEnd < n && buf[qEnd] != 0 {
					qEnd += int(buf[qEnd]) + 1
				}
				if qEnd+5 > n {
					continue
				}
				questionEnd := qEnd + 5
				resp := make([]byte, 0, questionEnd)
				resp = append(resp, buf[:questionEnd]...)
				resp[2] = 0x81
				resp[3] = 0x80
				binary.BigEndian.PutUint16(resp[6:8], 0) // NOERROR, 0 answers
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
		stubAddr := pc.LocalAddr().String()
		prev := systemDialResolver
		systemDialResolver = &gonet.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (gonet.Conn, error) {
				var rd gonet.Dialer
				return rd.DialContext(ctx, "udp", stubAddr)
			},
		}
		t.Cleanup(func() { systemDialResolver = prev })

		adapter := &stubSystemDialerAdapter{}
		sd := WithAdapter(adapter)
		var obsCalls atomic.Int32
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		ctx = session.ContextWithProbe(ctx)
		ctx = session.ContextWithProbeDialObserver(ctx, func(context.Context, string, string) error {
			obsCalls.Add(1)
			return nil
		})
		conn, dialErr := sd.Dial(ctx, nil, dest, nil)
		if conn != nil {
			_ = conn.Close()
		}
		if dialErr == nil {
			t.Fatal("SimpleSystemDialer.Dial succeeded despite empty DNS resolution")
		}
		if got := adapter.calls.Load(); got != 0 {
			t.Fatalf("SimpleSystemDialer called adapter %d times on empty DNS result, want 0", got)
		}
		if got := obsCalls.Load(); got != 0 {
			t.Fatalf("SimpleSystemDialer invoked dial observer %d times on empty DNS result, want 0", got)
		}
	})
}

type failingContextDNS struct {
	err error
}

func (*failingContextDNS) Type() interface{} { return dns.ClientType() }
func (*failingContextDNS) Start() error      { return nil }
func (*failingContextDNS) Close() error      { return nil }
func (d *failingContextDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, d.err
}
func (d *failingContextDNS) LookupIPContext(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, d.err
}

type recordingSystemDialer struct {
	dials atomic.Int32
}

func (d *recordingSystemDialer) Dial(context.Context, net.Address, net.Destination, *SocketConfig) (gonet.Conn, error) {
	d.dials.Add(1)
	return nil, errors.New("unexpected system dial")
}

func (d *recordingSystemDialer) DestIpAddress() net.IP { return nil }

// Regression for Round 1 Finding #4: dns.ErrContextLimitExceeded and dns.ErrStaleContext must fail
// closed across ALL domain strategies (including USE_IP4 and USE_IP) without falling through to
// the system dialer or system DNS resolver.
func TestDialSystemAndUDPCandidatesFailClosedOnF5ContextErrors(t *testing.T) {
	rec := &recordingSystemDialer{}
	prevDialer := effectiveSystemDialer
	effectiveSystemDialer = rec
	t.Cleanup(func() { effectiveSystemDialer = prevDialer })

	for _, errCase := range []struct {
		name string
		err  error
	}{
		{"context_limit_exceeded", dns.ErrContextLimitExceeded},
		{"stale_context", dns.ErrStaleContext},
	} {
		for _, stratCase := range []struct {
			name     string
			strategy DomainStrategy
		}{
			{"USE_IP4", DomainStrategy_USE_IP4},
			{"USE_IP", DomainStrategy_USE_IP},
		} {
			t.Run(errCase.name+"_"+stratCase.name, func(t *testing.T) {
				before := rec.dials.Load()
				ctx := ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
					return &failingContextDNS{err: errCase.err}, nil
				})
				sockopt := &SocketConfig{DomainStrategy: stratCase.strategy}

				conn, dialErr := DialSystem(ctx, net.TCPDestination(net.DomainAddress("blocked.test"), 443), sockopt)
				if conn != nil {
					_ = conn.Close()
				}
				if !errors.Is(dialErr, errCase.err) {
					t.Fatalf("DialSystem err = %v, want %v", dialErr, errCase.err)
				}
				if got := rec.dials.Load() - before; got != 0 {
					t.Fatalf("DialSystem fell through to system dialer %d times on %v, want 0", got, errCase.err)
				}

				cands, udpErr := UDPCandidates(ctx, net.UDPDestination(net.DomainAddress("blocked.test"), 443), sockopt, nil)
				if len(cands) != 0 || !errors.Is(udpErr, errCase.err) {
					t.Fatalf("UDPCandidates = (%v, %v), want (nil, %v)", cands, udpErr, errCase.err)
				}
			})
		}
	}
}
