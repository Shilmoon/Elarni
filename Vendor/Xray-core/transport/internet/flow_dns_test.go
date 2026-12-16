package internet

import (
	"context"
	gonet "net"
	"sync/atomic"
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
