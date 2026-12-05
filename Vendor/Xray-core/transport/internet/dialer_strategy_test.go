package internet

import (
	"context"
	goerrors "errors"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
)

func TestCheckAddressPortStrategyGuardsInvalidSRVEmptyAndContextCancel(t *testing.T) {
	origSRV := addressPortLookupSRV
	origTXT := addressPortLookupTXT
	origTimeout := addressPortLookupTimeout
	t.Cleanup(func() {
		addressPortLookupSRV = origSRV
		addressPortLookupTXT = origTXT
		addressPortLookupTimeout = origTimeout
	})

	// 1. Short/malformed SRV labels must fail without panicking (e.g. "a.b.c", "_.b.c", "_a._.c", "_a._b.").
	for _, bad := range []string{"a.b.c", "_.b.c", "_a._.c", "_a._b.", "nodots", "_only._two"} {
		dest := net.TCPDestination(net.DomainAddress(bad), 443)
		_, err := checkAddressPortStrategy(context.Background(), dest, &SocketConfig{
			AddressPortStrategy: AddressPortStrategy_SrvPortAndAddress,
		})
		if err == nil {
			t.Fatalf("expected invalid SRV host %q to return error", bad)
		}
	}

	// 2. Empty SRV records must return error instead of panicking on srvRecords[0].
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string, _ *SocketConfig) (string, []*gonet.SRV, error) {
		return "", nil, nil
	}
	validDest := net.TCPDestination(net.DomainAddress("_https._tcp.example.test"), 443)
	if _, err := checkAddressPortStrategy(context.Background(), validDest, &SocketConfig{
		AddressPortStrategy: AddressPortStrategy_SrvPortOnly,
	}); err == nil {
		t.Fatal("expected empty SRV records to return error")
	}

	// 3. Context cancellation / deadline must be propagated to lookup rather than context.Background().
	var observedDeadline bool
	addressPortLookupTimeout = 50 * time.Millisecond
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string, _ *SocketConfig) (string, []*gonet.SRV, error) {
		_, observedDeadline = ctx.Deadline()
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := checkAddressPortStrategy(ctx, validDest, &SocketConfig{
		AddressPortStrategy: AddressPortStrategy_SrvPortOnly,
	})
	if err == nil || !goerrors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if !observedDeadline {
		t.Fatal("expected lookup context to carry a deadline")
	}

	// 4. Valid SRV record overrides port & target cleanly.
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string, _ *SocketConfig) (string, []*gonet.SRV, error) {
		if service != "https" || proto != "tcp" || name != "example.test" {
			t.Fatalf("unexpected SRV args: %q %q %q", service, proto, name)
		}
		return "", []*gonet.SRV{{Target: "127.0.0.1.", Port: 8443}}, nil
	}
	got, err := checkAddressPortStrategy(context.Background(), validDest, &SocketConfig{
		AddressPortStrategy: AddressPortStrategy_SrvPortAndAddress,
	})
	if err != nil {
		t.Fatalf("valid SRV lookup failed: %v", err)
	}
	if got.Port != 8443 || got.Address.String() != "127.0.0.1" {
		t.Fatalf("got dest %v, want 127.0.0.1:8443", got)
	}

	// 5. TXT lookup returning no valid host:port must fail instead of silently succeeding.
	addressPortLookupTXT = func(ctx context.Context, name string, _ *SocketConfig) ([]string, error) {
		return []string{"not-an-address", "missing-port"}, nil
	}
	if _, err := checkAddressPortStrategy(context.Background(), net.TCPDestination(net.DomainAddress("txt.example.test"), 443), &SocketConfig{
		AddressPortStrategy: AddressPortStrategy_TxtAddressOnly,
	}); err == nil {
		t.Fatal("expected TXT lookup with no valid host:port to return error")
	}
}

func TestDialSystemPropagatesAddressPortStrategyFailureInsteadOfFallback(t *testing.T) {
	origSRV := addressPortLookupSRV
	t.Cleanup(func() { addressPortLookupSRV = origSRV })

	ln, err := gonet.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Bool
	go func() {
		if c, err := ln.Accept(); err == nil {
			accepted.Store(true)
			_ = c.Close()
		}
	}()

	addressPortLookupSRV = func(ctx context.Context, service, proto, name string, _ *SocketConfig) (string, []*gonet.SRV, error) {
		return "", nil, goerrors.New("srv lookup failed")
	}

	dest := net.TCPDestination(net.DomainAddress("_https._tcp.127.0.0.1"), net.Port(ln.Addr().(*gonet.TCPAddr).Port))
	if conn, err := DialSystem(context.Background(), dest, &SocketConfig{
		AddressPortStrategy: AddressPortStrategy_SrvPortAndAddress,
	}); err == nil {
		_ = conn.Close()
		t.Fatal("DialSystem fell back to original destination after AddressPortStrategy error")
	}
	if accepted.Load() {
		t.Fatal("DialSystem contacted original destination after AddressPortStrategy error")
	}
}

type stubServerLookupDNS struct {
	server net.Destination
}

func (stubServerLookupDNS) Type() any    { return dns.ClientType() }
func (stubServerLookupDNS) Start() error { return nil }
func (stubServerLookupDNS) Close() error { return nil }
func (stubServerLookupDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return nil, 0, dns.ErrEmptyResponse
}
func (s stubServerLookupDNS) ServerFor(string) (net.Destination, bool) {
	return s.server, true
}

func TestAddressPortResolverUsesCoreDNSServerLookup(t *testing.T) {
	// Bind a local UDP socket acting as the core's configured DNS server; verify
	// addressPortResolver sends its query there instead of net.DefaultResolver.
	udpSrv, err := gonet.ListenUDP("udp4", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	dnsPort := udpSrv.LocalAddr().(*gonet.UDPAddr).Port

	gotQuery := make(chan struct{}, 1)
	go func() {
		var buf [512]byte
		_, _, err := udpSrv.ReadFromUDP(buf[:])
		if err == nil {
			select {
			case gotQuery <- struct{}{}:
			default:
			}
		}
	}()

	dc := stubServerLookupDNS{server: net.UDPDestination(net.LocalHostIP, net.Port(dnsPort))}
	ctx := ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) {
		return dc, nil
	})
	lookupCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()

	resolver := addressPortResolver(lookupCtx, "example.test", nil)
	_, _ = resolver.LookupTXT(lookupCtx, "example.test")

	select {
	case <-gotQuery:
	case <-time.After(time.Second):
		t.Fatal("addressPortResolver did not query the core's configured DNS server from ServerLookup")
	}
}
