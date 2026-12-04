package internet

import (
	"context"
	goerrors "errors"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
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
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string) (string, []*gonet.SRV, error) {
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
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string) (string, []*gonet.SRV, error) {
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
	addressPortLookupSRV = func(ctx context.Context, service, proto, name string) (string, []*gonet.SRV, error) {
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
}
