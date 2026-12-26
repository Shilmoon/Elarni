package internet_test

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/noise"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
	"github.com/xtls/xray-core/transport/internet/finalmask/udphop"
	"github.com/xtls/xray-core/transport/internet/finalmask/xicmp"
)

// countingResolver is the core's DNS: it answers every name with one address of each family.
type countingResolver struct{ asked int }

func (r *countingResolver) LookupIP(context.Context, string, dns.IPOption) ([]net.IP, uint32, error) {
	r.asked++
	return []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}, 60, nil
}

func finalMaskOf(masks ...internet.UDPMask) *internet.FinalMask {
	mask := internet.NewFinalMask(nil, masks, nil)
	return &mask
}

// Salamander and udphop send to the address the dial gives them, so a name's addresses are
// tried under them as without a mask. Any other final mask keeps the name as the one
// destination, as before: xicmp and xdns read the destination themselves.
func TestUDPCandidatesUnderAFinalMask(t *testing.T) {
	dest := net.UDPDestination(net.DomainAddress("masked.test"), 443)
	resolver := &countingResolver{}
	ctx := internet.ContextWithSystemDialerFeatures(context.Background(), func() (dns.Client, outbound.Manager) { return resolver, nil })
	sockopt := &internet.SocketConfig{DomainStrategy: internet.DomainStrategy_USE_IP}
	for name, mask := range map[string]*internet.FinalMask{
		"salamander":         finalMaskOf(&salamander.Config{Password: "p"}),
		"salamander packets": finalMaskOf(&salamander.GeckoConfig{Password: "p", MinPacketSize: 100, MaxPacketSize: 200}),
		"udphop":             finalMaskOf(&udphop.Config{}),
		"udphop, salamander": finalMaskOf(&udphop.Config{}, &salamander.Config{Password: "p"}),
	} {
		candidates, err := internet.UDPCandidates(ctx, dest, sockopt, mask)
		var addresses []string
		for _, candidate := range candidates {
			addresses = append(addresses, candidate.NetAddr())
		}
		if got := strings.Join(addresses, " "); err != nil || got != "192.0.2.1:443 [2001:db8::1]:443" {
			t.Fatalf("%s: candidates %s, %v", name, got, err)
		}
	}
	resolver.asked = 0
	for name, mask := range map[string]*internet.FinalMask{
		"xicmp":              finalMaskOf(&xicmp.Config{}),
		"noise":              finalMaskOf(&noise.Config{}),
		"salamander, xicmp":  finalMaskOf(&salamander.Config{Password: "p"}, &xicmp.Config{}),
		"udphop, noise":      finalMaskOf(&udphop.Config{}, &noise.Config{}),
		"no mask of its own": finalMaskOf(&otherUDPMask{}),
	} {
		candidates, err := internet.UDPCandidates(ctx, dest, sockopt, mask)
		if err != nil || len(candidates) != 1 || candidates[0] != dest {
			t.Fatalf("%s: candidates %v, %v", name, candidates, err)
		}
	}
	if resolver.asked != 0 {
		t.Fatalf("a name under a mask that reads it was looked up %d times", resolver.asked)
	}
}

// otherUDPMask is a mask the internet package knows nothing about.
type otherUDPMask struct{}

func (*otherUDPMask) WrapPacketConnClient(_ context.Context, conn net.PacketConn, _ *net.Destination, _ *internet.MaskDialer) (net.PacketConn, error) {
	return conn, nil
}

func (*otherUDPMask) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return conn, nil
}
