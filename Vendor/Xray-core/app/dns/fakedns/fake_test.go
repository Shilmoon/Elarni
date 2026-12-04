package fakedns

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestFakeDNSPreservesFullIPWidthForZeroPrefixPools(t *testing.T) {
	// 0.0.0.0/16 and ::/112 produce values whose big.Int.Bytes() is shorter than 4 / 16 bytes;
	// FillBytes must preserve full address width so net.IPAddress never returns nil.
	for _, tc := range []struct {
		cidr string
		want net.AddressFamily
	}{
		{"0.0.0.0/16", net.AddressFamilyIPv4},
		{"::/112", net.AddressFamilyIPv6},
	} {
		h, err := NewFakeDNSHolderConfigOnly(&FakeDnsPool{
			IpPool:  tc.cidr,
			LruSize: 16,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Start(); err != nil {
			t.Fatalf("Start(%s) failed: %v", tc.cidr, err)
		}
		for i := 0; i < 16; i++ {
			domain := "host" + string(rune('a'+i)) + ".example"
			addrs := h.GetFakeIPForDomain(domain)
			if len(addrs) != 1 || addrs[0] == nil {
				t.Fatalf("%s: GetFakeIPForDomain(%s) = %v, want non-nil IP", tc.cidr, domain, addrs)
			}
			if addrs[0].Family() != tc.want {
				t.Fatalf("%s: family = %v, want %v (ip=%v)", tc.cidr, addrs[0].Family(), tc.want, addrs[0])
			}
			if got := h.GetDomainFromFakeDNS(addrs[0]); got != domain {
				t.Fatalf("%s: reverse lookup(%v) = %q, want %q", tc.cidr, addrs[0], got, domain)
			}
		}
	}
}

func TestFakeDNSRejectsNonPositiveLRUSizeAndZeroRoomCIDR(t *testing.T) {
	for _, cfg := range []*FakeDnsPool{
		{IpPool: "198.18.0.0/16", LruSize: 0},
		{IpPool: "198.18.0.0/16", LruSize: -5},
		{IpPool: "198.18.0.1/32", LruSize: 1},
	} {
		h, err := NewFakeDNSHolderConfigOnly(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Start(); err == nil {
			t.Fatalf("expected Start(%+v) to fail", cfg)
		}
	}
}
