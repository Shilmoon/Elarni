package main

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"testing"
)

const (
	bootBlockHelper  = 1
	bootBlockClient  = 2 // the ShadowQUIC client
	bootBlockBrowser = 9
)

func TestBootBlockLetsOnlyTheHelperOut(t *testing.T) {
	blocking := bootBlockFilters(2)
	lifted := append(bootBlockFilters(2), bootLiftFilters()...)
	for _, test := range []struct {
		program  int
		protocol uintptr
		remote   string
		out      bool
	}{
		{bootBlockBrowser, 6, "198.51.100.7:443", false},
		{bootBlockBrowser, 17, "[2001:db8::7]:443", false},
		{bootBlockBrowser, 6, "100.64.0.1:443", false}, // a carrier's network, not the user's
		{bootBlockBrowser, 6, "172.32.0.1:80", false},
		{bootBlockHelper, 6, "198.51.100.7:443", true},
		{bootBlockHelper, 17, "192.168.77.1:53", true},
		{bootBlockClient, 17, "[2001:db8::7]:443", true},
		{bootBlockBrowser, 6, "192.168.77.20:445", true},
		{bootBlockBrowser, 17, "[fe80::1]:546", true},
		{bootBlockBrowser, 17, "255.255.255.255:67", true},
		{bootBlockBrowser, 17, "[ff02::fb]:5353", true},
		{bootBlockBrowser, 6, "127.0.0.1:443", true},
		{bootBlockBrowser, 17, "[::1]:443", true},
		// The router's resolver passes a name on.
		{bootBlockBrowser, 17, "192.168.77.1:53", false},
		{dnsClient, 17, "192.168.77.1:53", false},
		{dnsClient, 6, "192.168.77.1:853", false},
		{dnsClient, 17, "224.0.0.252:5355", true},
		{dnsClient, 17, "127.0.0.1:53", true},
	} {
		remote := netip.MustParseAddrPort(test.remote)
		for _, onTunnel := range []bool{false, true} {
			if permit, matched := guardDecision(blocking, test.program, test.protocol, remote, onTunnel, 0); (permit || !matched) != test.out {
				t.Errorf("program %d, protocol %d to %s (on a tunnel: %t): permit %t, matched %t; want out %t", test.program, test.protocol, test.remote, onTunnel, permit, matched, test.out)
			}
		}
		if permit, matched := guardDecision(lifted, test.program, test.protocol, remote, false, 0); !permit || !matched {
			t.Errorf("program %d, protocol %d to %s is blocked after the lift", test.program, test.protocol, test.remote)
		}
	}
}

// Before the filtering service runs there are no programs to tell apart, so these name only addresses and port 53.
func TestBootTimeFiltersBlockTheInternetAndNames(t *testing.T) {
	filters := bootTimeFilters()
	for _, filter := range filters {
		if filter.permit || filter.program != 0 || filter.service || filter.offLink || filter.remote.IsValid() == (filter.dns != 0) {
			t.Fatalf("a boot-time filter asks for more than an address or port 53: %+v", filter)
		}
	}
	for remote, out := range map[string]bool{"198.51.100.7:443": false, "[2001:db8::7]:443": false, "192.168.77.1:67": true, "[fe80::1]:547": true, "127.0.0.1:80": true,
		"192.168.77.1:53": false, "[fe80::1]:53": false} {
		for _, protocol := range []uintptr{6, 17} {
			if _, blocked := guardDecision(filters, dnsClient, protocol, netip.MustParseAddrPort(remote), false, 0); blocked == out {
				t.Errorf("protocol %d to %s: blocked %t, want %t", protocol, remote, blocked, !out)
			}
		}
	}
}

// A computer keeps the filters it has until their generation changes, so changed filters need the next number.
func TestBootTimeFiltersKeepTheirGeneration(t *testing.T) {
	const known = "1:9f7cfb2a5725aeb836d54faeb5a4aa68e7244fd39364c7ae5a3d5df56e497bef"
	sum := sha256.New()
	for _, filter := range bootTimeFilters() {
		fmt.Fprintln(sum, filter.v6, filter.permit, filter.weight, filter.dns, filter.remote)
	}
	if got := fmt.Sprintf("%d:%x", bootTimeGeneration, sum.Sum(nil)); got != known {
		t.Fatalf("the boot-time filters changed: raise bootTimeGeneration, and write their number and sum here: %s", got)
	}
}
