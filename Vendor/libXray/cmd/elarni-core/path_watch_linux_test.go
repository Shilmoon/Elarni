//go:build linux

package main

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Each notification only records what it says: a default route or an address that went away is a loss.
func TestLinuxNotificationsRecordLosses(t *testing.T) {
	prefix := func(text string) *net.IPNet {
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			t.Fatal(err)
		}
		return network
	}
	for _, test := range []struct {
		kind uint16
		dst  *net.IPNet
		loss bool
	}{
		{unix.RTM_DELROUTE, nil, true},
		{unix.RTM_DELROUTE, prefix("0.0.0.0/0"), true},
		{unix.RTM_DELROUTE, prefix("::/0"), true},
		{unix.RTM_DELROUTE, prefix("192.168.1.0/24"), false},
		{unix.RTM_DELROUTE, prefix("203.0.113.7/32"), false}, // a route to one server is not watched
		{unix.RTM_NEWROUTE, nil, false},
		{unix.RTM_NEWROUTE, prefix("0.0.0.0/0"), false},
	} {
		update := netlink.RouteUpdate{Type: test.kind, Route: netlink.Route{Dst: test.dst}}
		if got := linuxRouteLoss(update); got != test.loss {
			t.Errorf("route %d %v: loss %t, want %t", test.kind, test.dst, got, test.loss)
		}
	}
	if !linuxAddressLoss(netlink.AddrUpdate{NewAddr: false}) || linuxAddressLoss(netlink.AddrUpdate{NewAddr: true}) {
		t.Error("only a deleted address is a loss")
	}
}

// The proxy core runs as the user: its route and address subscriptions need no privilege, and end with it.
func TestLinuxPathSubscriptionsOpenAndEnd(t *testing.T) {
	for i, subscribe := range linuxPathSubscriptions(nil) {
		ended, cancel, err := subscribe(func(bool) {})
		if err != nil {
			t.Fatalf("subscription %d: %v", i, err)
		}
		cancel()
		<-ended
	}
	if path := linuxPhysicalPath(0); path[0].link == 0 && path[1].link == 0 {
		t.Log("this machine has no default route")
	}
}
