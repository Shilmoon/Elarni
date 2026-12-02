//go:build linux

package main

import (
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Each notification only records what it says: a default route or an address that went away is a
// loss, with its routing table or its link.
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
		update := netlink.RouteUpdate{Type: test.kind, Route: netlink.Route{Dst: test.dst, Table: 1234}}
		want := pathChange{loss: test.loss}
		if test.loss {
			want.table = 1234
		}
		if got := linuxRouteLoss(update); got != want {
			t.Errorf("route %d %v: %+v, want %+v", test.kind, test.dst, got, want)
		}
	}
	if got := linuxAddressLoss(netlink.AddrUpdate{LinkIndex: 7, NewAddr: false}); got != (pathChange{loss: true, iface: 7}) {
		t.Errorf("a deleted address: %+v, want a loss on link 7", got)
	}
	if got := linuxAddressLoss(netlink.AddrUpdate{LinkIndex: 7, NewAddr: true}); got != (pathChange{}) {
		t.Errorf("an added address: %+v, want no loss", got)
	}
}

// Review 2, finding 18: an address deleted on a link the path does not use, or a default route
// deleted in a table its lookup does not consult, is no loss of it; one of its link, or of the main
// table or the table its lookup answered from, is.
func TestLinuxLossesCountOnThePathOnly(t *testing.T) {
	scope := linuxPathScope([2]linuxRoute{{2, "192.0.2.1", "192.0.2.10", 100}, {}})
	deletedAddress := func(link int) pathChange { return linuxAddressLoss(netlink.AddrUpdate{LinkIndex: link}) }
	deletedDefault := func(table int) pathChange {
		return linuxRouteLoss(netlink.RouteUpdate{Type: unix.RTM_DELROUTE, Route: netlink.Route{Table: table}})
	}
	for _, test := range []struct {
		name   string
		change pathChange
		lost   bool
	}{
		{"an address of the path's link", deletedAddress(2), true},
		{"an address of another link", deletedAddress(3), false},
		{"the main table's default route", deletedDefault(unix.RT_TABLE_MAIN), true},
		{"the default route of the table the lookup answered from", deletedDefault(100), true},
		{"another table's default route", deletedDefault(200), false},
	} {
		if got := scope.lost(test.change); got != test.lost {
			t.Errorf("%s: lost %t, want %t", test.name, got, test.lost)
		}
	}
}

// The proxy core runs as the user: its route and address subscriptions need no privilege, and end with it.
func TestLinuxPathSubscriptionsOpenAndEnd(t *testing.T) {
	for i, subscribe := range linuxPathSubscriptions(nil) {
		ended, cancel, err := subscribe(func(pathChange) {})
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
