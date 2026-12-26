//go:build darwin && cgo

package dns

import (
	"context"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// The physical interface System DNS asks on is a default route's, and never a tunnel's.
func TestScopedSystemDNSPicksAPhysicalInterface(t *testing.T) {
	index, err := physicalInterfaceIndex()
	if err != nil {
		t.Skip("no default route here: ", err)
	}
	iface, err := net.InterfaceByIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	for _, tunnel := range []string{"utun", "ipsec", "ppp", "lo"} {
		if strings.HasPrefix(iface.Name, tunnel) {
			t.Fatalf("System DNS would ask on %s", iface.Name)
		}
	}
	for _, name := range []string{"utun3", "ipsec0", "lo0", "awdl0", "llw0", "bridge100", "ap1"} {
		if physicalInterface(&net.Interface{Name: name, Flags: net.FlagUp}) {
			t.Errorf("%s was taken for a physical interface", name)
		}
	}
	for _, name := range []string{"en0", "en7"} {
		if !physicalInterface(&net.Interface{Name: name, Flags: net.FlagUp | net.FlagBroadcast}) {
			t.Errorf("%s was not taken for a physical interface", name)
		}
	}
}

// On mobile data the only default route is the point-to-point pdp_ip0's, which has no gateway.
func TestScopedSystemDNSAsksOnCellularOnlyWithoutAnotherNetwork(t *testing.T) {
	tunnel := net.FlagUp | net.FlagPointToPoint | net.FlagMulticast | net.FlagRunning
	links := map[int]*net.Interface{
		2: {Index: 2, Name: "pdp_ip0", Flags: tunnel},
		3: {Index: 3, Name: "en0", Flags: net.FlagUp | net.FlagBroadcast | net.FlagMulticast | net.FlagRunning},
		4: {Index: 4, Name: "utun3", Flags: tunnel},
		5: {Index: 5, Name: "ipsec0", Flags: tunnel},
		6: {Index: 6, Name: "ppp0", Flags: tunnel},
		7: {Index: 7, Name: "pdp_ipsec0", Flags: tunnel},
	}
	const gateway = unix.RTF_GATEWAY
	v4 := func(index, flags int) route.Message {
		return &route.RouteMessage{Index: index, Flags: unix.RTF_UP | flags, Addrs: []route.Addr{&route.Inet4Addr{}, nil, &route.Inet4Addr{}}}
	}
	v6 := func(index, flags int) route.Message {
		return &route.RouteMessage{Index: index, Flags: unix.RTF_UP | flags, Addrs: []route.Addr{&route.Inet6Addr{}, nil, &route.Inet6Addr{}}}
	}
	tunnels := []route.Message{v4(4, 0), v4(4, gateway), v6(4, 0), v4(5, 0), v4(5, gateway), v4(6, 0), v4(6, gateway), v4(7, 0), v4(7, gateway)}
	for name, test := range map[string]struct {
		routes []route.Message
		want   int
	}{
		"mobile data":                      {[]route.Message{v4(2, 0)}, 2},
		"mobile data over IPv6":            {[]route.Message{v6(2, 0)}, 2},
		"Wi-Fi before mobile data":         {[]route.Message{v4(2, 0), v4(3, gateway)}, 3},
		"IPv6 Wi-Fi before mobile data":    {[]route.Message{v4(2, 0), v6(3, gateway)}, 3},
		"IPv4 before IPv6":                 {[]route.Message{v6(3, gateway), v4(3, gateway)}, 3},
		"a link route is no Wi-Fi network": {[]route.Message{v4(3, 0)}, 0},
		"only VPNs":                        {nil, 0},
	} {
		index, err := defaultInterface(append(slices.Clone(tunnels), test.routes...), func(index int) (*net.Interface, error) { return links[index], nil })
		if index != test.want || (err != nil) != (test.want == 0) {
			t.Errorf("%s: interface %d, %v, want %d", name, index, err, test.want)
		}
	}
}

// mDNSResponder answers "localhost." itself (RFC 6761): a whole reply under the query's ID, with
// the question's name on every record, without a packet on any network.
func TestScopedSystemDNSAnswersAQuestion(t *testing.T) {
	exchange := scopedExchange{index: func() (int, error) { return 0, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reply, err := exchange.Exchange(ctx, aQuery("localhost.", 0x3131))
	if err != nil {
		t.Fatal(err)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	if msg.ID != 0x3131 || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) == 0 {
		t.Fatalf("ID %#x, rcode %v, %d answers", msg.ID, msg.RCode, len(msg.Answers))
	}
	a, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok || a.A != [4]byte{127, 0, 0, 1} || msg.Answers[0].Header.Name.String() != "localhost." {
		t.Fatalf("answer %v", msg.Answers[0])
	}
	// A question that ends before an answer comes ends at once.
	ended, stop := context.WithCancel(context.Background())
	stop()
	if _, err := exchange.Exchange(ended, aQuery("localhost.", 1)); err == nil {
		t.Fatal("an ended question was answered")
	}
}

// A name with a byte no host name has never reaches mDNSResponder: a NUL would cut it short to
// another name.
func TestScopedSystemDNSAsksOnlyForHostNames(t *testing.T) {
	asked := false
	exchange := scopedExchange{index: func() (int, error) { asked = true; return 0, nil }}
	// One question, "evil\x00.internal.lan." A, on the wire.
	query := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
		5, 'e', 'v', 'i', 'l', 0, 8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 3, 'l', 'a', 'n', 0, 0, 1, 0, 1}
	if _, err := exchange.Exchange(context.Background(), query); err == nil || asked {
		t.Fatalf("a name with a NUL was asked: %v", err)
	}
	for name, want := range map[string]bool{"git.internal.lan.": true, "_ssh._tcp.nas.lan.": true, "a b.lan.": false, ".lan.": false, "a..lan.": false, "ä.lan.": false} {
		if hostName(name) != want {
			t.Errorf("hostName(%q) = %v", name, !want)
		}
	}
}
