//go:build darwin && cgo

package dns

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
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
	for _, name := range []string{"en0", "en7", "pdp_ip0"} {
		if !physicalInterface(&net.Interface{Name: name, Flags: net.FlagUp}) {
			t.Errorf("%s was not taken for a physical interface", name)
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

