//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/xtls/libxray/share"
	"golang.org/x/sys/unix"
)

const linuxConfigFixture = `{"inbounds":[{"tag":"elarni-tun","protocol":"tun","settings":{"name":"foreign","autoSystemRoutingTable":["0.0.0.0/0"]}},{"tag":"elarni-socks","protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"direct","protocol":"freedom"}],"dns":{"servers":["localhost"]}}`

func TestLinuxTunnelOwnsCaptureAndKeepsProfileDNS(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", DNSPort: 35123}
	encoded, err := linuxTunnelConfig([]byte(linuxConfigFixture), network, nil)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds []struct {
			Protocol, Tag, Listen string
			Port                  int
			Settings              struct {
				Name                   string
				AutoSystemRoutingTable []string
				Port                   int
			}
		}
		Outbounds []struct{ Tag, Protocol string }
		DNS       struct{ Servers []string }
	}
	if json.Unmarshal(encoded, &config) != nil {
		t.Fatal("invalid compiled graph")
	}
	if len(config.Inbounds) != 4 || config.Inbounds[0].Settings.Name != network.Name || len(config.Inbounds[0].Settings.AutoSystemRoutingTable) != 0 {
		t.Fatal("foreign/main-table capture survived validation")
	}
	if config.Inbounds[1].Protocol != "socks" || config.Inbounds[1].Port != 10890 {
		t.Fatal("local proxy contract changed")
	}
	for i, address := range []string{"127.0.0.1", "::1"} {
		inbound := config.Inbounds[i+2]
		if inbound.Listen != address || inbound.Port != 35123 || inbound.Settings.Port != 53 || inbound.Protocol != "dokodemo-door" {
			t.Fatal("DNS family/port not captured")
		}
	}
	if !reflect.DeepEqual(config.DNS.Servers, []string{"localhost"}) {
		t.Fatal("profile DNS was replaced")
	}
	if last := config.Outbounds[len(config.Outbounds)-1]; last.Tag != "elarni-linux-dns" || last.Protocol != "dns" {
		t.Fatal("system DNS bypasses profile policy")
	}
}

func TestLinuxWithoutIPv6RejectsTunnelledIPv6InsteadOfLeaking(t *testing.T) {
	guarded := func(noIPv6 bool, policy *share.WindowsRoutePolicy) []netip.Prefix {
		prefixes, err := linuxGuardedRoutes(linuxNetwork{NoIPv6: noIPv6}, policy)
		if err != nil {
			t.Fatal(err)
		}
		return prefixes
	}
	covers := func(prefixes []netip.Prefix, address string) bool {
		for _, prefix := range prefixes {
			if prefix.Contains(netip.MustParseAddr(address)) {
				return true
			}
		}
		return false
	}
	if got := guarded(false, nil); len(got) != 0 {
		t.Fatalf("an IPv6-capable tunnel guarded %v", got)
	}
	got := guarded(true, nil)
	if !covers(got, "2001:db8::1") || covers(got, "fe80::1") || covers(got, "ff02::1") || covers(got, "::1") || covers(got, "1.1.1.1") {
		t.Fatalf("guard without IPv6 = %v", got)
	}
	got = guarded(true, &share.WindowsRoutePolicy{IncludedRoutes: []string{"10.0.0.0/8", "2001:db8::/32"}, EnforceRoutes: true})
	// The FakeDNS ranges join every custom list, so the guard covers them too.
	if fmt.Sprint(got) != "[10.0.0.0/8 198.18.0.0/15 2001:db8::/32 fc00::/18]" {
		t.Fatalf("enforced guard without IPv6 = %v", got)
	}
}

// Containers and VMs forward through the host; an output-only guard lets
// their traffic leave on the physical link when the tunnel route is missing.
func TestLinuxGuardCoversForwardedTraffic(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	script := network.firewall([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("2001:db8::/32")}, false, linuxDNS{})
	for _, want := range []string{
		"add chain inet rv0123456789ab forward_guard { type filter hook forward priority 0; policy accept; }",
		`add rule inet rv0123456789ab forward_guard oifname "rv0123456789ab" return comment "elarni forward_guard"`,
		"add rule inet rv0123456789ab forward_guard ip daddr @protected4 reject",
		"add rule inet rv0123456789ab forward_guard ip6 daddr @protected6 reject",
	} {
		if !bytes.Contains([]byte(script), []byte(want+"\n")) {
			t.Fatalf("missing %q in:\n%s", want, script)
		}
	}
	if unguarded := network.firewall(nil, false, linuxDNS{}); bytes.Contains([]byte(unguarded), []byte("forward_guard")) {
		t.Fatal("forward guard installed without enforced routes")
	}
}

// 133.1: marking every reply-direction packet gave the core's mark to the host's answers to a peer
// that first wrote to it through the tunnel, so they left outside it past the kill switch. A
// connection is tagged where it begins instead, and only one from outside to this host is answered
// outside the tunnel; one with no tag began before the firewall.
func TestLinuxInboundRepliesFollowWhereTheConnectionBegan(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	chains := func(script string) []string {
		var rules []string
		for _, line := range strings.Split(script, "\n") {
			if strings.Contains(line, " inbound ") || strings.Contains(line, " inbound_reply ") {
				rules = append(rules, line)
			}
		}
		return rules
	}
	want := []string{
		"add chain inet rv0123456789ab inbound { type filter hook prerouting priority mangle; policy accept; }",
		`add rule inet rv0123456789ab inbound ct state new ct mark 0 iifname != { "lo", "rv0123456789ab" } fib daddr type local ct mark set 1381367809 comment "elarni inbound"`,
		"add rule inet rv0123456789ab inbound ct state new ct mark 0 ct mark set 1381367810",
		"add rule inet rv0123456789ab inbound ct mark 1381367809 meta mark 0 fib daddr type != local meta mark set 1381379809",
		`add rule inet rv0123456789ab inbound ct mark 0 ct direction reply iifname != { "lo", "rv0123456789ab" } meta mark 0 fib daddr type != local meta mark set 1381379809`,
		"add chain inet rv0123456789ab inbound_reply { type route hook output priority mangle; policy accept; }",
		`add rule inet rv0123456789ab inbound_reply ct state new ct mark 0 ct mark set 1381367810 comment "elarni inbound_reply"`,
		"add rule inet rv0123456789ab inbound_reply ct mark 1381367809 meta mark 0 meta mark set 1381379809",
		"add rule inet rv0123456789ab inbound_reply ct mark 0 ct direction reply meta mark 0 meta mark set 1381379809",
	}
	for _, protected := range [][]netip.Prefix{nil, {netip.MustParsePrefix("0.0.0.0/0")}} {
		script := network.firewall(protected, true, linuxDNS{})
		if got := chains(script); !reflect.DeepEqual(got, want) {
			t.Fatalf("inbound rules:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// Every rule keyed on the reply direction is limited to connections older than the firewall.
		if strings.Count(script, "ct direction reply") != 2 || strings.Count(script, "ct mark 0 ct direction reply") != 2 {
			t.Fatalf("a reply-direction rule is not limited to older connections:\n%s", script)
		}
		// Replies are marked only where the setting asks for it.
		if without := network.firewall(protected, false, linuxDNS{}); strings.Contains(without, "inbound") || strings.Contains(without, " ct ") {
			t.Fatalf("inbound replies are marked without the setting:\n%s", without)
		}
	}
	// Each tag is one of Elarni's own values, not the mark of any network.
	for _, tag := range []uint32{linuxInboundFlow, linuxSeenFlow} {
		if table := tag &^ 0x52560000; tag&0xffff0000 != 0x52560000 || table >= 12000 && table < 28000 {
			t.Errorf("tag %#x can be a network's mark", tag)
		}
	}
}

// 145.4: the keeper looks for the one marker rule of each chain, so a flushed table or a removed
// chain is put back; the marker is the rule the chain begins with.
func TestLinuxFirewallMarksEachChain(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	for _, test := range []struct {
		protected []netip.Prefix
		inbound   bool
		want      []string
	}{
		{nil, false, []string{"elarni dns"}},
		{[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, false, []string{"elarni dns", "elarni guard", "elarni forward_guard"}},
		{[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, true, []string{"elarni inbound", "elarni inbound_reply", "elarni dns", "elarni guard", "elarni forward_guard"}},
	} {
		script := network.firewall(test.protected, test.inbound, linuxDNS{})
		if got := firewallMarkers(script); !reflect.DeepEqual(got, test.want) {
			t.Errorf("markers of %v %v: %q, want %q", test.protected, test.inbound, got, test.want)
		}
		if chains := strings.Count(script, "add chain inet "+network.Name+" "); chains != len(test.want) {
			t.Errorf("%d chains, %d markers:\n%s", chains, len(test.want), script)
		}
		lines := strings.Split(script, "\n")
		for _, marker := range test.want {
			chain := strings.TrimPrefix(marker, "elarni ")
			at := slices.IndexFunc(lines, func(line string) bool {
				return strings.HasPrefix(line, "add chain inet "+network.Name+" "+chain+" ")
			})
			if at < 0 || at+1 >= len(lines) || !strings.HasPrefix(lines[at+1], "add rule inet "+network.Name+" "+chain+" ") || !strings.HasSuffix(lines[at+1], ` comment "`+marker+`"`) {
				t.Errorf("the first rule of %s is not its marker:\n%s", chain, script)
			}
		}
	}
}

// 145.5: only nft saying the table is not there means it is gone. A listing that failed otherwise
// (a busy netlink socket while another program reloads its rules) or timed out tells nothing.
func TestLinuxFirewallListingCountsOnlyWhatItSays(t *testing.T) {
	markers := []string{"elarni dns", "elarni guard"}
	whole := "table inet rv0123456789ab {\n\tchain dns {\n\t\tmeta mark 0x52562ee1 return comment \"elarni dns\"\n\t}\n\tchain guard {\n\t\tmeta mark 0x52562ee1 return comment \"elarni guard\"\n\t}\n}\n"
	flushed := "table inet rv0123456789ab {\n\tchain dns {\n\t}\n\tchain guard {\n\t}\n}\n"
	missing := "Error: No such file or directory\nlist table inet rv0123456789ab\n                 ^^^^^^^^^^^^^^\n"
	for _, test := range []struct {
		name     string
		err      error
		timedOut bool
		detail   string
		listing  string
		want     firewallState
	}{
		{"whole", nil, false, "", whole, firewallWhole},
		{"flushed table", nil, false, "", flushed, firewallIncomplete},
		{"chain removed", nil, false, "", strings.Replace(whole, "\tchain guard {\n\t\tmeta mark 0x52562ee1 return comment \"elarni guard\"\n\t}\n", "", 1), firewallIncomplete},
		{"table gone", &exec.ExitError{}, false, missing, "", firewallMissing},
		{"busy", &exec.ExitError{}, false, "netlink: Error: Device or resource busy\n", "", firewallUnknown},
		{"timed out", &exec.ExitError{}, true, missing, "", firewallUnknown},
		{"did not run", exec.ErrNotFound, false, "", "", firewallUnknown},
	} {
		if got := listedFirewall(test.err, test.timedOut, test.detail, test.listing, markers); got != test.want {
			t.Errorf("%s: %d, want %d", test.name, got, test.want)
		}
	}
	// Without markers only the table counts, as cleanup asks.
	if got := listedFirewall(nil, false, "", flushed, nil); got != firewallWhole {
		t.Errorf("a table without markers to look for: %d", got)
	}
}

// N6-15: a resolver the user runs on loopback answers itself. systemd-resolved does not: its own
// lookups upstream are exempt from the redirect and would leave outside the tunnel.
func TestLinuxLoopbackResolversAreNotRedirected(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	script := network.firewall(nil, false, linuxDNS{})
	redirect := strings.Index(script, "add rule inet rv0123456789ab dns meta l4proto { tcp, udp } th dport 53 redirect to :35123\n")
	for _, want := range []string{
		"add rule inet rv0123456789ab dns ip daddr 127.0.0.0/8 ip daddr != { 127.0.0.53, 127.0.0.54 } return\n",
		"add rule inet rv0123456789ab dns ip6 daddr ::1 return\n",
	} {
		if at := strings.Index(script, want); at < 0 || redirect < 0 || at > redirect {
			t.Fatalf("%q is not before the DNS redirect in:\n%s", want, script)
		}
	}
}

// X-07: beside a systemd-resolved that asks plainly, a lookup reaches its stub and its own
// lookups upstream are redirected, so no name leaves outside the tunnel through it.
func TestLinuxResolvedAnswersAndAsksThroughTheTunnel(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	script := network.firewall(nil, false, linuxDNS{throughResolved: true})
	redirect := strings.Index(script, "add rule inet rv0123456789ab dns meta l4proto { tcp, udp } th dport 53 redirect to :35123\n")
	for _, want := range []string{
		fmt.Sprintf("add rule inet rv0123456789ab dns meta mark %d return", network.Mark),
		"add rule inet rv0123456789ab dns ip daddr 127.0.0.0/8 return\n",
		"add rule inet rv0123456789ab dns ip6 daddr ::1 return\n",
	} {
		if at := strings.Index(script, want); at < 0 || redirect < 0 || at > redirect {
			t.Fatalf("%q is not before the DNS redirect in:\n%s", want, script)
		}
	}
	for _, unwanted := range []string{"skuid", "127.0.0.53"} {
		if strings.Contains(script, unwanted) {
			t.Fatalf("%q exempts systemd-resolved's own lookups or redirects its stub in:\n%s", unwanted, script)
		}
	}
}

// X-06: a lookup that leaves through another VPN's device is that VPN's.
func TestLinuxLookupsThroughAnotherVPNAreNotRedirected(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	redirect := "add rule inet rv0123456789ab dns meta l4proto { tcp, udp } th dport 53 redirect to :35123\n"
	rule := "add rule inet rv0123456789ab dns oifname @other_vpn return\n"
	for _, resolved := range []bool{false, true} {
		script := network.firewall(nil, false, linuxDNS{throughResolved: resolved, others: []string{"tailscale0", "wg0"}})
		set := strings.Index(script, "add set inet rv0123456789ab other_vpn { type ifname; }\n")
		elements := strings.Index(script, "add element inet rv0123456789ab other_vpn { \"tailscale0\", \"wg0\" }\n")
		at := strings.Index(script, rule)
		if set < 0 || elements < set || at < elements || at > strings.Index(script, redirect) {
			t.Fatalf("the other VPNs' devices are not exempt before the redirect in:\n%s", script)
		}
		// The set is there without a device too: the worker fills it when one appears.
		script = network.firewall(nil, false, linuxDNS{throughResolved: resolved})
		if !strings.Contains(script, "add set inet rv0123456789ab other_vpn { type ifname; }\n") || !strings.Contains(script, rule) || strings.Contains(script, "add element inet rv0123456789ab other_vpn") {
			t.Fatalf("without another VPN the set is empty and in use:\n%s", script)
		}
		// With protected routes nothing leaves outside the tunnel, a lookup included.
		script = network.firewall([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/1")}, false, linuxDNS{throughResolved: resolved, others: []string{"wg0"}})
		if strings.Contains(script, "other_vpn") || !strings.Contains(script, redirect) {
			t.Fatalf("a guarded tunnel exempts another VPN's device:\n%s", script)
		}
	}
	if got, want := network.otherVPNUpdate([]string{"tun0"}), "flush set inet rv0123456789ab other_vpn\nadd element inet rv0123456789ab other_vpn { \"tun0\" }\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got, want := network.otherVPNUpdate(nil), "flush set inet rv0123456789ab other_vpn\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A restore carries the devices the worker knows.
	if restored := network.restoredFirewall(nil, false, linuxDNS{others: []string{"wg0"}}); !strings.Contains(restored, `other_vpn { "wg0" }`) {
		t.Fatalf("a restored firewall lost the other VPN's device:\n%s", restored)
	}
}

func TestLinuxLookupsThroughAnotherVPNInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	// Two links that carry nothing: the redirect decides before a packet is sent.
	for name, address := range map[string]string{"wg9": "10.99.0.1/24", "eth9": "10.98.0.1/24"} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := netlink.ParseAddr(address)
		if err := netlink.AddrAdd(link, parsed); err != nil || netlink.LinkSetUp(link) != nil {
			t.Fatal(name, err)
		}
	}
	for _, resolved := range []bool{false, true} {
		if err := nft(network.restoredFirewall(nil, false, linuxDNS{throughResolved: resolved, others: []string{"wg9"}})); err != nil {
			t.Fatal(err)
		}
		elarni, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: network.DNSPort})
		if err != nil {
			t.Fatal(err)
		}
		// redirected says whether a lookup to a resolver behind a link reached the tunnel's DNS.
		sent := 0
		redirected := func(resolver string, wait time.Duration) bool {
			t.Helper()
			sent++
			query := fmt.Sprintf("%s %d", resolver, sent)
			sender, err := net.Dial("udp4", resolver)
			if err != nil {
				t.Fatal(err)
			}
			_, err = sender.Write([]byte(query))
			sender.Close()
			if err != nil {
				t.Fatal(resolver, err)
			}
			received := make([]byte, 64)
			elarni.SetReadDeadline(time.Now().Add(wait))
			n, _, err := elarni.ReadFromUDP(received)
			if err == nil && string(received[:n]) != query {
				t.Fatalf("the tunnel's DNS got %q, want %q", received[:n], query)
			}
			return err == nil
		}
		if !redirected("10.98.0.53:53", 2*time.Second) {
			t.Fatalf("resolved=%v: a lookup through the network's own link was not redirected", resolved)
		}
		if redirected("10.99.0.53:53", 300*time.Millisecond) {
			t.Fatalf("resolved=%v: a lookup through the other VPN's device was redirected", resolved)
		}
		// The device is gone from the set: its lookups are the tunnel's again, and back.
		if err := nft(network.otherVPNUpdate(nil)); err != nil {
			t.Fatal(err)
		}
		if !redirected("10.99.0.53:53", 2*time.Second) {
			t.Fatalf("resolved=%v: a lookup through a device that is no VPN's any more was not redirected", resolved)
		}
		if err := nft(network.otherVPNUpdate([]string{"eth9", "wg9"})); err != nil {
			t.Fatal(err)
		}
		if redirected("10.99.0.53:53", 300*time.Millisecond) || redirected("10.98.0.53:53", 300*time.Millisecond) {
			t.Fatalf("resolved=%v: a lookup through a device put into the set was redirected", resolved)
		}
		elarni.Close()
	}
}

// Beside a systemd-resolved that asks plainly its stub answers itself, like any loopback resolver.
func TestLinuxResolvedStubAnswersItselfInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	if err := nft(network.firewall(nil, false, linuxDNS{throughResolved: true})); err != nil {
		t.Fatal(err)
	}
	stub, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 53), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer stub.Close()
	sender, err := net.Dial("udp4", "127.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	if _, err := sender.Write([]byte("stub")); err != nil {
		t.Fatal(err)
	}
	received := make([]byte, 16)
	stub.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := stub.ReadFromUDP(received); err != nil || string(received[:n]) != "stub" {
		t.Fatalf("a lookup to the stub did not reach it: %v %q", err, received[:n])
	}
}

func TestLinuxLoopbackResolverAnswersItselfInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	// A new namespace's loopback is down and has no address until it is up.
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	if err := nft(network.firewall(nil, false, linuxDNS{})); err != nil {
		t.Fatal(err)
	}
	listen := func(port int) *net.UDPConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	resolver, elarni := listen(53), listen(network.DNSPort)
	for _, query := range []struct {
		to   string
		want *net.UDPConn
	}{
		{"127.0.0.1:53", resolver},
		{"127.0.0.53:53", elarni},
		{"127.0.0.54:53", elarni},
	} {
		sender, err := net.Dial("udp4", query.to)
		if err != nil {
			t.Fatal(err)
		}
		_, err = sender.Write([]byte(query.to))
		sender.Close()
		if err != nil {
			t.Fatal(query.to, err)
		}
		received := make([]byte, 64)
		query.want.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, _, err := query.want.ReadFromUDP(received); err != nil || string(received[:n]) != query.to {
			t.Fatalf("a lookup to %s did not reach the expected listener: %v %q", query.to, err, received[:n])
		}
	}
}

// N6-16: a firewall service that reloads with nft flush ruleset removes the table while connected.
// 145.4: one that flushes only this table, or deletes one chain, leaves a table without its rules.
func TestLinuxFirewallIsPutBackAfterAFlush(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	// The reservation binds a probe on 127.0.0.1, which a new namespace has once loopback is up.
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	// Every chain the firewall can have: the guard and the inbound chains too.
	policy := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true, AnswerInbound: true}
	protected, err := linuxGuardedRoutes(network, policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := nft(network.firewall(protected, true, linuxDNS{})); err != nil {
		t.Fatal(err)
	}
	listing := func() string {
		output, _ := exec.Command(linuxTool("nft"), "list", "table", "inet", network.Name).Output()
		return string(output)
	}
	redirect := fmt.Sprintf("redirect to :%d", network.DNSPort)
	// A restore over a table that is there replaces it instead of adding its rules twice.
	if err := network.restoreFirewall(policy, linuxDNS{}); err != nil || strings.Count(listing(), redirect) != 1 {
		t.Fatalf("restore over a present table: %v\n%s", err, listing())
	}
	check := network.firewallCheck(policy)
	if state := check(); state != firewallWhole {
		t.Fatalf("the installed table was reported %d\n%s", state, listing())
	}
	keeper := firewallKeeper{check: check, restore: func() error { return network.restoreFirewall(policy, linuxDNS{}) }}
	now := time.Now()
	for _, removal := range []struct {
		script string
		want   firewallState
	}{
		{"flush table inet " + network.Name + "\n", firewallIncomplete},
		{"delete chain inet " + network.Name + " inbound_reply\n", firewallIncomplete},
		{"flush chain inet " + network.Name + " forward_guard\n", firewallIncomplete},
		{"flush ruleset\n", firewallMissing},
	} {
		if err := nft(removal.script); err != nil {
			t.Fatal(removal.script, err)
		}
		if state := check(); state != removal.want {
			t.Fatalf("after %q the table was reported %d, want %d\n%s", removal.script, state, removal.want, listing())
		}
		now = now.Add(time.Second)
		if err := keeper.keep(now); err != nil || strings.Count(listing(), redirect) != 1 || check() != firewallWhole {
			t.Fatalf("restore after %q: %v\n%s", removal.script, err, listing())
		}
	}
	// A script nft rejects: the worker logs what nft said, on one line, before the tunnel ends.
	detail, err := nftWithOutput("add rule inet " + network.Name + "x dns return\n")
	if err == nil || err.Error() != "vpn_firewall_failed" || !strings.Contains(detail, "Error") || strings.Contains(detail, "\n") {
		t.Fatalf("a rejected script: %v, %q", err, detail)
	}
	// What nft says of a table that is not there is what the check and cleanup read as missing.
	if detail, err := nftWithOutput("delete table inet " + network.Name + "x\n"); err == nil || !nftTableMissing(detail) {
		t.Fatalf("deleting a table that is not there: %v, %q", err, detail)
	}
	if err := network.cleanup(); err != nil || network.firewallState(nil) != firewallMissing {
		t.Fatalf("cleanup left the table: %v\n%s", err, listing())
	}
	// A second cleanup finds nothing to delete and reports nothing.
	if err := network.cleanup(); err != nil {
		t.Fatal("a second cleanup:", err)
	}
}

func TestLinuxProbeDoesNotAllocateUnsentAssets(t *testing.T) {
	var frame bytes.Buffer
	if err := linuxWriteFrame(&frame, linuxProbeRequest{Method: "ping", Sizes: map[string]int{"geoip.dat": 64 << 20}}); err != nil {
		t.Fatal(err)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := readLinuxProbe(&frame); err == nil {
		t.Fatal("truncated assets accepted")
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("declared but unsent assets allocated %d bytes", allocated)
	}
}

// The root probe server reserves declared asset bytes before reading any, so
// concurrent same-user requests cannot pin unbounded root memory.
func TestLinuxProbeAdmitsDeclaredAssetsBeforeReadingThem(t *testing.T) {
	var frame bytes.Buffer
	if err := linuxWriteFrame(&frame, linuxProbeRequest{Method: "ping", Sizes: map[string]int{"geoip.dat": 3, "geosite.dat": 2}}); err != nil {
		t.Fatal(err)
	}
	frame.Write([]byte{1, 2, 3, 4, 5})
	var admitted int64
	if _, err := readLinuxProbeAdmitted(bytes.NewReader(frame.Bytes()), func(size int64) error { admitted = size; return io.ErrShortBuffer }); err != io.ErrShortBuffer || admitted != 5 {
		t.Fatalf("admission = %d, %v", admitted, err)
	}
	request, err := readLinuxProbeAdmitted(bytes.NewReader(frame.Bytes()), func(int64) error { return nil })
	if err != nil || !reflect.DeepEqual(request.assets, map[string][]byte{"geoip.dat": {1, 2, 3}, "geosite.dat": {4, 5}}) {
		t.Fatal("admitted assets were not read", request.assets, err)
	}
}

func TestLinuxTunnelWithoutIPv6UsesOnlyIPv4Resources(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", DNSPort: 35123, NoIPv6: true}
	encoded, err := linuxTunnelConfig([]byte(linuxConfigFixture), network, nil)
	if err != nil {
		t.Fatal(err)
	}
	var config struct {
		Inbounds []struct {
			Listen   string
			Settings struct{ Gateway, DNS []string }
		}
		Routing struct {
			Rules []struct{ InboundTag []string }
		}
	}
	if json.Unmarshal(encoded, &config) != nil {
		t.Fatal("invalid compiled graph")
	}
	tunnel := config.Inbounds[0].Settings
	if !reflect.DeepEqual(tunnel.Gateway, []string{share.TunGateway4}) || !reflect.DeepEqual(tunnel.DNS, []string{share.TunDNS4}) {
		t.Fatalf("IPv6 tunnel addresses remain: %+v", tunnel)
	}
	if len(config.Inbounds) != 3 || config.Inbounds[2].Listen != "127.0.0.1" {
		t.Fatal("an IPv6 DNS listener remains")
	}
	if !reflect.DeepEqual(config.Routing.Rules[0].InboundTag, []string{"elarni-tun", "elarni-linux-dns0"}) {
		t.Fatalf("DNS rule names a missing listener: %v", config.Routing.Rules[0].InboundTag)
	}
	if !reflect.DeepEqual(network.families(), []int{netlink.FAMILY_V4}) {
		t.Fatal("IPv6 policy rules would still be installed")
	}
}

// The routes live in a private network namespace, which needs root; the host's
// routes are never touched, and without root the test skips.
func TestLinuxLongerPhysicalRoutesOutrankTheTunnel(t *testing.T) {
	// The namespaced thread is never unlocked, so Go discards it with the test.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	link := func(name string, addresses ...string) int {
		if name != "lo" {
			attrs := netlink.NewLinkAttrs()
			attrs.Name = name
			if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
				t.Fatal(err)
			}
		}
		created, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			parsed, err := netlink.ParseAddr(address)
			if err != nil {
				t.Fatal(err)
			}
			parsed.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(created, parsed); err != nil {
				t.Fatal(address, err)
			}
		}
		if err := netlink.LinkSetUp(created); err != nil {
			t.Fatal(err)
		}
		return created.Attrs().Index
	}
	link("lo")
	lan := link("lan0", "192.168.1.2/24", "10.1.0.2/24", "fd00:1::2/64")
	wan := link("wan0", "203.0.113.2/24", "2001:db8::2/64")
	for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
		_, destination, _ := net.ParseCIDR(prefix)
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: wan, Dst: destination}); err != nil {
			t.Fatal(prefix, err)
		}
	}
	const tunnel = -1
	for _, test := range []struct {
		name   string
		policy *share.WindowsRoutePolicy
		via    map[string]int
	}{
		{"default", nil, map[string]int{"192.168.1.10": lan, "8.8.8.8": tunnel, "fd00:1::10": lan, "2001:4860::8888": tunnel}},
		{"host beside a default", &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0", "192.168.1.50/32"}}, map[string]int{"192.168.1.50": tunnel, "192.168.1.10": lan, "8.8.8.8": tunnel}},
		{"exclusion", &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, ExcludedRoutes: []string{"1.1.1.1/32"}}, map[string]int{"10.1.0.10": lan, "1.1.1.1": wan, "8.8.8.8": tunnel}},
		// As on macOS, all networks include the LAN, and enforced routes outrank it.
		{"all networks", &share.WindowsRoutePolicy{IncludedRoutes: []string{"8.8.8.0/24"}, IncludeAllNetworks: true}, map[string]int{"192.168.1.10": tunnel, "8.8.8.8": tunnel}},
		{"enforced", &share.WindowsRoutePolicy{IncludedRoutes: []string{"192.168.0.0/16"}, EnforceRoutes: true}, map[string]int{"192.168.1.10": tunnel, "8.8.8.8": wan}},
	} {
		network, err := reserveLinuxNetwork()
		if errors.Is(err, errLinuxFirewallUnavailable) {
			t.Skip("nftables is not installed")
		} else if err != nil {
			t.Fatal(err)
		}
		index := link(network.Name, share.TunGateway4)
		if err := network.install(test.policy, linuxDNS{}); err != nil {
			t.Fatal(test.name, err)
		}
		for destination, want := range test.via {
			if want == tunnel {
				want = index
			}
			routes, err := netlink.RouteGet(net.ParseIP(destination))
			if err != nil || len(routes) == 0 || routes[0].LinkIndex != want {
				t.Errorf("%s: %s left through %v, want link %d (%v)", test.name, destination, routes, want, err)
			}
		}
		// The core's own marked traffic always leaves physically.
		if routes, err := netlink.RouteGetWithOptions(net.ParseIP("8.8.8.8"), &netlink.RouteGetOptions{Mark: network.Mark}); err != nil || routes[0].LinkIndex != wan {
			t.Errorf("%s: marked traffic left through %v (%v)", test.name, routes, err)
		}
		if err := network.cleanup(); err != nil {
			t.Fatal(test.name, err)
		}
		rules, err := netlink.RuleList(netlink.FAMILY_ALL)
		if err != nil {
			t.Fatal(err)
		}
		for _, rule := range rules {
			if rule.Mark == network.Mark {
				t.Errorf("%s: cleanup left %v", test.name, rule)
			}
		}
		if err := netlink.LinkDel(&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: index}}); err != nil {
			t.Fatal(err)
		}
	}
}

// A server answers the connections that reach it from outside: without the mark their replies
// follow the policy rule into the tunnel. Private namespaces stand for the host, a remote client
// beyond its gateway, a container behind a forwarded port and what lies beyond the tunnel; root is
// needed, as above.
func TestLinuxAnswersInboundConnectionsOutsideTheTunnel(t *testing.T) {
	runtime.LockOSThread()
	namespace := func() int {
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			t.Skip("a private network namespace needs root:", err)
		}
		fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}
	enter := func(fd int) {
		if err := unix.Setns(fd, unix.CLONE_NEWNET); err != nil {
			t.Fatal(err)
		}
	}
	address := func(name string, addresses ...string) int {
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(name, err)
		}
		for _, address := range addresses {
			parsed, err := netlink.ParseAddr(address)
			if err != nil || netlink.AddrAdd(link, parsed) != nil {
				t.Fatal(name, address, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(name, err)
		}
		return link.Attrs().Index
	}
	route := func(link int, destination, via string) {
		_, prefix, _ := net.ParseCIDR(destination)
		next := netlink.Route{LinkIndex: link, Dst: prefix, Scope: netlink.SCOPE_LINK}
		if via != "" {
			next.Gw, next.Scope = net.ParseIP(via), netlink.SCOPE_UNIVERSE
		}
		if err := netlink.RouteAdd(&next); err != nil {
			t.Fatal(destination, err)
		}
	}
	echo := func(listen string) {
		listener, err := net.Listen("tcp4", listen)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer connection.Close()
					io.Copy(connection, connection)
				}()
			}
		}()
	}
	udp := func(listen string) *net.UDPConn {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(listen)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	reflectUDP := func(conn *net.UDPConn) {
		go func() {
			buffer := make([]byte, 64)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buffer)
				if err != nil {
					return
				}
				conn.WriteToUDPAddrPort(buffer[:n], from)
			}
		}()
	}
	// The tunnel's address on the host, and a peer beyond the tunnel, as the internet behind the core.
	tunAddress, peerAddress := netip.MustParsePrefix(share.TunGateway4).Addr(), netip.MustParseAddr("192.0.2.77")
	client, container, beyond, host := namespace(), namespace(), namespace(), namespace()
	for _, peer := range []struct {
		name, peer string
		namespace  int
	}{{"wan0", "peer0", client}, {"br0", "eth0", container}} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = peer.name
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peer.peer, PeerNamespace: netlink.NsFd(peer.namespace)}); err != nil {
			t.Fatal(err)
		}
	}
	// The reverse-path filter is the host's own setting, copied into a new namespace.
	rpFilterOff := func(names ...string) {
		for _, name := range append([]string{"all"}, names...) {
			if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/rp_filter", []byte("0"), 0); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0); err != nil {
		t.Fatal(err)
	}
	rpFilterOff("wan0", "br0")
	address("lo")
	route(address("wan0", "203.0.113.2/24"), "0.0.0.0/0", "203.0.113.1")
	address("br0", "10.9.0.1/24")
	echo("203.0.113.2:2222")
	// A UDP service bound to the address the requests reach.
	reflectUDP(udp("203.0.113.2:5300"))
	// As a published container port: the host's port 8080 is the container's.
	if err := nft("add table ip published\nadd chain ip published forward { type nat hook prerouting priority dstnat; }\n" +
		"add rule ip published forward iifname \"wan0\" tcp dport 8080 dnat to 10.9.0.2:8080\n" +
		// A rewrite of what the container sends out, as a transparent proxy rule does.
		"add rule ip published forward iifname \"br0\" tcp dport 2223 dnat to 203.0.113.1:2222\n" +
		"add rule ip published forward iifname \"br0\" ip daddr 10.9.0.1 tcp dport 2224 dnat to 203.0.113.1:2222\n"); errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	enter(container)
	address("lo")
	route(address("eth0", "10.9.0.2/24"), "0.0.0.0/0", "10.9.0.1")
	echo("10.9.0.2:8080")
	enter(beyond)
	address("lo", peerAddress.String()+"/32")
	echo(peerAddress.String() + ":2226")
	peer := udp(peerAddress.String() + ":3478")
	// The client's address is not on the host's link, so only a default route leads back to it.
	enter(client)
	address("lo", "192.0.2.10/32")
	link := address("peer0", "203.0.113.1/24")
	// What a container opens itself: a host on the physical link, which knows the way back.
	echo("203.0.113.1:2222")
	route(link, "10.9.0.0/24", "203.0.113.2")
	enter(host)

	dial := func(network, target string) (net.Conn, error) {
		enter(client)
		defer enter(host)
		var local net.Addr = &net.TCPAddr{IP: net.ParseIP("192.0.2.10")}
		if network == "udp4" {
			local = &net.UDPAddr{IP: net.ParseIP("192.0.2.10")}
		}
		dialer := net.Dialer{LocalAddr: local, Timeout: 500 * time.Millisecond}
		return dialer.Dial(network, target)
	}
	answers := func(connection net.Conn) error {
		connection.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := connection.Write([]byte("ping")); err != nil {
			return err
		}
		_, err := io.ReadFull(connection, make([]byte, 4))
		return err
	}
	answered := func(network, target string) error {
		connection, err := dial(network, target)
		if err != nil {
			return err
		}
		defer connection.Close()
		return answers(connection)
	}
	// The tunnel leads to the namespace beyond it; from there the way back to the host's tunnel
	// address and to the container is through the tunnel.
	tunnel := func(policy *share.WindowsRoutePolicy) (linuxNetwork, int) {
		network, err := reserveLinuxNetwork()
		if err != nil {
			t.Fatal(err)
		}
		attrs := netlink.NewLinkAttrs()
		attrs.Name = network.Name
		if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: "tun0", PeerNamespace: netlink.NsFd(beyond)}); err != nil {
			t.Fatal(err)
		}
		enter(beyond)
		far := address("tun0")
		route(far, netip.PrefixFrom(tunAddress, 30).Masked().String(), "")
		route(far, "10.9.0.0/24", tunAddress.String())
		enter(host)
		index := address(network.Name, share.TunGateway4)
		rpFilterOff(network.Name)
		if err := network.install(policy, linuxDNS{}); err != nil {
			t.Fatal(err)
		}
		return network, index
	}
	remove := func(network linuxNetwork, index int) {
		if err := network.cleanup(); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkDel(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: index}}); err != nil {
			t.Fatal(err)
		}
	}

	// Sessions opened before the tunnel, as the SSH session that starts it: one where the client
	// speaks next, and one where the server does. The tunnel resets a connection it does not know.
	early, err := dial("tcp4", "203.0.113.2:2222")
	if err != nil || answers(early) != nil {
		t.Fatal("the namespaces do not reach each other:", err)
	}
	defer early.Close()
	speaking, err := net.Listen("tcp4", "203.0.113.2:2225")
	if err != nil {
		t.Fatal(err)
	}
	defer speaking.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		if connection, err := speaking.Accept(); err == nil {
			accepted <- connection
		}
	}()
	listening, err := dial("tcp4", "203.0.113.2:2225")
	if err != nil {
		t.Fatal(err)
	}
	defer listening.Close()
	var speaker net.Conn
	select {
	case speaker = <-accepted:
		defer speaker.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("the session that speaks first was not accepted")
	}
	if err := answered("udp4", "203.0.113.2:5300"); err != nil {
		t.Fatal("the UDP service does not answer without the tunnel:", err)
	}
	routes := []string{"0.0.0.0/0", "::/0"}
	network, index := tunnel(&share.WindowsRoutePolicy{IncludedRoutes: routes})
	for _, target := range []string{"tcp4 203.0.113.2:2222", "udp4 203.0.113.2:5300"} {
		kind, address, _ := strings.Cut(target, " ")
		if answered(kind, address) == nil {
			t.Fatalf("the tunnel did not take the replies to %s, so the cases below prove nothing", target)
		}
	}
	remove(network, index)

	// What comes in through the tunnel never takes the core's mark, in either direction, and is
	// tagged as such; this table drops it otherwise.
	if err := nft("add table inet probe\n" +
		"add chain inet probe in { type filter hook prerouting priority 0; policy accept; }\n" +
		"add chain inet probe out { type filter hook output priority 0; policy accept; }\n" +
		fmt.Sprintf("add rule inet probe in ip saddr %s udp sport 3478 meta mark != 0 drop\n", peerAddress) +
		fmt.Sprintf("add rule inet probe in ip saddr %s udp sport 3478 ct mark != %d drop\n", peerAddress, linuxSeenFlow) +
		fmt.Sprintf("add rule inet probe out ip daddr %s udp dport 3478 meta mark != 0 drop\n", peerAddress) +
		fmt.Sprintf("add rule inet probe out ip daddr %s udp dport 3478 ct mark != %d drop\n", peerAddress, linuxSeenFlow)); err != nil {
		t.Fatal(err)
	}
	for i, policy := range []*share.WindowsRoutePolicy{
		{IncludedRoutes: routes, AnswerInbound: true},
		{IncludedRoutes: routes, AnswerInbound: true, BlockWithoutVPN: true},
	} {
		network, index := tunnel(policy)
		if err := answers(early); err != nil {
			t.Errorf("%+v: the session opened before the tunnel stopped: %v", policy, err)
		}
		listening.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := speaker.Write([]byte("tick")); err != nil {
			t.Errorf("%+v: the server side of an earlier session: %v", policy, err)
		} else if _, err := io.ReadFull(listening, make([]byte, 4)); err != nil {
			t.Errorf("%+v: what the server sent first on a session opened before the tunnel did not arrive: %v", policy, err)
		}
		// The host's own services answer, TCP and a UDP service bound to the address the request
		// reached; a forwarded port does too, except under the kill switch, whose guard lets no
		// forwarded traffic leave outside the tunnel.
		for target, want := range map[string]bool{"tcp4 203.0.113.2:2222": true, "udp4 203.0.113.2:5300": true, "tcp4 203.0.113.2:8080": !policy.BlockWithoutVPN} {
			kind, address, _ := strings.Cut(target, " ")
			if err := answered(kind, address); (err == nil) != want {
				t.Errorf("%+v: %s answered: %v, want %v (%v)", policy, target, err == nil, want, err)
			}
		}
		// A peer that first writes to an app through the tunnel, as full-cone UDP lets one: the app's
		// datagrams to it go back through the tunnel, not outside it past the kill switch.
		app := udp(fmt.Sprintf("0.0.0.0:%d", 4500+i))
		if _, err := peer.WriteToUDPAddrPort([]byte("in"), netip.AddrPortFrom(tunAddress, uint16(4500+i))); err != nil {
			t.Fatal(err)
		}
		app.SetReadDeadline(time.Now().Add(2 * time.Second))
		buffer := make([]byte, 16)
		if _, from, err := app.ReadFromUDPAddrPort(buffer); err != nil {
			t.Errorf("%+v: a datagram through the tunnel did not reach the app untouched: %v", policy, err)
		} else if _, err := app.WriteToUDPAddrPort([]byte("out"), from); err != nil {
			t.Fatal(err)
		} else {
			peer.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, _, err := peer.ReadFromUDPAddrPort(buffer); err != nil || string(buffer[:n]) != "out" {
				t.Errorf("%+v: the app's answer to a peer beyond the tunnel did not go through the tunnel: %v", policy, err)
			}
		}
		app.Close()
		// What a container opens itself is not an inbound connection, whatever rewrites its
		// destination: it leaves by the longer physical route, and not at all under the kill switch.
		// The same for the host's own address on a port that is forwarded outside.
		dialer := net.Dialer{Timeout: 500 * time.Millisecond}
		for _, target := range []string{"203.0.113.1:2223", "10.9.0.1:2224"} {
			enter(container)
			connection, err := dialer.Dial("tcp4", target)
			enter(host)
			if err == nil {
				connection.Close()
			}
			if (err == nil) == policy.BlockWithoutVPN {
				t.Errorf("%+v: a container's own connection to %s past the tunnel: %v", policy, target, err)
			}
		}
		// A container's own connection to the internet goes through the tunnel. Under the kill switch
		// the guard also rejects the way back to the container, so only without it.
		if !policy.BlockWithoutVPN {
			enter(container)
			connection, err := dialer.Dial("tcp4", peerAddress.String()+":2226")
			enter(host)
			if err == nil {
				err = answers(connection)
				connection.Close()
			}
			if err != nil {
				t.Errorf("%+v: a container's own connection did not go through the tunnel: %v", policy, err)
			}
		}
		// What the host itself opens still enters the tunnel.
		if routes, err := netlink.RouteGet(net.ParseIP("8.8.8.8")); err != nil || routes[0].LinkIndex != index {
			t.Errorf("%+v: the host's own traffic left through %v (%v)", policy, routes, err)
		}
		remove(network, index)
	}
}

// A helper killed with its supervisor leaves the policy rule and the DNS redirect.
// The unelevated check reports it, unless a supervisor still runs, and the clear
// releases it. Root and a private network namespace are needed, as above.
// Every rule policyRules may install stays inside the band reserveLinuxNetwork checks.
func TestLinuxPolicyRulesStayInTheReservedPriorities(t *testing.T) {
	network := linuxNetwork{Table: 20000, Priority: 20000, Mark: 0x52564e20}
	var routes []netip.Prefix
	for bits := 0; bits <= 128; bits++ {
		routes = append(routes, netip.PrefixFrom(netip.IPv6Unspecified(), bits))
	}
	for _, rule := range network.policyRules(netlink.FAMILY_V6, routes, nil) {
		if rule.Priority <= network.Priority-linuxRulePriorities || rule.Priority > network.Priority {
			t.Fatalf("rule priority %d is outside the reserved (%d, %d]", rule.Priority, network.Priority-linuxRulePriorities, network.Priority)
		}
	}
}

func TestLinuxGuardOfAKilledTunnelIsReportedAndCleared(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if linuxGuardLeft() {
		t.Fatal("an empty namespace reported a guard")
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = network.Name
	if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
		t.Fatal(err)
	}
	tunnel, err := netlink.LinkByName(network.Name)
	if err != nil {
		t.Fatal(err)
	}
	address, _ := netlink.ParseAddr(share.TunGateway4)
	if err := netlink.AddrAdd(tunnel, address); err != nil || netlink.LinkSetUp(tunnel) != nil {
		t.Fatal(err)
	}
	if err := network.install(nil, linuxDNS{}); err != nil {
		t.Fatal(err)
	}
	// The killed worker's device goes with it; the rule, table and record stay.
	records := t.TempDir()
	if err := network.record(records); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkDel(tunnel); err != nil {
		t.Fatal(err)
	}
	if !linuxGuardLeft() {
		t.Fatal("the killed tunnel's guard was not reported")
	}
	live := exec.Command("sh", "-c", "sleep 30; true", "--linux-supervisor")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	reported := linuxGuardLeft()
	live.Process.Kill()
	live.Wait()
	if reported {
		t.Fatal("a running supervisor's guard was reported")
	}
	reapLinuxNetworks(records, linuxNetwork.cleanup)
	if linuxGuardLeft() {
		t.Fatal("the clear left the guard")
	}
	if exec.Command(linuxTool("nft"), "list", "table", "inet", network.Name).Run() == nil {
		t.Fatal("the clear left the DNS redirect")
	}
}

func TestLinuxReapsOnlyNetworksOfDeadSupervisors(t *testing.T) {
	directory := t.TempDir()
	// The trailing argument becomes $0, giving the shell a supervisor command line.
	live := exec.Command("sh", "-c", "sleep 30; true", "--linux-supervisor")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { live.Process.Kill(); live.Wait() }()
	dead := exec.Command("sh", "-c", "true", "--linux-supervisor")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	write := func(name string, record linuxNetworkRecord) {
		data, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(directory+"/"+name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	network := func(name string) linuxNetwork {
		return linuxNetwork{Name: name, Table: 12001, Priority: 12001, Mark: 0x52562ee1, DNSPort: 35123}
	}
	write("rv000000000001.json", linuxNetworkRecord{network("rv000000000001"), live.Process.Pid})
	write("rv000000000002.json", linuxNetworkRecord{network("rv000000000002"), dead.Process.Pid})
	write("rv00000000000x.json", linuxNetworkRecord{network("rv00000000000x"), dead.Process.Pid})
	var released []string
	reapLinuxNetworks(directory, func(network linuxNetwork) error {
		released = append(released, network.Name)
		return nil
	})
	if !reflect.DeepEqual(released, []string{"rv000000000002"}) {
		// LNX-1 failed here once in a full container run; say which supervisor looked wrong.
		cmdline := func(pid int) string {
			data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
			return fmt.Sprintf("%q (%v)", data, err)
		}
		t.Fatalf("released %v; live %d: %s; dead %d: %s", released,
			live.Process.Pid, cmdline(live.Process.Pid), dead.Process.Pid, cmdline(dead.Process.Pid))
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 || entries[0].Name() != "rv000000000001.json" {
		t.Fatalf("remaining records: %v %v", entries, err)
	}
}

func TestLinuxIgnoresWindowsIconWorkaroundWithoutMutatingSettings(t *testing.T) {
	policy := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0", "::/0"}, HideVPNIcon: true}
	routes, err := share.WindowsRoutes(linuxPolicy(policy))
	if err != nil {
		t.Fatal(err)
	}
	// The Windows workaround leaves out 0.0.0.0/8; Linux keeps routing it, and the policy is not changed.
	covered := false
	for _, route := range routes {
		covered = covered || route.Contains(netip.MustParseAddr("0.1.2.3"))
	}
	if !covered || !policy.HideVPNIcon {
		t.Fatalf("Linux routes/settings: %v %+v", routes, policy)
	}
}

func TestLinuxProbeCannotCreateTunnelOrUsePrivilegedFiles(t *testing.T) {
	httpFixture := `{"log":{"loglevel":"none"},"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":18091}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["198.18.77.2/32","2001:db8:77::2/128","192.0.2.2/32"]}]}}]}`
	httpConfig, err := linuxProbeConfig(httpFixture)
	if err != nil {
		t.Fatal("HTTP probe graph: ", err)
	}
	var httpGraph struct{ Inbounds []struct{ Protocol string } }
	if json.Unmarshal([]byte(httpConfig), &httpGraph) != nil || len(httpGraph.Inbounds) != 1 || httpGraph.Inbounds[0].Protocol != "http" {
		t.Fatal("HTTP probe gained a validation-only listener")
	}
	fixture := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	encoded, err := linuxProbeConfig(fixture)
	if err != nil {
		t.Fatal(err)
	}
	var config struct{ Inbounds []struct{ Protocol string } }
	if json.Unmarshal([]byte(encoded), &config) != nil || len(config.Inbounds) != 1 || config.Inbounds[0].Protocol != "socks" {
		t.Fatal("probe acquired extra listeners")
	}
	for _, raw := range []string{
		linuxConfigFixture,
		`{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":10890}],"outbounds":[{"protocol":"freedom"}]}`,
		`{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"protocol":"vless","streamSettings":{"tlsSettings":{"certificates":[{"keyFile":"/root/private"}]}}}]}`,
	} {
		if _, err := linuxProbeConfig(raw); err == nil {
			t.Fatal("unsafe probe accepted")
		}
	}
}

func TestLinuxFramingRejectsUnknownTrailingAndOversizedInput(t *testing.T) {
	for _, raw := range []string{`{"ready":true,"extra":true}`, `{"ready":true} {"ready":false}`} {
		var buffer bytes.Buffer
		_ = binary.Write(&buffer, binary.LittleEndian, uint32(len(raw)))
		buffer.WriteString(raw)
		var reply linuxReply
		if linuxReadFrame(&buffer, &reply) == nil {
			t.Fatal("ambiguous privileged frame accepted")
		}
	}
	for _, length := range []uint32{0, maxMessage + 1} {
		var buffer bytes.Buffer
		_ = binary.Write(&buffer, binary.LittleEndian, length)
		var reply linuxReply
		if linuxReadFrame(&buffer, &reply) == nil {
			t.Fatal("invalid frame size accepted")
		}
	}
	var buffer bytes.Buffer
	source := linuxCommand{Action: "start", assets: map[string][]byte{"geoip.dat": {1, 2, 3}, "geosite.dat": {4, 5}}}
	if linuxWriteCommand(&buffer, source) != nil {
		t.Fatal("write failed")
	}
	got, err := linuxReadCommand(&buffer)
	if err != nil || !reflect.DeepEqual(got.assets, source.assets) {
		t.Fatal("assets did not cross private pipe intact", err)
	}
	if _, err := io.ReadAll(&buffer); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxChildOwnerEOFReapsProcess(t *testing.T) {
	command := exec.Command(os.Args[0], "-test.run=^TestLinuxChildFixture$")
	command.Env = append(os.Environ(), "ELARNI_LINUX_CHILD_FIXTURE=1")
	child, err := startLinuxChild(command, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer child.stop()
	reply, err := child.request(linuxCommand{Action: "start"}, 3*time.Second)
	if err != nil || !reply.Ready {
		t.Fatal("fixture did not start", err)
	}
	if child.stop() != nil {
		t.Fatal("child survived owner EOF")
	}
	select {
	case <-child.done:
	case <-time.After(time.Second):
		t.Fatal("unreaped child")
	}
}
func TestLinuxChildFixture(t *testing.T) {
	if os.Getenv("ELARNI_LINUX_CHILD_FIXTURE") != "1" {
		return
	}
	if _, err := linuxReadCommand(os.Stdin); err != nil {
		os.Exit(2)
	}
	if linuxWriteFrame(os.Stdout, linuxReply{Ready: true}) != nil {
		os.Exit(3)
	}
	_, err := linuxReadCommand(os.Stdin)
	if err == nil {
		os.Exit(4)
	}
	os.Exit(0)
}

// Regression: a failed nft delete left the DNS redirect, but cleanup still deleted
// every rule, so staleVPNGuard reported nothing and lookups stayed broken.
func TestLinuxCleanupKeepsTheMarkerWhileTheRedirectMayRemain(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Table: 12001, Priority: 12001, Mark: 0x52562ee1}
	other := linuxNetwork{Name: "rv0123456789cd", Table: 12002, Priority: 12002, Mark: 0x52562ee2}
	marker, policy := *network.markerRule(netlink.FAMILY_V4), *network.rule(netlink.FAMILY_V6)
	foreign := *network.rule(netlink.FAMILY_V4)
	foreign.Protocol = 0
	rules := []netlink.Rule{marker, policy, *other.markerRule(netlink.FAMILY_V4), foreign}
	if got := network.staleRules(rules, false); !reflect.DeepEqual(got, []netlink.Rule{marker, policy}) {
		t.Fatalf("a full cleanup deletes %v", got)
	}
	if got := network.staleRules(rules, true); !reflect.DeepEqual(got, []netlink.Rule{policy}) {
		t.Fatalf("with the redirect left, cleanup deletes %v", got)
	}
}

// During a restart two networks of one supervisor share its mark: the old one is cleaned
// up once the new one is in, and must leave the new one's rules.
func TestLinuxCleanupLeavesAnotherNetworkWithItsMark(t *testing.T) {
	old := linuxNetwork{Name: "rv0123456789ab", Table: 12001, Priority: 12001, Mark: 0x52562ee1}
	replacement := linuxNetwork{Name: "rv0123456789cd", Table: 12001 + linuxRulePriorities, Priority: 12001 + linuxRulePriorities, Mark: old.Mark}
	routes := []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.0.0.0/8")}
	var rules, own []netlink.Rule
	for _, network := range []linuxNetwork{old, replacement} {
		rules = append(rules, *network.markerRule(netlink.FAMILY_V4))
		for _, rule := range network.policyRules(netlink.FAMILY_V4, routes, nil) {
			rules = append(rules, *rule)
		}
		if network == old {
			own = append([]netlink.Rule{}, rules...)
		}
	}
	if got := old.staleRules(rules, false); !reflect.DeepEqual(got, own) {
		t.Fatalf("cleanup of the old network deletes %d rules, want its own %d", len(got), len(own))
	}
	if got := replacement.staleRules(rules, false); !reflect.DeepEqual(got, rules[len(own):]) {
		t.Fatalf("cleanup of the new network deletes %d rules, want its own %d", len(got), len(rules)-len(own))
	}
}

// A new network keeps its rules' priorities clear of every other network's, on both
// sides, or the cleanup above could not tell them apart.
func TestLinuxNetworkPrioritiesStayClearOfOtherNetworks(t *testing.T) {
	network := linuxNetwork{Table: 20000, Priority: 20000, Mark: 0x52564e20}
	at := func(priority, table int) []netlink.Rule {
		rule := netlink.NewRule()
		rule.Priority, rule.Table = priority, table
		return []netlink.Rule{*rule}
	}
	for _, test := range []struct {
		priority, table int
		free            bool
	}{
		{20000 - linuxRulePriorities, 254, true}, {20000 - linuxRulePriorities + 1, 254, false}, {20000, 254, false},
		{20000 + linuxRulePriorities - 1, 254, false}, {20000 + linuxRulePriorities, 254, true}, {100, 20000, false}, {32766, 254, true},
	} {
		if got := network.free(at(test.priority, test.table)); got != test.free {
			t.Errorf("with a rule at priority %d for table %d: free %v, want %v", test.priority, test.table, got, test.free)
		}
	}
}

// The Linux C1 producer compares the route marked sockets take; the lookup must work
// with a mark, without privileges, or route moves are never noticed.
func TestLinuxPhysicalPathFollowsTheMarkedRoute(t *testing.T) {
	routes, err := netlink.RouteGet(net.ParseIP("192.0.2.1"))
	if err != nil || len(routes) == 0 {
		t.Skip("no IPv4 route on this host:", err)
	}
	path := linuxPhysicalPath(0x52562ee1) // no rule matches the mark, so the main table answers
	if want := (linuxRoute{routes[0].LinkIndex, routes[0].Gw.String(), routes[0].Src.String()}); path[0] != want || want.link == 0 {
		t.Fatalf("marked path %+v, want %+v", path[0], want)
	}
}
