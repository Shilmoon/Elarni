//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport/internet"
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

// A tunnel with rule sets for its backup servers (xray/rule_sets.go) captures the system's DNS
// under each of them as under its own rules: the first rule of every rule set takes the
// listeners added here to the outbound renamed here, and that outbound's settings in a rule
// set follow its name.
func TestLinuxTunnelCapturesDNSUnderEveryRuleSet(t *testing.T) {
	fixture := func(dnsOutbounds map[string]any) []byte {
		var config map[string]any
		if err := json.Unmarshal([]byte(linuxConfigFixture), &config); err != nil {
			t.Fatal(err)
		}
		set := map[string]any{"name": "other", "members": []any{"direct"},
			"routing": map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}}},
			"dns":     map[string]any{"servers": []any{"192.0.2.63"}}}
		if dnsOutbounds != nil {
			set["dnsOutbounds"] = dnsOutbounds
		}
		config["elarniRuleSets"] = map[string]any{"sets": []any{set}}
		raw, err := json.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, noIPv6 := range []bool{false, true} {
		network := linuxNetwork{Name: "rv0123456789ab", DNSPort: 35123, NoIPv6: noIPv6}
		encoded, err := linuxTunnelConfig(fixture(nil), network, nil)
		if err != nil {
			t.Fatal(err)
		}
		var config struct {
			Routing struct{ Rules []map[string]any }
			Sets    struct {
				Sets []struct {
					Routing      struct{ Rules []map[string]any }
					DNSOutbounds map[string]map[string]any `json:"dnsOutbounds"`
				}
			} `json:"elarniRuleSets"`
		}
		if err := json.Unmarshal(encoded, &config); err != nil {
			t.Fatal(err)
		}
		own, set := config.Routing.Rules[0], config.Sets.Sets[0]
		if own["outboundTag"] != "elarni-linux-dns" || len(own["inboundTag"].([]any)) < 2 {
			t.Fatalf("IPv6 off %t: the tunnel's own DNS rule %v", noIPv6, own)
		}
		if len(set.Routing.Rules) != 2 || !reflect.DeepEqual(set.Routing.Rules[0], own) || set.Routing.Rules[1]["outboundTag"] != "direct" {
			t.Errorf("IPv6 off %t: the rule set's rules %v, the tunnel's DNS rule %v", noIPv6, set.Routing.Rules, own)
		}
		if settings := set.DNSOutbounds["elarni-linux-dns"]; len(set.DNSOutbounds) != 1 || settings["address"] != "192.0.2.63" {
			t.Errorf("IPv6 off %t: the rule set's DNS outbounds %v", noIPv6, set.DNSOutbounds)
		}
	}
	// The outbound named here takes no settings from the caller.
	network := linuxNetwork{Name: "rv0123456789ab", DNSPort: 35123}
	if _, err := linuxTunnelConfig(fixture(map[string]any{"elarni-linux-dns": map[string]any{"address": "192.0.2.9"}}), network, nil); err == nil || err.Error() != "invalid_vpn_config" {
		t.Errorf("settings for elarni-linux-dns: %v, want invalid_vpn_config", err)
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
	// The FakeDNS and tunnel DNS ranges join every custom list, so the guard covers them too.
	if fmt.Sprint(got) != "[10.0.0.0/8 198.18.0.0/15 198.51.100.252/30 2001:db8::/32 fc00::/18 fd76:6f75:7465::/126]" {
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
		`add rule inet rv0123456789ab inbound ct mark { 0, 1381367811 } ct direction reply iifname != { "lo", "rv0123456789ab" } meta mark 0 fib daddr type != local meta mark set 1381379809`,
		"add chain inet rv0123456789ab inbound_reply { type route hook output priority mangle; policy accept; }",
		`add rule inet rv0123456789ab inbound_reply ct state new ct mark 0 ct mark set 1381367810 comment "elarni inbound_reply"`,
		"add rule inet rv0123456789ab inbound_reply ct mark 1381367809 meta mark 0 meta mark set 1381379809",
		"add rule inet rv0123456789ab inbound_reply ct mark { 0, 1381367811 } ct direction reply meta mark 0 meta mark set 1381379809",
	}
	for _, protected := range [][]netip.Prefix{nil, {netip.MustParsePrefix("0.0.0.0/0")}} {
		script := network.firewall(protected, true, linuxDNS{})
		if got := chains(script); !reflect.DeepEqual(got, want) {
			t.Fatalf("inbound rules:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// Every rule keyed on the reply direction is limited to connections older than the firewall:
		// no tag, or the one a per-app gate's chains gave them, which outlives that table.
		if strings.Count(script, "ct direction reply") != 2 || strings.Count(script, fmt.Sprintf("ct mark { 0, %d } ct direction reply", linuxOlderFlow)) != 2 {
			t.Fatalf("a reply-direction rule is not limited to older connections:\n%s", script)
		}
		// Replies are marked only where the setting asks for it. (dns tags only exempt UDP:53 flows with linuxExemptDNSFlow.)
		if without := network.firewall(protected, false, linuxDNS{}); strings.Contains(without, "inbound") ||
			strings.Contains(without, strconv.Itoa(linuxInboundFlow)) ||
			strings.Contains(without, strconv.Itoa(linuxSeenFlow)) ||
			strings.Contains(without, strconv.Itoa(linuxOlderFlow)) {
			t.Fatalf("inbound replies are marked without the setting:\n%s", without)
		}
	}
	// Each tag is one of Elarni's own values, not the mark of any network.
	for _, tag := range []uint32{linuxInboundFlow, linuxSeenFlow, linuxOlderFlow, linuxExemptDNSFlow} {
		if table := tag &^ 0x52560000; tag&0xffff0000 != 0x52560000 || table >= 12000 && table < 28000 {
			t.Errorf("tag %#x can be a network's mark", tag)
		}
	}
}

// 145.4: the keeper looks for the one marker rule of each chain, so a flushed table or a removed
// chain is put back; the marker is the rule the chain begins with.
func TestLinuxFirewallMarksEachChain(t *testing.T) {
	for _, test := range []struct {
		protected []netip.Prefix
		inbound   bool
		keepOlder bool
		want      []string
	}{
		{nil, false, false, []string{"elarni dns", "elarni dns_guard"}},
		{[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, false, false, []string{"elarni dns", "elarni dns_guard", "elarni guard", "elarni forward_guard"}},
		{[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, true, false, []string{"elarni inbound", "elarni inbound_reply", "elarni dns", "elarni dns_guard", "elarni guard", "elarni forward_guard"}},
		{nil, false, true, []string{"elarni older_in", "elarni older", "elarni older_rp", "elarni dns", "elarni dns_guard"}},
		{[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, true, true, []string{"elarni inbound", "elarni inbound_reply", "elarni older_in", "elarni older", "elarni older_rp", "elarni dns", "elarni dns_guard", "elarni guard", "elarni forward_guard"}},
	} {
		network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123, KeepOlder: test.keepOlder}
		script := network.firewall(test.protected, test.inbound, linuxDNS{})
		if got := firewallMarkers(script); !reflect.DeepEqual(got, test.want) {
			t.Errorf("markers of %v %v %v: %q, want %q", test.protected, test.inbound, test.keepOlder, got, test.want)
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

// F-09: with a per-app gate, a TCP connection this host had open before the firewall keeps the
// network it was opened on, as on Windows; one that begins while the firewall is in, from either
// side, keeps the way the policy rule gives it. Without a gate the firewall is what it was, and
// with one only these chains are added: answerInbound's rules stay as they are.
func TestLinuxFirewallKeepsOlderConnectionsOnlyWithAPerAppGate(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	older := network
	older.KeepOlder = true
	want := strings.Join([]string{
		// After answerInbound's inbound chain (mangle), which tags first when that setting is on.
		"add chain inet rv0123456789ab older_in { type filter hook prerouting priority mangle + 1; policy accept; }",
		`add rule inet rv0123456789ab older_in meta l4proto tcp ct mark 0 tcp flags & (syn | ack) == syn ct mark set 1381367810 comment "elarni older_in"`,
		// Before answerInbound's inbound_reply chain (mangle), which would tag a mid-stream pickup as new.
		"add chain inet rv0123456789ab older { type route hook output priority mangle - 1; policy accept; }",
		`add rule inet rv0123456789ab older meta l4proto tcp ct mark 0 tcp flags & (syn | ack) == syn ct mark set 1381367810 comment "elarni older"`,
		"add rule inet rv0123456789ab older meta l4proto tcp ct mark 0 ct mark set 1381367811",
		// 200.1: only a connection the mover left outside the tunnel takes the core's mark.
		"add set inet rv0123456789ab older4 { type ipv4_addr . inet_service . ipv4_addr . inet_service; }",
		`add rule inet rv0123456789ab older ct mark 1381367811 meta mark 0 oifname "rv0123456789ab" ip saddr != 198.51.100.252/30 ip saddr . tcp sport . ip daddr . tcp dport @older4 meta mark set 1381379809`,
		"add set inet rv0123456789ab older6 { type ipv6_addr . inet_service . ipv6_addr . inet_service; }",
		`add rule inet rv0123456789ab older ct mark 1381367811 meta mark 0 oifname "rv0123456789ab" ip6 saddr != fd76:6f75:7465::/126 ip6 saddr . tcp sport . ip6 daddr . tcp dport @older6 meta mark set 1381379809`,
		"add chain inet rv0123456789ab older_rp { type filter hook prerouting priority raw - 1; policy accept; }",
		`add rule inet rv0123456789ab older_rp iifname != { "lo", "rv0123456789ab" } meta mark 0 meta l4proto tcp tcp flags & syn == 0 ip6 daddr . tcp dport . ip6 saddr . tcp sport @older6 meta mark set 1381379809 comment "elarni older_rp"`,
	}, "\n") + "\n"
	for _, protected := range [][]netip.Prefix{nil, {netip.MustParsePrefix("0.0.0.0/0")}} {
		for _, answerInbound := range []bool{false, true} {
			without, with := network.firewall(protected, answerInbound, linuxDNS{}), older.firewall(protected, answerInbound, linuxDNS{})
			// Without a gate the older tag is only matched, by answerInbound's two reply rules: an
			// earlier tunnel with a gate may have left it on a connection.
			replies := 0
			if answerInbound {
				replies = 2
			}
			if strings.Contains(without, "older") || strings.Count(without, "1381367811") != replies ||
				strings.Count(without, "ct mark { 0, 1381367811 } ct direction reply") != replies {
				t.Fatalf("older connections are kept without a per-app gate (answerInbound %t):\n%s", answerInbound, without)
			}
			if strings.Count(with, want) != 1 || strings.Replace(with, want, "", 1) != without {
				t.Fatalf("with a per-app gate (answerInbound %t, guard %v):\n%s\nwant the firewall without one and:\n%s", answerInbound, protected, with, want)
			}
		}
	}
	// The tunnel's own addresses are the gateways the core gives its interface.
	for _, gateway := range []string{share.TunGateway4, share.TunGateway6} {
		if prefix := netip.MustParsePrefix(gateway).Masked().String(); !strings.Contains(want, " saddr != "+prefix+" ") {
			t.Errorf("the tunnel's addresses %s are not left out", prefix)
		}
	}
}

// 200.1: the older sets hold what the mover left outside the tunnel, as the packets this host sends
// on it carry them: its own address and port, then its peer's. A dual-stack socket's IPv4
// connection is an IPv4 one; a zone, a repeat and a family mix are left out. Install and a restore
// write them with the firewall, a pass replaces them in one transaction.
func TestLinuxOlderSetsHoldTheConnectionsTheMoverLeftOutside(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123, KeepOlder: true}
	connection := func(local, remote string) xnet.TCPConnection {
		return xnet.TCPConnection{Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote)}
	}
	got := network.olderElements([]xnet.TCPConnection{
		connection("192.0.2.2:50000", "203.0.113.9:443"),
		connection("[::ffff:192.0.2.2]:22", "[::ffff:198.51.100.7]:61000"),
		connection("[2001:db8::2]:50001", "[2001:db8:5::1]:443"),
		connection("[fe80::1%eth0]:50002", "[fe80::2%eth0]:22"),
		connection("192.0.2.2:50000", "203.0.113.9:443"),
		connection("[::ffff:192.0.2.2]:50003", "[2001:db8:5::1]:443"),
	})
	want := "add element inet rv0123456789ab older4 { 192.0.2.2 . 50000 . 203.0.113.9 . 443, 192.0.2.2 . 22 . 198.51.100.7 . 61000 }\n" +
		"add element inet rv0123456789ab older6 { 2001:db8::2 . 50001 . 2001:db8:5::1 . 443, fe80::1 . 50002 . fe80::2 . 22 }\n"
	if got != want {
		t.Fatalf("elements:\n%s\nwant:\n%s", got, want)
	}
	if got := network.olderElements(nil); got != "" {
		t.Fatalf("no connections gave %q", got)
	}
	// Without KeepOlder there are no sets to write.
	if err := (linuxNetwork{Name: network.Name}).keepOlder([]xnet.TCPConnection{connection("192.0.2.2:50000", "203.0.113.9:443")}); err != nil {
		t.Fatal(err)
	}
}

// 200.3: with a strict IPv4 reverse-path filter a kept connection's replies are dropped, as their
// route points into the tunnel, so KeepOlder stays off. The kernel takes the higher of all's and the
// interface's value: 2 (loose) on either side is not strict, 1 is unless the other side is 2.
func TestLinuxStrictReversePathTakesTheHigherValue(t *testing.T) {
	for _, test := range []struct {
		all, iface string
		want       bool
	}{
		{"0\n", "0\n", false},
		{"1\n", "0\n", true},
		{"0\n", "1\n", true},
		{"1\n", "1\n", true},
		{"2\n", "1\n", false},
		{"1\n", "2\n", false},
		{"0\n", "2\n", false},
		{"", "0\n", true},
		{"0\n", "unreadable", true},
	} {
		read := func(path string) ([]byte, error) {
			value := map[string]string{"/proc/sys/net/ipv4/conf/all/rp_filter": test.all, "/proc/sys/net/ipv4/conf/eth0/rp_filter": test.iface}[path]
			if value == "unreadable" {
				return nil, os.ErrPermission
			}
			return []byte(value), nil
		}
		if got := linuxStrictReversePath(read, []string{"eth0"}); got != test.want {
			t.Errorf("all %q, eth0 %q: strict %t, want %t", test.all, test.iface, got, test.want)
		}
	}
	// A name that is no interface's counts as strict; a VLAN's name, with a dot, is read.
	read := func(path string) ([]byte, error) {
		if path == "/proc/sys/net/ipv4/conf/eth0.5/rp_filter" {
			return []byte("1\n"), nil
		}
		return []byte("0\n"), nil
	}
	for iface, want := range map[string]bool{"": true, "..": true, "../all": true, "eth0.5": true, "eth0.6": false} {
		if got := linuxStrictReversePath(read, []string{iface}); got != want {
			t.Errorf("interface %q: strict %t, want %t", iface, got, want)
		}
	}
	// Regression (stress run 2026-12-01 + review): with no IPv4 routes (IPv6-only host) the list is
	// empty and IPv4 rp_filter cannot drop kept connections, even when all=1. A link whose
	// per-interface rp_filter file does not exist (removed concurrently or non-IPv4) is skipped,
	// while any other read error (such as EACCES) still fails closed.
	for _, test := range []struct {
		all    string
		ifaces map[string]string
		want   bool
	}{
		{"0\n", map[string]string{"eth0": "2\n", "wlan0": "0\n"}, false},
		{"2\n", map[string]string{"eth0": "1\n", "wlan0": "1\n"}, false},
		{"0\n", map[string]string{"eth0": "2\n", "wlan0": "1\n"}, true},
		{"1\n", map[string]string{"eth0": "0\n", "wlan0": "2\n"}, true},
		{"0\n", map[string]string{}, false},
		{"1\n", map[string]string{}, false},
		{"0\n", map[string]string{"eth0": "0\n", "can0": "enoent"}, false},
		{"0\n", map[string]string{"eth0": "0\n", "eth1": "eacces"}, true},
	} {
		read := func(path string) ([]byte, error) {
			if path == "/proc/sys/net/ipv4/conf/all/rp_filter" {
				return []byte(test.all), nil
			}
			for name, value := range test.ifaces {
				if path == "/proc/sys/net/ipv4/conf/"+name+"/rp_filter" {
					switch value {
					case "enoent":
						return nil, os.ErrNotExist
					case "eacces":
						return nil, os.ErrPermission
					default:
						return []byte(value), nil
					}
				}
			}
			return nil, os.ErrNotExist
		}
		names := []string{}
		for name := range test.ifaces {
			names = append(names, name)
		}
		if got := linuxStrictReversePath(read, names); got != test.want {
			t.Errorf("all %q, interfaces %v: strict %t, want %t", test.all, test.ifaces, got, test.want)
		}
	}
}

// Review regressions:
//  1. dns_guard must match only the original direction so a local DNS server's replies to a client
//     that sent from source port 53 are not dropped.
//  2. Claim-mode conntrack cleanup must spare exempt lookups (the core's marked lookups,
//     systemd-resolved's upstream queries, and lookups through another active VPN) while still
//     clearing stale physical lookups and lookups whose other VPN went away.
func TestLinuxDNSGuardDirectionAndExemptFlowMatching(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123}
	script := network.firewall(nil, false, linuxDNS{})
	wantGuard := "add rule inet rv0123456789ab dns_guard udp dport 53 ct direction original ct status & dnat == 0 drop\n"
	if !strings.Contains(script, wantGuard) {
		t.Fatalf("dns_guard missing original-direction filter:\n%s", script)
	}
	wantExempt := fmt.Sprintf("add rule inet rv0123456789ab dns meta mark %d udp dport 53 ct mark set %d return comment \"elarni dns\"\n", network.Mark, linuxExemptDNSFlow)
	if !strings.Contains(script, wantExempt) {
		t.Fatalf("dns chain missing exempt UDP:53 ct mark rule:\n%s", script)
	}

	_, local4, _ := net.ParseCIDR("10.98.0.1/32")
	flow := func(dst string, revIP string, revPort uint16, mark uint32) *netlink.ConntrackFlow {
		return &netlink.ConntrackFlow{
			Forward: netlink.IPTuple{Protocol: unix.IPPROTO_UDP, SrcIP: net.ParseIP("10.98.0.1"), SrcPort: 40000, DstIP: net.ParseIP(dst), DstPort: 53},
			Reverse: netlink.IPTuple{Protocol: unix.IPPROTO_UDP, SrcIP: net.ParseIP(revIP), SrcPort: revPort, DstIP: net.ParseIP("10.98.0.1"), DstPort: 40000},
			Mark:    mark,
		}
	}
	stalePhysical := flow("10.98.0.53", "10.98.0.53", 53, 0)
	redirected := flow("10.98.0.53", "127.0.0.1", 35123, 0)
	exemptMarked := flow("10.98.0.53", "10.98.0.53", 53, linuxExemptDNSFlow)
	loopbackResolver := flow("127.0.0.2", "127.0.0.2", 53, 0)
	otherVPN := flow("10.99.0.53", "10.99.0.53", 53, 0)

	cleanup := linuxDNSFlows{local: []*net.IPNet{local4}, port: 35123, claim: false}
	if !cleanup.MatchConntrackFlow(redirected) {
		t.Error("cleanup should delete redirected DNS flows")
	}
	for name, f := range map[string]*netlink.ConntrackFlow{
		"stalePhysical": stalePhysical, "exemptMarked": exemptMarked, "loopback": loopbackResolver, "otherVPN": otherVPN,
	} {
		if cleanup.MatchConntrackFlow(f) {
			t.Errorf("cleanup should leave %s untouched", name)
		}
	}

	claimWithWG := linuxDNSFlows{
		local:           []*net.IPNet{local4},
		port:            35123,
		claim:           true,
		throughOtherVPN: func(_, dst net.IP) bool { return dst.Equal(net.ParseIP("10.99.0.53")) },
	}
	if !claimWithWG.MatchConntrackFlow(stalePhysical) {
		t.Error("claim should delete stale unredirected physical DNS flows")
	}
	for name, f := range map[string]*netlink.ConntrackFlow{
		"redirected": redirected, "exemptMarked": exemptMarked, "loopback": loopbackResolver, "activeOtherVPN": otherVPN,
	} {
		if claimWithWG.MatchConntrackFlow(f) {
			t.Errorf("claim should spare %s", name)
		}
	}

	claimWithoutWG := linuxDNSFlows{local: []*net.IPNet{local4}, port: 35123, claim: true}
	if !claimWithoutWG.MatchConntrackFlow(otherVPN) {
		t.Error("claim should delete flows whose other VPN device left")
	}
}

// Review of the stress-run fix: without an IPv4 default path every interface that was up counted,
// so a strict one with only IPv6 turned keeping off for a loose IPv4 uplink. Only the interfaces
// of IPv4 routes count, of any table but the local one and the tunnel's.
func TestLinuxKeptInterfacesAreThoseOfIPv4RoutesInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	const tunnel, table = "rvtunnel", 12345
	for _, link := range []struct {
		name, address string
		up            bool
		table         int
	}{
		{"uplink", "10.98.0.1/24", true, 0}, // only a specific route, no default
		{"v6only", "fd11::1/128", true, 0},
		{"down9", "10.97.0.1/24", false, 0},
		{"other", "10.96.0.1/32", true, 200}, // another VPN's table
		{tunnel, "10.95.0.1/24", true, 0},
		{"intable", "10.94.0.1/32", true, table},
	} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = link.name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		created, err := netlink.LinkByName(link.name)
		if err != nil {
			t.Fatal(err)
		}
		address, _ := netlink.ParseAddr(link.address)
		address.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(created, address); err != nil {
			t.Fatal(link.name, err)
		}
		if link.up {
			if err := netlink.LinkSetUp(created); err != nil {
				t.Fatal(link.name, err)
			}
		}
		if link.table != 0 {
			_, destination, _ := net.ParseCIDR("0.0.0.0/0")
			if err := netlink.RouteAdd(&netlink.Route{Dst: destination, LinkIndex: created.Attrs().Index, Table: link.table, Scope: netlink.SCOPE_LINK}); err != nil {
				t.Fatal(link.name, err)
			}
		}
	}
	got := linuxKeptInterfaces(0x52560000|table, tunnel, table)
	slices.Sort(got)
	if want := []string{"other", "uplink"}; !slices.Equal(got, want) {
		t.Fatalf("kept interfaces %v, want %v", got, want)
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

// The tunnel's DNS listeners take TCP and UDP on 127.0.0.1 and ::1. A port was picked by TCP on 127.0.0.1
// alone, so a program's socket on one of the others failed the start of the VPN.
func TestLinuxDNSPortIsFreeForEveryListener(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	if lo, err := netlink.LinkByName("lo"); err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	// The kernel then has two ports to pick from.
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_local_port_range", []byte("40000 40001"), 0); err != nil {
		t.Skip("the port range is read-only:", err)
	}
	for _, holder := range []struct {
		network, address string
		ipv6             bool
	}{{"udp4", "127.0.0.1", false}, {"udp4", "0.0.0.0", false}, {"udp6", "[::1]", true}, {"tcp6", "[::1]", true}} {
		if holder.ipv6 && !linuxIPv6() {
			t.Log("NOT TESTED without IPv6:", holder.network)
			continue
		}
		for taken := 40000; taken <= 40001; taken++ {
			address := fmt.Sprintf("%s:%d", holder.address, taken)
			var held io.Closer
			var err error
			if strings.HasPrefix(holder.network, "udp") {
				held, err = net.ListenPacket(holder.network, address)
			} else {
				held, err = net.Listen(holder.network, address)
			}
			if err != nil {
				t.Fatal(err)
			}
			for range 20 {
				if port, err := linuxDNSPort(false); err != nil || port != 80001-taken {
					t.Errorf("%s %s is taken: port %d, %v", holder.network, address, port, err)
					break
				}
			}
			// Without IPv6 nothing listens on ::1.
			if port, err := linuxDNSPort(true); err != nil || !holder.ipv6 && port == taken {
				t.Errorf("%s %s is taken, no IPv6: port %d, %v", holder.network, address, port, err)
			}
			held.Close()
		}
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

// D1 of the stress run 2026-12-01 and its review: the DNS redirect is NAT, decided at a flow's first
// packet, so a socket that keeps asking keeps the path of its first lookup. Each kept socket here
// asked before the firewall, beside a firewall that has conntrack on: until its entry is gone the
// guard drops its lookups instead of letting them out (also while the table was missing, or
// through a device that is no other VPN's any more); then they reach the tunnel, IPv6 and a
// source the computer owns by a local route too. A loopback resolver's own translation survives,
// and after a stop, also of a table someone else deleted, the lookups go out again.
func TestLinuxKeptDNSSocketsFollowTheRedirectInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	if network.NoIPv6 {
		t.Skip("IPv6 is off")
	}
	defer network.cleanup()
	// Links that carry nothing; a counter sees what leaves through them.
	for name, addresses := range map[string][]string{"eth9": {"10.98.0.1/24", "fd98::1/64"}, "wg9": {"10.99.0.1/24"}} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			parsed, _ := netlink.ParseAddr(address)
			parsed.Flags = unix.IFA_F_NODAD
			if err := netlink.AddrAdd(link, parsed); err != nil {
				t.Fatal(name, address, err)
			}
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(name, err)
		}
	}
	// AnyIP: the computer owns 10.214.0.0/24 by a local route, without an address on a link.
	_, anyIP, _ := net.ParseCIDR("10.214.0.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: anyIP, LinkIndex: lo.Attrs().Index, Table: unix.RT_TABLE_LOCAL, Type: unix.RTN_LOCAL, Scope: netlink.SCOPE_HOST}); err != nil {
		t.Fatal(err)
	}
	// Conntrack on before Connect, as with ufw, firewalld or Docker; and a loopback resolver with a
	// translation of its own, which the redirect leaves alone.
	if err := nft("add table inet fixture\n" +
		"add counter inet fixture eth9\nadd counter inet fixture wg9\n" +
		"add chain inet fixture out { type filter hook output priority 0; policy accept; }\n" +
		"add rule inet fixture out ct state new accept\n" +
		"add chain inet fixture post { type filter hook postrouting priority 100; policy accept; }\n" +
		"add rule inet fixture post oifname \"eth9\" udp dport 53 counter name \"eth9\"\n" +
		"add rule inet fixture post oifname \"wg9\" udp dport 53 counter name \"wg9\"\n" +
		"add table ip fixturenat\n" +
		"add chain ip fixturenat out { type nat hook output priority -110; policy accept; }\n" +
		"add rule ip fixturenat out ip daddr 127.0.0.2 udp dport 53 dnat to 127.0.0.2:14553\n"); err != nil {
		t.Fatal(err)
	}
	defer nft("delete table inet fixture\ndelete table ip fixturenat\n")
	left := func(link string) int {
		t.Helper()
		output, err := exec.Command(linuxTool("nft"), "list", "counter", "inet", "fixture", link).Output()
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(string(output[strings.Index(string(output), "packets"):]))
		count, err := strconv.Atoi(fields[1])
		if err != nil {
			t.Fatal(string(output))
		}
		return count
	}
	listen := func(network, address string) *net.UDPConn {
		t.Helper()
		conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	elarni4 := listen("udp4", fmt.Sprintf("127.0.0.1:%d", network.DNSPort))
	elarni6 := listen("udp6", fmt.Sprintf("[::1]:%d", network.DNSPort))
	type kept struct {
		conn     *net.UDPConn
		resolver string
	}
	sockets := map[string]kept{
		"ipv4":  {listen("udp4", "0.0.0.0:0"), "10.98.0.53:53"},
		"ipv6":  {listen("udp6", "[::]:0"), "[fd98::53]:53"},
		"anyip": {listen("udp4", "10.214.0.10:0"), "10.98.0.53:53"},
		"vpn":   {listen("udp4", "0.0.0.0:0"), "10.99.0.53:53"},
		"late4": {listen("udp4", "0.0.0.0:0"), "10.98.0.53:53"},
		"late6": {listen("udp6", "[::]:0"), "[fd98::53]:53"},
	}
	sent := 0
	// path sends one lookup from the kept socket and says where it went: "tunnel", a link, or
	// "dropped" (the guard's drop fails the send with EPERM).
	path := func(name string) string {
		t.Helper()
		socket := sockets[name]
		sent++
		query := fmt.Sprintf("%s %d", name, sent)
		eth9, wg9 := left("eth9"), left("wg9")
		if _, err := socket.conn.WriteToUDPAddrPort([]byte(query), netip.MustParseAddrPort(socket.resolver)); errors.Is(err, unix.EPERM) {
			return "dropped"
		} else if err != nil {
			t.Fatal(name, err)
		}
		elarni := elarni4
		if strings.HasPrefix(socket.resolver, "[") {
			elarni = elarni6
		}
		received := make([]byte, 64)
		elarni.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, _, err := elarni.ReadFromUDP(received); err == nil {
			if string(received[:n]) != query {
				t.Fatalf("the tunnel's DNS got %q, want %q", received[:n], query)
			}
			return "tunnel"
		}
		switch {
		case left("eth9") > eth9:
			return "eth9"
		case left("wg9") > wg9:
			return "wg9"
		}
		return "dropped"
	}
	expect := func(when string, want map[string]string) {
		t.Helper()
		for _, name := range slices.Sorted(maps.Keys(want)) {
			if got := path(name); got != want[name] {
				t.Errorf("%s: the %s socket's lookup went to %s, want %s", when, name, got, want[name])
			}
		}
	}
	expect("before the firewall", map[string]string{"ipv4": "eth9", "ipv6": "eth9", "anyip": "eth9", "vpn": "wg9"})
	dns := linuxDNS{others: []string{"wg9"}}
	if err := nft(network.firewall(nil, false, dns)); err != nil {
		t.Fatal(err)
	}
	expect("with the firewall, before the reset", map[string]string{"ipv4": "dropped", "ipv6": "dropped", "anyip": "dropped", "vpn": "wg9"})
	// The loopback resolver's lookup is in flight while the flows are reset: its answer arrives.
	resolver := listen("udp4", "127.0.0.2:14553")
	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.2:53")))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte("loopback")); err != nil {
		t.Fatal(err)
	}
	question := make([]byte, 64)
	resolver.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, asker, err := resolver.ReadFromUDPAddrPort(question)
	if err != nil {
		t.Fatal("the loopback resolver got no lookup:", err)
	}
	if err := network.forgetDNSFlows(true, dns); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.WriteToUDPAddrPort(question[:n], asker); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := client.Read(question); err != nil {
		t.Error("the loopback resolver's answer was lost to the reset:", err)
	}
	expect("after the reset", map[string]string{"ipv4": "tunnel", "ipv6": "tunnel", "anyip": "tunnel", "vpn": "wg9"})
	// wg9 is no VPN's device any more: its kept lookup is the tunnel's once its flow is reset.
	if err := nft(network.otherVPNUpdate(nil)); err != nil {
		t.Fatal(err)
	}
	dns.others = nil
	expect("after the other VPN left, before the reset", map[string]string{"vpn": "dropped"})
	if err := network.forgetDNSFlows(true, dns); err != nil {
		t.Fatal(err)
	}
	expect("after the other VPN left", map[string]string{"vpn": "tunnel"})
	// A firewall service deleted the table: new lookups go out until the keeper puts it back, and
	// the restore resets them. (A redirected socket's entry keeps its translation, which the kernel
	// applies again once a NAT chain is back.)
	if err := nft("delete table inet " + network.Name + "\n"); err != nil {
		t.Fatal(err)
	}
	expect("while the table is missing", map[string]string{"late4": "eth9", "late6": "eth9"})
	if err := network.restoreFirewall(nil, dns); err != nil {
		t.Fatal(err)
	}
	expect("after the restore", map[string]string{"ipv4": "tunnel", "ipv6": "tunnel", "late4": "tunnel", "late6": "tunnel"})
	// A stop after someone else deleted the table: the redirected lookups go out, not to a
	// listener that is gone.
	if err := nft("delete table inet " + network.Name + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := network.cleanup(); err != nil {
		t.Fatal(err)
	}
	expect("after the stop", map[string]string{"ipv4": "eth9", "ipv6": "eth9", "anyip": "eth9"})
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
	// Every chain the firewall can have: the guard, the inbound chains and those that keep older
	// connections too.
	network.KeepOlder, network.noZone = true, new(bool)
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
		{"delete chain inet " + network.Name + " older\n", firewallIncomplete},
		{"flush chain inet " + network.Name + " forward_guard\n", firewallIncomplete},
		{"delete chain inet " + network.Name + " dns_guard\n", firewallIncomplete},
		{"flush chain inet " + network.Name + " dns_zone\n", firewallIncomplete},
		{"flush ruleset\n", firewallMissing},
	} {
		if *network.noZone && strings.Contains(removal.script, "dns_zone") {
			t.Log("NOT TESTED, nft refuses a conntrack zone here:", removal.script)
			continue
		}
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
	// Without the zone the firewall is whole too, or every check would put it back again.
	defer func(real func(string) (string, error)) { nftWithOutput = real }(nftWithOutput)
	nftWithOutput = refuseZone(nftWithOutput)
	if err := nft("flush ruleset\n"); err != nil {
		t.Fatal(err)
	}
	if err := keeper.keep(now.Add(time.Second)); err != nil || strings.Contains(listing(), "dns_zone") || check() != firewallWhole {
		t.Fatalf("restore without the zone: %v, reported %d\n%s", err, check(), listing())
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

// refuseZone is an nft that has no memory for a conntrack zone.
func refuseZone(nft func(string) (string, error)) func(string) (string, error) {
	return func(script string) (string, error) {
		if strings.Contains(script, "zone set") {
			return "Cannot allocate memory", errors.New("vpn_firewall_failed")
		}
		return nft(script)
	}
}

// Whatever nft says of the zone, the firewall goes in without it, and the log says so once; a
// firewall that fails without it too fails with what nft said of that.
func TestLinuxFirewallGoesInWithoutARefusedZone(t *testing.T) {
	defer func(real func(string) (string, error)) { nftWithOutput = real }(nftWithOutput)
	network := linuxNetwork{Name: "rv0123456789ab", Mark: 0x52562ee1, DNSPort: 35123, noZone: new(bool)}
	var ran []string
	accept := func(script string) (string, error) { ran = append(ran, script); return "", nil }
	reject := func(string) (string, error) { return "Permission denied", errors.New("vpn_firewall_failed") }
	cursor := xray.LastLogSeq()
	for step, test := range []struct {
		nft            func(string) (string, error)
		detail         string
		noZone         bool
		applied, lines int
	}{
		{accept, "", false, 1, 0},
		{refuseZone(accept), "", true, 1, 1},
		{refuseZone(accept), "", true, 1, 1},
		{refuseZone(reject), "Permission denied", true, 0, 1},
		{accept, "", false, 1, 1},
	} {
		nftWithOutput, ran = test.nft, nil
		detail, err := network.applyFirewall("the firewall\n", linuxDNS{})
		lines := 0
		for _, entry := range xray.ReadLogs(cursor).Entries {
			if strings.Contains(entry.Text, "without its conntrack zone") && strings.Contains(entry.Text, "Cannot allocate memory") {
				lines++
			}
		}
		if detail != test.detail || (err != nil) != (test.detail != "") || *network.noZone != test.noZone || len(ran) != test.applied || lines != test.lines {
			t.Fatalf("step %d: %q, %v, noZone %v, applied %q, %d log lines", step, detail, err, *network.noZone, ran, lines)
		}
		if test.applied == 1 && strings.Contains(ran[0], "zone set") == test.noZone {
			t.Fatalf("step %d applied %q", step, ran[0])
		}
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

// linuxPaths are private namespaces that stand for the host, a remote client beyond its gateway, a
// container behind a forwarded port and what lies beyond the tunnel; root is needed, as above. The
// test's thread is left in the host's namespace.
type linuxPaths struct {
	client, container, beyond, host int
	// The tunnel's address on the host, and a peer beyond the tunnel, as the internet behind the
	// core; peer is a UDP socket of the peer.
	tunAddress, peerAddress netip.Addr
	peer                    *net.UDPConn
	enter                   func(namespace int)
	address                 func(name string, addresses ...string) int
	route                   func(link int, destination, via string)
	echo                    func(listen string)
	udp                     func(listen string) *net.UDPConn
	rpFilterOff             func(names ...string)
	// dial connects from the client's own address, 192.0.2.10, which only a default route reaches.
	dial     func(network, target string) (net.Conn, error)
	answers  func(connection net.Conn) error
	answered func(network, target string) error
	// tunnel puts in a network whose tunnel leads to the namespace beyond it, as tun0 there.
	// older, with keepOlder, are the connections the firewall keeps outside the tunnel from the
	// start, as the worker's xray.OpenedOutside.
	tunnel func(policy *share.WindowsRoutePolicy, keepOlder bool, older ...xnet.TCPConnection) (linuxNetwork, int)
	remove func(network linuxNetwork, index int)
}

func newLinuxPaths(t *testing.T) linuxPaths {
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
	tunnel := func(policy *share.WindowsRoutePolicy, keepOlder bool, older ...xnet.TCPConnection) (linuxNetwork, int) {
		network, err := reserveLinuxNetwork()
		if err != nil {
			t.Fatal(err)
		}
		network.KeepOlder = keepOlder
		if keepOlder {
			network.older = &linuxOlder{connections: older}
		}
		// TUN devices, as the core's: the rules that hide its address know it by that.
		tun := func(name string) *os.File {
			attrs := netlink.NewLinkAttrs()
			attrs.Name = name
			device := &netlink.Tuntap{LinkAttrs: attrs, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
			if err := netlink.LinkAdd(device); err != nil {
				t.Fatal(name, err)
			}
			return device.Fds[0]
		}
		carry := func(from, to *os.File) {
			defer from.Close()
			packet := make([]byte, 65536)
			for n, err := from.Read(packet); err == nil; n, err = from.Read(packet) {
				_, _ = to.Write(packet[:n])
			}
		}
		near := tun(network.Name)
		enter(beyond)
		beyondEnd := tun("tun0")
		go carry(near, beyondEnd)
		go carry(beyondEnd, near)
		far := address("tun0")
		route(far, netip.PrefixFrom(tunAddress, 30).Masked().String(), "")
		route(far, "10.9.0.0/24", tunAddress.String())
		enter(host)
		network.hideAddresses()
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
		if err := netlink.LinkDel(&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Index: index}}); err != nil {
			t.Fatal(err)
		}
		enter(beyond)
		if err := netlink.LinkDel(&netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Index: address("tun0")}}); err != nil {
			t.Fatal(err)
		}
		enter(host)
	}
	return linuxPaths{client: client, container: container, beyond: beyond, host: host,
		tunAddress: tunAddress, peerAddress: peerAddress, peer: peer,
		enter: enter, address: address, route: route, echo: echo, udp: udp, rpFilterOff: rpFilterOff,
		dial: dial, answers: answers, answered: answered, tunnel: tunnel, remove: remove}
}

// A server answers the connections that reach it from outside: without the mark their replies
// follow the policy rule into the tunnel.
func TestLinuxAnswersInboundConnectionsOutsideTheTunnel(t *testing.T) {
	paths := newLinuxPaths(t)
	enter, udp, dial, answers, answered, tunnel, remove := paths.enter, paths.udp, paths.dial, paths.answers, paths.answered, paths.tunnel, paths.remove
	container, host, tunAddress, peerAddress, peer := paths.container, paths.host, paths.tunAddress, paths.peerAddress, paths.peer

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
	network, index := tunnel(&share.WindowsRoutePolicy{IncludedRoutes: routes}, false)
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
	// The same with the chains a per-app gate adds, which keep the host's older TCP connections
	// outside the tunnel. They tag the early sessions as older ones, and the tag outlives their
	// table: a tunnel without a gate after them answers those sessions as it answers untagged ones.
	type inboundCase struct {
		share.WindowsRoutePolicy
		KeepOlder bool
		// AfterOlder names a case that follows the ones that tagged the early sessions.
		AfterOlder bool
	}
	for i, policy := range []inboundCase{
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true}, false, false},
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true, BlockWithoutVPN: true}, false, false},
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true}, true, false},
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true, BlockWithoutVPN: true}, true, false},
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true}, false, true},
		{share.WindowsRoutePolicy{IncludedRoutes: routes, AnswerInbound: true, BlockWithoutVPN: true}, false, true},
	} {
		network, index := tunnel(&policy.WindowsRoutePolicy, policy.KeepOlder)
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

// F-09: with a per-app gate, a TCP connection the host had open before the tunnel keeps the network
// it was opened on, as on Windows, and the core resets those of the programs the tunnel takes
// (moveOpenedConnections). Without one the policy rule sends its next packet into the tunnel, whose
// stack resets a connection it does not know: here the namespace beyond the tunnel has the client's
// address too, and its kernel resets it. What begins while the tunnel is up keeps the way the policy
// rule gives it.
func TestLinuxKeepsConnectionsOpenedBeforeAPerAppTunnel(t *testing.T) {
	paths := newLinuxPaths(t)
	enter, address, route, echo, dial, answers, answered := paths.enter, paths.address, paths.route, paths.echo, paths.dial, paths.answers, paths.answered
	// The client's own address: only the default route leads to it, so the tunnel takes it.
	const far = "192.0.2.10"
	enter(paths.client)
	echo(far + ":2227")
	echo(far + ":2228")
	enter(paths.beyond)
	address("lo", far+"/32")
	arrived := make(chan netip.Addr, 4)
	listener, err := net.Listen("tcp4", far+":2227")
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
			arrived <- connection.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			go func() {
				defer connection.Close()
				io.Copy(connection, connection)
			}()
		}
	}()
	enter(paths.host)
	open := func(target string) net.Conn {
		t.Helper()
		connection, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).Dial("tcp4", target)
		if err == nil {
			err = answers(connection)
		}
		if err != nil {
			t.Fatal(target, err)
		}
		t.Cleanup(func() { connection.Close() })
		return connection
	}
	// What beyond the tunnel answers the host's physical address goes back through the tunnel.
	tunnel := func(keepOlder bool, older ...xnet.TCPConnection) (linuxNetwork, int) {
		network, index := paths.tunnel(&share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0", "::/0"}}, keepOlder, older...)
		enter(paths.beyond)
		route(address("tun0"), "203.0.113.0/24", paths.tunAddress.String())
		enter(paths.host)
		return network, index
	}

	// Without a per-app gate, as before: the connection's next packet goes into the tunnel.
	before := open(far + ":2227")
	network, index := tunnel(false)
	if err := answers(before); !errors.Is(err, unix.ECONNRESET) {
		t.Fatalf("without a per-app gate, a connection opened before the tunnel: %v, want it reset beyond the tunnel", err)
	}
	paths.remove(network, index)

	// With one, the host's older connections keep the network they were opened on: one conntrack
	// followed from its start, one it picks up only once the tunnel is up, mid-stream, as on a host
	// where nothing used conntrack before the tunnel's firewall, and one the client opened, as an SSH
	// session. A reply means the client took it from the host's physical address.
	tracked := open(far + ":2227")
	if err := nft("add table inet untracked\n" +
		"add chain inet untracked out { type filter hook output priority raw; policy accept; }\n" +
		"add chain inet untracked in { type filter hook prerouting priority raw; policy accept; }\n" +
		"add rule inet untracked out tcp dport 2228 notrack\n" +
		"add rule inet untracked in tcp sport 2228 notrack\n"); err != nil {
		t.Fatal(err)
	}
	untracked := open(far + ":2228")
	// The first packet of it that conntrack sees is new, carries no SYN, and is tagged older.
	if err := nft("delete table inet untracked\n" +
		"add table inet pickup\n" +
		"add chain inet pickup out { type filter hook output priority filter; policy accept; }\n" +
		fmt.Sprintf("add rule inet pickup out tcp dport 2228 ct state new tcp flags & (syn | ack) == ack ct mark %d counter\n", linuxOlderFlow)); err != nil {
		t.Fatal(err)
	}
	session, err := dial("tcp4", "203.0.113.2:2222")
	if err == nil {
		err = answers(session)
	}
	if err != nil {
		t.Fatal("the client's session before the tunnel:", err)
	}
	defer session.Close()
	// 200.1: these three are the ones the mover left outside the tunnel. A fourth it did not (its
	// program unknown, as an NFS mount's, or not reset) goes into the tunnel as without a gate.
	unowned := open(far + ":2227")
	host := func(connection net.Conn) xnet.TCPConnection {
		return xnet.TCPConnection{Local: connection.LocalAddr().(*net.TCPAddr).AddrPort(), Remote: connection.RemoteAddr().(*net.TCPAddr).AddrPort()}
	}
	// The host's end of the client's session.
	accepted := xnet.TCPConnection{Local: session.RemoteAddr().(*net.TCPAddr).AddrPort(), Remote: session.LocalAddr().(*net.TCPAddr).AddrPort()}
	network, index = tunnel(true, host(tracked), host(untracked), accepted)
	for name, connection := range map[string]net.Conn{"tracked": tracked, "picked up mid-stream": untracked, "opened by the client": session} {
		if err := answers(connection); err != nil {
			t.Errorf("a connection opened before the tunnel (%s) stopped: %v", name, err)
		}
	}
	if err := answers(unowned); !errors.Is(err, unix.ECONNRESET) {
		t.Errorf("a connection opened before the tunnel that the mover did not leave outside it: %v, want it reset beyond the tunnel", err)
	}
	if listing, err := exec.Command(linuxTool("nft"), "list", "table", "inet", "pickup").Output(); err != nil || !strings.Contains(string(listing), "counter packets ") || strings.Contains(string(listing), "counter packets 0 ") {
		t.Errorf("conntrack did not pick the untracked connection up mid-stream under the tunnel's firewall: %v\n%s", err, listing)
	}
	// What begins now keeps the way the policy rule gives it: the host's new connection enters the
	// tunnel, from the tunnel's address, and the client's new one is not answered outside it.
	open(far + ":2227")
	select {
	case from := <-arrived:
		if from != paths.tunAddress {
			t.Errorf("a connection opened after the tunnel arrived beyond it from %s, want %s", from, paths.tunAddress)
		}
	case <-time.After(2 * time.Second):
		t.Error("a connection opened after the tunnel did not go through it")
	}
	if err := answered("tcp4", "203.0.113.2:2222"); err == nil {
		t.Error("with answerInbound off, a connection that came in after the tunnel was answered outside it")
	}
	// The core resets the older connections of the programs the tunnel takes, where the system now
	// routes their destination into it: the client's address, not the host's own network or itself.
	routed := linuxRoutedInto(network.Name)
	for destination, want := range map[string]bool{far: true, "::ffff:" + far: true, "203.0.113.1": false, "127.0.0.1": false} {
		if got := routed(netip.MustParseAddr(destination)); got != want {
			t.Errorf("%s routed into the tunnel: %t, want %t", destination, got, want)
		}
	}
	if linuxRoutedInto(network.Name + "x")(netip.MustParseAddr(far)) {
		t.Error("an address is routed into a link that is not there")
	}
	paths.remove(network, index)
}

// F-09: a session this host accepted before a per-app tunnel stays outside it under the firewall
// (KeepOlder): the core's mover keeps it, also for a program the tunnel takes, and lists it as one
// the firewall keeps outside the tunnel (200.1). Its peer reached a service here and would not
// reconnect through the tunnel. What that program opened
// itself to an address the tunnel now routes is still reset. With answerInbound on and off, and a
// listener on every address of both families, then on the host's own address.
func TestLinuxMoverKeepsTheSessionsThisHostAccepted(t *testing.T) {
	paths := newLinuxPaths(t)
	const far = "192.0.2.10"
	paths.enter(paths.client)
	paths.echo(far + ":2241")
	paths.enter(paths.host)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	// Another program than this one, whose connections the mover leaves alone as its own.
	app := filepath.Join(t.TempDir(), "listening-app")
	if err := os.WriteFile(app, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	for i, answerInbound := range []bool{true, false} {
		port := 2242 + i
		listen := [...]string{fmt.Sprintf("tcp :%d", port), fmt.Sprintf("tcp4 203.0.113.2:%d", port)}[i]
		// The app and the mover start in the host's namespace: they fork from this thread.
		helper := exec.Command(app, "-test.run=^TestLinuxListeningAppFixture$")
		helper.Env = append(os.Environ(), "ELARNI_LINUX_LISTENING_APP="+listen+" "+far+":2241")
		input, err := helper.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := helper.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := helper.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if helper.ProcessState == nil {
				helper.Process.Kill()
				helper.Wait()
			}
		})
		lines := make(chan string, 8)
		go func() {
			scanner := bufio.NewScanner(output)
			for scanner.Scan() {
				lines <- scanner.Text()
			}
			close(lines)
		}()
		next := func() string {
			select {
			case line, ok := <-lines:
				if !ok {
					return "(the app ended)"
				}
				return line
			case <-time.After(5 * time.Second):
				return "(nothing from the app)"
			}
		}
		if line := next(); !strings.HasPrefix(line, "ready ") {
			t.Fatalf("%s: the app did not start: %s", listen, line)
		} else {
			t.Logf("%s: the app is %s", listen, line)
		}
		session, err := paths.dial("tcp4", fmt.Sprintf("203.0.113.2:%d", port))
		if err == nil {
			err = paths.answers(session)
		}
		if err != nil {
			t.Fatalf("%s: the client's session to the app before the tunnel: %v", listen, err)
		}
		network, index := paths.tunnel(&share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0", "::/0"}, AnswerInbound: answerInbound}, true)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		mover := exec.CommandContext(ctx, self, "-test.run=^TestLinuxMoverFixture$")
		mover.Env = append(os.Environ(), "ELARNI_LINUX_MOVER="+network.Name)
		moved, err := mover.Output()
		cancel()
		reset, kept := -1, -1
		for _, line := range strings.Split(string(moved), "\n") {
			if strings.HasPrefix(line, "moved ") {
				fmt.Sscanf(line, "moved %d %d", &reset, &kept)
			}
		}
		if err != nil || reset < 0 {
			t.Fatalf("%s: the mover: %v\n%s", listen, err, moved)
		}
		// The app's own connection is reset and the session it accepted is kept, and counted so.
		if reset != 1 || kept != 1 {
			t.Errorf("%s (answerInbound %t): the mover reset %d and kept %d, want 1 and 1", listen, answerInbound, reset, kept)
		}
		if err := paths.answers(session); err != nil {
			t.Errorf("%s (answerInbound %t): the session the app accepted before the tunnel stopped: %v", listen, answerInbound, err)
		}
		var other []string
		line := next()
		for ; !strings.HasPrefix(line, "outgoing") && !strings.HasPrefix(line, "("); line = next() {
			other = append(other, line)
		}
		if line != "outgoing aborted" {
			t.Errorf("%s (answerInbound %t): the app's own connection to an address the tunnel routes: %s, want it reset (%v)", listen, answerInbound, line, other)
		}
		session.Close()
		paths.remove(network, index)
		input.Close()
		helper.Wait()
	}
}

// TestLinuxListeningAppFixture is a program the tunnel takes, which a test starts: it listens on
// ELARNI_LINUX_LISTENING_APP's network and address and answers each connection it accepts, and
// holds one it opens itself to the target. It prints "ready <address>", then "outgoing aborted"
// once the core resets the one it opened; it ends with its input.
func TestLinuxListeningAppFixture(t *testing.T) {
	fields := strings.Fields(os.Getenv("ELARNI_LINUX_LISTENING_APP"))
	if len(fields) != 3 {
		return
	}
	listener, err := net.Listen(fields[0], fields[1])
	if err != nil {
		fmt.Println("listen", err)
		os.Exit(2)
	}
	outgoing, err := net.DialTimeout("tcp4", fields[2], 2*time.Second)
	if err != nil {
		fmt.Println("dial", err)
		os.Exit(3)
	}
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, err := io.Copy(connection, connection)
				fmt.Println("session", err)
			}()
		}
	}()
	go func() {
		_, err := outgoing.Read(make([]byte, 1))
		if errors.Is(err, unix.ECONNABORTED) {
			fmt.Println("outgoing aborted")
		} else {
			fmt.Println("outgoing", err)
		}
	}()
	fmt.Println("ready", listener.Addr())
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// TestLinuxMoverFixture runs the core's mover in a process of its own, which a test starts in the
// namespace whose connections it moves: /proc/net shows a process's first thread's. A core whose
// per-app gate sends every program but a listed one into the tunnel, then one pass of
// xray.MoveOpenedConnectionsSince with the routes into the link ELARNI_LINUX_MOVER names, whose
// firewall then keeps what the pass left outside the tunnel, as the worker runs it with KeepOlder;
// it prints "moved <reset> <kept>".
func TestLinuxMoverFixture(t *testing.T) {
	name := os.Getenv("ELARNI_LINUX_MOVER")
	if name == "" {
		return
	}
	config := `{"inbounds":[{"tag":"elarni-tun","listen":"127.0.0.1","port":0,"protocol":"dokodemo-door","settings":{"network":"tcp","address":"127.0.0.1","port":9}}],` +
		`"outbounds":[{"tag":"elarni-direct","protocol":"freedom"},{"tag":"elarni-apps-0","protocol":"loopback","settings":{"inboundTag":"elarni-apps-0"}}],` +
		`"routing":{"rules":[{"type":"field","inboundTag":["elarni-tun"],"process":["/nonexistent/selected-app"],"outboundTag":"elarni-direct","ruleTag":"elarni-per-app-listed-0"},` +
		`{"type":"field","inboundTag":["elarni-tun"],"outboundTag":"elarni-apps-0","ruleTag":"elarni-per-app-other"}]}}`
	if !xray.HasPerAppGate(config) {
		fmt.Println("no per-app gate")
		os.Exit(2)
	}
	if err := xray.RunXrayFromJSON(config); err != nil {
		fmt.Println("core", err)
		os.Exit(3)
	}
	routed := linuxRoutedInto(name)
	reset, kept, outside := xray.MoveOpenedConnectionsSince(tunnelPrefixes(), routed, routed, nil)
	xray.StopXray()
	if outside == nil {
		fmt.Println("the pass could not list the connections")
		os.Exit(4)
	}
	if err := (linuxNetwork{Name: name, KeepOlder: true, older: &linuxOlder{}}).keepOlder(outside); err != nil {
		fmt.Println("keep", err)
		os.Exit(5)
	}
	fmt.Println("moved", reset, kept)
	os.Exit(0)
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
	live := startStandInSupervisor(t)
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

// startStandInSupervisor starts a process with a supervisor's command line (the trailing argument
// becomes the shell's $0) and waits until /proc shows it: Start can return before the new program's
// arguments are in place, when its cmdline reads empty or still the test binary's, and it is no
// supervisor yet (LNX-1: a "live" one was taken for dead under load). The cleanup kills it.
func startStandInSupervisor(t *testing.T) *exec.Cmd {
	t.Helper()
	live := exec.Command("sh", "-c", "sleep 30; true", "--linux-supervisor")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { live.Process.Kill(); live.Wait() })
	for deadline := time.Now().Add(5 * time.Second); !linuxSupervisorAlive(live.Process.Pid); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the stand-in supervisor did not start")
		}
	}
	return live
}

func TestLinuxReapsOnlyNetworksOfDeadSupervisors(t *testing.T) {
	directory := t.TempDir()
	live := startStandInSupervisor(t)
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
	httpFixture := `{"log":{"loglevel":"none"},"inbounds":[{"protocol":"http","listen":"127.0.0.1","port":18091}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}}]}`
	httpConfig, httpProxy, err := linuxProbeConfig(httpFixture, "http://127.0.0.1:18091")
	if err != nil {
		t.Fatal("HTTP probe graph: ", err)
	}
	var httpGraph struct{ Inbounds []struct{ Protocol string } }
	if json.Unmarshal([]byte(httpConfig), &httpGraph) != nil || len(httpGraph.Inbounds) != 1 || httpGraph.Inbounds[0].Protocol != "http" || httpProxy == "http://127.0.0.1:18091" {
		t.Fatal("HTTP probe gained a validation-only listener or kept unauthenticated proxy")
	}
	fixture := `{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"vless","settings":{}},{"tag":"direct","protocol":"freedom"}]}`
	encoded, socksProxy, err := linuxProbeConfig(fixture, "socks5://127.0.0.1:10890")
	if err != nil {
		t.Fatal(err)
	}
	var config struct{ Inbounds []struct{ Protocol string } }
	if json.Unmarshal([]byte(encoded), &config) != nil || len(config.Inbounds) != 1 || config.Inbounds[0].Protocol != "socks" || socksProxy == "socks5://127.0.0.1:10890" {
		t.Fatal("probe acquired extra listeners or kept unauthenticated proxy")
	}
	for _, raw := range []string{
		linuxConfigFixture,
		`{"inbounds":[{"protocol":"socks","listen":"0.0.0.0","port":10890}],"outbounds":[{"protocol":"vless"}]}`,
		`{"inbounds":[{"protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"protocol":"vless","streamSettings":{"tlsSettings":{"certificates":[{"keyFile":"/root/private"}]}}}]}`,
	} {
		if _, _, err := linuxProbeConfig(raw, "socks5://127.0.0.1:10890"); err == nil {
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
		if err := linuxReadFrame(&buffer, &reply); err == nil || err.Error() != "invalid_request" {
			t.Fatalf("ambiguous privileged frame %q: got %v, want invalid_request", raw, err)
		}
	}
	for _, length := range []uint32{0, maxMessage + 1, 0xffffffff} {
		var buffer bytes.Buffer
		_ = binary.Write(&buffer, binary.LittleEndian, length)
		var reply linuxReply
		if err := linuxReadFrame(&buffer, &reply); err == nil || err.Error() != "invalid_request" {
			t.Fatalf("invalid frame size %#x: got %v, want invalid_request", length, err)
		}
	}
	var eofReply linuxReply
	if err := linuxReadFrame(bytes.NewReader(nil), &eofReply); !errors.Is(err, io.EOF) {
		t.Fatalf("EOF header: got %v, want io.EOF", err)
	}
	var truncHeader bytes.Buffer
	truncHeader.Write([]byte{1, 2})
	if err := linuxReadFrame(&truncHeader, &eofReply); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated header: got %v, want io.ErrUnexpectedEOF", err)
	}
	var truncBody bytes.Buffer
	_ = binary.Write(&truncBody, binary.LittleEndian, uint32(32))
	truncBody.WriteString(`{"ready":t`)
	if err := linuxReadFrame(&truncBody, &eofReply); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated body: got %v, want io.ErrUnexpectedEOF", err)
	}
	var oversizedDst bytes.Buffer
	if err := linuxWriteFrame(&oversizedDst, linuxReply{vpnReplyBase: vpnReplyBase{Adapter: strings.Repeat("a", maxMessage)}}); err == nil || err.Error() != "invalid_request" || oversizedDst.Len() != 0 {
		t.Fatalf("oversized write: err=%v written=%d", err, oversizedDst.Len())
	}
	// Reload failure reply keeps its error and leaves subsequent frames intact on the stream.
	var stream bytes.Buffer
	failedReload := linuxReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: "vpn_reload_failed"}}
	followUp := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001"}, PID: 42}
	if err := linuxWriteFrame(&stream, failedReload); err != nil {
		t.Fatal(err)
	}
	if err := linuxWriteFrame(&stream, followUp); err != nil {
		t.Fatal(err)
	}
	var gotReload, gotFollow linuxReply
	if err := linuxReadFrame(&stream, &gotReload); err != nil || gotReload.Ready || gotReload.Error != "vpn_reload_failed" {
		t.Fatalf("reload failure reply: %+v (%v)", gotReload, err)
	}
	if err := linuxReadFrame(&stream, &gotFollow); err != nil || !gotFollow.Ready || gotFollow.Adapter != "rv000000000001" || gotFollow.PID != 42 {
		t.Fatalf("follow-up reply after reload failure: %+v (%v)", gotFollow, err)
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

// The next supervisor takes over a dead one's kill switch by carrying its mark, and a socket
// has one mark: with two leftovers, or none, there is nothing to take over.
func TestLinuxFindsTheOneNetworkADeadSupervisorLeft(t *testing.T) {
	live := startStandInSupervisor(t)
	dead := exec.Command("sh", "-c", "true", "--linux-supervisor")
	if err := dead.Run(); err != nil {
		t.Fatal(err)
	}
	network := func(name string) linuxNetwork {
		return linuxNetwork{Name: name, Table: 12001, Priority: 12001, Mark: 0x52562ee1, DNSPort: 35123, NoIPv6: true}
	}
	for _, test := range []struct {
		name    string
		records map[string]int // record name to its supervisor
		want    string
	}{
		{"none", map[string]int{}, ""},
		{"a live supervisor's", map[string]int{"rv000000000001": live.Process.Pid}, ""},
		{"a dead supervisor's", map[string]int{"rv000000000001": live.Process.Pid, "rv000000000002": dead.Process.Pid}, "rv000000000002"},
		{"an invalid record beside it", map[string]int{"rv00000000000x": dead.Process.Pid, "rv000000000002": dead.Process.Pid}, "rv000000000002"},
		{"two dead supervisors'", map[string]int{"rv000000000002": dead.Process.Pid, "rv000000000003": dead.Process.Pid}, ""},
	} {
		directory := t.TempDir()
		for name, pid := range test.records {
			data, err := json.Marshal(linuxNetworkRecord{network(name), pid})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(directory+"/"+name+".json", data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		found, ok := deadLinuxNetwork(directory)
		if want := test.want != ""; ok != want || found.Name != test.want || ok && found != network(test.want) {
			t.Fatalf("%s: found %+v %v, want %q", test.name, found, ok, test.want)
		}
		// Finding it changes nothing: the reaper still removes what is not taken over.
		if entries, err := os.ReadDir(directory); err != nil || len(entries) != len(test.records) {
			t.Fatalf("%s: records left %v %v", test.name, entries, err)
		}
	}
	if _, ok := deadLinuxNetwork(filepath.Join(t.TempDir(), "missing")); ok {
		t.Fatal("a missing record folder named a network")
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
	if linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}) != nil {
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
	want := linuxRoute{routes[0].LinkIndex, routes[0].Gw.String(), linuxStableLinkAddresses(routes[0].LinkIndex, netlink.FAMILY_V4, routes[0].Src), routes[0].Table}
	if path[0] != want || want.link == 0 {
		t.Fatalf("marked path %+v, want %+v", path[0], want)
	}
}

// A per-app tunnel keeps the connections opened before it only where the core can reset another
// program's (SOCK_DESTROY: root, and a kernel built with it): the probe says what a reset of a
// connection here says, and leaves nothing open.
func TestLinuxResetProbeAgreesWithAReset(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	resets := xnet.ResetTCPConnection(xnet.TCPConnection{Local: client.LocalAddr().(*net.TCPAddr).AddrPort(), Remote: client.RemoteAddr().(*net.TCPAddr).AddrPort()}) == nil
	descriptors := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	open := descriptors()
	if got := linuxResetsConnections(); got != resets {
		t.Fatalf("the probe says the core can reset connections: %t, a reset here: %t", got, resets)
	}
	if left := descriptors() - open; left != 0 {
		t.Fatalf("the probe left %d descriptors open", left)
	}
	t.Logf("connections can be reset here: %t", resets)
}

// linuxXDNSCandidates are the outbounds of every profile the shared XDNS grammar accepts
// (share/testdata/xdns_cases.json): what a provider would send once Elarni admits XDNS.
func linuxXDNSCandidates(t *testing.T) map[string][]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "share", "testdata", "xdns_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			Name   string `json:"name"`
			Raw    string `json:"raw"`
			Accept bool   `json:"accept"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	candidates := map[string][]any{}
	for _, c := range corpus.Cases {
		var profile map[string]any
		if !c.Accept {
			continue
		} else if err := json.Unmarshal([]byte(c.Raw), &profile); err != nil {
			t.Fatal(c.Name, err)
		}
		outbounds, _ := profile["outbounds"].([]any)
		if _, bare := profile["protocol"]; bare {
			outbounds = []any{profile}
		}
		if len(outbounds) == 0 {
			t.Fatalf("%s: no outbounds", c.Name)
		}
		candidates[c.Name] = outbounds
	}
	if len(candidates) < 10 {
		t.Fatalf("the corpus accepts %d XDNS profiles", len(candidates))
	}
	return candidates
}

// withoutFinalMask is a copy of value without its finalmask: the same server as plain mKCP.
func withoutFinalMask(value any) any {
	switch item := value.(type) {
	case map[string]any:
		kept := map[string]any{}
		for key, child := range item {
			if !strings.EqualFold(key, "finalmask") {
				kept[key] = withoutFinalMask(child)
			}
		}
		return kept
	case []any:
		kept := make([]any, len(item))
		for i, child := range item {
			kept[i] = withoutFinalMask(child)
		}
		return kept
	}
	return value
}

func linuxTunnelWith(t *testing.T, outbounds []any) string {
	t.Helper()
	var config map[string]any
	if err := json.Unmarshal([]byte(linuxConfigFixture), &config); err != nil {
		t.Fatal(err)
	}
	config["outbounds"] = outbounds
	encoded, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// XDNS stays closed at the Linux helper whatever an import lets through: every profile the XDNS
// grammar accepts is refused by the request check that the broker and the root supervisor make,
// and by the worker's build of the tunnel config for its network. The same servers as plain mKCP
// are admitted, so the refusal is XDNS's.
func TestLinuxHelperRefusesEveryXDNSCandidate(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", Table: 12001, Priority: 12001, Mark: 0x52562ee1, DNSPort: 35123}
	policies := []*share.WindowsRoutePolicy{nil, {IncludedRoutes: []string{"0.0.0.0/0", "::/0"}, BlockWithoutVPN: true}}
	for name, outbounds := range linuxXDNSCandidates(t) {
		plain, masked := linuxTunnelWith(t, withoutFinalMask(outbounds).([]any)), linuxTunnelWith(t, outbounds)
		for _, policy := range policies {
			if _, err := linuxTunnelConfig([]byte(plain), network, policy); err != nil {
				t.Errorf("%s as plain mKCP (policy %+v): refused: %v", name, policy, err)
			}
			if err := validLinuxRequest(vpnRequest{Config: masked, RoutePolicy: policy}); err == nil {
				t.Errorf("%s (policy %+v): the request check admitted it", name, policy)
			}
			if _, err := linuxTunnelConfig([]byte(masked), network, policy); err == nil {
				t.Errorf("%s (policy %+v): the worker built a tunnel config for it", name, policy)
			}
		}
	}
}

type linuxMarkedSocket struct {
	address string
	mark    int
	err     error
}

// recordLinuxMarks makes the worker's required socket control, with mark, the core's, and records
// for each socket it controls the destination, the mark it then carries and the control's error.
func recordLinuxMarks(t *testing.T, mark uint32) func() []linuxMarkedSocket {
	t.Helper()
	var access sync.Mutex
	var sockets []linuxMarkedSocket
	previous, control := internet.RequiredSocketController, linuxMarkControl(mark)
	internet.RequiredSocketController = func(network, address string, raw syscall.RawConn) error {
		err := control(network, address, raw)
		carried := -1
		_ = raw.Control(func(fd uintptr) { carried, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
		access.Lock()
		sockets = append(sockets, linuxMarkedSocket{address, carried, err})
		access.Unlock()
		return err
	}
	t.Cleanup(func() { internet.RequiredSocketController = previous })
	return func() []linuxMarkedSocket {
		access.Lock()
		defer access.Unlock()
		return slices.Clone(sockets)
	}
}

// linuxXDNSDial dials an XDNS server at a logical address through a mask built as the core builds
// it, asking resolver, whose profile also names a socket mark of its own.
func linuxXDNSDial(t *testing.T, resolver string) func() (net.Conn, error) {
	t.Helper()
	var stream conf.StreamConfig
	if err := json.Unmarshal([]byte(`{"network":"kcp","sockopt":{"mark":4660},"finalmask":{"udp":[{"type":"xdns","settings":{
		"domains":[{"names":["t.example.com"],"types":[16],"edns0":1232}],"resolvers":[{"addrs":["udp://`+resolver+`"]}]}}]}}`), &stream); err != nil {
		t.Fatal(err)
	}
	built, err := stream.Build()
	if err != nil {
		t.Fatal(err)
	}
	settings, err := internet.ToMemoryStreamConfig(built)
	if err != nil || settings.FinalMask == nil {
		t.Fatal("no XDNS mask: ", err)
	}
	return func() (net.Conn, error) {
		return settings.FinalMask.DialUDP(context.Background(), xnet.UDPDestination(xnet.ParseAddress("192.0.2.10"), 53))
	}
}

// The XDNS mask opens its own UDP sockets, one to each resolver. Each takes the worker's mark, not
// the one the profile names, toward its resolver; none goes toward the server's logical address.
// Where the mark cannot be set (no CAP_NET_ADMIN here) the dial fails and nothing is sent: no
// unmarked lookup, which the DNS redirect would take into the tunnel the mask carries.
func TestLinuxXDNSResolverSocketsCarryTheWorkersMark(t *testing.T) {
	const mark = 0x52562ee1
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	raw, err := resolver.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// Whether this process may mark sockets (CAP_NET_ADMIN): tried on the resolver's socket, then put back.
	var current int
	_ = raw.Control(func(fd uintptr) { current, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
	marks := linuxMarkControl(mark)("udp4", "", raw) == nil && linuxMarkControl(uint32(current))("udp4", "", raw) == nil
	sockets := recordLinuxMarks(t, mark)
	conn, err := linuxXDNSDial(t, resolver.LocalAddr().String())()
	if conn != nil {
		defer conn.Close()
	}
	opened := sockets()
	if len(opened) == 0 {
		t.Fatal("the XDNS dial opened no socket through the required control")
	}
	for _, socket := range opened {
		if socket.address != resolver.LocalAddr().String() {
			t.Errorf("a socket toward %s, want only the resolver %s", socket.address, resolver.LocalAddr())
		}
		if marks && (socket.err != nil || socket.mark != mark) {
			t.Errorf("a resolver socket carries mark %#x (control error %v), want %#x", socket.mark, socket.err, mark)
		}
		if !marks && socket.err == nil {
			t.Errorf("a resolver socket kept going without the mark (it carries %#x)", socket.mark)
		}
	}
	question := make([]byte, 2048)
	if !marks {
		if err == nil {
			t.Fatal("the XDNS dial went on without the mark")
		}
		_ = resolver.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		if n, _, err := resolver.ReadFromUDP(question); err == nil {
			t.Fatalf("the resolver got %d bytes from a socket without the mark", n)
		}
		t.Log("no CAP_NET_ADMIN: checked that the dial fails closed")
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("application data")); err != nil {
		t.Fatal(err)
	}
	_ = resolver.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := resolver.ReadFromUDP(question); err != nil {
		t.Fatal("the resolver got no query: ", err)
	}
}

// Under the tunnel's rules the XDNS mask's queries, which carry the worker's mark, leave through the
// physical link to their resolver, while an application's lookup to the same resolver is the
// tunnel's. Withdraw and restore the uplink, then the firewall, with and without the kill switch.
// The mask's socket opens before the firewall, as the core starts first.
func TestLinuxXDNSQueriesLeavePhysicallyBesideCapturedDNSInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	// The namespace goes away on thread exit. Only clean up between installs, after deleting
	// the table ourselves so cleanup cannot request a cache flush from the host's resolved.
	// The uplink, with the default route, and the tunnel's device: dummies that carry nothing.
	for _, name := range []string{"eth9", network.Name} {
		attrs := netlink.NewLinkAttrs()
		attrs.Name = name
		if err := netlink.LinkAdd(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(&netlink.Dummy{LinkAttrs: attrs}); err != nil {
			t.Fatal(name, err)
		}
	}
	eth9, err := netlink.LinkByName("eth9")
	if err != nil {
		t.Fatal(err)
	}
	address, _ := netlink.ParseAddr("192.0.2.1/24")
	if err := netlink.AddrAdd(eth9, address); err != nil {
		t.Fatal(err)
	}
	uplink := &netlink.Route{LinkIndex: eth9.Attrs().Index, Gw: net.ParseIP("192.0.2.254")}
	if err := netlink.RouteAdd(uplink); err != nil {
		t.Fatal(err)
	}
	if err := nft("add table inet fixture\nadd counter inet fixture eth9\nadd counter inet fixture tunnel\n" +
		"add chain inet fixture post { type filter hook postrouting priority 100; policy accept; }\n" +
		"add rule inet fixture post oifname \"" + network.Name + "\" udp dport 53 counter name \"tunnel\"\n" +
		"add rule inet fixture post oifname \"eth9\" udp dport 53 counter name \"eth9\"\n"); err != nil {
		t.Fatal(err)
	}
	defer nft("delete table inet fixture\n")
	left := func(counter string) int {
		t.Helper()
		output, err := exec.Command(linuxTool("nft"), "list", "counter", "inet", "fixture", counter).Output()
		at := strings.Index(string(output), "packets")
		if err != nil || at < 0 {
			t.Fatal("counter: ", err)
		}
		count, err := strconv.Atoi(strings.Fields(string(output[at:]))[1])
		if err != nil {
			t.Fatal(string(output))
		}
		return count
	}
	elarni, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: network.DNSPort})
	if err != nil {
		t.Fatal(err)
	}
	defer elarni.Close()
	sockets := recordLinuxMarks(t, network.Mark)
	conn, err := linuxXDNSDial(t, "203.0.113.53:53")()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	check := func(stage string, routed bool) {
		t.Helper()
		before := left("eth9")
		if _, err := conn.Write([]byte(stage)); err != nil {
			t.Fatal(stage, err)
		}
		for deadline := time.Now().Add(3 * time.Second); routed && left("eth9") == before; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: no XDNS query left through the uplink", stage)
			}
		}
		application, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer application.Close()
		lookup := []byte("application lookup " + stage)
		if _, err := application.WriteToUDP(lookup, &net.UDPAddr{IP: net.ParseIP("203.0.113.53"), Port: 53}); err != nil {
			t.Fatal(stage, err)
		}
		for got := make([]byte, 2048); ; {
			_ = elarni.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, _, err := elarni.ReadFromUDP(got)
			if err != nil {
				t.Fatalf("%s: the tunnel's DNS did not get the application's lookup: %v", stage, err)
			}
			if bytes.Equal(got[:n], lookup) {
				break
			}
			t.Errorf("%s: the tunnel's DNS got %d bytes that are not the application's lookup", stage, n)
		}
		if !routed && left("eth9") != before {
			t.Errorf("%s: a query still left through the lost uplink", stage)
		}
		if left("tunnel") != 0 {
			t.Errorf("%s: a DNS packet went to the tunnel device", stage)
		}
	}
	block := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}
	if guarded, err := linuxGuardedRoutes(network, block); err != nil || !slices.ContainsFunc(guarded, func(prefix netip.Prefix) bool {
		return prefix.Contains(netip.MustParseAddr("203.0.113.53"))
	}) {
		t.Fatalf("the kill switch's guard does not cover the resolver: %v %v", guarded, err)
	}
	for i, policy := range []*share.WindowsRoutePolicy{nil, block} {
		stage := fmt.Sprintf("policy %d", i)
		// The next tunnel of this network: its empty table goes in again, as reserveLinuxNetwork puts it.
		if i > 0 {
			if err := nft("delete table inet " + network.Name + "\n"); err != nil {
				t.Fatal(stage, err)
			}
			if err := network.cleanup(); err != nil {
				t.Fatal(stage, err)
			}
			if err := nft("create table inet " + network.Name + "\n"); err != nil {
				t.Fatal(stage, err)
			}
		}
		if err := network.install(policy, linuxDNS{}); err != nil {
			t.Fatal(stage, err)
		}
		check(stage, true)
		if err := netlink.RouteDel(uplink); err != nil {
			t.Fatal(stage, err)
		}
		check(stage+" without an uplink", false)
		if err := netlink.RouteAdd(uplink); err != nil {
			t.Fatal(stage, err)
		}
		check(stage+" after the uplink returned", true)
		if err := nft("delete table inet " + network.Name + "\n"); err != nil {
			t.Fatal(err)
		}
		if err := network.restoreFirewall(policy, linuxDNS{}); err != nil {
			t.Fatal(stage, err)
		}
		check(stage+" after the table was put back", true)
	}
	for _, socket := range sockets() {
		if socket.address != "203.0.113.53:53" || socket.mark != int(network.Mark) || socket.err != nil {
			t.Errorf("a socket of the mask: %+v, want one toward 203.0.113.53:53 with mark %#x", socket, network.Mark)
		}
	}
}

func TestLinuxCommandAndReplyWireMatchesSynthetic(t *testing.T) {
	realCmd := linuxCommand{
		Action:  "reload",
		Request: vpnRequest{Config: `{"routing":{}}`, MemoryLimitMB: 128},
		Network: linuxNetwork{
			Name: "rv000000000001", Table: 20010, Priority: 20010, Mark: 0x52562ee1,
			DNSPort: 5353, NoIPv6: true, KeepOlder: true,
		},
		Owner:      1000,
		AssetSizes: map[string]int{"geoip.dat": 64},
	}
	synthCmd := syntheticLinuxCommand{
		Action:  realCmd.Action,
		Request: realCmd.Request,
		Network: syntheticLinuxNetwork{
			Name: realCmd.Network.Name, Table: realCmd.Network.Table, Priority: realCmd.Network.Priority,
			Mark: realCmd.Network.Mark, DNSPort: realCmd.Network.DNSPort,
			NoIPv6: realCmd.Network.NoIPv6, KeepOlder: realCmd.Network.KeepOlder,
		},
		Owner:      realCmd.Owner,
		AssetSizes: realCmd.AssetSizes,
	}
	realBytes, err := json.Marshal(realCmd)
	if err != nil {
		t.Fatal(err)
	}
	synthBytes, err := json.Marshal(synthCmd)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(realBytes, synthBytes) {
		t.Fatalf("linuxCommand JSON differs from synthetic:\n real: %s\nsynth: %s", realBytes, synthBytes)
	}
	var decoded syntheticLinuxCommand
	if err := decodeStrictJSON(realBytes, &decoded); err != nil {
		t.Fatalf("syntheticLinuxCommand rejected real linuxCommand JSON %s: %v", realBytes, err)
	}

	gen := uint64(3)
	realReply := linuxReply{
		vpnReplyBase: vpnReplyBase{
			Ready: true, Error: "vpn_reload_restart", Adapter: "rv000000000001",
			Metrics: &xray.RuntimeMetrics{UplinkBytes: 7}, Lost: true, PathGeneration: &gen,
		},
		PID:     4242,
		Service: "ready",
	}
	synthReply := syntheticLinuxReply{vpnReplyBase: realReply.vpnReplyBase, PID: realReply.PID, Service: realReply.Service}
	realReplyBytes, err := json.Marshal(realReply)
	if err != nil {
		t.Fatal(err)
	}
	synthReplyBytes, err := json.Marshal(synthReply)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(realReplyBytes, synthReplyBytes) {
		t.Fatalf("linuxReply JSON differs from synthetic:\n real: %s\nsynth: %s", realReplyBytes, synthReplyBytes)
	}
}

func TestLinuxTunnelConfigPostTunDNSBudgetAndReservedTags(t *testing.T) {
	network := linuxNetwork{Name: "rv0123456789ab", DNSPort: 35123}
	makeCfg := func(outboundCount int, withPolicy bool) []byte {
		outbounds := make([]any, 0, outboundCount)
		for i := range outboundCount {
			tag := fmt.Sprintf("out-%d", i)
			if withPolicy && i == 0 {
				tag = "elarni-policy-block"
			}
			outbounds = append(outbounds, map[string]any{"tag": tag, "protocol": "blackhole"})
		}
		cfg := map[string]any{
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun", "settings": map[string]any{}}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": outbounds,
			"dns":       map[string]any{"servers": []string{"localhost"}},
		}
		if withPolicy {
			cfg["elarniPolicy"] = map[string]any{"version": 1, "revision": 1, "blockTag": "elarni-policy-block"}
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if _, err := linuxTunnelConfig(makeCfg(share.MaxTunnelOutbounds-2, true), network, nil); err != nil {
		t.Fatalf("1022 outbounds + 2 Linux TUN DNS rejected: %v", err)
	}
	if _, err := linuxTunnelConfig(makeCfg(share.MaxTunnelOutbounds-1, true), network, nil); !errors.Is(err, share.ErrTunnelBudgetExceeded) {
		t.Fatalf("policy 1023 outbounds err = %v, want ErrTunnelBudgetExceeded", err)
	}
	// Reserved Linux DNS inbound/outbound references must be rejected.
	for name, cfg := range map[string]map[string]any{
		"reserved inbound tag": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-linux-dns0", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
		},
		"reserved rule outbound": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp", "outboundTag": "elarni-linux-dns"}}},
		},
		"reserved dialerProxy": {
			"inbounds": []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{
				"tag": "proxy", "protocol": "freedom",
				"streamSettings": map[string]any{"sockopt": map[string]any{"dialerProxy": "elarni-linux-dns"}},
			}},
		},
		"reserved rule balancerTag": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp", "balancerTag": "elarni-linux-dns"}}},
		},
		"reserved balancer tag": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "elarni-linux-dns", "selector": []any{"direct"}}}},
		},
		"reserved balancer string selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": "elarni-linux-dns"}}},
		},
		"reserved balancer Selector alternate case": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"Balancers": []any{map[string]any{"tag": "b1", "Selector": "elarni-linux-dns"}}},
		},
		"reserved balancer comma string selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": "direct,elarni-linux"}}},
		},
		"reserved balancer exact string selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": "elarni-exact:elarni-linux-dns"}}},
		},
		"reserved balancer exact array selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": []any{"elarni-exact:elarni-linux-dns"}}}},
		},
		"reserved balancer prefix array selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": []any{"elarni-linux"}}}},
		},
		"reserved balancer empty selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"routing":   map[string]any{"balancers": []any{map[string]any{"tag": "b1", "selector": []any{""}}}},
		},
		"reserved rule-set balancer exact selector": {
			"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
			"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom"}},
			"elarniRuleSets": map[string]any{
				"sets": []any{map[string]any{
					"name":         "rs1",
					"members":      []any{"direct"},
					"dns":          map[string]any{"servers": []any{"localhost"}},
					"dnsOutbounds": map[string]any{},
					"routing": map[string]any{
						"balancers": []any{map[string]any{"tag": "b-rs", "selector": "elarni-exact:elarni-linux-dns"}},
						"rules":     []any{},
					},
				}},
			},
		},
	} {
		raw, _ := json.Marshal(cfg)
		if _, err := linuxTunnelConfig(raw, network, nil); err == nil {
			t.Errorf("%s: accepted forbidden elarni-linux-dns reference", name)
		}
	}
	// Legitimate exact/prefix selectors that do not match elarni-linux-dns remain allowed.
	okCfg, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"tag": "elarni-tun", "protocol": "tun"}, map[string]any{"tag": "elarni-socks", "protocol": "socks", "listen": "127.0.0.1", "port": 10890}},
		"outbounds": []any{map[string]any{"tag": "proxy", "protocol": "freedom"}, map[string]any{"tag": "direct", "protocol": "freedom"}},
		"routing": map[string]any{
			"balancers": []any{
				map[string]any{"tag": "b-exact", "selector": []any{"elarni-exact:proxy"}},
				map[string]any{"tag": "b-str", "selector": "proxy,direct"},
			},
		},
	})
	if _, err := linuxTunnelConfig(okCfg, network, nil); err != nil {
		t.Fatalf("legitimate balancer selectors rejected: %v", err)
	}
}
