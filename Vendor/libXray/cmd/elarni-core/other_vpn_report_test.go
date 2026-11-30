package main

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestTakesAllTraffic(t *testing.T) {
	for _, test := range []struct {
		name   string
		routes []netip.Prefix
		want   bool
	}{
		{"no routes", nil, false},
		{"its own network only", prefixes("10.77.0.0/24", "100.64.0.0/10", "fd7a:115c:a1e0::/48"), false},
		{"a default route", prefixes("10.77.0.0/24", "0.0.0.0/0"), true},
		{"an IPv6 default route", prefixes("::/0"), true},
		{"both halves, as OpenVPN adds them", prefixes("0.0.0.0/1", "128.0.0.0/1"), true},
		{"both IPv6 halves", prefixes("::/1", "8000::/1"), true},
		{"one half", prefixes("0.0.0.0/1", "10.0.0.0/8"), false},
		{"one half of each family", prefixes("0.0.0.0/1", "8000::/1"), false},
		{"the same half twice", prefixes("128.0.0.0/1", "128.0.0.0/1"), false},
		{"a half written with host bits", prefixes("10.0.0.1/1", "200.1.2.3/1"), true},
	} {
		if got := takesAllTraffic(test.routes); got != test.want {
			t.Errorf("%s: takesAllTraffic = %v, want %v", test.name, got, test.want)
		}
	}
}

// The software adapters of the lab's Windows 11 machine and of the company clients whose device
// descriptions are published, each up and with an address unless the test says otherwise.
func TestVPNAdapters(t *testing.T) {
	software := func(name, description string, kind uint32) networkAdapter {
		return networkAdapter{luid: 1, name: name, description: description, kind: kind, up: true, addressed: true}
	}
	changed := func(adapter networkAdapter, change func(*networkAdapter)) networkAdapter {
		change(&adapter)
		return adapter
	}
	tailscale := software("Tailscale", "Tailscale Tunnel", ifTypePropVirtual)
	for _, test := range []struct {
		name    string
		adapter networkAdapter
		want    []otherVPN
	}{
		{"Tailscale", tailscale, []otherVPN{{Name: "Tailscale"}}},
		{"a WireGuard tunnel that takes all traffic", changed(software("office", "WireGuard Tunnel", ifTypePropVirtual), func(a *networkAdapter) { a.full = true }), []otherVPN{{Name: "office", Full: true}}},
		{"OpenVPN's offload adapter", software("OpenVPN Data Channel Offload", "OpenVPN Data Channel Offload", ifTypePropVirtual), []otherVPN{{Name: "OpenVPN Data Channel Offload"}}},
		{"OpenVPN's TAP adapter", software("OpenVPN TAP-Windows6", "TAP-Windows Adapter V9", ifTypePropVirtual), []otherVPN{{Name: "OpenVPN TAP-Windows6"}}},
		{"a tunnel adapter of an unknown program", software("xtun", "Some Adapter", ifTypePropVirtual), []otherVPN{{Name: "xtun"}}},
		{"Cisco's, which Windows numbered", software("Ethernet 2", "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter for Windows x64", 6), []otherVPN{{Name: "Cisco AnyConnect Secure Mobility Client Virtual Miniport Adapter"}}}, // cut to the label's length
		{"GlobalProtect's", software("Ethernet 3", "PANGP Virtual Ethernet Adapter #2", 6), []otherVPN{{Name: "PANGP Virtual Ethernet Adapter #2"}}},
		{"Fortinet's", software("Ethernet 4", "Fortinet SSL VPN Virtual Ethernet Adapter", 6), []otherVPN{{Name: "Fortinet SSL VPN Virtual Ethernet Adapter"}}},
		{"Elarni's own", software("elarni-tun-1", "Elarni Tunnel", ifTypePropVirtual), nil},
		{"a virtual machine switch", software("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter #2", 6), nil},
		{"a virtual machine network of the tunnel kind", software("VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", ifTypePropVirtual), nil},
		{"a host-only network", software("Ethernet 5", "VirtualBox Host-Only Ethernet Adapter", 6), nil},
		{"a software adapter that is no VPN's", software("Ethernet 6", "Some Bridge Adapter", 6), nil},
		{"a network card", changed(software("Ethernet", "Red Hat VirtIO Ethernet Adapter", 6), func(a *networkAdapter) { a.hardware = true }), nil},
		{"a card with a VPN's word in its name", changed(software("VPN uplink", "Intel(R) Ethernet", 6), func(a *networkAdapter) { a.hardware = true }), nil},
		{"one that is down", changed(tailscale, func(a *networkAdapter) { a.up = false }), nil},
		{"one without an address", changed(tailscale, func(a *networkAdapter) { a.addressed = false }), nil},
		{"the loopback", changed(tailscale, func(a *networkAdapter) { a.loopback = true }), nil},
		{"IPv6 that the physical network carries", changed(software("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", 131), func(a *networkAdapter) { a.transition = true }), nil},
	} {
		if got := vpnAdapters([]networkAdapter{test.adapter}); !reflect.DeepEqual(got, test.want) && (len(got) != 0 || len(test.want) != 0) {
			t.Errorf("%s: vpnAdapters = %+v, want %+v", test.name, got, test.want)
		}
	}
}

func TestVPNAdaptersAreOrderedNamedOnceAndCapped(t *testing.T) {
	adapter := func(name string, full bool) networkAdapter {
		return networkAdapter{name: name, description: "WireGuard Tunnel", kind: ifTypePropVirtual, up: true, addressed: true, full: full}
	}
	got := vpnAdapters([]networkAdapter{adapter("office", false), adapter("all", true), adapter("Tailscale", false), adapter("office", true)})
	// One that takes all traffic comes first, and a name is told once.
	if want := []otherVPN{{Name: "all", Full: true}, {Name: "office", Full: true}, {Name: "Tailscale"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("vpnAdapters = %+v, want %+v", got, want)
	}
	var many []networkAdapter
	for i := range 3 * maxOtherVPNAdapters {
		many = append(many, adapter("wg"+string(rune('a'+i%26))+string(rune('a'+i/26)), false))
	}
	if got := vpnAdapters(many); len(got) != maxOtherVPNAdapters {
		t.Fatalf("%d VPNs reported, want at most %d", len(got), maxOtherVPNAdapters)
	}
	if got := vpnAdapters(nil); got == nil || len(got) != 0 {
		t.Fatalf("no adapters give %#v, want an empty list that is not null", got)
	}
}

func TestVPNLabel(t *testing.T) {
	for _, test := range []struct{ name, description, want string }{
		{"Tailscale", "Tailscale Tunnel", "Tailscale"},
		{"office", "WireGuard Tunnel", "office"},
		{"Ethernet 2", "PANGP Virtual Ethernet Adapter #2", "PANGP Virtual Ethernet Adapter #2"},
		{"Ethernet", "Fortinet SSL VPN Virtual Ethernet Adapter", "Fortinet SSL VPN Virtual Ethernet Adapter"},
		{"Подключение по локальной сети 3", "TAP-Windows Adapter V9", "TAP-Windows Adapter V9"},
		{"Ethernet 2", "", "Ethernet 2"},
		{"", "WireGuard Tunnel", "WireGuard Tunnel"},
		{"OpenVPN TAP-Windows6", "TAP-Windows Adapter V9", "OpenVPN TAP-Windows6"},
		{"  wg\x00\n0‮ ", "WireGuard Tunnel", "wg0"},
		{strings.Repeat("я", 200), "WireGuard Tunnel", strings.Repeat("я", maxVPNLabel)},
	} {
		if got := vpnLabel(test.name, test.description); got != test.want {
			t.Errorf("vpnLabel(%q, %q) = %q, want %q", test.name, test.description, got, test.want)
		}
	}
}

func TestOwnLinuxDevice(t *testing.T) {
	for name, want := range map[string]bool{
		"rv0123456789ab":  true,
		"rvABCDEF012345":  false, // the helper writes lower case
		"rv0123456789a":   false,
		"rv0123456789abc": false,
		"rvpn0123456789":  false,
		"wg0123456789ab":  false,
		"tailscale0":      false,
		"":                false,
	} {
		if got := ownLinuxDevice(name); got != want {
			t.Errorf("ownLinuxDevice(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestLinuxVPNs(t *testing.T) {
	routes := map[string][]netip.Prefix{
		"wg0":        prefixes("0.0.0.0/0", "::/0"),
		"tun0":       prefixes("0.0.0.0/1", "128.0.0.0/1", "10.89.0.0/24"),
		"tailscale0": prefixes("100.64.0.0/10"),
		"vnet3":      prefixes("0.0.0.0/0"),
	}
	addressed := []string{"tun0", "wg0", "tailscale0", "rv0123456789ab", "wg-idle"}
	got := linuxVPNs([]string{"rv0123456789ab", "tailscale0", "tun0", "vnet3", "wg-idle", "wg0"}, addressed, routes)
	// A device without an address is a virtual machine's port, and Elarni's own is no other VPN.
	want := []otherVPN{{Name: "tun0", Full: true}, {Name: "wg0", Full: true}, {Name: "tailscale0"}, {Name: "wg-idle"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("linuxVPNs = %+v, want %+v", got, want)
	}
	if got := linuxVPNs(nil, nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("no devices give %#v, want an empty list that is not null", got)
	}
}
