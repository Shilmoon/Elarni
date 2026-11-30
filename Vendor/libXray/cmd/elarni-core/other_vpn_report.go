package main

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// otherVPN is another VPN that is up on this machine, as the app names it to its user when the
// two cannot work side by side.
type otherVPN struct {
	Name string `json:"name"`
	Full bool   `json:"full"` // its routes take all traffic
}

// takesAllTraffic tells whether routes cover every address of a family: a default route, or the
// two halves a VPN adds to win over one (0.0.0.0/1 and 128.0.0.0/1, ::/1 and 8000::/1).
func takesAllTraffic(routes []netip.Prefix) bool {
	var halves [2][2]bool
	for _, route := range routes {
		address := route.Addr().Unmap()
		family := 0
		if !address.Is4() {
			family = 1
		}
		switch route.Bits() {
		case 0:
			return true
		case 1:
			halves[family][address.AsSlice()[0]>>7] = true
		}
	}
	return halves[0][0] && halves[0][1] || halves[1][0] && halves[1][1]
}

// What Windows calls the type of a Wintun or TAP adapter: a virtual one of its maker's own kind.
const ifTypePropVirtual = 53

// A company client's adapter says it is an Ethernet one; its name or description tells.
var vpnAdapterWords = []string{"vpn", "tunnel", "wintun", "tap-windows", "wireguard", "openvpn", "tailscale", "zerotier", "anyconnect", "pangp", "fortinet", "check point"}

// Software adapters that are no VPN's whatever else their text says.
var notVPNAdapterWords = []string{"hyper-v", "vmware", "virtualbox", "wi-fi direct", "bluetooth", "loopback"}

// vpnAdapters are the other VPNs among the adapters of a Windows PC. Unlike otherVPNAdapters,
// which passes any software adapter without a default route, an adapter must be known as a
// VPN's here: its user reads the result.
func vpnAdapters(adapters []networkAdapter) []otherVPN {
	vpns := []otherVPN{}
	for _, adapter := range adapters {
		text := strings.ToLower(adapter.name + " " + adapter.description)
		if !adapter.up || adapter.loopback || adapter.hardware || adapter.transition || !adapter.addressed ||
			strings.HasPrefix(strings.ToLower(adapter.name), "elarni-") || containsAny(text, notVPNAdapterWords) ||
			adapter.kind != ifTypePropVirtual && !containsAny(text, vpnAdapterWords) {
			continue
		}
		vpns = addOtherVPN(vpns, otherVPN{Name: vpnLabel(adapter.name, adapter.description), Full: adapter.full})
	}
	return orderedOtherVPNs(vpns)
}

func containsAny(text string, words []string) bool {
	return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
}

// A name is told once; it takes all traffic when any adapter of that name does.
func addOtherVPN(vpns []otherVPN, vpn otherVPN) []otherVPN {
	if vpn.Name == "" {
		return vpns
	}
	for i := range vpns {
		if vpns[i].Name == vpn.Name {
			vpns[i].Full = vpns[i].Full || vpn.Full
			return vpns
		}
	}
	return append(vpns, vpn)
}

// The ones that take all traffic come first: the app names the first that matters.
func orderedOtherVPNs(vpns []otherVPN) []otherVPN {
	slices.SortFunc(vpns, func(a, b otherVPN) int {
		if a.Full != b.Full {
			if a.Full {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(vpns) > maxOtherVPNAdapters {
		vpns = vpns[:maxOtherVPNAdapters]
	}
	return vpns
}

// The app shows the label in one line of a notice.
const maxVPNLabel = 64

// A name Windows gave an adapter itself: "Ethernet", "Ethernet 2", "Local Area Connection 3".
var numberedAdapterName = regexp.MustCompile(`^Ethernet$|\s\d+$`)

// vpnLabel is how the app names another VPN's adapter: by the adapter's own name where its
// program chose one (Tailscale, a WireGuard tunnel's name), and by the device's description
// where Windows numbered it.
func vpnLabel(name, description string) string {
	name, description = printable(name), printable(description)
	if description != "" && (name == "" || numberedAdapterName.MatchString(name)) {
		name = description
	}
	if runes := []rune(name); len(runes) > maxVPNLabel {
		name = string(runes[:maxVPNLabel])
	}
	return name
}

// printable drops what a label must not carry into the app's window: control characters and
// the invisible ones that turn the direction of the text around it.
func printable(text string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, text))
}

// ownLinuxDevice tells a tunnel device of Elarni's own by the name the helper gives one: "rv" and
// twelve hexadecimal digits.
func ownLinuxDevice(name string) bool {
	if len(name) != 14 || name[:2] != "rv" {
		return false
	}
	return strings.Trim(name[2:], "0123456789abcdef") == ""
}

// linuxVPNs are the other VPNs among the tunnel devices of a Linux machine, given each device's
// routes from every routing table: wg-quick and Tailscale keep theirs in a table of their own.
// A tunnel device without an address is a virtual machine's port.
func linuxVPNs(devices, addressed []string, routes map[string][]netip.Prefix) []otherVPN {
	vpns := []otherVPN{}
	for _, device := range devices {
		if ownLinuxDevice(device) || !slices.Contains(addressed, device) {
			continue
		}
		vpns = addOtherVPN(vpns, otherVPN{Name: vpnLabel(device, ""), Full: takesAllTraffic(routes[device])})
	}
	return orderedOtherVPNs(vpns)
}
