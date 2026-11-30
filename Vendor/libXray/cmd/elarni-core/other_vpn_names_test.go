package main

import (
	"fmt"
	"slices"
	"testing"
)

func TestVPNNetworkNames(t *testing.T) {
	got := vpnNetworkNames([]string{
		".corp.internal", "Corp.Internal.", "~corp.internal", "cxtail.example", "git.corp.internal",
		// Every name, a reverse zone, and what is no host name.
		".", "~.", "", "10.in-addr.arpa", ".64.100.in-addr.arpa.", "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa",
		"two words", "under_score.example", "-dash.example", "quote'.example", "*.wild.example", "a..b",
		// One label only when no public name ends with it: a list that sends ".com" somewhere must
		// not take every such site out of the proxy.
		"com", "ru", "internal", "lan", "home.arpa", "corp",
	})
	want := []string{"corp", "corp.internal", "cxtail.example", "git.corp.internal", "home.arpa", "internal", "lan"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	var many []string
	for i := 10; i < 60; i++ {
		many = append(many, fmt.Sprintf("net%d.example", i))
	}
	if got := vpnNetworkNames(many); len(got) != maxVPNNetworkNames || got[0] != "net10.example" {
		t.Fatalf("got %d names starting with %q, want the first %d", len(got), got[0], maxVPNNetworkNames)
	}
	if got := vpnNetworkNames(nil); got == nil || len(got) != 0 {
		t.Fatalf("got %#v, want an empty list: the app reads a JSON array", got)
	}
}

// The names come from the links of other VPNs only: the network's own search domain is where
// the proxy's server can look a name up as well as this machine.
func TestLinkNetworkNames(t *testing.T) {
	output := "Global: ~.\nLink 2 (eth0): lan\nLink 3 (tailscale0): cxtail.example ~corp.internal ~64.100.in-addr.arpa\n" +
		"Link 4 (wg0): ~.\nLink 5 (tun0):\nLink 6 (wg1): Git.Example.Org\nnot a line\n"
	for _, test := range []struct {
		links []string
		want  []string
	}{
		{[]string{"tailscale0", "wg0", "tun0"}, []string{"corp.internal", "cxtail.example"}},
		{[]string{"wg1", "tailscale0"}, []string{"corp.internal", "cxtail.example", "git.example.org"}},
		{[]string{"wg0", "gone0"}, []string{}},
		{nil, []string{}},
	} {
		if got := linkNetworkNames(output, test.links); !slices.Equal(got, test.want) || got == nil {
			t.Errorf("links %q: got %#v, want %q", test.links, got, test.want)
		}
	}
	if got := linkNetworkNames("resolvectl: command failed\n", []string{"wg0"}); got == nil || len(got) != 0 {
		t.Errorf("an answer that is none: got %#v, want an empty list", got)
	}
}
