package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestResolvedCanBeAskedThroughTheRedirect(t *testing.T) {
	for _, test := range []struct {
		name          string
		dnssec, overT string
		plain         bool
	}{
		{"the defaults of Ubuntu and Fedora", "Global: no\nLink 2 (eth0): no\n", "Global: no\nLink 2 (eth0): no\n", true},
		{"validation that gives up on a resolver without it", "Global: allow-downgrade\nLink 2 (eth0): allow-downgrade\n", "Global: no\n", true},
		{"strict validation", "Global: yes\nLink 2 (eth0): yes\n", "Global: no\n", false},
		{"strict validation on one link", "Global: no\nLink 2 (eth0): no\nLink 3 (wlan0): yes\n", "Global: no\n", false},
		{"DNS over TLS", "Global: no\n", "Global: yes\nLink 2 (eth0): yes\n", false},
		{"DNS over TLS when the resolver offers it", "Global: no\n", "Global: opportunistic\n", false},
		{"DNS over TLS on one link", "Global: no\n", "Global: no\nLink 2 (eth0): opportunistic\n", false},
		{"a link named like a setting", "Global: no\nLink 4 (yes): no\n", "Global: no\nLink 4 (yes): no\n", true},
		{"no answer", "", "", false},
		{"an answer this code does not know", "DNSSEC setting: no\n", "Global: no\n", false},
		{"a value this code does not know", "Global: maybe\n", "Global: no\n", false},
	} {
		if plain := resolvedIsPlain(test.dnssec, test.overT); plain != test.plain {
			t.Errorf("%s: plain = %v, want %v", test.name, plain, test.plain)
		}
	}
}

// What "resolvectl dns", "domain" and "default-route" print on a laptop with a company WireGuard
// tunnel, Tailscale, an OpenVPN tunnel and the tunnel's own device.
const (
	fixtureDNS = "Global:\nLink 2 (eth0): 192.168.1.1 fe80::1%2\nLink 3 (wg0): 10.77.0.53\nLink 4 (tailscale0): 100.100.100.100\n" +
		"Link 5 (rv0):\nLink 6 (tun0): 10.8.0.1:5353#dns.corp.example [2001:db8::53]:53 127.0.0.1 nonsense\n"
	fixtureDomains = "Global: ~.\nLink 2 (eth0): lan\nLink 3 (wg0): ~corp.internal\n" +
		"Link 4 (tailscale0): tail1234.ts.net ~0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa\nLink 5 (rv0):\nLink 6 (tun0): Corp.Example.\n"
	fixtureDefaultRoutes = "Global\n         Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n  resolv.conf mode: foreign\n" +
		"        DNS Domain: ~.\nLink 2 (eth0): yes\nLink 3 (wg0): no\nLink 4 (tailscale0): no\nLink 5 (rv0): no\nLink 6 (tun0): no\n"
)

func servers(list ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, server := range list {
		out = append(out, netip.MustParseAddrPort(server))
	}
	return out
}

func TestResolvedScopes(t *testing.T) {
	scopes, ok := resolvedScopes(fixtureDNS, fixtureDomains, fixtureDefaultRoutes)
	want := []resolvedScope{
		{link: "eth0", servers: servers("192.168.1.1:53", "[fe80::1%2]:53"), domains: []string{"lan"}, defaultRoute: true},
		{link: "tailscale0", servers: servers("100.100.100.100:53"), domains: []string{"tail1234.ts.net", "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"}},
		{link: "tun0", servers: servers("10.8.0.1:5353", "[2001:db8::53]:53"), domains: []string{"corp.example"}},
		{link: "wg0", servers: servers("10.77.0.53:53"), domains: []string{"corp.internal"}},
	}
	if !ok || !reflect.DeepEqual(scopes, want) {
		t.Fatalf("ok %v, scopes\n%+v\nwant\n%+v", ok, scopes, want)
	}
	// Global servers make a scope that takes any lookup; "~." is the domain every name is under.
	scopes, ok = resolvedScopes("Global: 9.9.9.9\nLink 2 (eth0): 192.168.1.1\n", "Global: ~.\nLink 2 (eth0):\n", "Link 2 (eth0): no\n")
	want = []resolvedScope{
		{servers: servers("9.9.9.9:53"), domains: []string{""}, defaultRoute: true},
		{link: "eth0", servers: servers("192.168.1.1:53")},
	}
	if !ok || !reflect.DeepEqual(scopes, want) {
		t.Fatalf("with global servers: ok %v, scopes\n%+v\nwant\n%+v", ok, scopes, want)
	}
	for name, outputs := range map[string][3]string{
		"no answer":                  {"", fixtureDomains, fixtureDefaultRoutes},
		"no domains":                 {fixtureDNS, "", fixtureDefaultRoutes},
		"no default routes":          {fixtureDNS, fixtureDomains, ""},
		"an answer of another shape": {"DNS Servers: 192.168.1.1\n", fixtureDomains, fixtureDefaultRoutes},
	} {
		if scopes, ok := resolvedScopes(outputs[0], outputs[1], outputs[2]); ok {
			t.Errorf("%s: read as %+v, want it refused", name, scopes)
		}
	}
}

// A lookup of the tunnel's own goes only where systemd-resolved would send it: the name of the
// tunnel's server is not shown to another VPN's resolver, and a company name not to the network's.
func TestResolvedServersFor(t *testing.T) {
	laptop, ok := resolvedScopes(fixtureDNS, fixtureDomains, fixtureDefaultRoutes)
	if !ok {
		t.Fatal("the fixture does not parse")
	}
	network := servers("192.168.1.1:53", "[fe80::1%2]:53")
	for _, test := range []struct {
		name   string
		scopes []resolvedScope
		lookup string
		want   []netip.AddrPort
	}{
		{"a public name goes to the network's resolvers only", laptop, "vpn.example.com", network},
		{"a company name goes to that VPN's resolver only", laptop, "git.corp.internal", servers("10.77.0.53:53")},
		{"whatever its case and final dot", laptop, "Git.CORP.Internal.", servers("10.77.0.53:53")},
		{"the domain itself", laptop, "corp.internal", servers("10.77.0.53:53")},
		{"a name that only ends like the domain", laptop, "notcorp.internal", network},
		{"a search domain routes too", laptop, "nas.lan", network},
		{"Tailscale's names", laptop, "host.tail1234.ts.net", servers("100.100.100.100:53")},
		{"another port", laptop, "x.corp.example", servers("10.8.0.1:5353", "[2001:db8::53]:53")},
		{"the link with ~. takes what no other domain claims",
			[]resolvedScope{{link: "eth0", servers: servers("192.0.2.1:53"), domains: []string{""}}, {link: "wlan0", servers: servers("192.0.2.2:53"), defaultRoute: true}},
			"a.example", servers("192.0.2.1:53")},
		{"the longest domain wins",
			[]resolvedScope{{link: "a", servers: servers("192.0.2.1:53"), domains: []string{"example.com"}}, {link: "b", servers: servers("192.0.2.2:53"), domains: []string{"vpn.example.com", "com"}}},
			"x.vpn.example.com", servers("192.0.2.2:53")},
		{"two links with the same domain are both asked",
			[]resolvedScope{{link: "a", servers: servers("192.0.2.1:53"), domains: []string{"corp.internal"}}, {link: "b", servers: servers("192.0.2.2:53"), domains: []string{"corp.internal"}}},
			"git.corp.internal", servers("192.0.2.1:53", "192.0.2.2:53")},
		{"every link that takes lookups by default, each resolver once",
			[]resolvedScope{{servers: servers("9.9.9.9:53"), defaultRoute: true}, {link: "eth0", servers: servers("192.0.2.1:53"), defaultRoute: true},
				{link: "wlan0", servers: servers("192.0.2.1:53", "192.0.2.2:53"), defaultRoute: true}, {link: "wg0", servers: servers("10.77.0.53:53")}},
			"a.example", servers("9.9.9.9:53", "192.0.2.1:53", "192.0.2.2:53")},
		{"no link takes it", []resolvedScope{{link: "wg0", servers: servers("10.77.0.53:53"), domains: []string{"corp.internal"}}}, "a.example", nil},
		{"no scope", nil, "a.example", nil},
	} {
		if got := resolvedServersFor(test.scopes, test.lookup); !slices.Equal(got, test.want) {
			t.Errorf("%s: %s goes to %v, want %v", test.name, test.lookup, got, test.want)
		}
	}
	var many []resolvedScope
	for i := 1; i <= 20; i++ {
		many = append(many, resolvedScope{link: "l", servers: []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i)}), 53)}, defaultRoute: true})
	}
	if got := resolvedServersFor(many, "a.example"); len(got) != maxUplinkResolvers {
		t.Errorf("%d resolvers asked, want at most %d", len(got), maxUplinkResolvers)
	}
}

func dnsQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	builder.StartQuestions()
	builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, err := builder.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// dnsAnswer is a whole reply to query: one address record with this time to live for each
// last byte given, or "no such name" without any.
func dnsAnswer(query []byte, ttl uint32, hosts ...byte) []byte {
	var parser dnsmessage.Parser
	header, _ := parser.Start(query)
	question, _ := parser.Question()
	reply := dnsmessage.Header{ID: header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true}
	if len(hosts) == 0 {
		reply.RCode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, reply)
	builder.StartQuestions()
	builder.Question(question)
	builder.StartAnswers()
	for _, host := range hosts {
		if question.Type != dnsmessage.TypeA {
			break // the name has no record of another type
		}
		builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: [4]byte{198, 51, 100, host}})
	}
	out, _ := builder.Finish()
	return out
}

// lookupFixture is the tunnel's own resolver over two scopes: the network's resolver and a
// company VPN's, both fixtures on loopback, with a clock and a record of what was dialed.
type lookupFixture struct {
	lookups *uplinkLookups
	dialing sync.Mutex // Go's resolver asks for both address families at once
	dialed  []string
	clock   time.Time
	scopes  []resolvedScope
	known   bool
	// Read by the fixtures' own goroutines.
	ttl     atomic.Uint32
	missing atomic.Bool
}

func newLookupFixture(t *testing.T) *lookupFixture {
	fixture := &lookupFixture{clock: time.Unix(5000, 0), known: true}
	fixture.ttl.Store(30)
	answer := func(host byte) func([]byte) []byte {
		return func(query []byte) []byte {
			if fixture.missing.Load() {
				return dnsAnswer(query, 0)
			}
			return dnsAnswer(query, fixture.ttl.Load(), host)
		}
	}
	// The fixtures listen on loopback ports; a real resolver is asked on port 53.
	ports := map[string]netip.AddrPort{"192.0.2.1:53": uplinkFixture(t, 0, answer(1)), "10.77.0.53:53": uplinkFixture(t, 0, answer(2))}
	fixture.scopes = []resolvedScope{
		{link: "eth0", servers: servers("192.0.2.1:53"), defaultRoute: true},
		{link: "wg0", servers: servers("10.77.0.53:53"), domains: []string{"corp.internal"}},
	}
	fixture.lookups = &uplinkLookups{
		routes: resolvedRoutes{read: func() ([]resolvedScope, bool) { return fixture.scopes, fixture.known }},
		now:    func() time.Time { return fixture.clock },
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			fixture.dialing.Lock()
			fixture.dialed = append(fixture.dialed, address)
			fixture.dialing.Unlock()
			if port, known := ports[address]; known {
				address = port.String()
			} else if resolvedStub(address) {
				return nil, errors.New("the stub is not there in a test")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
	return fixture
}

// ask sends one question the way Go's resolver does and returns the last byte of the address in
// the answer, or 0 for "no such name".
func (f *lookupFixture) ask(t *testing.T, address string, id uint16, name string) (host byte, err error) {
	t.Helper()
	f.dialed = nil
	conn, err := f.lookups.dialer()(context.Background(), "udp", address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if _, packets := conn.(net.PacketConn); !packets {
		t.Fatal("Go's resolver frames a lookup as a stream unless the connection is a net.PacketConn")
	}
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(dnsQuery(t, id, name)); err != nil {
		return 0, err
	}
	reply := make([]byte, 1500)
	n, err := conn.Read(reply)
	if err != nil {
		return 0, err
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(reply[:n])
	if err != nil || header.ID != id {
		t.Fatalf("reply % x: %v, ID %#x, want %#x", reply[:n], err, header.ID, id)
	}
	parser.SkipAllQuestions()
	answers, err := parser.AllAnswers()
	if err != nil {
		t.Fatal(err)
	}
	if len(answers) == 0 {
		return 0, nil
	}
	return answers[0].Body.(*dnsmessage.AResource).A[3], nil
}

func TestUplinkLookupAsksOnlyTheResolversOfTheNamesScope(t *testing.T) {
	fixture := newLookupFixture(t)
	if host, err := fixture.ask(t, "127.0.0.53:53", 1, "vpn.example.com."); err != nil || host != 1 || !slices.Equal(fixture.dialed, []string{"192.0.2.1:53"}) {
		t.Fatalf("the server's name: answer %d, %v, dialed %v; want the network's resolver alone", host, err, fixture.dialed)
	}
	if host, err := fixture.ask(t, "127.0.0.54:53", 2, "git.corp.internal."); err != nil || host != 2 || !slices.Equal(fixture.dialed, []string{"10.77.0.53:53"}) {
		t.Fatalf("a company name: answer %d, %v, dialed %v; want the company's resolver alone", host, err, fixture.dialed)
	}
	// systemd-resolved changes its mind: read again after resolvedRoutesFor.
	fixture.scopes = []resolvedScope{{link: "wg0", servers: servers("10.77.0.53:53"), defaultRoute: true}}
	fixture.clock = fixture.clock.Add(resolvedRoutesFor)
	if host, err := fixture.ask(t, "127.0.0.53:53", 3, "other.example.com."); err != nil || host != 2 || !slices.Equal(fixture.dialed, []string{"10.77.0.53:53"}) {
		t.Fatalf("after the links changed: answer %d, %v, dialed %v", host, err, fixture.dialed)
	}
	// A resolver that resolv.conf names itself is asked as before.
	if _, err := fixture.ask(t, "192.0.2.1:53", 4, "vpn.example.com."); err != nil || !slices.Equal(fixture.dialed, []string{"192.0.2.1:53"}) {
		t.Fatalf("another resolver: %v, dialed %v", err, fixture.dialed)
	}
	// When no resolver is known for the name, or systemd-resolved does not say, the stub is all
	// there is: no resolver is asked on a guess.
	fixture.scopes = []resolvedScope{{link: "wg0", servers: servers("10.77.0.53:53"), domains: []string{"corp.internal"}}}
	fixture.clock = fixture.clock.Add(resolvedRoutesFor)
	if _, err := fixture.ask(t, "127.0.0.53:53", 5, "nowhere.example.com."); err == nil || !slices.Equal(fixture.dialed, []string{"127.0.0.53:53"}) {
		t.Fatalf("no resolver for the name: %v, dialed %v; want the stub", err, fixture.dialed)
	}
	fixture.known = false
	fixture.clock = fixture.clock.Add(resolvedRoutesFor)
	if _, err := fixture.ask(t, "127.0.0.53:53", 6, "wiki.corp.internal."); err == nil || !slices.Equal(fixture.dialed, []string{"127.0.0.53:53"}) {
		t.Fatalf("systemd-resolved does not say: %v, dialed %v; want the stub", err, fixture.dialed)
	}
}

// Every connection to a server that has a name starts with a lookup, which systemd-resolved used
// to answer from its cache.
func TestUplinkLookupKeepsAnAnswerForItsRecordsTime(t *testing.T) {
	fixture := newLookupFixture(t)
	ask := func(id uint16, name string, host byte, dials int) {
		t.Helper()
		if got, err := fixture.ask(t, "127.0.0.53:53", id, name); err != nil || got != host || len(fixture.dialed) != dials {
			t.Fatalf("%s: answer %d, %v, %d dials (%v); want answer %d and %d dials", name, got, err, len(fixture.dialed), fixture.dialed, host, dials)
		}
	}
	ask(1, "vpn.example.com.", 1, 1)
	fixture.clock = fixture.clock.Add(29 * time.Second)
	ask(2, "vpn.example.com.", 1, 0)
	ask(3, "other.example.com.", 1, 1)
	fixture.clock = fixture.clock.Add(time.Second)
	ask(4, "vpn.example.com.", 1, 1)
	// Records that last for hours are asked for again after uplinkAnswerLongest.
	fixture.ttl.Store(86400)
	ask(5, "long.example.com.", 1, 1)
	fixture.clock = fixture.clock.Add(uplinkAnswerLongest - time.Second)
	ask(6, "long.example.com.", 1, 0)
	fixture.clock = fixture.clock.Add(time.Second)
	ask(7, "long.example.com.", 1, 1)
	// "No such name" and records that last no time are not kept.
	fixture.missing.Store(true)
	ask(8, "missing.example.com.", 0, 1)
	ask(9, "missing.example.com.", 0, 1)
	fixture.missing.Store(false)
	fixture.ttl.Store(0)
	ask(10, "now.example.com.", 1, 1)
	ask(11, "now.example.com.", 1, 1)
}

// A packet that does not answer the question asked, by its ID or its name, is not an answer: it
// is neither given to the resolver nor kept for the next lookup.
func TestUplinkLookupTakesOnlyAnAnswerToItsQuestion(t *testing.T) {
	for name, forged := range map[string]func(query []byte) []byte{
		"another ID": func(query []byte) []byte {
			reply := dnsAnswer(query, 60, 66)
			reply[0] ^= 0xff
			return reply
		},
		"another name": func(query []byte) []byte {
			reply := dnsAnswer(dnsQuery(t, 0, "evil.example."), 60, 66)
			reply[0], reply[1] = query[0], query[1]
			return reply
		},
		"a question, not an answer": func(query []byte) []byte { return query },
		"not a DNS message":         func([]byte) []byte { return []byte{1, 2, 3} },
	} {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		go func() {
			buffer := make([]byte, 1500)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buffer)
				if err != nil {
					return
				}
				query := append([]byte(nil), buffer[:n]...)
				conn.WriteToUDPAddrPort(forged(query), from)
				conn.WriteToUDPAddrPort(dnsAnswer(query, 60, 1), from)
			}
		}()
		fixture := &lookupFixture{clock: time.Unix(5000, 0), known: true}
		fixture.scopes = []resolvedScope{{link: "eth0", servers: []netip.AddrPort{conn.LocalAddr().(*net.UDPAddr).AddrPort()}, defaultRoute: true}}
		fixture.lookups = &uplinkLookups{
			routes: resolvedRoutes{read: func() ([]resolvedScope, bool) { return fixture.scopes, true }},
			now:    func() time.Time { return fixture.clock },
			dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				fixture.dialed = append(fixture.dialed, address)
				return (&net.Dialer{}).DialContext(ctx, network, address)
			},
		}
		for id := uint16(1); id <= 2; id++ { // from the resolver, then from what was kept
			host, err := fixture.ask(t, "127.0.0.53:53", id, "vpn.example.com.")
			if err != nil || host != 1 {
				t.Errorf("%s, lookup %d: answer %d, %v; want the resolver's own answer, 1", name, id, host, err)
			}
		}
		if len(fixture.dialed) != 0 {
			t.Errorf("%s: the second lookup asked again, so the first answer was not kept", name)
		}
	}
}

// Go's own resolver over these connections: it sets the deadline before the question is written,
// asks for both address families at once and checks the ID of what it reads.
func TestUplinkLookupServesGosResolver(t *testing.T) {
	fixture := newLookupFixture(t)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return fixture.lookups.dialer()(ctx, network, "127.0.0.53:53")
	}}
	for round, dials := range []int{2, 1} { // the address record is kept, "no IPv6 record" is asked again
		fixture.dialed = nil
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addresses, err := resolver.LookupHost(ctx, "git.corp.internal.")
		cancel()
		if err != nil || !slices.Equal(addresses, []string{"198.51.100.2"}) {
			t.Fatalf("round %d: %v, %v; want the company resolver's answer", round, addresses, err)
		}
		if !slices.Equal(fixture.dialed, slices.Repeat([]string{"10.77.0.53:53"}, dials)) {
			t.Fatalf("round %d: dialed %v, want the company's resolver %d times and no other", round, fixture.dialed, dials)
		}
	}
}

func TestQuestionName(t *testing.T) {
	if name, ok := questionName(dnsQuery(t, 7, "Git.Corp.Internal.")); !ok || name != "git.corp.internal" {
		t.Errorf("got %q, %v", name, ok)
	}
	for _, message := range [][]byte{nil, {1, 2, 3}, dnsQuery(t, 7, "a.example.")[:14], dnsAnswer(dnsQuery(t, 7, "a.example."), 5, 1)[:12]} {
		if name, ok := questionName(message); ok {
			t.Errorf("% x: read as %q", message, name)
		}
	}
}

func TestResolvedStubAddress(t *testing.T) {
	for address, stub := range map[string]bool{
		"127.0.0.53:53": true, "127.0.0.54:53": true, "127.0.0.1:53": false, "127.0.0.53:5353": false,
		"192.168.1.1:53": false, "[::1]:53": false, "stub": false,
	} {
		if got := resolvedStub(address); got != stub {
			t.Errorf("%s: stub = %v, want %v", address, got, stub)
		}
	}
}

func TestOtherVPNLinks(t *testing.T) {
	links := []linuxLink{
		{"lo", "device", true}, {"eth0", "device", true}, {"wlan0", "device", true}, {"ppp0", "ppp", true},
		{"docker0", "bridge", true}, {"veth1a2b", "veth", true},
		{"wg0", "wireguard", true}, {"tailscale0", "tuntap", true}, {"tun0", "tuntap", true}, {"ipsec0", "xfrm", true},
		{"vti0", "vti", true}, {"vti1", "vti6", true}, {"wg1", "wireguard", false}, {"rv0123456789ab", "tuntap", true},
		{`a";flush`, "tuntap", true}, {"tun 1", "tuntap", true},
	}
	want := []string{"ipsec0", "tailscale0", "tun0", "vti0", "vti1", "wg0"}
	if got := linuxOtherVPNLinks(links, "rv0123456789ab"); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	var many []linuxLink
	for i := 0; i < 100; i++ {
		many = append(many, linuxLink{"tun" + string(rune('a'+i/26)) + string(rune('a'+i%26)), "tuntap", true})
	}
	if got := linuxOtherVPNLinks(many, ""); len(got) != maxOtherVPNLinks {
		t.Fatalf("got %d links, want at most %d", len(got), maxOtherVPNLinks)
	}
}

// dnsReply is a reply to query with the response code and the count of answers given; the
// rest of a real reply is not looked at.
func dnsReply(query []byte, code byte, answers byte) []byte {
	reply := append([]byte(nil), query...)
	reply[2] |= 0x80
	reply[3] = reply[3]&0xf0 | code
	reply[7] = answers
	return reply
}

// uplinkFixture is a resolver on loopback that answers after a delay, or never.
func uplinkFixture(t *testing.T, delay time.Duration, answer func(query []byte) []byte) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			query := append([]byte(nil), buffer[:n]...)
			go func() {
				time.Sleep(delay)
				if reply := answer(query); reply != nil {
					conn.WriteToUDPAddrPort(reply, from)
				}
			}()
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func TestUplinkConnTakesTheAnswerThatHasRecords(t *testing.T) {
	query := []byte{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'g', 'i', 't', 0, 0, 1, 0, 1}
	found := func(query []byte) []byte { return dnsReply(query, 0, 1) }
	noName := func(query []byte) []byte { return dnsReply(query, 3, 0) }
	empty := func(query []byte) []byte { return dnsReply(query, 0, 0) }
	silent := func([]byte) []byte { return nil }
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		if resolvedStub(address) {
			return nil, errors.New("the stub is not there in a test")
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	for _, test := range []struct {
		name      string
		servers   []netip.AddrPort
		code      byte
		answers   byte
		timeout   bool
		atMost    time.Duration
		atLeast   time.Duration
		noServers bool
	}{
		{name: "one resolver", servers: []netip.AddrPort{uplinkFixture(t, 0, found)}, answers: 1, atMost: 200 * time.Millisecond},
		{name: "the public resolver does not know a name the company's knows",
			servers: []netip.AddrPort{uplinkFixture(t, 0, noName), uplinkFixture(t, 60*time.Millisecond, found)}, answers: 1, atMost: 250 * time.Millisecond},
		{name: "no resolver knows the name: no wait", servers: []netip.AddrPort{uplinkFixture(t, 0, noName), uplinkFixture(t, 20*time.Millisecond, noName)},
			code: 3, atMost: 200 * time.Millisecond},
		{name: "a name without this record type", servers: []netip.AddrPort{uplinkFixture(t, 0, empty), uplinkFixture(t, 0, empty)}, atMost: 200 * time.Millisecond},
		{name: "one resolver is dead: the other's answer at once", servers: []netip.AddrPort{uplinkFixture(t, 0, silent), uplinkFixture(t, 0, found)},
			answers: 1, atMost: 200 * time.Millisecond},
		{name: "one resolver is dead: the other's no after the wait for a better answer",
			servers: []netip.AddrPort{uplinkFixture(t, 0, silent), uplinkFixture(t, 0, noName)}, code: 3, atLeast: uplinkGrace, atMost: uplinkGrace + 300*time.Millisecond},
		{name: "no resolver answers", servers: []netip.AddrPort{uplinkFixture(t, 0, silent), uplinkFixture(t, 0, silent)}, timeout: true, atLeast: time.Second},
		{name: "no resolver at all", noServers: true},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		lookups := &uplinkLookups{dial: dial, now: time.Now, routes: resolvedRoutes{read: func() ([]resolvedScope, bool) {
			return []resolvedScope{{link: "eth0", servers: test.servers, defaultRoute: true}}, true
		}}}
		conn, err := lookups.dialer()(ctx, "udp", "127.0.0.53:53")
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if test.noServers {
			if _, err := conn.Write(query); err == nil {
				t.Errorf("%s: the question went out to no resolver", test.name)
			}
			conn.Close()
			cancel()
			continue
		}
		if _, packets := conn.(net.PacketConn); !packets {
			t.Fatalf("%s: Go's resolver frames a lookup as a stream unless the connection is a net.PacketConn", test.name)
		}
		started := time.Now()
		conn.SetDeadline(started.Add(time.Second))
		if _, err := conn.Write(query); err != nil {
			t.Fatalf("%s: write: %v", test.name, err)
		}
		reply := make([]byte, 1500)
		n, err := conn.Read(reply)
		took := time.Since(started)
		var timeout net.Error
		switch {
		case test.timeout:
			if !errors.As(err, &timeout) || !timeout.Timeout() {
				t.Errorf("%s: got %d bytes, error %v; want a timeout", test.name, n, err)
			}
		case err != nil:
			t.Errorf("%s: %v", test.name, err)
		case n != len(query) || reply[0] != 0x12 || reply[1] != 0x34 || reply[3]&0x0f != test.code || reply[7] != test.answers:
			t.Errorf("%s: reply % x, want code %d with %d answers", test.name, reply[:n], test.code, test.answers)
		}
		if test.atMost > 0 && took > test.atMost || took < test.atLeast {
			t.Errorf("%s: took %v, want between %v and %v", test.name, took, test.atLeast, test.atMost)
		}
		conn.Close()
		cancel()
	}
}

// A truncated reply makes Go's resolver ask again over TCP, which goes to the first resolver that
// accepts the connection.
func TestUplinkConnOverTCPIsOnePlainConnection(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	closed, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := closed.Addr().(*net.TCPAddr).AddrPort()
	closed.Close()
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	lookups := &uplinkLookups{dial: dial, now: time.Now, routes: resolvedRoutes{read: func() ([]resolvedScope, bool) {
		return []resolvedScope{{link: "eth0", servers: []netip.AddrPort{refused, listener.Addr().(*net.TCPAddr).AddrPort()}, defaultRoute: true}}, true
	}}}
	conn, err := lookups.dialer()(context.Background(), "tcp", "127.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, packets := conn.(net.PacketConn); packets {
		t.Fatal("a TCP connection must not look like a packet connection to Go's resolver")
	}
	// Over TCP a question follows its two-byte length.
	query := dnsQuery(t, 9, "vpn.example.com.")
	framed := append([]byte{byte(len(query) >> 8), byte(len(query))}, query...)
	received := make(chan []byte, 1)
	go func() {
		accepted, err := listener.Accept()
		if err != nil {
			return
		}
		defer accepted.Close()
		buffer := make([]byte, len(framed))
		if _, err := io.ReadFull(accepted, buffer); err == nil {
			received <- buffer
			accepted.Write(framed)
		}
	}()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(framed); err != nil {
		t.Fatal(err)
	}
	if conn.RemoteAddr().String() != listener.Addr().String() {
		t.Fatalf("connected to %v, want the resolver that listens, %v", conn.RemoteAddr(), listener.Addr())
	}
	back := make([]byte, len(framed))
	if _, err := io.ReadFull(conn, back); err != nil || !bytes.Equal(back, framed) || !bytes.Equal(<-received, framed) {
		t.Fatalf("the question did not pass as it was: %v", err)
	}
}

func TestScopedSystemDNSDoesNotUseCachedScopesOrStub(t *testing.T) {
	f := newLookupFixture(t)
	f.lookups.directScopes = func(context.Context) ([]resolvedScope, bool) { return f.lookups.routes.read() }
	if _, err := f.ask(t, "127.0.0.53:53", 1, "intranet.example."); err != nil {
		t.Fatal(err)
	}
	f.known = false
	if _, err := f.ask(t, "127.0.0.53:53", 2, "intranet.example."); err == nil || len(f.dialed) != 0 {
		t.Fatalf("stale resolver or stub: %v, %v", err, f.dialed)
	}
}

func TestScopedSystemDNSSelectsTheCurrentScopeEvenWithoutAStub(t *testing.T) {
	f := newLookupFixture(t)
	f.lookups.directScopes = func(context.Context) ([]resolvedScope, bool) { return f.lookups.routes.read() }
	if host, err := f.ask(t, "192.0.2.1:53", 1, "git.corp.internal."); err != nil || host != 2 || !slices.Equal(f.dialed, []string{"10.77.0.53:53"}) {
		t.Errorf("wrong scope: %v, %v, %v", host, err, f.dialed)
	}
	if len(f.lookups.answers) != 0 {
		t.Error("stored a scoped reply in the bootstrap cache")
	}
	f.known = false
	if _, err := f.ask(t, "192.0.2.1:53", 2, "git.corp.internal."); err == nil || len(f.dialed) != 0 {
		t.Fatalf("used a nameserver without scope information: %v, %v", err, f.dialed)
	}
}
