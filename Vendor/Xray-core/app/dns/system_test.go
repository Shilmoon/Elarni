package dns

import (
	"context"
	go_errors "errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS (system.go) and the "*." names of the static hosts (hosts.go).

// networkResolver stands for the resolver of the network the device is on: it notes every
// question it is asked and answers with answer.
type networkResolver struct {
	mu     sync.Mutex
	asked  []string
	answer func(ctx context.Context, query []byte) ([]byte, error)
}

func (r *networkResolver) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	var msg dnsmessage.Message
	if msg.Unpack(query) == nil && len(msg.Questions) == 1 {
		r.mu.Lock()
		r.asked = append(r.asked, msg.Questions[0].Name.String()+" "+msg.Questions[0].Type.String())
		r.mu.Unlock()
	}
	return r.answer(ctx, query)
}

func (r *networkResolver) questions() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

// onNetwork makes answer the resolver of the network for the test.
func onNetwork(t *testing.T, answer func(ctx context.Context, query []byte) ([]byte, error)) *networkResolver {
	r := &networkResolver{answer: answer}
	t.Cleanup(dns.SetSystemResolver(r))
	return r
}

func answering(rCode dnsmessage.RCode, addresses ...string) func(context.Context, []byte) ([]byte, error) {
	return func(_ context.Context, query []byte) ([]byte, error) { return reply(query, rCode, addresses...), nil }
}

func mustSystem(t *testing.T, timeout time.Duration, names ...string) *systemLookup {
	t.Helper()
	s, err := newSystemLookup(&Config_SystemLookup{Domains: names, TimeoutMs: uint64(timeout / time.Millisecond)})
	common.Must(err)
	return s
}

// systemDNS is a DNS whose System DNS lists names, and whose only name server answers what
// nameServer answers (never, for nil) and tells what it was asked.
func systemDNS(t *testing.T, names []string, nameServer func(query []byte) []byte) (*DNS, chan dnsmessage.Type) {
	t.Helper()
	server, asked := udpResolver(200*time.Millisecond, func(query []byte) []byte {
		if nameServer == nil {
			return nil
		}
		return nameServer(query)
	})
	allowed := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	d := &DNS{ctx: udpTestContext(t), cancel: func() {}, clients: []*Client{server}, ipOption: &allowed, hosts: &StaticHosts{}, system: mustSystem(t, 300*time.Millisecond, names...), pool: newContextPool()}
	common.Must(d.Start())
	t.Cleanup(func() { d.Close() })
	return d, asked
}

func addresses(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

var (
	ipv4Only = dns.IPOption{IPv4Enable: true, FakeEnable: true}
	ipv6Only = dns.IPOption{IPv6Enable: true, FakeEnable: true}
)

func TestSystemDNSCoversItsNamesOnly(t *testing.T) {
	s := mustSystem(t, 0, "nas.home.arpa", "*.internal.lan")
	for name, want := range map[string]bool{
		"nas.home.arpa":          true,
		"NAS.Home.Arpa.":         true,
		"a.nas.home.arpa":        false, // an exact name covers no name below it
		"home.arpa":              false,
		"git.internal.lan":       true,
		"a.b.c.internal.lan":     true, // any depth
		"GIT.Internal.LAN.":      true,
		"internal.lan":           false, // the apex is not below itself
		"xinternal.lan":          false, // a label boundary
		"internal.lan.example":   false,
		"example.com":            false,
		"":                       false,
		".internal.lan":          false,
		"printer.internal.lan.":  true,
		"evil\x00.internal.lan":  false, // a NUL would cut the name short where a platform asks
		"a b.internal.lan":       false,
		"_ssh._tcp.internal.lan": true,
	} {
		if got := s.covers(name); got != want {
			t.Errorf("covers(%q) = %v, want %v", name, got, want)
		}
	}
	for _, bad := range []string{"", "*", "*.", "a.*.lan", "**.lan", "*lan", ".lan"} {
		if _, err := newSystemLookup(&Config_SystemLookup{Domains: []string{bad}}); err == nil {
			t.Errorf("the System DNS name %q was taken", bad)
		}
	}
	if s, err := newSystemLookup(&Config_SystemLookup{}); s != nil || err != nil {
		t.Fatalf("a System DNS without names is %v, %v; want none", s, err)
	}
}

func TestSystemDNSAnswersItsNamesBeforeTheNameServers(t *testing.T) {
	for _, c := range []struct {
		name    string
		network func(context.Context, []byte) ([]byte, error)
		option  dns.IPOption
		want    []string
		asked   []string // what the network's resolver was asked
		servers []dnsmessage.Type
	}{
		{"all addresses of an A answer", answering(dnsmessage.RCodeSuccess, "10.1.0.1", "10.1.0.2", "10.1.0.3"), ipv4Only,
			[]string{"10.1.0.1", "10.1.0.2", "10.1.0.3"}, []string{"git.internal.lan. TypeA"}, nil},
		{"an AAAA answer", answering(dnsmessage.RCodeSuccess, "fd00::5"), ipv6Only,
			[]string{"fd00::5"}, []string{"git.internal.lan. TypeAAAA"}, nil},
		{"NXDOMAIN goes on to the name servers", answering(dnsmessage.RCodeNameError), ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"no records of the type goes on", answering(dnsmessage.RCodeSuccess), ipv6Only,
			[]string{"2001:db8::7"}, []string{"git.internal.lan. TypeAAAA"}, []dnsmessage.Type{dnsmessage.TypeAAAA}},
		{"a refusal goes on", answering(dnsmessage.RCodeRefused), ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"a server failure goes on", answering(dnsmessage.RCodeServerFailure), ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"a failure goes on", func(context.Context, []byte) ([]byte, error) { return nil, go_errors.New("no route") }, ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"an answer cut short goes on", func(_ context.Context, query []byte) ([]byte, error) { return truncatedEmpty(query), nil }, ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"an answer to another question goes on", func(_ context.Context, query []byte) ([]byte, error) {
			var msg dnsmessage.Message
			common.Must(msg.Unpack(query))
			msg.Questions[0].Name = dnsmessage.MustNewName("other.internal.lan.")
			other, err := msg.Pack()
			common.Must(err)
			return reply(other, dnsmessage.RCodeSuccess, "10.9.9.9"), nil
		}, ipv4Only, []string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
		{"a timeout goes on", func(ctx context.Context, _ []byte) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }, ipv4Only,
			[]string{"192.0.2.7"}, []string{"git.internal.lan. TypeA"}, []dnsmessage.Type{dnsmessage.TypeA}},
	} {
		t.Run(c.name, func(t *testing.T) {
			network := onNetwork(t, c.network)
			d, asked := systemDNS(t, []string{"*.internal.lan"}, func(query []byte) []byte {
				return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7", "2001:db8::7")
			})
			started := time.Now()
			ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", c.option)
			if err != nil || !slices.Equal(addresses(ips), c.want) {
				t.Fatalf("got %v, %v; want %v", addresses(ips), err, c.want)
			}
			if elapsed := time.Since(started); elapsed > 2*time.Second {
				t.Fatalf("the lookup took %v", elapsed)
			}
			if got := network.questions(); !slices.Equal(got, c.asked) {
				t.Fatalf("the network was asked %v, want %v", got, c.asked)
			}
			if got := askedTypes(asked); !slices.Equal(got, c.servers) {
				t.Fatalf("the name servers were asked %v, want %v", got, c.servers)
			}
		})
	}
}

func TestSystemDNSAnswersBothFamiliesAtOnceWithTheLeastTTL(t *testing.T) {
	onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		answer := reply(query, dnsmessage.RCodeSuccess, "10.1.0.1", "fd00::1")
		common.Must(msg.Unpack(answer))
		for i := range msg.Answers {
			msg.Answers[i].Header.TTL = 30
			if msg.Questions[0].Type == dnsmessage.TypeAAAA {
				msg.Answers[i].Header.TTL = 5
			}
		}
		packed, err := msg.Pack()
		common.Must(err)
		return packed, nil
	})
	d, asked := systemDNS(t, []string{"nas.home.arpa"}, nil)
	ips, ttl, err := d.LookupIP(context.Background(), "nas.home.arpa", dns.IPOption{IPv4Enable: true, IPv6Enable: true})
	if err != nil || !slices.Equal(addresses(ips), []string{"10.1.0.1", "fd00::1"}) || ttl != 5 {
		t.Fatalf("got %v ttl %d, %v", addresses(ips), ttl, err)
	}
	if got := askedTypes(asked); len(got) != 0 {
		t.Fatalf("the name servers were asked %v", got)
	}
}

// Names not listed never reach the network's resolver: not when every name server fails, and not
// after a listed name was not answered by it.
func TestSystemDNSNeverAsksForANameNotListed(t *testing.T) {
	network := onNetwork(t, answering(dnsmessage.RCodeServerFailure))
	d, asked := systemDNS(t, []string{"*.internal.lan"}, nil) // the name server never answers
	if _, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err == nil {
		t.Fatal("a name neither the network nor the name servers answered got an answer")
	}
	if _, _, err := d.LookupIP(context.Background(), "example.com", ipv4Only); err == nil {
		t.Fatal("a name no name server answered got an answer")
	}
	if _, _, err := d.LookupIP(context.Background(), "internal.lan", ipv4Only); err == nil {
		t.Fatal("a name no name server answered got an answer")
	}
	if got := network.questions(); !slices.Equal(got, []string{"git.internal.lan. TypeA"}) {
		t.Fatalf("the network was asked %v, only the listed name may be", got)
	}
	if got := askedTypes(asked); len(got) != 3 {
		t.Fatalf("the name servers were asked %v, want all three names", got)
	}
}

func TestSystemDNSWithoutTheNetworksResolverIsSkipped(t *testing.T) {
	t.Cleanup(dns.SetSystemResolver(nil))
	d, asked := systemDNS(t, []string{"*.internal.lan"}, func(query []byte) []byte {
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7")
	})
	ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
	if err != nil || !slices.Equal(addresses(ips), []string{"192.0.2.7"}) {
		t.Fatalf("got %v, %v", addresses(ips), err)
	}
	if got := askedTypes(asked); len(got) != 1 {
		t.Fatalf("the name servers were asked %v", got)
	}
}

// A DNS without names for System DNS never asks the network, whatever resolver is set.
func TestADNSWithoutSystemDNSNeverAsksTheNetwork(t *testing.T) {
	network := onNetwork(t, answering(dnsmessage.RCodeSuccess, "10.1.0.1"))
	d, _ := systemDNS(t, nil, func(query []byte) []byte { return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7") })
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{"192.0.2.7"}) {
		t.Fatalf("got %v, %v", addresses(ips), err)
	}
	if got := network.questions(); len(got) != 0 {
		t.Fatalf("the network was asked %v", got)
	}
}

// The fixed addresses answer before System DNS.
func TestFixedAddressesAnswerBeforeSystemDNS(t *testing.T) {
	network := onNetwork(t, answering(dnsmessage.RCodeSuccess, "10.1.0.1"))
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.hosts = mustHosts(t, map[string]string{"git.internal.lan": "10.2.0.2"})
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{"10.2.0.2"}) {
		t.Fatalf("got %v, %v", addresses(ips), err)
	}
	if got := network.questions(); len(got) != 0 {
		t.Fatalf("the network was asked %v", got)
	}
}

// With FakeDNS a listed name the network answers gets its real addresses; every other name keeps
// getting fake ones, without the network being asked.
func TestSystemDNSGivesRealAddressesWhereFakeDNSWouldGiveFakeOnes(t *testing.T) {
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		if msg.Questions[0].Name.String() == "git.internal.lan." {
			return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1"), nil
		}
		return reply(query, dnsmessage.RCodeNameError), nil
	})
	engine, err := fakedns.NewFakeDNSHolder()
	common.Must(err)
	both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	d := &DNS{
		ctx: udpTestContext(t), cancel: func() {}, ipOption: &both, hosts: &StaticHosts{},
		clients: []*Client{{server: NewFakeDNSServer(engine), ipOption: &both, timeoutMs: time.Second}},
		system:  mustSystem(t, 300*time.Millisecond, "*.internal.lan"),
		pool:    newContextPool(),
	}
	common.Must(d.Start())
	t.Cleanup(func() { d.Close() })
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{"10.1.0.1"}) {
		t.Fatalf("the listed name got %v, %v", addresses(ips), err)
	}
	ips, _, err := d.LookupIP(context.Background(), "example.com", ipv4Only)
	if err != nil || len(ips) != 1 || !engine.IsIPInIPPool(net.IPAddress(ips[0])) {
		t.Fatalf("a name not listed got %v, %v; want a fake address", addresses(ips), err)
	}
	// The network has no answer: the listed name goes on to FakeDNS as if it were not listed.
	ips, _, err = d.LookupIP(context.Background(), "gone.internal.lan", ipv4Only)
	if err != nil || len(ips) != 1 || !engine.IsIPInIPPool(net.IPAddress(ips[0])) {
		t.Fatalf("a listed name the network did not answer got %v, %v; want a fake address", addresses(ips), err)
	}
	if got := network.questions(); !slices.Equal(got, []string{"git.internal.lan. TypeA", "gone.internal.lan. TypeA"}) {
		t.Fatalf("the network was asked %v", got)
	}
}

// An answer from the network the device left while it was asked is not taken: the name is asked
// again of the network the device is on now.
func TestSystemDNSAsksAgainAfterTheNetworkChanged(t *testing.T) {
	asked := make(chan struct{})
	release := make(chan struct{})
	old := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		close(asked)
		<-release
		return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1"), nil // the old network's answer, late
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 5 * time.Second
	type result struct {
		ips []net.IP
		err error
	}
	done := make(chan result, 1)
	go func() {
		ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
		done <- result{ips, err}
	}()
	<-asked
	now := &networkResolver{answer: answering(dnsmessage.RCodeSuccess, "10.2.0.1")}
	t.Cleanup(dns.SetSystemResolver(now))
	internet.SocketPathChanged()
	close(release)
	got := <-done
	if got.err != nil || !slices.Equal(addresses(got.ips), []string{"10.2.0.1"}) {
		t.Fatalf("got %v, %v; want the answer of the network now", addresses(got.ips), got.err)
	}
	if len(old.questions()) != 1 || len(now.questions()) != 1 {
		t.Fatalf("the old network was asked %v, the new one %v", old.questions(), now.questions())
	}
}

// A path change ends what the network's resolver is asked at once.
func TestAPathChangeEndsWhatSystemDNSAsks(t *testing.T) {
	ended := make(chan error, 1)
	onNetwork(t, func(ctx context.Context, _ []byte) ([]byte, error) {
		<-ctx.Done()
		select {
		case ended <- ctx.Err():
		default:
		}
		return nil, ctx.Err()
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 10 * time.Second
	go d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
	time.Sleep(50 * time.Millisecond)
	internet.SocketPathChanged()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the question asked on the old path was not ended")
	}
}

// Closing the DNS ends what its System DNS asks, and it asks nothing after.
func TestClosingTheDNSEndsSystemDNS(t *testing.T) {
	ended := make(chan struct{})
	network := onNetwork(t, func(ctx context.Context, _ []byte) ([]byte, error) {
		<-ctx.Done()
		close(ended)
		return nil, ctx.Err()
	})
	s := mustSystem(t, 10*time.Second, "*.internal.lan")
	s.start()
	go s.lookupIP(t.Context(), "git.internal.lan", ipv4Only)
	for len(network.questions()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	s.close()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("closing did not end the question")
	}
	if _, _, ok := s.lookupIP(t.Context(), "git.internal.lan", ipv4Only); ok {
		t.Fatal("a closed System DNS answered")
	}
	if got := len(network.questions()); got != 1 {
		t.Fatalf("a closed System DNS asked the network: %d questions", got)
	}
}

// SystemExchange answers a query of any type for a listed name with the network's reply under the
// query's own ID, and leaves every other query alone.
func TestSystemExchangeAnswersAnyTypeForAListedName(t *testing.T) {
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		q := msg.Questions[0]
		msg.Header.ID = 0x7777 // whatever the network's resolver put there
		msg.Response = true
		switch q.Type {
		case dnsmessage.TypeTXT:
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: []string{"v=lan"}},
			}}
		case dnsmessage.TypeSRV:
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("git.internal.lan."), Port: 22},
			}}
		default:
			msg.RCode = dnsmessage.RCodeNameError
		}
		packed, err := msg.Pack()
		common.Must(err)
		return packed, nil
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	query := func(name string, qType dnsmessage.Type) []byte {
		msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET}}}
		packed, err := msg.Pack()
		common.Must(err)
		return packed
	}
	for _, c := range []struct {
		name   string
		qType  dnsmessage.Type
		answer bool
	}{
		{"git.internal.lan.", dnsmessage.TypeTXT, true},
		{"_ssh._tcp.git.internal.lan.", dnsmessage.TypeSRV, true},
		{"git.internal.lan.", dnsmessage.TypeMX, false}, // NXDOMAIN
		{"git.internal.lan.", dnsmessage.TypeSRV, true},
	} {
		reply, ok := d.SystemExchange(context.Background(), c.name, query(c.name, c.qType))
		if ok != c.answer {
			t.Fatalf("%s %v: answered %v, want %v", c.name, c.qType, ok, c.answer)
		}
		if !ok {
			continue
		}
		var msg dnsmessage.Message
		common.Must(msg.Unpack(reply))
		if msg.ID != 0x1234 || len(msg.Answers) != 1 || msg.Answers[0].Header.Type != c.qType {
			t.Fatalf("%s %v: the reply has ID %#x and %d answers", c.name, c.qType, msg.ID, len(msg.Answers))
		}
	}
	before := len(network.questions())
	if _, ok := d.SystemExchange(context.Background(), "example.com.", query("example.com.", dnsmessage.TypeTXT)); ok {
		t.Fatal("a name not listed was answered")
	}
	if !d.UsesSystemDNS("git.internal.lan.") || d.UsesSystemDNS("example.com.") || d.UsesSystemDNS("internal.lan.") {
		t.Fatal("UsesSystemDNS does not follow the names listed")
	}
	if got := len(network.questions()); got != before {
		t.Fatal("the network was asked for a name not listed")
	}
}

func mustHosts(t *testing.T, hosts map[string]string) *StaticHosts {
	t.Helper()
	keys := make([]string, 0, len(hosts))
	for key := range hosts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	mappings := make([]*Config_HostMapping, 0, len(hosts))
	for _, key := range keys {
		rule, err := geodata.ParseDomainRule(key, geodata.Domain_Full)
		common.Must(err)
		mapping := &Config_HostMapping{Domain: rule}
		if address := net.ParseAddress(hosts[key]); address.Family().IsIP() {
			mapping.Ip = [][]byte{address.IP()}
		} else {
			mapping.ProxiedDomain = hosts[key]
		}
		mappings = append(mappings, mapping)
	}
	h, err := NewStaticHosts(mappings)
	common.Must(err)
	return h
}

func TestWildcardFixedAddresses(t *testing.T) {
	both := dns.IPOption{IPv4Enable: true, IPv6Enable: true}
	h := mustHosts(t, map[string]string{
		"*.internal.lan":       "10.0.0.1",
		"*.b.internal.lan":     "10.0.0.2",
		"exact.b.internal.lan": "10.0.0.3",
		"domain:internal.lan":  "10.0.0.9",
		"keyword:corp":         "10.0.0.8",
		"full:x.corp.example":  "10.0.0.7",
		"*.alias.lan":          "exact.b.internal.lan",
		"*.refused.lan":        "#3",
	})
	for name, want := range map[string][]string{
		"a.internal.lan":           {"10.0.0.1"},             // the wildcard, not the domain: rule as well
		"x.y.z.internal.lan":       {"10.0.0.1"},             // any depth
		"c.b.internal.lan":         {"10.0.0.2"},             // the longer wildcard alone
		"d.c.b.internal.lan":       {"10.0.0.2"},             // at any depth below it
		"exact.b.internal.lan":     {"10.0.0.3"},             // the exact name alone
		"EXACT.B.Internal.Lan":     {"10.0.0.3"},             // in any case
		"b.internal.lan":           {"10.0.0.1"},             // the apex of the longer wildcard is below the shorter one
		"internal.lan":             {"10.0.0.9"},             // the apex is no wildcard's: the rules as before
		"x.corp.example":           {"10.0.0.8", "10.0.0.7"}, // no wildcard: every matching rule, as before
		"one.alias.lan":            {"10.0.0.3"},             // a wildcard to another name
		"unrelated.example":        nil,
		"internal.lan.example.com": nil,
	} {
		ips, err := h.Lookup(name, both)
		got := []string{}
		for _, ip := range ips {
			got = append(got, ip.String())
		}
		if err != nil || want == nil && ips != nil || want != nil && !sameSet(got, want) {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, want)
		}
	}
	if _, err := h.Lookup("a.refused.lan", both); dns.RCodeFromError(err) != 3 {
		t.Errorf("a wildcard refusal gave %v", err)
	}
	if _, err := h.Lookup("refused.lan", both); err != nil {
		t.Errorf("the apex of a refusing wildcard gave %v", err)
	}
}

func TestWildcardsAloneAreFixedAddresses(t *testing.T) {
	h := mustHosts(t, map[string]string{"*.internal.lan": "10.0.0.1"})
	d := &DNS{hosts: h, ipOption: &dns.IPOption{IPv4Enable: true, IPv6Enable: true}}
	if got := d.LookupHosts("git.internal.lan."); len(got) != 1 || got[0].String() != "10.0.0.1" {
		t.Fatalf("LookupHosts gave %v", got)
	}
	if !d.PinsHost("git.internal.lan") || d.PinsHost("internal.lan") {
		t.Fatal("PinsHost does not follow the wildcard")
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// The same question asked while it is being asked waits for that answer: the network is asked
// once. A resolver that sends the question back through the tunnel so waits for itself only once.
func TestSystemDNSAsksTheSameQuestionOnce(t *testing.T) {
	release := make(chan struct{})
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		<-release
		return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1"), nil
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 5 * time.Second
	done := make(chan []string, 3)
	for range 3 {
		go func() {
			ips, _, _ := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
			done <- addresses(ips)
		}()
	}
	for len(network.questions()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 3 {
		if got := <-done; !slices.Equal(got, []string{"10.1.0.1"}) {
			t.Fatalf("got %v", got)
		}
	}
	if got := network.questions(); len(got) != 1 {
		t.Fatalf("the network was asked %v", got)
	}
}

// A question the network's resolver sends back through the tunnel waits for the one it came from
// until the time is up; then both go on to the name servers.
func TestSystemDNSAskedForItselfGoesOnAfterItsTime(t *testing.T) {
	var d *DNS
	network := onNetwork(t, func(ctx context.Context, query []byte) ([]byte, error) {
		ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only) // the question, back through the tunnel
		if err != nil {
			return nil, err
		}
		return reply(query, dnsmessage.RCodeSuccess, addresses(ips)...), nil
	})
	d, asked := systemDNS(t, []string{"*.internal.lan"}, func(query []byte) []byte {
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7")
	})
	started := time.Now()
	ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
	if err != nil || len(ips) != 1 {
		t.Fatalf("got %v, %v", addresses(ips), err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the lookup took %v", elapsed)
	}
	if got := network.questions(); len(got) != 1 {
		t.Fatalf("the network was asked %v: a question that came back asked again", got)
	}
	if got := askedTypes(asked); len(got) == 0 {
		t.Fatal("the name servers were not asked after the network's time was up")
	}
}

func TestSystemDNSFamilyChange(t *testing.T) {
	d, _ := systemDNS(t, []string{"host.lan"}, nil)
	d.system.timeout = 3 * time.Second
	started := make(chan struct{})
	release := make(chan struct{})
	onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		var m dnsmessage.Message
		common.Must(m.Unpack(query))
		if m.Questions[0].Type == dnsmessage.TypeAAAA {
			close(started)
			<-release
		}
		return reply(query, dnsmessage.RCodeSuccess, "127.0.0.1", "::1"), nil
	})
	done := make(chan []string, 1)
	go func() {
		ips, _, _ := d.LookupIP(context.Background(), "host.lan", dns.IPOption{IPv4Enable: true, IPv6Enable: true})
		done <- addresses(ips)
	}()
	<-started
	// Wait for the old A answer to finish, including publication to any waiters.
	resolver, _ := dns.CurrentSystemResolver()
	timeout := time.After(time.Second)
	for {
		if len(resolver.(*networkResolver).questions()) == 2 {
			d.system.mu.Lock()
			pending := len(d.system.calls)
			d.system.mu.Unlock()
			if pending == 1 {
				break
			}
		}
		select {
		case <-timeout:
			close(release)
			t.Fatal("no A completion")
		case <-time.After(time.Millisecond):
		}
	}
	onNetwork(t, answering(dnsmessage.RCodeSuccess, "127.0.0.2", "::2"))
	close(release)
	if got := <-done; !slices.Equal(got, []string{"127.0.0.2", "::2"}) {
		t.Fatalf("mixed networks: %v", got)
	}
}

func TestSystemDNSCloseNoFallback(t *testing.T) {
	started := make(chan struct{})
	onNetwork(t, func(ctx context.Context, _ []byte) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	d, asked := systemDNS(t, []string{"host.lan"}, func(q []byte) []byte { return reply(q, dnsmessage.RCodeSuccess, "127.0.0.1") })
	done := make(chan error, 1)
	go func() { _, _, err := d.LookupIP(context.Background(), "host.lan", ipv4Only); done <- err }()
	<-started
	d.Close()
	err := <-done
	if got := askedTypes(asked); len(got) != 0 || !go_errors.Is(err, context.Canceled) {
		t.Fatalf("after close: %v, %v", got, err)
	}
}

func TestSystemDNSOnlyOneQuestion(t *testing.T) {
	calls := 0
	onNetwork(t, func(context.Context, []byte) ([]byte, error) { calls++; return nil, nil })
	d, _ := systemDNS(t, []string{"host.lan"}, nil)
	m := dnsmessage.Message{}
	for _, name := range []string{"host.lan.", "elsewhere.test."} {
		m.Questions = append(m.Questions, dnsmessage.Question{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeTXT})
	}
	q, err := m.Pack()
	common.Must(err)
	d.SystemExchange(t.Context(), "host.lan", q)
	if calls != 0 {
		t.Fatal("unlisted second question sent")
	}
}

func TestSystemDNSEmptyWildcard(t *testing.T) {
	network := onNetwork(t, answering(dnsmessage.RCodeSuccess, "127.0.0.1"))
	d, asked := systemDNS(t, []string{"*.lan"}, nil)
	rule, err := geodata.ParseDomainRule("*.lan", geodata.Domain_Full)
	common.Must(err)
	d.hosts, err = NewStaticHosts([]*Config_HostMapping{{Domain: rule}})
	common.Must(err)
	_, _, err = d.LookupIP(context.Background(), "host.lan", ipv4Only)
	if !go_errors.Is(err, dns.ErrEmptyResponse) || len(network.questions()) != 0 || len(askedTypes(asked)) != 0 {
		t.Fatalf("empty wildcard leaked: %v %v", network.questions(), err)
	}
}

func TestIDNAliasWithWildcard(t *testing.T) {
	hosts := mustHosts(t, map[string]string{"*.lan": "127.0.0.1", "xn--bcher-kva.lan": "127.0.0.2", "alias.test": "bücher.lan", "_db.xn--bcher-kva.lan": "127.0.0.2", "service.test": "_db.bücher.lan"})
	for _, name := range []string{"alias.test", "bücher.lan", "xn--bcher-kva.lan", "_db.bücher.lan", "service.test"} {
		got, err := hosts.Lookup(name, ipv4Only)
		if err != nil || len(got) != 1 || got[0].IP().String() != "127.0.0.2" {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}
