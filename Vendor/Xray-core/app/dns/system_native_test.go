package dns

import (
	"context"
	go_errors "errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: System DNS through the platforms' native resolvers (Android DnsResolver, Windows
// DnsQueryRaw). Each test counts what the network's resolver and the name servers were asked.

func forwardedQuery(name string, qType dnsmessage.Type, id uint16) []byte {
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET}}}
	packed, err := msg.Pack()
	common.Must(err)
	return packed
}

// txtAnswer answers query with one TXT record, under another ID, as a network's resolver may.
func txtAnswer(query []byte, text string) []byte {
	var msg dnsmessage.Message
	common.Must(msg.Unpack(query))
	msg.ID, msg.Response = 0x7777, true
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.TXTResource{TXT: []string{text}},
	}}
	packed, err := msg.Pack()
	common.Must(err)
	return packed
}

func txtOf(t *testing.T, reply []byte) (uint16, string) {
	t.Helper()
	var msg dnsmessage.Message
	common.Must(msg.Unpack(reply))
	if len(msg.Answers) != 1 {
		t.Fatalf("the reply has %d answers", len(msg.Answers))
	}
	return msg.ID, msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0]
}

// Rows 1, 2, 3, 5 and 14: the listed names, exact and below a "*." suffix, are asked of the
// network first and, answered, of no name server; the rest never reach the network. The fixed
// addresses answer first: the exact name, then the longest wildcard.
func TestSystemDNSAsksTheListedNamesOnlyAndFixedAddressesFirst(t *testing.T) {
	network := onNetwork(t, answering(dnsmessage.RCodeSuccess, "10.1.0.1"))
	d, asked := systemDNS(t, []string{"nas.home.arpa", "*.internal.lan", "*.dev.internal.lan", "db.dev.internal.lan"},
		func(query []byte) []byte { return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7") })
	for _, c := range []struct {
		name    string
		want    string
		network bool
	}{
		{"nas.home.arpa", "10.1.0.1", true},
		{"git.internal.lan", "10.1.0.1", true},
		{"a.dev.internal.lan", "10.1.0.1", true},
		{"db.dev.internal.lan", "10.1.0.1", true},
		{"x.y.internal.lan", "10.1.0.1", true},
		{"internal.lan", "192.0.2.7", false},    // the apex is not below its own wildcard
		{"a.nas.home.arpa", "192.0.2.7", false}, // an exact name covers nothing below it
		{"xinternal.lan", "192.0.2.7", false},
		{"example.com", "192.0.2.7", false},
	} {
		before := len(network.questions())
		askedTypes(asked) // drained
		ips, _, err := d.LookupIP(context.Background(), c.name, ipv4Only)
		if err != nil || !slices.Equal(addresses(ips), []string{c.want}) {
			t.Fatalf("%s: got %v, %v; want %s", c.name, addresses(ips), err, c.want)
		}
		askedNetwork := len(network.questions()) - before
		askedServers := len(askedTypes(asked))
		if c.network && (askedNetwork != 1 || askedServers != 0) || !c.network && (askedNetwork != 0 || askedServers != 1) {
			t.Fatalf("%s: the network was asked %d times and the name servers %d", c.name, askedNetwork, askedServers)
		}
	}
	d.hosts = mustHosts(t, map[string]string{"*.internal.lan": "10.0.0.1", "*.dev.internal.lan": "10.0.0.2", "db.dev.internal.lan": "10.0.0.3"})
	before := len(network.questions())
	for name, want := range map[string]string{"git.internal.lan": "10.0.0.1", "a.dev.internal.lan": "10.0.0.2", "db.dev.internal.lan": "10.0.0.3"} {
		if ips, _, err := d.LookupIP(context.Background(), name, ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{want}) {
			t.Fatalf("%s: got %v, %v; want the fixed %s", name, addresses(ips), err, want)
		}
	}
	if got := len(network.questions()); got != before {
		t.Fatalf("a name with a fixed address was asked of the network: %v", network.questions()[before:])
	}
	if got := askedTypes(asked); len(got) != 0 {
		t.Fatalf("a name with a fixed address was asked of the name servers: %v", got)
	}
}

// Row 6: the address families are asked apart. A family the network does not answer goes on to the
// name servers alone when it is the only one asked; one it answers keeps every address.
func TestSystemDNSAsksEachFamilyApart(t *testing.T) {
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		if msg.Questions[0].Type == dnsmessage.TypeAAAA {
			return reply(query, dnsmessage.RCodeSuccess), nil // no IPv6 address on this network
		}
		return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1", "10.1.0.2"), nil
	})
	d, asked := systemDNS(t, []string{"*.internal.lan"}, func(query []byte) []byte {
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7", "2001:db8::7")
	})
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{"10.1.0.1", "10.1.0.2"}) {
		t.Fatalf("IPv4: got %v, %v", addresses(ips), err)
	}
	if got := askedTypes(asked); len(got) != 0 {
		t.Fatalf("IPv4 asked the name servers %v", got)
	}
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv6Only); err != nil || !slices.Equal(addresses(ips), []string{"2001:db8::7"}) {
		t.Fatalf("IPv6: got %v, %v", addresses(ips), err)
	}
	if got := askedTypes(asked); !slices.Equal(got, []dnsmessage.Type{dnsmessage.TypeAAAA}) {
		t.Fatalf("IPv6 asked the name servers %v", got)
	}
	// Both at once: the network answered one family, so no name server learns the name.
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", dns.IPOption{IPv4Enable: true, IPv6Enable: true}); err != nil || !slices.Equal(addresses(ips), []string{"10.1.0.1", "10.1.0.2"}) {
		t.Fatalf("both: got %v, %v", addresses(ips), err)
	}
	if got := askedTypes(asked); len(got) != 0 {
		t.Fatalf("both asked the name servers %v", got)
	}
	if got := network.questions(); !slices.Equal(got, []string{"git.internal.lan. TypeA", "git.internal.lan. TypeAAAA", "git.internal.lan. TypeA", "git.internal.lan. TypeAAAA"}) &&
		!slices.Equal(got, []string{"git.internal.lan. TypeA", "git.internal.lan. TypeAAAA", "git.internal.lan. TypeAAAA", "git.internal.lan. TypeA"}) {
		t.Fatalf("the network was asked %v", got)
	}
}

// Row 4 for the forwarded types: whatever the network answers but a usable reply, the query goes
// on as if the step were absent.
func TestSystemExchangeFailuresGoOn(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer func(context.Context, []byte) ([]byte, error)
	}{
		{"NXDOMAIN", answering(dnsmessage.RCodeNameError)},
		{"SERVFAIL", answering(dnsmessage.RCodeServerFailure)},
		{"refused", answering(dnsmessage.RCodeRefused)},
		{"no records", answering(dnsmessage.RCodeSuccess)},
		{"cut short", func(_ context.Context, query []byte) ([]byte, error) { return truncatedEmpty(query), nil }},
		{"failed", func(context.Context, []byte) ([]byte, error) { return nil, go_errors.New("unreachable") }},
		{"timeout", func(ctx context.Context, _ []byte) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			network := onNetwork(t, c.answer)
			d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
			started := time.Now()
			if _, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 1)); ok {
				t.Fatal("answered")
			}
			if elapsed := time.Since(started); elapsed > 2*time.Second {
				t.Fatalf("took %v", elapsed)
			}
			if got := network.questions(); len(got) != 1 {
				t.Fatalf("the network was asked %v", got)
			}
		})
	}
	t.Run("no resolver", func(t *testing.T) {
		t.Cleanup(dns.SetSystemResolver(nil))
		d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
		if _, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 1)); ok {
			t.Fatal("answered without a resolver")
		}
	})
}

// Row 11: a network that never answers holds a forwarded query no longer than the step's time.
func TestSystemExchangeEndsAtItsTime(t *testing.T) {
	ended := make(chan struct{})
	onNetwork(t, func(ctx context.Context, _ []byte) ([]byte, error) {
		<-ctx.Done()
		close(ended)
		return nil, ctx.Err()
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 100 * time.Millisecond
	started := time.Now()
	if _, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeSRV, 1)); ok {
		t.Fatal("answered")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("took %v with a 100 ms time", elapsed)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the network's question was not ended")
	}
}

// D1: the same forwarded question asked while it is being asked waits for that answer: the network
// is asked once, and every query gets the reply under its own ID.
func TestSystemExchangeAsksTheSameQuestionOnce(t *testing.T) {
	release := make(chan struct{})
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		<-release
		return txtAnswer(query, "v=lan"), nil
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 5 * time.Second
	type result struct {
		id   uint16
		text string
		ok   bool
	}
	done := make(chan result, 3)
	for i := range 3 {
		go func() {
			id := uint16(0x100 + i)
			reply, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, id))
			r := result{ok: ok}
			if ok {
				r.id, r.text = txtOf(t, reply)
				r.ok = r.id == id
			}
			done <- r
		}()
	}
	for len(network.questions()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 3 {
		if r := <-done; !r.ok || r.text != "v=lan" {
			t.Fatalf("got %+v", r)
		}
	}
	if got := network.questions(); len(got) != 1 {
		t.Fatalf("the network was asked %v", got)
	}
}

// A caller that goes away (its connection closed) while it asks for others does not fail them: one
// still within its time asks the network itself and gets its answer.
func TestSystemExchangeOfACancelledCallerDoesNotFailTheOthers(t *testing.T) {
	var calls atomic.Int32
	network := onNetwork(t, func(ctx context.Context, query []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return txtAnswer(query, "v=lan"), nil
	})
	d, _ := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 5 * time.Second
	first, cancel := context.WithCancel(context.Background())
	firstDone := make(chan bool, 1)
	go func() {
		_, ok := d.SystemExchange(first, "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 1))
		firstDone <- ok
	}()
	for len(network.questions()) == 0 {
		time.Sleep(time.Millisecond)
	}
	secondDone := make(chan []byte, 1)
	go func() {
		reply, _ := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 2))
		secondDone <- reply
	}()
	time.Sleep(50 * time.Millisecond) // the second waits for the first's exchange
	cancel()
	if <-firstDone {
		t.Fatal("the cancelled caller was answered")
	}
	reply := <-secondDone
	if reply == nil {
		t.Fatal("the cancelled caller failed the one waiting for it")
	}
	if id, text := txtOf(t, reply); id != 2 || text != "v=lan" {
		t.Fatalf("got %d %q", id, text)
	}
	if got := network.questions(); len(got) != 2 {
		t.Fatalf("the network was asked %v", got)
	}
}

// Rows 10 and 11 for the forwarded types: a platform resolver that sends the question back through
// the tunnel asks the network once and goes on after the step's time; it does not multiply.
func TestSystemExchangeAskedForItselfGoesOnAfterItsTime(t *testing.T) {
	var d *DNS
	var depth atomic.Int32
	network := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		if depth.Add(1) > 4 {
			return nil, go_errors.New("the question came back more than four times")
		}
		// The question, back through the tunnel: its own query, its own time.
		again, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 0x0202))
		if !ok {
			return nil, go_errors.New("no answer")
		}
		return again, nil
	})
	d, _ = systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 200 * time.Millisecond
	started := time.Now()
	if _, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 0x0101)); ok {
		t.Fatal("a question that only came back was answered")
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("took %v", elapsed)
	}
	if got := network.questions(); len(got) != 1 {
		t.Fatalf("the network was asked %d times: a question that came back asked again", len(got))
	}
}

// Row 12: an answer of a resolver that was replaced while it was asked (another network, or another
// DNS configuration of the same one) is not taken, for an address or a forwarded type: the query is
// asked of the resolver now, and later queries never see the old answer.
func TestAnAnswerOfAReplacedResolverIsDropped(t *testing.T) {
	asked := make(chan struct{}, 2)
	release := make(chan struct{})
	old := onNetwork(t, func(_ context.Context, query []byte) ([]byte, error) {
		asked <- struct{}{}
		<-release
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		if msg.Questions[0].Type == dnsmessage.TypeTXT {
			return txtAnswer(query, "old"), nil
		}
		return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1"), nil
	})
	d, servers := systemDNS(t, []string{"*.internal.lan"}, nil)
	d.system.timeout = 5 * time.Second
	type result struct {
		ips  []string
		text string
	}
	done := make(chan result, 2)
	go func() {
		ips, _, _ := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only)
		done <- result{ips: addresses(ips)}
	}()
	go func() {
		reply, ok := d.SystemExchange(context.Background(), "git.internal.lan.", forwardedQuery("git.internal.lan.", dnsmessage.TypeTXT, 9))
		r := result{}
		if ok {
			_, r.text = txtOf(t, reply)
		}
		done <- r
	}()
	<-asked
	<-asked
	// The same path, another resolver: a DNS-only change, as on Windows and Android.
	now := &networkResolver{answer: func(_ context.Context, query []byte) ([]byte, error) {
		var msg dnsmessage.Message
		common.Must(msg.Unpack(query))
		if msg.Questions[0].Type == dnsmessage.TypeTXT {
			return txtAnswer(query, "now"), nil
		}
		return reply(query, dnsmessage.RCodeSuccess, "10.2.0.1"), nil
	}}
	t.Cleanup(dns.SetSystemResolver(now))
	close(release)
	got := []result{<-done, <-done}
	var ips []string
	var text string
	for _, r := range got {
		if r.ips != nil {
			ips = r.ips
		} else {
			text = r.text
		}
	}
	if !slices.Equal(ips, []string{"10.2.0.1"}) || text != "now" {
		t.Fatalf("got %v and %q; want the answers of the resolver now", ips, text)
	}
	if ips, _, err := d.LookupIP(context.Background(), "git.internal.lan", ipv4Only); err != nil || !slices.Equal(addresses(ips), []string{"10.2.0.1"}) {
		t.Fatalf("a later lookup got %v, %v", addresses(ips), err)
	}
	if len(old.questions()) != 2 || len(now.questions()) != 3 {
		t.Fatalf("the old resolver was asked %v, the new one %v", old.questions(), now.questions())
	}
	if got := askedTypes(servers); len(got) != 0 {
		t.Fatalf("the name servers were asked %v", got)
	}
}

// As TestSystemExchangeOfACancelledCallerDoesNotFailTheOthers, for an address lookup: the one still
// alive asks the network itself, and no name server learns the name.
func TestSystemAddressLookupOfACancelledCallerDoesNotFailTheOthers(t *testing.T) {
	var calls atomic.Int32
	network := onNetwork(t, func(ctx context.Context, query []byte) ([]byte, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return reply(query, dnsmessage.RCodeSuccess, "10.1.0.1"), nil
	})
	d, asked := systemDNS(t, []string{"*.internal.lan"}, func(query []byte) []byte {
		return reply(query, dnsmessage.RCodeSuccess, "192.0.2.7")
	})
	d.system.timeout = 5 * time.Second
	first, cancel := context.WithCancel(d.ctx)
	defer cancel()
	firstDone := make(chan error, 1)
	go func() { // as LookupIP does with the context of a connection
		_, _, err := d.lookupIPWith(first, d.clients, "git.internal.lan", ipv4Only, true)
		firstDone <- err
	}()
	for len(network.questions()) == 0 {
		time.Sleep(time.Millisecond)
	}
	type result struct {
		ips []string
		err error
	}
	secondDone := make(chan result, 1)
	go func() {
		ips, _, err := d.lookupIPWith(d.ctx, d.clients, "git.internal.lan", ipv4Only, true)
		secondDone <- result{addresses(ips), err}
	}()
	time.Sleep(50 * time.Millisecond) // the second waits for the first's exchange
	cancel()
	if err := <-firstDone; !go_errors.Is(err, context.Canceled) {
		t.Fatalf("setup: the cancelled lookup ended with %v", err)
	}
	r := <-secondDone
	if servers := askedTypes(asked); r.err != nil || !slices.Equal(r.ips, []string{"10.1.0.1"}) || len(servers) != 0 {
		t.Fatalf("the live lookup gave %v, %v; the network was asked %d times and the remote name server %v; want the network's 10.1.0.1 and no remote query",
			r.ips, r.err, len(network.questions()), servers)
	}
}
