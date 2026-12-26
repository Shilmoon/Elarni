package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	features_dns "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: the resolvers System DNS asks (system.go).

func systemResolver(t *testing.T) features_dns.SystemResolver {
	t.Helper()
	resolver, _ := features_dns.CurrentSystemResolver()
	if resolver == nil {
		t.Fatal("System DNS has no resolver")
	}
	return resolver
}

func askSystem(t *testing.T, resolver features_dns.SystemResolver, name string, id uint16) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	reply, err := resolver.Exchange(ctx, aQuery(name, id))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return reply
}

func serverResolver(t *testing.T, servers string, control func(string, string, syscall.RawConn) error) features_dns.SystemResolver {
	t.Helper()
	resolver, closeResolver, err := NewServerSystemResolver(servers, control)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeResolver)
	return resolver
}

// The Windows VPN worker's resolver for a network whose DNS Windows sends in plaintext.
func TestAServerResolverAsksItsServersOverProtectedSockets(t *testing.T) {
	network := startFakeDNS(t)
	var protected atomic.Int32
	reply := askSystem(t, serverResolver(t, network.address(), func(_, address string, _ syscall.RawConn) error {
		if address == network.address() {
			protected.Add(1)
		}
		return nil
	}), "git.ok.test.", 0x4242)
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || header.ID != 0x4242 {
		t.Fatalf("the reply has ID %#x: %v", header.ID, err)
	}
	if rcode, a := replyA(reply); rcode != dnsmessage.RCodeSuccess || a != [4]byte{192, 0, 2, 1} {
		t.Fatalf("got %v %v", rcode, a)
	}
	if network.count("git.ok.test.", dnsmessage.TypeA) != 1 || protected.Load() == 0 {
		t.Fatalf("the network's server was asked %d times over %d protected sockets", network.count("git.ok.test.", dnsmessage.TypeA), protected.Load())
	}
}

// A socket that cannot be prepared (bound to the network) is never used.
func TestAServerResolverWithoutAProtectedSocketAsksNothing(t *testing.T) {
	network := startFakeDNS(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	refuse := func(string, string, syscall.RawConn) error { return errors.New("no route on the network") }
	if _, err := serverResolver(t, network.address(), refuse).Exchange(ctx, aQuery("git.ok.test.", 1)); err == nil {
		t.Fatal("answered without a protected socket")
	}
	if network.count("git.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatal("the server was asked over an unprotected socket")
	}
}

// A closed resolver (the network or its DNS changed) answers nothing more.
func TestAClosedServerResolverAnswersNothing(t *testing.T) {
	network := startFakeDNS(t)
	resolver, closeResolver, err := NewServerSystemResolver(network.address(), nil)
	if err != nil {
		t.Fatal(err)
	}
	closeResolver()
	if _, err := resolver.Exchange(context.Background(), aQuery("git.ok.test.", 1)); !errors.Is(err, errResolverClosed) {
		t.Fatalf("the closed resolver gave %v", err)
	}
	if network.count("git.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatal("the network was asked")
	}
	if _, _, err := NewServerSystemResolver("not an address", nil); err == nil {
		t.Fatal("took a server that is no address")
	}
}

func TestAServerResolverAsksAgainOverTCPForAnAnswerCutShort(t *testing.T) {
	network := startFakeDNSWith(t, func(s *fakeDNS) { s.tcp, s.truncate = true, true })
	reply := askSystem(t, serverResolver(t, network.address(), nil), "git.ok.test.", 3)
	if truncatedReply(reply) {
		t.Fatal("the answer is still cut short")
	}
	if rcode, a := replyA(reply); rcode != dnsmessage.RCodeSuccess || a != [4]byte{192, 0, 2, 1} {
		t.Fatalf("got %v %v", rcode, a)
	}
	if network.count("tcp git.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatal("the question was not asked over TCP")
	}
}

// A server resolver never answers a query with a reply made for another of the name and type
// (other EDNS options, the DO bit): each wire query reaches the server, one after the other and at once.
func TestAServerResolverAnswersEachWireQueryItself(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	var asked atomic.Int32
	go func() { // TXT "dnssec" to a query with the DO bit, "plain" to one without
		buffer := make([]byte, 1500)
		for {
			n, from, err := server.ReadFrom(buffer)
			var msg dnsmessage.Message
			if err != nil || msg.Unpack(buffer[:n]) != nil {
				return
			}
			asked.Add(1)
			text := map[bool]string{false: "plain", true: "dnssec"}[msg.Additionals[0].Header.DNSSECAllowed()]
			msg.Response, msg.Additionals = true, nil
			msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.TXTResource{TXT: []string{text}}}}
			reply, _ := msg.Pack()
			_, _ = server.WriteTo(reply, from)
		}
	}()
	resolver := serverResolver(t, server.LocalAddr().String(), nil)
	ask := func(name string, dnssec bool) string {
		var opt dnsmessage.ResourceHeader
		_ = opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, dnssec)
		query, _ := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 7},
			Questions:   []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
			Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}}).Pack()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var msg dnsmessage.Message
		if reply, err := resolver.Exchange(ctx, query); err != nil || msg.Unpack(reply) != nil || len(msg.Answers) != 1 {
			return fmt.Sprint("error ", err)
		}
		return msg.Answers[0].Body.(*dnsmessage.TXTResource).TXT[0]
	}
	if plain, dnssec := ask("txt.ok.test.", false), ask("txt.ok.test.", true); plain != "plain" || dnssec != "dnssec" {
		t.Fatalf("one after the other: %s, %s", plain, dnssec)
	}
	results := make(chan string, 2)
	for _, dnssec := range []bool{false, true} {
		go func() { results <- fmt.Sprint(dnssec, " ", ask("at-once.ok.test.", dnssec)) }()
	}
	for range 2 {
		if got := <-results; got != "false plain" && got != "true dnssec" {
			t.Fatalf("at once: %s", got)
		}
	}
	if asked.Load() != 4 {
		t.Fatalf("the server was asked %d times", asked.Load())
	}
}

// The process's resolver as System DNS (Windows, Linux) answers under the query's ID.
func TestTheProcessResolverAsSystemDNS(t *testing.T) {
	network := startFakeDNS(t)
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", network.address())
	}}
	remove := UseNetResolverForSystemDNS(resolver)
	reply := askSystem(t, systemResolver(t), "nas.ok.test.", 0x0909)
	var parser dnsmessage.Parser
	if header, err := parser.Start(reply); err != nil || header.ID != 0x0909 {
		t.Fatalf("the reply has ID %#x: %v", header.ID, err)
	}
	if rcode, a := replyA(reply); rcode != dnsmessage.RCodeSuccess || a != [4]byte{192, 0, 2, 1} {
		t.Fatalf("got %v %v", rcode, a)
	}
	remove()
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver != nil {
		t.Fatal("the resolver stayed after it was taken off")
	}
}

func TestAServerResolverRetriesAnOversizedUDPDatagramWithoutTC(t *testing.T) {
	network := startFakeDNSWith(t, func(s *fakeDNS) { s.largeUDP = true; s.largeTCP = true; s.tcp = true })
	response := askSystem(t, serverResolver(t, network.address(), nil), "large.ok.test.", 7)
	var msg dnsmessage.Message
	if err := msg.Unpack(response); err != nil || len(msg.Answers) != 90 || network.count("tcp large.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatalf("incomplete answer after oversized datagram: %d records, %v", len(msg.Answers), err)
	}
}

func TestSystemResolverDeadlineBoundsSynchronousLookup(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	resolver := netResolverExchange(func(context.Context, question, uint16) ([]byte, error) {
		<-release
		return []byte("late reply"), nil
	})
	query, err := (&dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("git.ok.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET,
	}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := resolver.Exchange(ctx, query)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want the caller's deadline", err)
		}
	case <-time.After(time.Second):
		t.Fatal("synchronous DNS lookup held up fallback")
	}
}

// A cached reply is given with the lifetime it has left.
func TestAServerResolverGivesACachedAnswerItsRemainingTTL(t *testing.T) {
	clock := setClock(t, time.Unix(1_700_000_000, 0))
	network := startFakeDNS(t) // answers with a TTL of 60
	resolver := serverResolver(t, network.address(), nil)
	ttl := func() uint32 {
		t.Helper()
		var msg dnsmessage.Message
		if err := msg.Unpack(askSystem(t, resolver, "git.ok.test.", 7)); err != nil || len(msg.Answers) != 1 {
			t.Fatalf("setup: %d answers, %v", len(msg.Answers), err)
		}
		return msg.Answers[0].Header.TTL
	}
	if got := ttl(); got != 60 {
		t.Fatalf("setup: the server's answer has a TTL of %d", got)
	}
	*clock = clock.Add(50 * time.Second)
	got := ttl()
	if asked := network.count("git.ok.test.", dnsmessage.TypeA); asked != 1 {
		t.Fatalf("setup: the server was asked %d times, so the second answer is not from the cache", asked)
	}
	if got > 10 {
		t.Fatalf("an answer with 10 s left was given with a TTL of %d s", got)
	}
}
