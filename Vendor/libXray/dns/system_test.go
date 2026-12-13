package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	features_dns "github.com/xtls/xray-core/features/dns"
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

func TestSystemDNSAsksTheNetworksServersOverProtectedSockets(t *testing.T) {
	t.Cleanup(resetSystemDNS)
	network := startFakeDNS(t)
	var protected atomic.Int32
	if err := setSystemDNS(network.address(), func(uintptr) bool { protected.Add(1); return true }, defaultStagger); err != nil {
		t.Fatal(err)
	}
	reply := askSystem(t, systemResolver(t), "git.ok.test.", 0x4242)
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

// Another network's servers replace the list: the next question goes to them only.
func TestSystemDNSFollowsTheNetwork(t *testing.T) {
	t.Cleanup(resetSystemDNS)
	before := startFakeDNS(t)
	after := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 9} })
	if err := setSystemDNS(before.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	resolver := systemResolver(t)
	if err := setSystemDNS(after.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	if _, a := replyA(askSystem(t, resolver, "git.ok.test.", 1)); a != [4]byte{198, 51, 100, 9} {
		t.Fatalf("got %v from the network left", a)
	}
	if before.count("git.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatal("the network left was asked")
	}
}

// Without servers (Private DNS, no identified network) and after a reset, System DNS has no
// resolver, and the one it had answers nothing more.
func TestSystemDNSWithoutServersHasNoResolver(t *testing.T) {
	t.Cleanup(resetSystemDNS)
	network := startFakeDNS(t)
	if err := setSystemDNS(network.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	old := systemResolver(t)
	if err := setSystemDNS("", nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver != nil {
		t.Fatal("System DNS kept a resolver without servers")
	}
	if _, err := old.Exchange(context.Background(), aQuery("git.ok.test.", 1)); !errors.Is(err, errResolverClosed) {
		t.Fatalf("the removed resolver gave %v", err)
	}
	if err := setSystemDNS(network.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	resetSystemDNS()
	if resolver, _ := features_dns.CurrentSystemResolver(); resolver != nil {
		t.Fatal("System DNS kept a resolver after the reset")
	}
	if network.count("git.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatal("the network was asked")
	}
	if err := setSystemDNS("not an address", nil, defaultStagger); err == nil {
		t.Fatal("took a server that is no address")
	}
}

func TestSystemDNSAsksAgainOverTCPForAnAnswerCutShort(t *testing.T) {
	t.Cleanup(resetSystemDNS)
	network := startFakeDNSWith(t, func(s *fakeDNS) { s.tcp, s.truncate = true, true })
	if err := setSystemDNS(network.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	reply := askSystem(t, systemResolver(t), "git.ok.test.", 3)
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

func TestSystemDNSRetriesAnOversizedUDPDatagramWithoutTC(t *testing.T) {
	t.Cleanup(resetSystemDNS)
	network := startFakeDNSWith(t, func(s *fakeDNS) { s.largeUDP = true; s.largeTCP = true; s.tcp = true })
	if err := setSystemDNS(network.address(), nil, defaultStagger); err != nil {
		t.Fatal(err)
	}
	response := askSystem(t, systemResolver(t), "large.ok.test.", 7)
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
