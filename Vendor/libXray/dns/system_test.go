package dns

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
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
