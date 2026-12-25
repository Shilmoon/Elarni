package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeDNS answers on loopback by name: *.ok.test has an A record (TTL 60) and no AAAA (SOA
// minimum 30), missing.test does not exist (SOA minimum 20), nosoa.test does not exist and
// names no SOA, zero.test has TTL 0, fail.test fails and silent.test never answers. Its
// options: silent never answers over UDP, failure answers every name with that rcode (above 15
// as an EDNS extended rcode), a and aaaa are the records of *.ok.test (no AAAA when zero),
// release holds the UDP replies to queries of type held (any type when zero) until it closes;
// tcp serves the same answers over TCP on the same port, or none when tcpMute is set. firstAt is when
// each "name type" was first asked. lame answers NOERROR without records, authority or recursion
// (a lame referral); truncate answers NOERROR with TC set and no records.
type fakeDNS struct {
	conn     net.PacketConn
	mu       sync.Mutex
	queries  map[string]int // "name type", over TCP "tcp name type"
	silent   bool
	failure  dnsmessage.RCode
	a        [4]byte
	aaaa     [16]byte
	release  chan struct{}
	held     dnsmessage.Type
	firstAt  map[string]time.Time
	lame     bool
	truncate bool
	largeUDP bool
	largeTCP bool
	tcp      bool
	tcpMute  bool
}

func startFakeDNS(t testing.TB, silent ...bool) *fakeDNS {
	return startFakeDNSWith(t, func(s *fakeDNS) { s.silent = len(silent) > 0 && silent[0] })
}

func startFakeDNSWith(t testing.TB, configure func(*fakeDNS)) *fakeDNS {
	server := &fakeDNS{queries: map[string]int{}, a: [4]byte{192, 0, 2, 1}, firstAt: map[string]time.Time{}}
	configure(server)
	var (
		conn     net.PacketConn
		listener net.Listener
		err      error
	)
	if server.tcp {
		// Retry until a loopback port is free on both UDP and TCP; parallel test
		// packages can already hold the TCP side of an ephemeral UDP port.
		for range 64 {
			conn, err = net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener, err = net.Listen("tcp", conn.LocalAddr().String())
			if err == nil {
				break
			}
			_ = conn.Close()
			conn = nil
		}
		if listener == nil {
			t.Fatalf("bind matching UDP+TCP loopback port: %v", err)
		}
	} else {
		conn, err = net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
	}
	server.conn = conn
	t.Cleanup(func() { _ = conn.Close() })
	go server.serve()
	if listener != nil {
		t.Cleanup(func() { _ = listener.Close() })
		go server.serveTCP(listener)
	}
	return server
}

func (s *fakeDNS) address() string { return s.conn.LocalAddr().String() }

func (s *fakeDNS) asked(name string, qtype dnsmessage.Type) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.firstAt[name+" "+qtype.String()]
}

func (s *fakeDNS) count(name string, qtype dnsmessage.Type) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.queries[name+" "+qtype.String()]
}

// waitFor returns once the server was asked for name (an A query, or qtype), failing after a second.
func (s *fakeDNS) waitFor(t *testing.T, name string, qtype ...dnsmessage.Type) {
	t.Helper()
	asked := dnsmessage.TypeA
	if len(qtype) > 0 {
		asked = qtype[0]
	}
	for start := time.Now(); s.count(name, asked) == 0; time.Sleep(time.Millisecond) {
		if time.Since(start) > time.Second {
			t.Fatalf("%s was never asked for %s", s.address(), name)
		}
	}
}

// reply counts the query and builds its answer, nil for none.
func (s *fakeDNS) reply(query []byte, prefix string) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	name := strings.ToLower(question.Name.String())
	s.mu.Lock()
	key := prefix + name + " " + question.Type.String()
	s.queries[key]++
	if _, ok := s.firstAt[key]; !ok {
		s.firstAt[key] = time.Now()
	}
	s.mu.Unlock()
	if s.failure != 0 {
		builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RCode: s.failure & 0x0f})
		_ = builder.StartQuestions()
		_ = builder.Question(question)
		if s.failure > 0x0f {
			_ = builder.StartAdditionals()
			var opt dnsmessage.ResourceHeader
			_ = opt.SetEDNS0(1232, s.failure, false)
			_ = builder.OPTResource(opt, dnsmessage.OPTResource{})
		}
		reply, _ := builder.Finish()
		return reply
	}
	if s.lame || (s.truncate && prefix == "") {
		builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Truncated: s.truncate, RecursionAvailable: s.truncate})
		_ = builder.StartQuestions()
		_ = builder.Question(question)
		reply, _ := builder.Finish()
		return reply
	}
	if ((s.largeTCP && prefix == "tcp ") || (s.largeUDP && prefix == "")) && question.Type == dnsmessage.TypeA {
		builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true})
		_ = builder.StartQuestions()
		_ = builder.Question(question)
		_ = builder.StartAnswers()
		for i := range 90 {
			a := s.a
			a[3] = byte(i + 1)
			_ = builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
		}
		reply, _ := builder.Finish()
		return reply
	}
	return answerWith(header.ID, question, name, s.a, s.aaaa)
}

func (s *fakeDNS) serve() {
	buffer := make([]byte, 1500)
	for {
		n, from, err := s.conn.ReadFrom(buffer)
		if err != nil {
			return
		}
		reply := s.reply(buffer[:n], "")
		if s.silent || reply == nil {
			continue
		}
		if s.release != nil && (s.held == 0 || s.held == questionType(buffer[:n])) {
			go func() { <-s.release; _, _ = s.conn.WriteTo(reply, from) }()
			continue
		}
		_, _ = s.conn.WriteTo(reply, from)
	}
}

func questionType(query []byte) dnsmessage.Type {
	var parser dnsmessage.Parser
	if _, err := parser.Start(query); err != nil {
		return 0
	}
	question, _ := parser.Question()
	return question.Type
}

// serveTCP serves the same port over TCP; a mute server accepts and reads, and never answers.
func (s *fakeDNS) serveTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			for {
				var size [2]byte
				if _, err := io.ReadFull(conn, size[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				reply := s.reply(query, "tcp ")
				if s.tcpMute || reply == nil {
					continue
				}
				_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
			}
		}()
	}
}

func aQuery(name string, id uint16) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, _ := builder.Finish()
	return query
}

// exchangeTCP asks resolver for name's A record over TCP, as Go's resolver does: one write of
// the framed query, then reads of the length and the message. It returns the reply's rcode and
// first A record.
func exchangeTCP(ctx context.Context, resolver *net.Resolver, name string) (dnsmessage.RCode, [4]byte, error) {
	conn, err := resolver.Dial(ctx, "tcp", "127.0.0.1:53")
	if err != nil {
		return 0, [4]byte{}, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	query := aQuery(name, 7)
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
		return 0, [4]byte{}, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return 0, [4]byte{}, err
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return 0, [4]byte{}, err
	}
	var parser dnsmessage.Parser
	if header, err := parser.Start(reply); err != nil || header.ID != 7 {
		return 0, [4]byte{}, fmt.Errorf("not the reply to the query: %v", err)
	}
	rcode, a := replyA(reply)
	return rcode, a, nil
}

// replyA reads a reply's rcode and its first answer's A record, zero without one.
func replyA(reply []byte) (dnsmessage.RCode, [4]byte) {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil {
		return 0, [4]byte{}
	}
	_ = parser.SkipAllQuestions()
	if answer, err := parser.AnswerHeader(); err == nil && answer.Type == dnsmessage.TypeA {
		if a, err := parser.AResource(); err == nil {
			return header.RCode, a.A
		}
	}
	return header.RCode, [4]byte{}
}

func lookupA(t *testing.T, resolver *net.Resolver, timeout time.Duration, name string) [4]byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addresses, err := resolver.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		t.Fatal(err)
	}
	return addresses[0].As4()
}

func TestResolverFallbackAndNetworkReset(t *testing.T) {
	first := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeServerFailure })
	second := startFakeDNS(t)
	replacement := startFakeDNS(t)
	resolver, config, err := newConfigurableResolver(first.address()+","+second.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := resolver.LookupIP(ctx, "ip4", name); err != nil {
			t.Fatal(err)
		}
	}
	lookup("first.ok.test.")
	lookup("next.ok.test.")
	if first.count("first.ok.test.", dnsmessage.TypeA) != 1 ||
		first.count("next.ok.test.", dnsmessage.TypeA) != 0 ||
		second.count("next.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatal("the second resolver did not become the preferred one")
	}
	if err := config.update(replacement.address() + "," + second.address()); err != nil {
		t.Fatal(err)
	}
	lookup("next.ok.test.")
	if replacement.count("next.ok.test.", dnsmessage.TypeA) != 1 ||
		second.count("next.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatal("the new network reused the old resolver preference or cache")
	}
}

// A server that fails a query (any error rcode but NXDOMAIN) did not answer it: the next server is
// asked at once and answers, and the failing one is not preferred.
func TestResolverRetryableAnswerAsksTheNextServer(t *testing.T) {
	// Every error but a missing name: also FORMERR, and BADVERS (16), an EDNS extended rcode.
	for _, rcode := range []dnsmessage.RCode{dnsmessage.RCodeServerFailure, dnsmessage.RCodeRefused, dnsmessage.RCodeNotImplemented,
		dnsmessage.RCodeFormatError, dnsmessage.RCode(16)} {
		failing := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = rcode })
		healthy := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 2} })
		// The stagger alone would not reach the second server within the lookup.
		resolver, config, err := newConfigurableResolver(failing.address()+","+healthy.address(), nil, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if got := lookupA(t, resolver, 2*time.Second, "x.ok.test."); got != healthy.a {
			t.Fatalf("%v: answered %v, want %v", rcode, got, healthy.a)
		}
		if healthy.count("x.ok.test.", dnsmessage.TypeA) != 1 || config.current.Load().preferred.Load() != 1 {
			t.Fatalf("%v: the healthy server was asked %d times and server %d is preferred", rcode,
				healthy.count("x.ok.test.", dnsmessage.TypeA), config.current.Load().preferred.Load())
		}
	}
	// Every server failing: the failure is the answer, rather than a timeout.
	first := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeServerFailure })
	second := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeRefused })
	_, config, err := newConfigurableResolver(first.address()+","+second.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	reply, err := config.exchange(ctx, false, "", aQuery("y.ok.test.", 3), question{"y.ok.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 3)
	if err != nil || len(reply) < 4 || dnsmessage.RCode(reply[3]&0x0f) == dnsmessage.RCodeSuccess {
		t.Fatalf("all servers failing gave %v, %x", err, reply)
	}
}

// TCP: a refused server is skipped, a server that takes the connection but never answers gets
// only its share of the deadline, and the server that answered is preferred afterwards, not the
// one that only took the connection.
func TestResolverTCPFallsBackUntilAServerAnswers(t *testing.T) {
	refused := startFakeDNS(t) // no TCP listener
	mute := startFakeDNSWith(t, func(s *fakeDNS) { s.tcp = true; s.tcpMute = true })
	healthy := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 3}; s.tcp = true })
	resolver, config, err := newConfigurableResolver(refused.address()+","+mute.address()+","+healthy.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	rcode, a, err := exchangeTCP(ctx, resolver, "t.ok.test.")
	if err != nil || rcode != dnsmessage.RCodeSuccess || a != healthy.a {
		t.Fatalf("got %v %v %v, want the healthy server's answer", rcode, a, err)
	}
	if mute.count("tcp t.ok.test.", dnsmessage.TypeA) != 1 || config.current.Load().preferred.Load() != 2 {
		t.Fatalf("the mute server was asked %d times, server %d is preferred, want 1 and 2",
			mute.count("tcp t.ok.test.", dnsmessage.TypeA), config.current.Load().preferred.Load())
	}
	ctx, cancel = context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	if _, a, err := exchangeTCP(ctx, resolver, "u.ok.test."); err != nil || a != healthy.a || mute.count("tcp u.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatalf("the next query was not asked of the server that answered: %v %v", a, err)
	}
}

// A newer list (another network) retires the answers still to come from the old one: a lookup
// in flight retries on the new list, and a lookup of the same name started after the swap,
// which Go joins to the first, gets the new network's answer too.
func TestResolverSwapDropsTheOldNetworksAnswers(t *testing.T) {
	release := make(chan struct{})
	old := startFakeDNSWith(t, func(s *fakeDNS) { s.release = release })
	next := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 4} })
	resolver, config, err := newConfigurableResolver(old.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan [4]byte, 2)
	lookup := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		addresses, err := resolver.LookupNetIP(ctx, "ip4", "held.ok.test.")
		if err != nil {
			results <- [4]byte{}
			return
		}
		results <- addresses[0].As4()
	}
	go lookup()
	old.waitFor(t, "held.ok.test.")
	if err := config.update(next.address()); err != nil {
		t.Fatal(err)
	}
	go lookup()
	time.Sleep(20 * time.Millisecond) // the second lookup joins the first
	close(release)                    // the old network's answer arrives late
	for range 2 {
		if got := <-results; got != next.a {
			t.Fatalf("a lookup got %v after the swap, want the new network's %v", got, next.a)
		}
	}
	if next.count("held.ok.test.", dnsmessage.TypeA) == 0 {
		t.Fatal("the new network was never asked")
	}
}

// Go coalesces lookups of one name per net.Resolver and combines the separate A and AAAA
// exchanges. A lookup started after a swap must not join one started before it, whose A answer
// came from the old network: it gets only the new network's A and AAAA. (The lookup started
// before the swap may combine both networks' answers; that is accepted.)
func TestResolverLookupAfterTheSwapGetsOnlyTheNewNetwork(t *testing.T) {
	release := make(chan struct{})
	old := startFakeDNSWith(t, func(s *fakeDNS) {
		s.aaaa = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}
		s.release, s.held = release, dnsmessage.TypeAAAA
	})
	next := startFakeDNSWith(t, func(s *fakeDNS) {
		s.a, s.aaaa = [4]byte{198, 51, 100, 6}, [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 6}
	})
	t.Cleanup(resetDNS)
	if err := setDNS(old.address(), nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	before := net.DefaultResolver
	first := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := before.LookupIPAddr(ctx, "mixed.ok.test.")
		first <- err
	}()
	old.waitFor(t, "mixed.ok.test.", dnsmessage.TypeAAAA)
	old.waitFor(t, "mixed.ok.test.")
	if err := setDNS(next.address(), nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupIPAddr(ctx, "mixed.ok.test.")
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{net.IP(next.a[:]).String(): true, net.IP(next.aaaa[:]).String(): true}
	if len(addresses) != 2 || !want[addresses[0].IP.String()] || !want[addresses[1].IP.String()] {
		t.Fatalf("the lookup after the swap got %v, want only the new network's %v", addresses, want)
	}
	<-first
}

// A cached answer comes from the list current when the query is read, not the one current
// when Go dialed: after a swap the old network's cache answers nothing.
func TestResolverCacheOfTheOldNetworkIsNotUsedAfterTheSwap(t *testing.T) {
	old := startFakeDNS(t)
	next := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 7} })
	resolver, config, err := newConfigurableResolver(old.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	lookupA(t, resolver, time.Second, "cached.ok.test.") // cached in the old list
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := resolver.Dial(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := config.update(next.address()); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(aQuery("cached.ok.test.", 11)); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 1232)
	n, err := conn.Read(reply)
	if err != nil {
		t.Fatal(err)
	}
	if _, a := replyA(reply[:n]); a != next.a || next.count("cached.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatalf("after the swap the query got %v and the new network was asked %d times", a, next.count("cached.ok.test.", dnsmessage.TypeA))
	}
}

// An exchange that used its whole budget and returns a server's failure also counts as timed
// out: Go's duplicate attempt for its second nameserver fails at once instead of asking again.
func TestResolverFailureAfterTheWholeBudgetCountsAsATimeout(t *testing.T) {
	failing := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeServerFailure })
	silent := startFakeDNS(t, true)
	resolver, _, err := newConfigurableResolver(failing.address()+","+silent.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(address string) ([]byte, error) {
		conn, err := resolver.Dial(context.Background(), "udp", address)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(150 * time.Millisecond))
		if _, err := conn.Write(aQuery("budget.ok.test.", 12)); err != nil {
			return nil, err
		}
		reply := make([]byte, 1232)
		n, err := conn.Read(reply)
		return reply[:n], err
	}
	if reply, err := exchange("127.0.0.1:53"); err != nil || len(reply) < 4 || dnsmessage.RCode(reply[3]&0x0f) != dnsmessage.RCodeServerFailure {
		t.Fatalf("the first attempt gave %v %x, want the SERVFAIL", err, reply)
	}
	_, err = exchange("[::1]:53")
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() || silent.count("budget.ok.test.", dnsmessage.TypeA) != 1 {
		t.Fatalf("the duplicate attempt gave %v and the silent server was asked %d times, want a timeout and 1",
			err, silent.count("budget.ok.test.", dnsmessage.TypeA))
	}
}

// When the attempt started last fails, the next server is asked at once, without waiting for
// an older one that has not answered.
func TestResolverNextServerFollowsTheLatestFailureAtOnce(t *testing.T) {
	silent := startFakeDNS(t, true)
	refusing := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeRefused })
	healthy := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 8} })
	const stagger = 400 * time.Millisecond
	_, config, err := newConfigurableResolver(silent.address()+","+refusing.address()+","+healthy.address(), nil, stagger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reply, err := config.exchange(ctx, false, "", aQuery("next.ok.test.", 13), question{"next.ok.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 13)
	if _, a := replyA(reply); err != nil || a != healthy.a {
		t.Fatalf("answered %v (%v), want the healthy server's %v", a, err, healthy.a)
	}
	if gap := healthy.asked("next.ok.test.", dnsmessage.TypeA).Sub(refusing.asked("next.ok.test.", dnsmessage.TypeA)); gap > stagger/2 {
		t.Fatalf("the healthy server was asked %v after the refusal, want at once", gap)
	}
}

// A lame referral (NOERROR, not authoritative, no recursion, no records at all), which Go's
// resolver itself rejects, is a failed attempt; a genuine empty answer (NODATA) is an answer.
func TestResolverLameReferralAsksTheNextServer(t *testing.T) {
	lame := startFakeDNSWith(t, func(s *fakeDNS) { s.lame = true })
	healthy := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 9} })
	resolver, _, err := newConfigurableResolver(lame.address()+","+healthy.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := lookupA(t, resolver, 2*time.Second, "lame.ok.test."); got != healthy.a {
		t.Fatalf("answered %v, want the healthy server's %v", got, healthy.a)
	}
	// NODATA: *.ok.test has no AAAA, answered with recursion available and an SOA.
	nodata := startFakeDNS(t)
	other := startFakeDNS(t)
	_, config, err := newConfigurableResolver(nodata.address()+","+other.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 14, RecursionDesired: true})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("empty.ok.test."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET})
	query, _ := builder.Finish()
	if _, err := config.exchange(ctx, false, "", query, question{"empty.ok.test.", dnsmessage.TypeAAAA, dnsmessage.ClassINET, ""}, 14); err != nil ||
		other.count("empty.ok.test.", dnsmessage.TypeAAAA) != 0 {
		t.Fatalf("an empty answer was not taken: %v, the other server asked %d times", err, other.count("empty.ok.test.", dnsmessage.TypeAAAA))
	}
	// NXDOMAIN without AA/RA/records is still a genuine NXDOMAIN, never retried.
	nxdomain := startFakeDNSWith(t, func(s *fakeDNS) { s.failure = dnsmessage.RCodeNameError })
	second := startFakeDNS(t)
	_, config, err = newConfigurableResolver(nxdomain.address()+","+second.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := config.exchange(ctx, false, "", aQuery("missing.test.", 16), question{"missing.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 16)
	if rcode, _ := replyA(reply); err != nil || rcode != dnsmessage.RCodeNameError || second.count("missing.test.", dnsmessage.TypeA) != 0 {
		t.Fatalf("NXDOMAIN gave %v %v and asked the other server %d times", rcode, err, second.count("missing.test.", dnsmessage.TypeA))
	}
}

// A truncated UDP reply does not promote its server or cancel remaining UDP attempts: when
// TCP/53 is refused or blackholed, another server's full UDP answer still wins; when TCP/53
// works on the truncating server (both <=1232 and >1232 bytes), its TCP retry completes fast
// without waiting for a silent fallback.
func TestResolverTruncatedReplyLetsAnotherServerAnswerOverUDP(t *testing.T) {
	// TCP refused: healthy UDP server wins and becomes preferred.
	truncating := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true })
	healthy := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 10} })
	resolver, config, err := newConfigurableResolver(truncating.address()+","+healthy.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := lookupA(t, resolver, 2*time.Second, "big.ok.test."); got != healthy.a {
		t.Fatalf("answered %v, want the healthy server's full answer %v", got, healthy.a)
	}
	if config.current.Load().preferred.Load() != 1 {
		t.Fatal("the truncating server is preferred")
	}
	// TCP blackholed (accepts, never replies): healthy UDP server still wins promptly.
	blackholed := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true; s.tcp = true; s.tcpMute = true })
	healthy2 := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 11} })
	resolver, config, err = newConfigurableResolver(blackholed.address()+","+healthy2.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := lookupA(t, resolver, time.Second, "blackhole.ok.test."); got != healthy2.a {
		t.Fatalf("TCP blackholed answered %v, want %v", got, healthy2.a)
	}
	if config.current.Load().preferred.Load() != 1 {
		t.Fatal("the TCP-blackholed truncating server is preferred")
	}
	// TCP working (<=1232 bytes) with silent fallback: TCP retry wins without waiting for the silent server.
	tcpOK := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true; s.a = [4]byte{198, 51, 100, 12}; s.tcp = true })
	silent := startFakeDNS(t, true)
	resolver, config, err = newConfigurableResolver(tcpOK.address()+","+silent.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got := lookupA(t, resolver, time.Second, "tcpok.ok.test."); got != tcpOK.a {
		t.Fatalf("TCP retry answered %v, want %v", got, tcpOK.a)
	}
	if config.current.Load().preferred.Load() != 0 {
		t.Fatal("the TCP-answering server was not preferred")
	}
	// TCP working (>1232 bytes) with silent fallback: completes cleanly over TCP in a single TCP exchange
	// (the cached reply answers Go's follow-up streamConn without a duplicate TCP handshake), and a repeat
	// lookup within TTL hits the cache without asking the server again.
	large := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true; s.largeTCP = true; s.a = [4]byte{198, 51, 100, 0}; s.tcp = true })
	silent2 := startFakeDNS(t, true)
	resolver, config, err = newConfigurableResolver(large.address()+","+silent2.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	addrs, err := resolver.LookupNetIP(ctx, "ip4", "huge.ok.test.")
	if err != nil || len(addrs) != 90 {
		t.Fatalf("large TCP lookup gave %d addrs (%v), want 90", len(addrs), err)
	}
	if config.current.Load().preferred.Load() != 0 {
		t.Fatal("the large-TCP server was not preferred")
	}
	if got := large.count("tcp huge.ok.test.", dnsmessage.TypeA); got != 1 {
		t.Fatalf("large TCP lookup asked TCP %d times, want 1", got)
	}
	if addrs2, err := resolver.LookupNetIP(ctx, "ip4", "huge.ok.test."); err != nil || len(addrs2) != 90 {
		t.Fatalf("cached large TCP lookup gave %d addrs (%v), want 90", len(addrs2), err)
	}
	if got := large.count("tcp huge.ok.test.", dnsmessage.TypeA); got != 1 {
		t.Fatalf("cached large TCP lookup asked TCP %d times, want 1", got)
	}
	// Truncated everywhere with TCP/53 blackholed: returns the truncated reply as soon as every UDP attempt ends,
	// without waiting for the hanging TCP retries to time out.
	black1 := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true; s.tcp = true; s.tcpMute = true })
	black2 := startFakeDNSWith(t, func(s *fakeDNS) { s.truncate = true; s.tcp = true; s.tcpMute = true })
	_, config, err = newConfigurableResolver(black1.address()+","+black2.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	reply, err := config.exchange(ctx, false, "", aQuery("alltrunc.ok.test.", 15), question{"alltrunc.ok.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 15)
	if err != nil || len(reply) < 3 || reply[2]&0x02 == 0 {
		t.Fatalf("got %v %x, want the truncated reply", err, reply)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("all-truncated blackholed TCP exchange waited %v, want immediate return once UDP ended", elapsed)
	}
}

// Removing the resolver (the core stopped) ends the exchanges it has running, and a lookup
// through it that comes later fails at once without asking a server.
func TestResolverResetEndsItsExchangesAndLaterLookups(t *testing.T) {
	silent := startFakeDNS(t, true)
	failFallback := func(context.Context, string, string) (net.Conn, error) {
		return nil, errResolverClosed
	}
	fallbackDialOverride.Store(&failFallback)
	t.Cleanup(func() {
		resetDNS()
		fallbackDialOverride.Store(nil)
	})
	if err := setDNS(silent.address(), nil, time.Hour); err != nil {
		t.Fatal(err)
	}
	resolver := net.DefaultResolver
	running := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := resolver.LookupIPAddr(ctx, "pending.ok.test.")
		running <- err
	}()
	silent.waitFor(t, "pending.ok.test.")
	resetDNS()
	select {
	case err := <-running:
		if err == nil {
			t.Fatal("the running lookup answered after the reset")
		}
	case <-time.After(time.Second):
		t.Fatal("the running lookup went on after the reset")
	}
	start := time.Now()
	if _, _, err := resolver.LookupSRV(context.Background(), "", "", "srv.ok.test."); err == nil || time.Since(start) > time.Second {
		t.Fatalf("a later lookup gave %v after %v, want an error at once", err, time.Since(start))
	}
	if silent.count("srv.ok.test.", dnsmessage.TypeSRV) != 0 {
		t.Fatal("a later lookup asked the server")
	}
}

// The stagger is capped so that each server still to be tried gets its share of what is left
// of the deadline: the last one, often the bootstrap server, is asked in time.
func TestResolverStaggerLeavesTheLastServerItsShare(t *testing.T) {
	for _, c := range []struct {
		stagger, remaining time.Duration
		untried            int
		want               time.Duration
	}{
		{1500 * time.Millisecond, 5 * time.Second, 2, 1500 * time.Millisecond},
		{1500 * time.Millisecond, 5 * time.Second, 4, 1250 * time.Millisecond},
		{time.Hour, 900 * time.Millisecond, 3, 300 * time.Millisecond},
		{time.Second, -time.Second, 2, 0},
	} {
		if got := staggerDelay(c.stagger, c.remaining, c.untried); got != c.want {
			t.Fatalf("staggerDelay(%v, %v, %d) = %v, want %v", c.stagger, c.remaining, c.untried, got, c.want)
		}
	}
	// Go gives each attempt its own deadline (5 s by default), which the exchange divides; a
	// shorter one is injected here.
	first, second := startFakeDNS(t, true), startFakeDNS(t, true)
	last := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 5} })
	_, config, err := newConfigurableResolver(first.address()+","+second.address()+","+last.address(), nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	defer cancel()
	reply, err := config.exchange(ctx, false, "", aQuery("late.ok.test.", 4), question{"late.ok.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 4)
	if _, a := replyA(reply); err != nil || a != last.a {
		t.Fatalf("answered %v (%v), want the last server's %v", a, err, last.a)
	}
}

// An exchange returns only after every query it started has ended.
func TestResolverExchangeJoinsItsQueries(t *testing.T) {
	silent, healthy := startFakeDNS(t, true), startFakeDNS(t)
	_, config, err := newConfigurableResolver(silent.address()+","+healthy.address(), nil, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := config.exchange(ctx, false, "", aQuery("j.ok.test.", 5), question{"j.ok.test.", dnsmessage.TypeA, dnsmessage.ClassINET, ""}, 5); err != nil {
		t.Fatal(err)
	}
	stacks := make([]byte, 1<<20)
	if stack := string(stacks[:runtime.Stack(stacks, true)]); strings.Contains(stack, "dns.queryUDP") {
		t.Fatalf("a query outlived its exchange:\n%s", stack)
	}
}

// Installing and removing the resolver swaps Go's and Xray's global resolvers while lookups run;
// the resolver's own dials must not read them (go test -race).
func TestResolverDialsWhileTheGlobalResolverIsSwapped(t *testing.T) {
	first, second := startFakeDNS(t, true), startFakeDNS(t)
	resolver, _, err := newConfigurableResolver(first.address()+","+second.address(), nil, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(resetDNS)
	done := make(chan struct{})
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		for {
			select {
			case <-done:
				return
			default:
			}
			if err := setDNS(second.address(), nil, time.Millisecond); err != nil {
				panic(err)
			}
			resetDNS()
		}
	}()
	for i := range 20 {
		lookupA(t, resolver, 2*time.Second, fmt.Sprintf("r%d.ok.test.", i))
	}
	close(done)
	<-swapped
}

// Elarni (2.3): concurrent live lookups through net.DefaultResolver and xnet.DefaultResolver while
// setDNS updates the server list and resetDNS clears it must be completely race-free (-race).
func TestConcurrentDefaultResolverReadsAndSwapsAreRaceFree(t *testing.T) {
	first := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 11} })
	second := startFakeDNSWith(t, func(s *fakeDNS) { s.a = [4]byte{198, 51, 100, 12} })
	failFallback := func(context.Context, string, string) (net.Conn, error) {
		return nil, errResolverClosed
	}
	fallbackDialOverride.Store(&failFallback)
	t.Cleanup(func() {
		resetDNS()
		fallbackDialOverride.Store(nil)
	})
	if err := setDNS(first.address(), nil, time.Millisecond); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	swapped := make(chan struct{})
	go func() {
		defer close(swapped)
		for i := 0; ; i++ {
			select {
			case <-done:
				return
			default:
			}
			target := first.address()
			if i%2 == 1 {
				target = second.address()
			}
			if err := setDNS(target, nil, time.Millisecond); err != nil {
				panic(err)
			}
			if i%5 == 4 {
				resetDNS()
			}
		}
	}()

	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 25 {
				ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				if (id+i)%2 == 0 {
					_, _ = net.DefaultResolver.LookupIPAddr(ctx, fmt.Sprintf("live-%d-%d.ok.test.", id, i))
				} else {
					_, _ = xnet.DefaultResolver.LookupNetIP(ctx, "ip4", fmt.Sprintf("live-%d-%d.ok.test.", id, i))
				}
				cancel()
			}
		}(g)
	}
	wg.Wait()
	close(done)
	<-swapped
}

// Elarni (2.3): after resetDNS on Android, lookups through the permanent wrapper resolve cleanly
// via streamConn -> resolveViaFallback without framing mismatches, and forgetInFlightLookups
// confirms Go's singleflight table was located and cleared.
func TestAndroidFallbackResolvesAfterResetDNSAndClearsSingleflight(t *testing.T) {
	vpnDNS := startFakeDNSWith(t, func(s *fakeDNS) {
		s.a = [4]byte{198, 51, 100, 21}
		s.aaaa = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 21}
	})
	osDNS := startFakeDNSWith(t, func(s *fakeDNS) {
		s.a = [4]byte{198, 51, 100, 22}
		s.aaaa = [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 22}
	})
	osResolver, err := newResolver(osDNS.address(), nil)
	if err != nil {
		t.Fatal(err)
	}

	prevAndroid := useAndroidFallback.Swap(true)
	androidFallbackResolver.Store(osResolver)
	t.Cleanup(func() {
		resetDNS()
		androidFallbackResolver.Store(nil)
		useAndroidFallback.Store(prevAndroid)
	})

	if err := setDNS(vpnDNS.address(), nil, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if !forgetInFlightLookups(installed) {
		t.Fatal("forgetInFlightLookups failed to locate/clear net.Resolver.lookupGroup")
	}

	resetDNS()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, "after-reset.ok.test")
	if err != nil {
		t.Fatalf("post-reset Android fallback lookup failed: %v", err)
	}
	want := map[string]bool{
		net.IP(osDNS.a[:]).String():    true,
		net.IP(osDNS.aaaa[:]).String(): true,
	}
	if len(addrs) != 2 || !want[addrs[0].IP.String()] || !want[addrs[1].IP.String()] {
		t.Fatalf("post-reset Android fallback got %v, want %v", addrs, want)
	}
	if vpnDNS.count("after-reset.ok.test.", dnsmessage.TypeA) != 0 {
		t.Fatal("post-reset lookup hit the stopped VPN resolver")
	}
}

// Elarni (2.3): after resetDNS on Android, resolveViaFallback answers non-A/AAAA record types
// (TXT, SRV, MX, NS, CNAME, PTR) through the original resolver and maps not-found errors to
// NXDOMAIN so v4-only lookups don't retry AAAA and missing names preserve IsNotFound=true.
func TestAndroidFallbackHandlesRecordTypesAndNotFoundWithoutRetry(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	var mu sync.Mutex
	counts := map[string]int{}
	countKey := func(name string, qtype dnsmessage.Type) string {
		return fmt.Sprintf("%s|%d", strings.ToLower(name), qtype)
	}
	getCount := func(name string, qtype dnsmessage.Type) int {
		mu.Lock()
		defer mu.Unlock()
		return counts[countKey(name, qtype)]
	}

	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			hdr, err := parser.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := parser.Question()
			if err != nil {
				continue
			}
			qname := strings.ToLower(q.Name.String())
			mu.Lock()
			counts[countKey(qname, q.Type)]++
			mu.Unlock()

			rcode := dnsmessage.RCodeSuccess
			if qname == "missing.fallback.test." {
				rcode = dnsmessage.RCodeNameError
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{
				ID:                 hdr.ID,
				Response:           true,
				RecursionAvailable: true,
				RCode:              rcode,
			})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			rh := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60}
			if rcode == dnsmessage.RCodeSuccess {
				switch {
				case qname == "v4only.fallback.test." && q.Type == dnsmessage.TypeA:
					_ = b.AResource(rh, dnsmessage.AResource{A: [4]byte{198, 51, 100, 44}})
				case qname == "v4only.fallback.test." && q.Type == dnsmessage.TypeAAAA:
					// Empty NOERROR (v4-only name has no AAAA).
				case qname == "txt.fallback.test." && q.Type == dnsmessage.TypeTXT:
					_ = b.TXTResource(rh, dnsmessage.TXTResource{TXT: []string{"hello-fallback", strings.Repeat("x", 200)}})
				case qname == "_svc._tcp.fallback.test." && q.Type == dnsmessage.TypeSRV:
					_ = b.SRVResource(rh, dnsmessage.SRVResource{
						Priority: 10,
						Weight:   5,
						Port:     8443,
						Target:   dnsmessage.MustNewName("srv.fallback.test."),
					})
				case qname == "mx.fallback.test." && q.Type == dnsmessage.TypeMX:
					_ = b.MXResource(rh, dnsmessage.MXResource{Pref: 20, MX: dnsmessage.MustNewName("mail.fallback.test.")})
				case qname == "ns.fallback.test." && q.Type == dnsmessage.TypeNS:
					_ = b.NSResource(rh, dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.fallback.test.")})
				case qname == "alias.fallback.test." && q.Type == dnsmessage.TypeCNAME:
					_ = b.CNAMEResource(rh, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.fallback.test.")})
				case qname == "44.100.51.198.in-addr.arpa." && q.Type == dnsmessage.TypePTR:
					_ = b.PTRResource(rh, dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("v4ptr.fallback.test.")})
				case qname == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa." && q.Type == dnsmessage.TypePTR:
					_ = b.PTRResource(rh, dnsmessage.PTRResource{PTR: dnsmessage.MustNewName("v6ptr.fallback.test.")})
				}
			}
			reply, err := b.Finish()
			if err == nil {
				_, _ = conn.WriteTo(reply, addr)
			}
		}
	}()

	osResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
		},
	}
	vpnDNS := startFakeDNS(t)
	prevAndroid := useAndroidFallback.Swap(true)
	androidFallbackResolver.Store(osResolver)
	t.Cleanup(func() {
		resetDNS()
		androidFallbackResolver.Store(nil)
		useAndroidFallback.Store(prevAndroid)
	})

	if err := setDNS(vpnDNS.address(), nil, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	resetDNS()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. v4-only host returns IPv4 without retrying AAAA across servers/attempts.
	hosts, err := net.DefaultResolver.LookupHost(ctx, "v4only.fallback.test")
	if err != nil || len(hosts) != 1 || hosts[0] != "198.51.100.44" {
		t.Fatalf("v4only LookupHost = %v (%v), want [198.51.100.44]", hosts, err)
	}
	if aaaaCalls := getCount("v4only.fallback.test.", dnsmessage.TypeAAAA); aaaaCalls != 1 {
		t.Fatalf("v4only AAAA queried fallback %d times, want 1 (no retries)", aaaaCalls)
	}

	// 2. Nonexistent host returns IsNotFound=true without retrying.
	_, err = net.DefaultResolver.LookupHost(ctx, "missing.fallback.test")
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		t.Fatalf("missing LookupHost err = %v, want *net.DNSError with IsNotFound=true", err)
	}
	if missA := getCount("missing.fallback.test.", dnsmessage.TypeA); missA != 1 {
		t.Fatalf("missing A queried fallback %d times, want 1 (no retries)", missA)
	}

	// 3. TXT, SRV, MX, NS, CNAME, PTR (IPv4 + IPv6).
	txts, err := net.DefaultResolver.LookupTXT(ctx, "txt.fallback.test")
	if err != nil || len(txts) != 1 || txts[0] != "hello-fallback"+strings.Repeat("x", 200) {
		t.Fatalf("LookupTXT = %v (%v)", txts, err)
	}
	_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "svc", "tcp", "fallback.test")
	if err != nil || len(srvs) != 1 || srvs[0].Target != "srv.fallback.test." || srvs[0].Port != 8443 || srvs[0].Priority != 10 || srvs[0].Weight != 5 {
		t.Fatalf("LookupSRV = %+v (%v)", srvs, err)
	}
	mxs, err := net.DefaultResolver.LookupMX(ctx, "mx.fallback.test")
	if err != nil || len(mxs) != 1 || mxs[0].Host != "mail.fallback.test." || mxs[0].Pref != 20 {
		t.Fatalf("LookupMX = %+v (%v)", mxs, err)
	}
	nss, err := net.DefaultResolver.LookupNS(ctx, "ns.fallback.test")
	if err != nil || len(nss) != 1 || nss[0].Host != "ns1.fallback.test." {
		t.Fatalf("LookupNS = %+v (%v)", nss, err)
	}
	cname, err := net.DefaultResolver.LookupCNAME(ctx, "alias.fallback.test")
	if err != nil || cname != "target.fallback.test." {
		t.Fatalf("LookupCNAME = %q (%v), want target.fallback.test.", cname, err)
	}
	ptrs4, err := net.DefaultResolver.LookupAddr(ctx, "198.51.100.44")
	if err != nil || len(ptrs4) != 1 || ptrs4[0] != "v4ptr.fallback.test." {
		t.Fatalf("LookupAddr IPv4 = %v (%v)", ptrs4, err)
	}
	ptrs6, err := net.DefaultResolver.LookupAddr(ctx, "2001:db8::1")
	if err != nil || len(ptrs6) != 1 || ptrs6[0] != "v6ptr.fallback.test." {
		t.Fatalf("LookupAddr IPv6 = %v (%v)", ptrs6, err)
	}
}

// Elarni (2.3): when the original fallbackResolver has no reachable pure-Go nameserver (matching
// stock Android's absent /etc/resolv.conf for TXT/SRV/MX/NS), resolveViaFallback returns the
// transport error with IsNotFound=false rather than misclassifying it as NXDOMAIN.
func TestAndroidFallbackUnreachableNonCgoResolverPreservesTransportError(t *testing.T) {
	refusedResolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}
	vpnDNS := startFakeDNS(t)
	prevAndroid := useAndroidFallback.Swap(true)
	androidFallbackResolver.Store(refusedResolver)
	t.Cleanup(func() {
		resetDNS()
		androidFallbackResolver.Store(nil)
		useAndroidFallback.Store(prevAndroid)
	})

	if err := setDNS(vpnDNS.address(), nil, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	resetDNS()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupTXT(ctx, "txt.fallback.test")
	if err == nil {
		t.Fatal("expected transport error from unreachable fallback resolver")
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		t.Fatalf("unreachable fallback resolver error misclassified as IsNotFound: %v", err)
	}
}

func answer(id uint16, question dnsmessage.Question, name string) []byte {
	return answerWith(id, question, name, [4]byte{192, 0, 2, 1}, [16]byte{})
}

func answerWith(id uint16, question dnsmessage.Question, name string, a [4]byte, aaaa [16]byte) []byte {
	rcode, ttl, soa := dnsmessage.RCodeSuccess, uint32(60), uint32(0)
	switch {
	case name == "silent.test.":
		return nil
	case name == "fail.test.":
		rcode = dnsmessage.RCodeServerFailure
	case name == "missing.test.":
		rcode, soa = dnsmessage.RCodeNameError, 20
	case name == "nosoa.test.":
		rcode = dnsmessage.RCodeNameError
	case name == "zero.test.":
		ttl = 0
	case strings.HasSuffix(name, ".ok.test."):
		if question.Type == dnsmessage.TypeAAAA && aaaa == [16]byte{} {
			soa = 30
		}
	default:
		rcode = dnsmessage.RCodeNameError
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true, RCode: rcode})
	_ = builder.StartQuestions()
	_ = builder.Question(question)
	_ = builder.StartAnswers()
	if rcode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeA {
		_ = builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AResource{A: a})
	}
	if rcode == dnsmessage.RCodeSuccess && question.Type == dnsmessage.TypeAAAA && aaaa != [16]byte{} {
		_ = builder.AAAAResource(dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: ttl}, dnsmessage.AAAAResource{AAAA: aaaa})
	}
	_ = builder.StartAuthorities()
	if soa > 0 {
		zone := dnsmessage.MustNewName("test.")
		_ = builder.SOAResource(dnsmessage.ResourceHeader{Name: zone, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 3600},
			dnsmessage.SOAResource{NS: zone, MBox: zone, Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, MinTTL: soa})
	}
	reply, _ := builder.Finish()
	return reply
}

func benchmarkLookups(b *testing.B, name func(int) string) {
	server := startFakeDNS(b)
	resolver, err := newResolver(server.address(), nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, err := resolver.LookupIPAddr(context.Background(), name(i)); err != nil {
			b.Fatal(err)
		}
	}
}

// One name looked up again and again, as Xray's localhost name server does per connection.
func BenchmarkLookupSameName(b *testing.B) {
	benchmarkLookups(b, func(int) string { return "bench.ok.test." })
}

// Every lookup a new name: the cost the cache adds to a miss.
func BenchmarkLookupNewNames(b *testing.B) {
	benchmarkLookups(b, func(i int) string { return fmt.Sprintf("n%d.ok.test.", i) })
}

func setClock(t *testing.T, start time.Time) *time.Time {
	clock := start
	now = func() time.Time { return clock }
	t.Cleanup(func() { now = time.Now })
	return &clock
}

// Answers are reused for their TTL (at most 5 minutes), a missing name or record for its SOA
// minimum (at most 30 s), and failures, TTL 0 and negative answers without an SOA never.
func TestResolverReusesAnswersForTheirTTL(t *testing.T) {
	clock := setClock(t, time.Unix(1_700_000_000, 0))
	server := startFakeDNS(t)
	resolver, err := newResolver(server.address(), nil)
	if err != nil {
		t.Fatal(err)
	}
	lookup := func(name string) error {
		_, err := resolver.LookupIPAddr(context.Background(), name)
		return err
	}
	asked := func(name string, qtype dnsmessage.Type, want int) {
		t.Helper()
		if got := server.count(name, qtype); got != want {
			t.Fatalf("%s %s asked %d times, want %d", name, qtype, got, want)
		}
	}
	for range 2 {
		if err := lookup("a.ok.test."); err != nil {
			t.Fatal(err)
		}
	}
	if err := lookup("A.Ok.TEST."); err != nil { // names are case-insensitive
		t.Fatal(err)
	}
	asked("a.ok.test.", dnsmessage.TypeA, 1)
	asked("a.ok.test.", dnsmessage.TypeAAAA, 1)
	*clock = clock.Add(31 * time.Second) // past the missing AAAA's SOA minimum, within the A's TTL
	_ = lookup("a.ok.test.")
	asked("a.ok.test.", dnsmessage.TypeA, 1)
	asked("a.ok.test.", dnsmessage.TypeAAAA, 2)
	*clock = clock.Add(30 * time.Second)
	_ = lookup("a.ok.test.")
	asked("a.ok.test.", dnsmessage.TypeA, 2)

	for range 2 {
		var dnsErr *net.DNSError
		if err := lookup("missing.test."); !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("a cached missing name answered %v", err)
		}
	}
	asked("missing.test.", dnsmessage.TypeA, 1)
	*clock = clock.Add(21 * time.Second)
	_ = lookup("missing.test.")
	asked("missing.test.", dnsmessage.TypeA, 2)

	for _, name := range []string{"zero.test.", "nosoa.test.", "fail.test."} {
		_ = lookup(name)
		once := server.count(name, dnsmessage.TypeA)
		_ = lookup(name)
		if again := server.count(name, dnsmessage.TypeA); once == 0 || again != 2*once {
			t.Fatalf("%s was reused: asked %d then %d times", name, once, again)
		}
	}
}

// Every record of a cached reply loses the reply's age, down to 1, but the flags in an OPT record's
// TTL field stay, as do the stored bytes.
func TestResolverCacheLowersTheTTLsOfItsReplies(t *testing.T) {
	clock := setClock(t, time.Unix(1_700_000_000, 0))
	cache := newAnswerCache()
	name := dnsmessage.MustNewName("a.ok.test.")
	q := question{name.String(), dnsmessage.TypeA, dnsmessage.ClassINET, ""}
	record := func(kind dnsmessage.Type, ttl uint32, body dnsmessage.ResourceBody) dnsmessage.Resource {
		return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: name, Type: kind, Class: dnsmessage.ClassINET, TTL: ttl}, Body: body}
	}
	const do = 0x8000
	reply, err := (&dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 7, Response: true},
		Questions:   []dnsmessage.Question{{Name: name, Type: q.qtype, Class: q.class}},
		Answers:     []dnsmessage.Resource{record(dnsmessage.TypeA, 60, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}})},
		Authorities: []dnsmessage.Resource{record(dnsmessage.TypeNS, 90, &dnsmessage.NSResource{NS: name})},
		Additionals: []dnsmessage.Resource{
			record(dnsmessage.TypeA, 5, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 2}}),
			record(dnsmessage.TypeA, 0, &dnsmessage.AResource{A: [4]byte{127, 0, 0, 3}}),
			record(dnsmessage.TypeOPT, do, &dnsmessage.OPTResource{}),
		},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	cache.store(q, 7, reply)
	*clock = clock.Add(50 * time.Second)
	udp, _ := cache.lookup(q, "")
	for transport, got := range map[string][]byte{"UDP": udp, "TCP": cache.lookupTCP(q)} {
		var msg dnsmessage.Message
		if err := msg.Unpack(got); err != nil {
			t.Fatal(transport, err)
		}
		var ttls []uint32
		for _, r := range slices.Concat(msg.Answers, msg.Authorities, msg.Additionals) {
			ttls = append(ttls, r.Header.TTL)
		}
		if want := []uint32{10, 40, 1, 0, do}; !slices.Equal(ttls, want) {
			t.Errorf("%s: TTLs %v, want %v", transport, ttls, want)
		}
	}
	if !slices.Equal(cache.answers[q].reply, reply) {
		t.Error("the stored reply changed")
	}
}

func TestResolverCacheKeepsItsSizeAndIgnoresForeignReplies(t *testing.T) {
	clock := setClock(t, time.Unix(1_700_000_000, 0))
	cache := newAnswerCache()
	key := func(i int) question {
		return question{fmt.Sprintf("n%d.ok.test.", i), dnsmessage.TypeA, dnsmessage.ClassINET, ""}
	}
	store := func(i int, id uint16) {
		q := key(i)
		cache.store(q, 7, answer(id, dnsmessage.Question{Name: dnsmessage.MustNewName(q.name), Type: q.qtype, Class: q.class}, q.name))
	}
	store(0, 8) // another query's ID: a forged or late reply
	if reply, _ := cache.lookup(key(0), ""); reply != nil {
		t.Fatal("a reply to another query was cached")
	}
	for i := range cacheEntries + 1 {
		store(i, 7)
		*clock = clock.Add(time.Millisecond)
	}
	if len(cache.answers) != cacheEntries {
		t.Fatalf("%d answers kept, want %d", len(cache.answers), cacheEntries)
	}
	if reply, _ := cache.lookup(key(0), ""); reply == nil {
		t.Fatal("the full cache dropped an answer that had not expired")
	}
	*clock = clock.Add(time.Minute) // all expired
	store(cacheEntries+1, 7)
	if reply, _ := cache.lookup(key(cacheEntries+1), ""); reply == nil || len(cache.answers) != 1 {
		t.Fatalf("the expired answers were not swept for a new one: %d kept", len(cache.answers))
	}
}

// Go's two default servers both reach the one server here: after a timeout, the duplicate
// fails at once, while Go's next attempt and later lookups still ask.
func TestResolverAsksAnUnansweringServerOncePerAttempt(t *testing.T) {
	clock := setClock(t, time.Unix(1_700_000_000, 0))
	server := startFakeDNS(t)
	resolver, err := newResolver(server.address(), nil)
	if err != nil {
		t.Fatal(err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionDesired: true})
	_ = builder.StartQuestions()
	_ = builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("silent.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	query, _ := builder.Finish()
	exchange := func(address string, want int) {
		t.Helper()
		conn, err := resolver.Dial(context.Background(), "udp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err = conn.Write(query); err == nil {
			_, err = conn.Read(make([]byte, 1232))
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("%s: %v, want a timeout", address, err)
		}
		if got := server.count("silent.test.", dnsmessage.TypeA); got != want {
			t.Fatalf("%s: server asked %d times, want %d", address, got, want)
		}
	}
	exchange("127.0.0.1:53", 1)
	exchange("[::1]:53", 1)
	exchange("127.0.0.1:53", 2)
	exchange("[::1]:53", 2)
	*clock = clock.Add(2 * retryWindow)
	exchange("[::1]:53", 3)
}
