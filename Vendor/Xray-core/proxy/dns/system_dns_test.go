package dns

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/dns"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: a query this outbound sends on, of a type it does not answer itself, for a name listed
// for System DNS is asked of the network's resolver first (app/dns/system.go). A usable answer is
// the reply; without one the query is sent on as it would have been, with its own question and ID.

// systemClient is a DNS whose System DNS lists the names under ".internal.lan" and answers with
// answer; it notes what it was asked.
type systemClient struct {
	staticClient
	answer func(query []byte) ([]byte, bool)
	mu     sync.Mutex
	asked  []string
}

func (c *systemClient) UsesSystemDNS(domain string) bool {
	return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(domain), "."), ".internal.lan")
}

func (c *systemClient) SystemExchange(_ context.Context, domain string, query []byte) ([]byte, bool) {
	c.mu.Lock()
	c.asked = append(c.asked, domain)
	c.mu.Unlock()
	if !c.UsesSystemDNS(domain) {
		return nil, false
	}
	return c.answer(query)
}

func (c *systemClient) questions() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.asked...)
}

func systemQueryFor(name string, qType dnsmessage.Type, id uint16) []byte {
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET}},
	}
	query, err := msg.Pack()
	common.Must(err)
	return query
}

// txtReply answers query with records TXT records, under the ID 0x7777.
func txtReply(query []byte, records int) []byte {
	var msg dnsmessage.Message
	common.Must(msg.Unpack(query))
	msg.ID, msg.Response = 0x7777, true
	for i := 0; i < records; i++ {
		msg.Answers = append(msg.Answers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", 40)}},
		})
	}
	reply, err := msg.Pack()
	common.Must(err)
	return reply
}

// payloadResolver is a name server on loopback that hands over every query it is sent.
type payloadResolver struct {
	conn     *net.UDPConn
	received chan []byte
}

func newPayloadResolver(t *testing.T) *payloadResolver {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	t.Cleanup(func() { conn.Close() })
	r := &payloadResolver{conn: conn, received: make(chan []byte, 8)}
	go func() {
		packet := make([]byte, 2048)
		for {
			n, _, err := conn.ReadFromUDP(packet)
			if err != nil {
				return
			}
			r.received <- append([]byte(nil), packet[:n]...)
		}
	}()
	return r
}

func (r *payloadResolver) query(t *testing.T) []byte {
	t.Helper()
	select {
	case query := <-r.received:
		return query
	case <-time.After(5 * time.Second):
		t.Fatal("the name server was sent no query")
		return nil
	}
}

func (r *payloadResolver) silent(t *testing.T) {
	t.Helper()
	select {
	case query := <-r.received:
		t.Fatalf("the name server was sent a query: % x", query)
	case <-time.After(150 * time.Millisecond):
	}
}

func systemHandler(t *testing.T, client *systemClient) (*Handler, *payloadResolver, *resolverLink) {
	t.Helper()
	upstream := newPayloadResolver(t)
	tunnel := newTunnel(client, client)
	h := &Handler{
		client: client, timeout: time.Minute, pinner: tunnel,
		rewriteServer: net.DestinationFromAddr(upstream.conn.LocalAddr()),
		rules: []*DNSRule{
			{action: RuleAction_Hijack, qTypes: []uint16{1, 28}},
			{action: RuleAction_Return, qTypes: []uint16{64, 65}},
			{action: RuleAction_Direct},
		},
	}
	return h, upstream, open(t, h, tunnel, new(setDialer))
}

func (l *resolverLink) send(query []byte) {
	common.Must(l.queries.WriteMultiBuffer(buf.MergeBytes(nil, query)))
}

func TestSystemDNSAnswersAForwardedTypeForAListedName(t *testing.T) {
	client := &systemClient{answer: func(query []byte) ([]byte, bool) {
		reply := txtReply(query, 1)
		reply[0], reply[1] = query[0], query[1] // app/dns gives the query's ID back
		return reply, true
	}}
	_, upstream, link := systemHandler(t, client)
	link.send(systemQueryFor("git.internal.lan.", dnsmessage.TypeTXT, 0x4242))
	var msg dnsmessage.Message
	common.Must(msg.Unpack(link.reply()))
	if msg.ID != 0x4242 || len(msg.Answers) != 1 || msg.Answers[0].Header.Type != dnsmessage.TypeTXT {
		t.Fatalf("the reply has ID %#x and %d answers", msg.ID, len(msg.Answers))
	}
	upstream.silent(t)
}

func TestAQueryTheNetworkDidNotAnswerIsSentOnAsItCame(t *testing.T) {
	client := &systemClient{answer: func([]byte) ([]byte, bool) { return nil, false }}
	_, upstream, link := systemHandler(t, client)
	query := systemQueryFor("_ssh._tcp.git.internal.lan.", dnsmessage.TypeSRV, 0x5151)
	link.send(query)
	if got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatalf("the name server was sent % x, the query was % x", got, query)
	}
	if got := client.questions(); len(got) != 1 || got[0] != "_ssh._tcp.git.internal.lan." {
		t.Fatalf("System DNS was asked %v", got)
	}
}

func TestAQueryForANameNotListedNeverReachesSystemDNS(t *testing.T) {
	client := &systemClient{answer: func(query []byte) ([]byte, bool) { return txtReply(query, 1), true }}
	_, upstream, link := systemHandler(t, client)
	query := systemQueryFor("example.com.", dnsmessage.TypeTXT, 0x6161)
	link.send(query)
	if got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatalf("the name server was sent % x, the query was % x", got, query)
	}
	query = systemQueryFor("internal.lan.", dnsmessage.TypeTXT, 0x6162)
	link.send(query)
	if got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatalf("the name server was sent % x, the query was % x", got, query)
	}
	if got := client.questions(); len(got) != 0 {
		t.Fatalf("System DNS was asked %v", got)
	}
}

// HTTPS and SVCB keep their own policy: refused here, not asked of the network.
func TestSystemDNSKeepsTheHTTPSPolicy(t *testing.T) {
	client := &systemClient{answer: func(query []byte) ([]byte, bool) { return txtReply(query, 1), true }}
	_, upstream, link := systemHandler(t, client)
	link.send(systemQueryFor("git.internal.lan.", dnsmessage.TypeHTTPS, 0x7171))
	var msg dnsmessage.Message
	common.Must(msg.Unpack(link.reply()))
	if msg.ID != 0x7171 || len(msg.Answers) != 0 {
		t.Fatalf("the HTTPS query got ID %#x and %d answers", msg.ID, len(msg.Answers))
	}
	upstream.silent(t)
	if got := client.questions(); len(got) != 0 {
		t.Fatalf("System DNS was asked %v", got)
	}
}

// A UDP asker takes 512 bytes without EDNS: a longer answer from the network goes as its header
// and question with the truncated bit, so the asker asks again over TCP, where it gets it all.
func TestALongSystemDNSAnswerIsTruncatedForUDP(t *testing.T) {
	client := &systemClient{answer: func(query []byte) ([]byte, bool) {
		reply := txtReply(query, 20)
		reply[0], reply[1] = query[0], query[1]
		return reply, true
	}}
	h := &Handler{client: client, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Direct}}}
	query := systemQueryFor("git.internal.lan.", dnsmessage.TypeTXT, 0x0102)
	var msg dnsmessage.Message
	common.Must(msg.Unpack(answerFor(t, h, net.Network_UDP, query)))
	if !msg.Truncated || len(msg.Answers) != 0 || msg.ID != 0x0102 || len(msg.Questions) != 1 {
		t.Fatalf("over UDP: truncated %v, %d answers, ID %#x", msg.Truncated, len(msg.Answers), msg.ID)
	}
	common.Must(msg.Unpack(answerFor(t, h, net.Network_TCP, query)))
	if msg.Truncated || len(msg.Answers) != 20 || msg.ID != 0x0102 {
		t.Fatalf("over TCP: truncated %v, %d answers, ID %#x", msg.Truncated, len(msg.Answers), msg.ID)
	}
}

func TestOnlyOneQuestionMayGoToSystemDNS(t *testing.T) {
	client := &systemClient{answer: func([]byte) ([]byte, bool) { return nil, false }}
	_, upstream, link := systemHandler(t, client)
	var q dnsmessage.Message
	common.Must(q.Unpack(systemQueryFor("git.internal.lan.", dnsmessage.TypeTXT, 0x4050)))
	other := q.Questions[0]
	other.Name = dnsmessage.MustNewName("unlisted.example.")
	q.Questions = append(q.Questions, other)
	query, err := q.Pack()
	common.Must(err)
	link.send(query)
	if got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatal("ordinary forwarding changed")
	}
	if got := client.questions(); len(got) != 0 {
		t.Fatalf("system received multiple questions: %v", got)
	}
}

func TestInvalidHijackedAddressQuestionsAreRejectedBeforeLookup(t *testing.T) {
	client := &systemClient{staticClient: staticClient{ips: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}}}
	h := &Handler{client: client, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Hijack}}}
	for _, qt := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		for _, invalid := range []string{"class", "opcode", "multiple", "response"} {
			var msg dnsmessage.Message
			common.Must(msg.Unpack(systemQueryFor("git.internal.lan.", qt, 10)))
			switch invalid {
			case "class":
				msg.Questions[0].Class = dnsmessage.ClassCHAOS
			case "opcode":
				msg.OpCode = 2
			case "multiple":
				msg.Questions = append(msg.Questions, msg.Questions[0])
			case "response":
				msg.Response = true
			}
			wire, err := msg.Pack()
			common.Must(err)
			var reply dnsmessage.Message
			common.Must(reply.Unpack(answerFor(t, h, net.Network_UDP, wire)))
			if reply.RCode != dnsmessage.RCodeFormatError || len(reply.Answers) != 0 {
				t.Errorf("%s %s: got %v, %d answers", qt, invalid, reply.RCode, len(reply.Answers))
			}
		}
	}
}

// A static alias can be outside the scope even though its target uses System DNS.
type aliasSystemClient struct{ *systemClient }

func (c aliasSystemClient) LookupIP(name string, option dns.IPOption) ([]net.IP, uint32, error) {
	if strings.TrimSuffix(name, ".") == "alias.example" {
		name = "git.internal.lan."
	}
	if c.UsesSystemDNS(name) {
		c.SystemExchange(context.Background(), name, systemQueryFor(name, dnsmessage.TypeA, 10))
	}
	return c.staticClient.LookupIP(name, option)
}

func TestMalformedAliasDoesNotReachSystemDNS(t *testing.T) {
	client := aliasSystemClient{&systemClient{answer: func([]byte) ([]byte, bool) { return nil, false }}}
	h := &Handler{client: client, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Hijack}}}
	query := systemQueryFor("alias.example.", dnsmessage.TypeA, 10)
	query[2] |= 0x10 // nonstandard opcode
	var reply dnsmessage.Message
	common.Must(reply.Unpack(answerFor(t, h, net.Network_UDP, query)))
	if got := client.questions(); len(got) != 0 || reply.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("malformed alias: system queries %v, reply %v", got, reply.RCode)
	}
	query[2] &^= 0x10
	answerFor(t, h, net.Network_UDP, query)
	if got := client.questions(); len(got) != 1 || got[0] != "git.internal.lan." {
		t.Fatalf("valid alias: system queries %v", got)
	}
}
