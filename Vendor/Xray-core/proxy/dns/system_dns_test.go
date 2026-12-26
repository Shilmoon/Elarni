package dns

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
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

func systemHandler(t *testing.T, client *systemClient) (*Handler, *resolver, *resolverLink) {
	t.Helper()
	upstream := newResolver(t)
	tunnel := newTunnel(client, client)
	h := &Handler{
		client: client, timeout: time.Minute, pinner: tunnel,
		rewriteServer: upstream.destination(),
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
	link.send(namedQuery(0x4242, "git.internal.lan.", dnsmessage.TypeTXT))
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
	query := namedQuery(0x5151, "_ssh._tcp.git.internal.lan.", dnsmessage.TypeSRV)
	link.send(query)
	if _, got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatalf("the name server was sent % x, the query was % x", got, query)
	}
	if got := client.questions(); len(got) != 1 || got[0] != "_ssh._tcp.git.internal.lan." {
		t.Fatalf("System DNS was asked %v", got)
	}
}

func TestAQueryForANameNotListedNeverReachesSystemDNS(t *testing.T) {
	client := &systemClient{answer: func(query []byte) ([]byte, bool) { return txtReply(query, 1), true }}
	_, upstream, link := systemHandler(t, client)
	query := namedQuery(0x6161, "example.com.", dnsmessage.TypeTXT)
	link.send(query)
	if _, got := upstream.query(t); !bytes.Equal(got, query) {
		t.Fatalf("the name server was sent % x, the query was % x", got, query)
	}
	query = namedQuery(0x6162, "internal.lan.", dnsmessage.TypeTXT)
	link.send(query)
	if _, got := upstream.query(t); !bytes.Equal(got, query) {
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
	link.send(namedQuery(0x7171, "git.internal.lan.", dnsmessage.TypeHTTPS))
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
	query := namedQuery(0x0102, "git.internal.lan.", dnsmessage.TypeTXT)
	var msg dnsmessage.Message
	common.Must(msg.Unpack(answerFor(t, h, net.Network_UDP, query, nil)))
	if !msg.Truncated || len(msg.Answers) != 0 || msg.ID != 0x0102 || len(msg.Questions) != 1 {
		t.Fatalf("over UDP: truncated %v, %d answers, ID %#x", msg.Truncated, len(msg.Answers), msg.ID)
	}
	common.Must(msg.Unpack(answerFor(t, h, net.Network_TCP, query, nil)))
	if msg.Truncated || len(msg.Answers) != 20 || msg.ID != 0x0102 {
		t.Fatalf("over TCP: truncated %v, %d answers, ID %#x", msg.Truncated, len(msg.Answers), msg.ID)
	}
}

func TestOnlyOneQuestionMayGoToSystemDNS(t *testing.T) {
	client := &systemClient{answer: func([]byte) ([]byte, bool) { return nil, false }}
	_, upstream, link := systemHandler(t, client)
	var q dnsmessage.Message
	common.Must(q.Unpack(namedQuery(0x4050, "git.internal.lan.", dnsmessage.TypeTXT)))
	other := q.Questions[0]
	other.Name = dnsmessage.MustNewName("unlisted.example.")
	q.Questions = append(q.Questions, other)
	query, err := q.Pack()
	common.Must(err)
	link.send(query)
	if _, got := upstream.query(t); !bytes.Equal(got, query) {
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
			common.Must(msg.Unpack(namedQuery(10, "git.internal.lan.", qt)))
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
			common.Must(reply.Unpack(answerFor(t, h, net.Network_UDP, wire, nil)))
			if reply.RCode != dnsmessage.RCodeFormatError || len(reply.Answers) != 0 {
				t.Errorf("%s %s: got %v, %d answers", qt, invalid, reply.RCode, len(reply.Answers))
			}
		}
	}
}

// A static alias can be outside the scope even though its target uses System DNS.
type aliasSystemClient struct{ *systemClient }

func (c aliasSystemClient) LookupIP(ctx context.Context, name string, option dns.IPOption) ([]net.IP, uint32, error) {
	if strings.TrimSuffix(name, ".") == "alias.example" {
		name = "git.internal.lan."
	}
	if c.UsesSystemDNS(name) {
		c.SystemExchange(ctx, name, namedQuery(10, name, dnsmessage.TypeA))
	}
	return c.staticClient.LookupIP(ctx, name, option)
}

func TestMalformedAliasDoesNotReachSystemDNS(t *testing.T) {
	client := aliasSystemClient{&systemClient{answer: func([]byte) ([]byte, bool) { return nil, false }}}
	h := &Handler{client: client, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Hijack}}}
	query := namedQuery(10, "alias.example.", dnsmessage.TypeA)
	query[2] |= 0x10 // nonstandard opcode
	var reply dnsmessage.Message
	common.Must(reply.Unpack(answerFor(t, h, net.Network_UDP, query, nil)))
	if got := client.questions(); len(got) != 0 || reply.RCode != dnsmessage.RCodeFormatError {
		t.Fatalf("malformed alias: system queries %v, reply %v", got, reply.RCode)
	}
	query[2] &^= 0x10
	answerFor(t, h, net.Network_UDP, query, nil)
	if got := client.questions(); len(got) != 1 || got[0] != "git.internal.lan." {
		t.Fatalf("valid alias: system queries %v", got)
	}
}
