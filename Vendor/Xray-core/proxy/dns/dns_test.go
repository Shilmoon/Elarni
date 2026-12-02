package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/dns/dnsmessage"
)

type staticClient struct {
	ips []net.IP
	err error
}

func (staticClient) Type() interface{} { return dns.ClientType() }
func (staticClient) Start() error      { return nil }
func (staticClient) Close() error      { return nil }
func (c staticClient) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	return c.ips, 60, c.err
}

type capturedMessages chan *buf.Buffer

func (c capturedMessages) WriteMessage(b *buf.Buffer) error {
	c <- b
	return nil
}

// Elarni: a lookup that failed for any reason but an rcode or an empty answer (every resolver timed
// out, the proxy was down) got no reply at all, so the app's stub resolver waited out its own
// timeout, often 5 s, before it tried again or failed over.
func TestHijackedQueriesAlwaysGetAnAnswer(t *testing.T) {
	for _, c := range []struct {
		name    string
		qType   dnsmessage.Type
		client  staticClient
		rCode   dnsmessage.RCode
		answers int
	}{
		{"resolvers timed out", dnsmessage.TypeA, staticClient{err: errors.New("returning nil for domain example.test").Base(errors.New("record not found"))}, dnsmessage.RCodeServerFailure, 0},
		{"NXDOMAIN", dnsmessage.TypeA, staticClient{err: errors.New("returning nil for domain example.test").Base(dns.RCodeError(dnsmessage.RCodeNameError))}, dnsmessage.RCodeNameError, 0},
		{"no records of this type", dnsmessage.TypeA, staticClient{err: dns.ErrEmptyResponse}, dnsmessage.RCodeSuccess, 0},
		// With queryStrategy UseIPv4 every AAAA query ends here: empty, not failed, so apps use the A answer.
		{"AAAA when only IPv4 is used", dnsmessage.TypeAAAA, staticClient{err: dns.ErrEmptyResponse}, dnsmessage.RCodeSuccess, 0},
		{"answered", dnsmessage.TypeA, staticClient{ips: []net.IP{net.ParseIP("192.0.2.1")}}, dnsmessage.RCodeSuccess, 1},
	} {
		messages := make(capturedMessages, 1)
		timer := signal.CancelAfterInactivity(context.Background(), func() {}, time.Minute)
		(&Handler{client: c.client}).handleIPQuery(7, c.qType, "example.test.", "", dnsAsker{}, messages, timer, 512)
		timer.SetTimeout(0)
		select {
		case b := <-messages:
			var msg dnsmessage.Message
			common.Must(msg.Unpack(b.Bytes()))
			if msg.ID != 7 || msg.RCode != c.rCode || len(msg.Answers) != c.answers || len(msg.Questions) != 1 {
				t.Errorf("%s: id %d rcode %v with %d answers and %d questions, want id 7 rcode %v with %d answers",
					c.name, msg.ID, msg.RCode, len(msg.Answers), len(msg.Questions), c.rCode, c.answers)
			}
		default:
			t.Errorf("%s: no answer", c.name)
		}
	}
}

// failingFirst fails its first lookups and answers the ones after: the resolver behind a server
// that went silent, then behind the one the traffic moved to.
type failingFirst struct {
	staticClient
	failures, lookups *int
}

func (c failingFirst) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	if *c.lookups++; *c.lookups <= *c.failures {
		return nil, 0, errors.New("returning nil for domain example.test").Base(errors.New("record not found"))
	}
	return c.ips, 60, nil
}

// Elarni: a lookup fails while the server in use is failing, seconds before the core moves the traffic
// to another one. Its SERVFAIL was the last word on the name for about a minute: macOS keeps a failed
// answer that long, so the name stayed dead after everything else worked again. What OnFailedLookup
// set says whether the traffic moved; the lookup is then made once more and its answer sent.
func TestALookupThatFailedIsMadeAgainOnceTheTrafficMoved(t *testing.T) {
	answer := func(client dns.Client) dnsmessage.Message {
		t.Helper()
		messages := make(capturedMessages, 1)
		timer := signal.CancelAfterInactivity(context.Background(), func() {}, time.Minute)
		(&Handler{client: client}).handleIPQuery(7, dnsmessage.TypeA, "example.test.", "", dnsAsker{}, messages, timer, 512)
		timer.SetTimeout(0)
		var msg dnsmessage.Message
		select {
		case b := <-messages:
			common.Must(msg.Unpack(b.Bytes()))
		default:
			t.Fatal("no answer")
		}
		return msg
	}
	address := staticClient{ips: []net.IP{net.ParseIP("192.0.2.1")}}
	for _, c := range []struct {
		name     string
		moved    bool
		failures int
		rCode    dnsmessage.RCode
		lookups  int
	}{
		{"the traffic moved", true, 1, dnsmessage.RCodeSuccess, 2},
		{"the traffic stayed", false, 1, dnsmessage.RCodeServerFailure, 1},
		// One more try, not a loop: the server it moved to may fail the lookup too.
		{"the traffic moved and the lookup fails again", true, 2, dnsmessage.RCodeServerFailure, 2},
	} {
		lookups, asked, before := 0, time.Time{}, time.Now()
		forget := OnFailedLookup(func(at time.Time) bool {
			asked = at
			return c.moved
		})
		msg := answer(failingFirst{address, &c.failures, &lookups})
		forget()
		if msg.RCode != c.rCode || lookups != c.lookups || len(msg.Answers) != map[bool]int{true: 1}[c.rCode == dnsmessage.RCodeSuccess] {
			t.Errorf("%s: rcode %v with %d answers after %d lookups, want %v after %d", c.name, msg.RCode, len(msg.Answers), lookups, c.rCode, c.lookups)
		}
		if asked.Before(before) || asked.After(time.Now()) {
			t.Errorf("%s: asked about a lookup made at %v, not at its own time", c.name, asked)
		}
	}
	// An answer, an empty one and a name that does not exist are not failures: nothing is asked.
	forget := OnFailedLookup(func(time.Time) bool {
		t.Error("asked about a lookup that did not fail")
		return true
	})
	for _, client := range []staticClient{address, {err: dns.ErrEmptyResponse},
		{err: errors.New("returning nil for domain example.test").Base(dns.RCodeError(dnsmessage.RCodeNameError))}} {
		answer(client)
	}
	forget()
	// Taken off, it is asked no more; an older one's forget leaves a newer one in place.
	failures, lookups := 1, 0
	if msg := answer(failingFirst{address, &failures, &lookups}); msg.RCode != dnsmessage.RCodeServerFailure || lookups != 1 {
		t.Errorf("with nothing set: rcode %v after %d lookups", msg.RCode, lookups)
	}
	older := OnFailedLookup(func(time.Time) bool { return false })
	newer := OnFailedLookup(func(time.Time) bool { return true })
	older()
	lookups = 0
	if msg := answer(failingFirst{address, &failures, &lookups}); msg.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("an older selector's end took the newer one's off: rcode %v", msg.RCode)
	}
	newer()
}

type udpDialer struct{ upstream *net.UDPAddr }

func (d udpDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return net.DialUDP("udp", nil, d.upstream)
}
func (udpDialer) DestIpAddress() net.IP                                 { return nil }
func (udpDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

type capturedWrites chan buf.MultiBuffer

func (c capturedWrites) WriteMultiBuffer(mb buf.MultiBuffer) error {
	c <- mb
	return nil
}

// The response side now reads only after a query dialed upstream; a query sent upstream must still
// get the upstream's reply back.
func TestQueriesSentUpstreamGetTheUpstreamReply(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	defer upstream.Close()
	go func() {
		packet := make([]byte, 512)
		n, from, err := upstream.ReadFromUDP(packet)
		if err == nil {
			upstream.WriteToUDP(append([]byte("reply:"), packet[:n]...), from)
		}
	}()
	h := &Handler{client: staticClient{}, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Direct}}}
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	defer writer.Close()
	replies := make(capturedWrites, 1)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
	go h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, udpDialer{upstream.LocalAddr().(*net.UDPAddr)})
	query := testQuery()
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, query)))
	select {
	case mb := <-replies:
		if got := mb.String(); got != "reply:"+string(query) {
			t.Fatalf("reply %q, want the upstream's", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reply from upstream")
	}
}

func testQuery() []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}))
	query, err := builder.Finish()
	common.Must(err)
	return query
}

type oneQueryReader struct{ query []byte }

func (r *oneQueryReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.query == nil {
		return nil, io.EOF
	}
	b := buf.New()
	b.Write(r.query)
	r.query = nil
	return buf.MultiBuffer{b}, nil
}

// queryFor is an A or AAAA query for example.test. that announces ednsSize in an OPT record, or
// carries none when ednsSize is 0.
func queryFor(qType dnsmessage.Type, ednsSize int) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionDesired: true})
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.test."), Type: qType, Class: dnsmessage.ClassINET}))
	if ednsSize != 0 {
		common.Must(builder.StartAdditionals())
		var opt dnsmessage.ResourceHeader
		common.Must(opt.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, false))
		common.Must(builder.OPTResource(opt, dnsmessage.OPTResource{}))
	}
	query, err := builder.Finish()
	common.Must(err)
	return query
}

// answerFor sends query to h on a flow of its own, as an app's stub resolver does over network,
// and returns the answer without its TCP length.
func answerFor(t *testing.T, h *Handler, network net.Network, query []byte) []byte {
	t.Helper()
	target := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
	if network == net.Network_TCP {
		target = net.TCPDestination(net.ParseAddress("192.0.2.53"), 53)
		query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
	}
	replies := make(capturedWrites, 1)
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
	go h.Process(ctx, &transport.Link{Reader: &oneQueryReader{query: query}, Writer: replies}, nil)
	select {
	case mb := <-replies:
		answer := []byte(mb.String())
		buf.ReleaseMulti(mb)
		if network == net.Network_TCP {
			if len(answer) < 2 || int(binary.BigEndian.Uint16(answer)) != len(answer)-2 {
				t.Fatalf("TCP answer of %d bytes does not match its length", len(answer))
			}
			answer = answer[2:]
		}
		return answer
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
		return nil
	}
}

// Elarni: every address went into one UDP answer of up to 8 KiB, but a stub resolver takes 512
// bytes, or the EDNS size it announces, so a name with about 30 or more addresses got an answer
// the asker dropped or cut.
func TestUDPAnswersKeepTheAddressesThatFitWhatTheAskerTakes(t *testing.T) {
	ipv4, ipv6 := make([]net.IP, 60), make([]net.IP, 60)
	for i := range 60 {
		ipv4[i] = net.ParseIP(fmt.Sprintf("198.51.100.%d", i+1))
		ipv6[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x", i+1))
	}
	for _, c := range []struct {
		name     string
		network  net.Network
		qType    dnsmessage.Type
		ednsSize int
		limit    int // 0: every address
	}{
		{"60 A records without EDNS", net.Network_UDP, dnsmessage.TypeA, 0, 512},
		{"60 A records with EDNS 1232", net.Network_UDP, dnsmessage.TypeA, 1232, 0}, // 990 bytes
		{"60 AAAA records with EDNS 1232", net.Network_UDP, dnsmessage.TypeAAAA, 1232, 1232},
		{"EDNS above 1232 counts as 1232", net.Network_UDP, dnsmessage.TypeAAAA, 4096, 1232},
		{"EDNS below 512 counts as 512", net.Network_UDP, dnsmessage.TypeA, 100, 512},
		{"60 A records over TCP", net.Network_TCP, dnsmessage.TypeA, 0, 0},
		{"60 AAAA records over TCP", net.Network_TCP, dnsmessage.TypeAAAA, 1232, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			ips, recordSize := ipv4, 16
			if c.qType == dnsmessage.TypeAAAA {
				ips, recordSize = ipv6, 28
			}
			h := &Handler{client: staticClient{ips: ips}, timeout: time.Minute}
			answer := answerFor(t, h, c.network, queryFor(c.qType, c.ednsSize))
			var msg dnsmessage.Message
			if err := msg.Unpack(answer); err != nil {
				t.Fatalf("answer of %d bytes does not parse: %v", len(answer), err)
			}
			if msg.ID != 9 || msg.RCode != dnsmessage.RCodeSuccess || msg.Truncated || len(msg.Questions) != 1 {
				t.Fatalf("id %d rcode %v truncated %t with %d questions", msg.ID, msg.RCode, msg.Truncated, len(msg.Questions))
			}
			for i, record := range msg.Answers {
				var got net.IP
				switch body := record.Body.(type) {
				case *dnsmessage.AResource:
					got = body.A[:]
				case *dnsmessage.AAAAResource:
					got = body.AAAA[:]
				}
				if !got.Equal(ips[i]) {
					t.Fatalf("answer %d is %v, want %v: the addresses in their order", i, got, ips[i])
				}
			}
			n := len(msg.Answers)
			if c.limit == 0 {
				if n != len(ips) {
					t.Fatalf("%d of %d addresses in %d bytes, want all", n, len(ips), len(answer))
				}
				return
			}
			if len(answer) > c.limit || n == 0 || n >= len(ips) {
				t.Fatalf("%d of %d addresses in %d bytes, want some within %d bytes", n, len(ips), len(answer), c.limit)
			}
			if len(answer)+recordSize <= c.limit {
				t.Fatalf("%d addresses in %d bytes leave room for another within %d", n, len(answer), c.limit)
			}
		})
	}
}

// Elarni: an answer larger than one 8 KiB buffer was dropped with a log line, so a TCP asker for a
// name with about 290 or more addresses waited out its own timeout. Over TCP the whole answer goes
// out, and only one larger than the 65535 bytes that TCP's length counts keeps the addresses that fit.
func TestTCPAnswersLargerThanABufferAreSentWhole(t *testing.T) {
	ips := make([]net.IP, 2400)
	for i := range ips {
		ips[i] = net.ParseIP(fmt.Sprintf("2001:db8::%x:%x", i/256, i%256))
	}
	for _, c := range []struct {
		name  string
		count int
		whole bool
	}{
		{"400 AAAA records, about 11 KiB", 400, true},
		{"2400 AAAA records, about 66 KiB", 2400, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := &Handler{client: staticClient{ips: ips[:c.count]}, timeout: time.Minute}
			answer := answerFor(t, h, net.Network_TCP, queryFor(dnsmessage.TypeAAAA, 0))
			var msg dnsmessage.Message
			if err := msg.Unpack(answer); err != nil {
				t.Fatalf("answer of %d bytes does not parse: %v", len(answer), err)
			}
			if msg.ID != 9 || msg.RCode != dnsmessage.RCodeSuccess || msg.Truncated {
				t.Fatalf("id %d rcode %v truncated %t", msg.ID, msg.RCode, msg.Truncated)
			}
			for i, record := range msg.Answers {
				if got := net.IP(record.Body.(*dnsmessage.AAAAResource).AAAA[:]); !got.Equal(ips[i]) {
					t.Fatalf("answer %d is %v, want %v: the addresses in their order", i, got, ips[i])
				}
			}
			n := len(msg.Answers)
			if c.whole {
				if n != c.count || len(answer) <= buf.Size {
					t.Fatalf("%d of %d addresses in %d bytes, want all in more than %d", n, c.count, len(answer), buf.Size)
				}
				return
			}
			if n == 0 || n >= c.count || len(answer) > 65535 || len(answer)+28 <= 65535 {
				t.Fatalf("%d of %d addresses in %d bytes, want as many as fit within 65535", n, c.count, len(answer))
			}
		})
	}
}

// A short answer is the message the handler always sent: same header, question and records.
func TestShortAnswersAreUnchanged(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2"), net.ParseIP("192.0.2.3")}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 9, RecursionAvailable: true, RecursionDesired: true, Response: true, Authoritative: true})
	builder.EnableCompression()
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.test."), Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA}))
	common.Must(builder.StartAnswers())
	for _, ip := range ips {
		var r dnsmessage.AResource
		copy(r.A[:], ip.To4())
		common.Must(builder.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Class: dnsmessage.ClassINET, TTL: 60}, r))
	}
	want, err := builder.Finish()
	common.Must(err)
	h := &Handler{client: staticClient{ips: ips}, timeout: time.Minute}
	for _, network := range []net.Network{net.Network_UDP, net.Network_TCP} {
		for _, ednsSize := range []int{0, 1232} {
			if got := answerFor(t, h, network, queryFor(dnsmessage.TypeA, ednsSize)); !bytes.Equal(got, want) {
				t.Errorf("%v with EDNS size %d: answer %x, want %x", network, ednsSize, got, want)
			}
		}
	}
}

// One app query answered from the local resolver, on a flow of its own as stub resolvers send them.
func BenchmarkLocallyAnsweredQueryFlow(b *testing.B) {
	query := testQuery()
	h := &Handler{client: staticClient{ips: []net.IP{net.ParseIP("192.0.2.1")}}, timeout: time.Minute}
	log.ReplaceWithSeverityLogger(log.Severity_Warning) // the app's default level
	b.ReportAllocs()
	for b.Loop() {
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
		link := &transport.Link{Reader: &oneQueryReader{query: query}, Writer: buf.Discard}
		h.Process(ctx, link, nil) // ends with the flow's canceled context, as every flow does
	}
}
