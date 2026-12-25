package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	gonet "net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	dns_proto "github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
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
		(&Handler{client: c.client}).answerIPQuery(context.Background(), context.Background(), 7, c.qType, "example.test.", "", dnsAsker{}, messages, timer, 512)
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
		(&Handler{client: client}).answerIPQuery(context.Background(), context.Background(), 7, dnsmessage.TypeA, "example.test.", "", dnsAsker{}, messages, timer, 512)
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
	return namedQuery(1, "example.test.", dnsmessage.TypeA)
}

func namedQuery(id uint16, name string, qType dnsmessage.Type) []byte {
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	common.Must(builder.StartQuestions())
	common.Must(builder.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: qType, Class: dnsmessage.ClassINET}))
	query, err := builder.Finish()
	common.Must(err)
	return query
}

// scopedClient is a DNS client whose domain rules give voice.test the server scoped.
type scopedClient struct {
	staticClient
	scoped net.Destination
}

func (c scopedClient) ServerFor(domain string) (net.Destination, bool) {
	return c.scoped, domain == "voice.test."
}

// failingDialer fails every dial to unreachable, and reports it, and dials the others as udpDialer.
type failingDialer struct {
	udpDialer
	unreachable net.Destination
	failed      chan net.Destination
}

func (d failingDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if dest == d.unreachable {
		d.failed <- dest
		return nil, errors.New("unreachable")
	}
	return d.udpDialer.Dial(ctx, dest)
}

// Elarni: a query for a name that the domain rules give a server of its own goes to that server; when
// it cannot be reached the query is lost, as it would be on the way there, but the asker's other
// queries on the same flow still get their answers, and the next one for that server tries again.
func TestAScopedServerThatCannotBeDialedLeavesTheFlowOpen(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	defer upstream.Close()
	go func() {
		packet := make([]byte, 512)
		for {
			n, from, err := upstream.ReadFromUDP(packet)
			if err != nil {
				return
			}
			upstream.WriteToUDP(append([]byte("reply:"), packet[:n]...), from)
		}
	}()
	scoped := net.UDPDestination(net.ParseAddress("192.0.2.70"), 53)
	h := &Handler{client: scopedClient{scoped: scoped}, timeout: time.Minute, rules: []*DNSRule{{action: RuleAction_Direct}}}
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 4)
	dialer := failingDialer{udpDialer{upstream.LocalAddr().(*net.UDPAddr)}, scoped, make(chan net.Destination, 4)}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, dialer) }()
	dialFails := func(what string) {
		t.Helper()
		select {
		case <-dialer.failed:
		case err := <-done:
			t.Fatalf("%s: the flow ended: %v", what, err)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the scoped server was never dialed", what)
		}
	}

	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(1, "voice.test.", dnsmessage.TypeSRV))))
	dialFails("first query for the scoped server")
	query := namedQuery(2, "example.test.", dnsmessage.TypeSRV)
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, query)))
	select {
	case mb := <-replies:
		if got := mb.String(); got != "reply:"+string(query) {
			t.Fatalf("reply %q, want the default upstream's", got)
		}
		buf.ReleaseMulti(mb)
	case err := <-done:
		t.Fatalf("the flow ended: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("no reply from the default upstream")
	}
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(3, "voice.test.", dnsmessage.TypeSRV))))
	dialFails("next query for the scoped server")

	writer.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the flow did not end with its asker")
	}
}

// hangingScopedDialer blocks every dial to hanging until ctx is canceled, and dials everything else via udpDialer.
type hangingScopedDialer struct {
	udpDialer
	hanging  net.Destination
	started  chan struct{}
	canceled chan struct{}
}

func (d hangingScopedDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if dest == d.hanging {
		d.started <- struct{}{}
		<-ctx.Done()
		d.canceled <- struct{}{}
		return nil, ctx.Err()
	}
	return d.udpDialer.Dial(ctx, dest)
}

// Elarni: a scoped server whose dial hangs must not block the request loop from reading and
// answering hijacked A/AAAA or default-upstream queries on the same flow.
func TestHangingScopedDialDoesNotBlockOtherQueriesOnSameFlow(t *testing.T) {
	upstream, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	defer upstream.Close()
	go func() {
		packet := make([]byte, 512)
		for {
			n, from, err := upstream.ReadFromUDP(packet)
			if err != nil {
				return
			}
			upstream.WriteToUDP(append([]byte("reply:"), packet[:n]...), from)
		}
	}()

	scoped := net.TCPDestination(net.ParseAddress("192.0.2.70"), 5300)
	h := &Handler{
		client:  scopedClient{staticClient: staticClient{ips: []net.IP{net.ParseIP("192.0.2.99")}}, scoped: scoped},
		timeout: time.Minute,
		rules: []*DNSRule{
			{action: RuleAction_Hijack, qTypes: []uint16{uint16(dnsmessage.TypeA)}},
			{action: RuleAction_Direct},
		},
	}
	reader, writer := pipe.New(pipe.WithoutSizeLimit())
	replies := make(capturedWrites, 4)
	dialer := hangingScopedDialer{
		udpDialer: udpDialer{upstream.LocalAddr().(*net.UDPAddr)},
		hanging:   scoped,
		started:   make(chan struct{}, 1),
		canceled:  make(chan struct{}, 1),
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)}})
	done := make(chan error, 1)
	go func() { done <- h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, dialer) }()

	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(1, "voice.test.", dnsmessage.TypeSRV))))
	select {
	case <-dialer.started:
	case <-time.After(5 * time.Second):
		t.Fatal("scoped dial never started")
	}

	// While the scoped dial hangs, send a hijacked A query and a default-upstream SRV query.
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, namedQuery(2, "example.test.", dnsmessage.TypeA))))
	select {
	case mb := <-replies:
		var msg dnsmessage.Message
		common.Must(msg.Unpack([]byte(mb.String())))
		buf.ReleaseMulti(mb)
		if msg.ID != 2 || len(msg.Answers) != 1 {
			t.Fatalf("hijacked A reply: id %d answers %d, want id 2 with 1 answer", msg.ID, len(msg.Answers))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hijacked A query was blocked by hanging scoped dial")
	}

	defaultQuery := namedQuery(3, "other.test.", dnsmessage.TypeSRV)
	common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, defaultQuery)))
	select {
	case mb := <-replies:
		got := mb.String()
		buf.ReleaseMulti(mb)
		if got != "reply:"+string(defaultQuery) {
			t.Fatalf("default reply %q, want upstream's", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("default-upstream query was blocked by hanging scoped dial")
	}

	writer.Close()
	select {
	case <-dialer.canceled:
	case <-time.After(5 * time.Second):
		t.Fatal("hanging scoped dial was not canceled when flow closed")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("flow did not finish after writer closed")
	}
}

type tcpScopedDialer struct {
	target net.Destination
	addr   string
}

func (d tcpScopedDialer) Dial(_ context.Context, dest net.Destination) (stat.Connection, error) {
	if dest != d.target {
		return nil, errors.New("unexpected dest: ", dest)
	}
	return net.Dial("tcp", d.addr)
}
func (tcpScopedDialer) DestIpAddress() net.IP                                 { return nil }
func (tcpScopedDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// Elarni: when a UDP asker's query is forwarded to a tcp:// scoped server and the TCP answer
// exceeds the asker's UDP limit (512 or EDNS, capped at 1232), the handler replies with TC=1 so
// the stub retries over TCP instead of dropping an oversized UDP datagram.
func TestUDPTCPScopedOversizedAnswerIsTruncated(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var size uint16
					if binary.Read(conn, binary.BigEndian, &size) != nil {
						return
					}
					raw := make([]byte, size)
					if _, err := io.ReadFull(conn, raw); err != nil {
						return
					}
					var q dnsmessage.Message
					if q.Unpack(raw) != nil || len(q.Questions) != 1 {
						return
					}
					var answers []dnsmessage.Resource
					if q.Questions[0].Type == dnsmessage.TypeTXT {
						chunk := string(bytes.Repeat([]byte("a"), 200))
						count := 15 // ~3000 bytes
						if q.ID == 10 {
							count = 1 // small answer that fits in 512 bytes
						}
						for range count {
							answers = append(answers, dnsmessage.Resource{
								Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
								Body:   &dnsmessage.TXTResource{TXT: []string{chunk}},
							})
						}
					}
					reply, err := (&dnsmessage.Message{
						Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionDesired: true, RecursionAvailable: true},
						Questions: q.Questions,
						Answers:   answers,
					}).Pack()
					if err != nil {
						return
					}
					conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
				}
			}(c)
		}
	}()

	scoped := net.TCPDestination(net.ParseAddress("192.0.2.71"), 5300)
	h := &Handler{
		client:  scopedClient{scoped: scoped},
		timeout: time.Minute,
		rules:   []*DNSRule{{action: RuleAction_Direct}},
	}
	dialer := tcpScopedDialer{target: scoped, addr: ln.Addr().String()}

	makeTXTQuery := func(id uint16, ednsSize int) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
		common.Must(b.StartQuestions())
		common.Must(b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("voice.test."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}))
		if ednsSize > 0 {
			common.Must(b.StartAdditionals())
			var opt dnsmessage.ResourceHeader
			common.Must(opt.SetEDNS0(ednsSize, dnsmessage.RCodeSuccess, false))
			common.Must(b.OPTResource(opt, dnsmessage.OPTResource{}))
		}
		out, err := b.Finish()
		common.Must(err)
		return out
	}

	exchange := func(network net.Network, query []byte) []byte {
		t.Helper()
		target := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
		if network == net.Network_TCP {
			target = net.TCPDestination(net.ParseAddress("192.0.2.53"), 53)
			query = append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)
		}
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		defer writer.Close()
		replies := make(capturedWrites, 1)
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: target}})
		go h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, dialer)
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, query)))
		select {
		case mb := <-replies:
			raw := []byte(mb.String())
			buf.ReleaseMulti(mb)
			if network == net.Network_TCP {
				if len(raw) < 2 || int(binary.BigEndian.Uint16(raw)) != len(raw)-2 {
					t.Fatalf("TCP answer length mismatch: %d bytes", len(raw))
				}
				raw = raw[2:]
			}
			return raw
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for reply")
			return nil
		}
	}

	// Oversized TCP answer to UDP asker with EDNS 1232 -> TC=1 within 1232 bytes.
	gotUDP := exchange(net.Network_UDP, makeTXTQuery(11, 1232))
	var msgUDP dnsmessage.Message
	common.Must(msgUDP.Unpack(gotUDP))
	if !msgUDP.Truncated || msgUDP.ID != 11 || len(gotUDP) > 1232 || len(msgUDP.Questions) != 1 {
		t.Fatalf("oversized UDP reply: len=%d truncated=%t id=%d questions=%d, want TC=1 within 1232 bytes", len(gotUDP), msgUDP.Truncated, msgUDP.ID, len(msgUDP.Questions))
	}

	// Small TCP answer to UDP asker -> delivered whole, TC=0.
	gotSmall := exchange(net.Network_UDP, makeTXTQuery(10, 0))
	var msgSmall dnsmessage.Message
	common.Must(msgSmall.Unpack(gotSmall))
	if msgSmall.Truncated || msgSmall.ID != 10 || len(msgSmall.Answers) != 1 {
		t.Fatalf("small UDP reply: truncated=%t id=%d answers=%d, want TC=0 with 1 answer", msgSmall.Truncated, msgSmall.ID, len(msgSmall.Answers))
	}

	// Oversized TCP answer to TCP asker -> delivered whole, TC=0.
	gotTCP := exchange(net.Network_TCP, makeTXTQuery(12, 1232))
	var msgTCP dnsmessage.Message
	common.Must(msgTCP.Unpack(gotTCP))
	if msgTCP.Truncated || msgTCP.ID != 12 || len(msgTCP.Answers) != 15 {
		t.Fatalf("TCP reply: truncated=%t id=%d answers=%d, want TC=0 with 15 answers", msgTCP.Truncated, msgTCP.ID, len(msgTCP.Answers))
	}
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

type pr21SystemObserverClient struct {
	localHits  atomic.Int32
	scopedDest net.Destination
}

func (*pr21SystemObserverClient) Type() interface{} { return dns.ClientType() }
func (*pr21SystemObserverClient) Start() error      { return nil }
func (*pr21SystemObserverClient) Close() error      { return nil }

func (c *pr21SystemObserverClient) LookupIP(domain string, opt dns.IPOption) ([]net.IP, uint32, error) {
	c.localHits.Add(1)
	return c.answer(opt), 60, nil
}

func (c *pr21SystemObserverClient) LookupIPContext(_ context.Context, _ string, opt dns.IPOption) ([]net.IP, uint32, error) {
	return c.answer(opt), 60, nil
}

func (*pr21SystemObserverClient) answer(opt dns.IPOption) []net.IP {
	if opt.IPv6Enable && !opt.IPv4Enable {
		return []net.IP{net.ParseIP("2001:db8::53")}
	}
	return []net.IP{net.ParseIP("198.51.100.53")}
}

func (*pr21SystemObserverClient) UsesSystemDNS(domain string) bool {
	return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(domain), "."), "corp.test")
}

func (c *pr21SystemObserverClient) SystemExchange(_ context.Context, _ string, _ []byte) ([]byte, bool) {
	c.localHits.Add(1)
	return nil, false
}

func (c *pr21SystemObserverClient) ServerFor(domain string) (net.Destination, bool) {
	if c.scopedDest.IsValid() && strings.HasPrefix(strings.ToLower(domain), "scoped.") {
		return c.scopedDest, true
	}
	return net.Destination{}, false
}

type pr21Dialer struct {
	udpAddr    *net.UDPAddr
	tcpAddr    *net.TCPAddr
	rejectUDP  bool
	forcedTags chan string
}

func (d *pr21Dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if d.forcedTags != nil {
		select {
		case d.forcedTags <- session.GetForcedOutboundTagFromContext(ctx):
		default:
		}
	}
	if dest.Network == net.Network_UDP {
		if d.rejectUDP {
			return nil, errors.New("UDP is not supported by HTTP outbound")
		}
		return net.DialUDP("udp", nil, d.udpAddr)
	}
	return net.DialTCP("tcp", nil, d.tcpAddr)
}

func (*pr21Dialer) DestIpAddress() net.IP                                 { return nil }
func (*pr21Dialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// PR 21 (F6): tests A, AAAA, HTTPS, SVCB, and TXT over BOTH UDP and TCP DNS ingress with a
// local/system DNS observer confirming ZERO protected names leak locally, plus controlled SERVFAIL
// on incompatible UDP forward (TCP-only exit) on both default and scoped upstreams.
func TestProtectedDNSOverUDPAndTCPIngressZeroLocalLeakAndControlledError(t *testing.T) {
	packTXTReply := func(raw []byte) []byte {
		var req dnsmessage.Message
		common.Must(req.Unpack(raw))
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: req.ID, Response: true, RecursionAvailable: true})
		common.Must(b.StartQuestions())
		common.Must(b.Question(req.Questions[0]))
		common.Must(b.StartAnswers())
		common.Must(b.TXTResource(
			dnsmessage.ResourceHeader{Name: req.Questions[0].Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
			dnsmessage.TXTResource{TXT: []string{"protected-ok"}},
		))
		out, err := b.Finish()
		common.Must(err)
		return out
	}

	udpSrv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpSrv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpSrv.WriteToUDP(packTXTReply(buf[:n]), from)
		}
	}()

	tcpSrv, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	common.Must(err)
	defer tcpSrv.Close()
	go func() {
		for {
			conn, err := tcpSrv.AcceptTCP()
			if err != nil {
				return
			}
			go func(c *net.TCPConn) {
				defer c.Close()
				for {
					var lenBuf [2]byte
					if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
						return
					}
					msg := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
					if _, err := io.ReadFull(c, msg); err != nil {
						return
					}
					rep := packTXTReply(msg)
					var outLen [2]byte
					binary.BigEndian.PutUint16(outLen[:], uint16(len(rep)))
					_, _ = c.Write(append(outLen[:], rep...))
				}
			}(conn)
		}
	}()

	protectedKey := routing.DNSContextKey{
		Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-group-0"},
		Member:          "elarni-policy-client-exit-a",
		OwnerGeneration: 1,
	}

	runQuery := func(t *testing.T, h *Handler, d *pr21Dialer, network net.Network, q []byte) dnsmessage.Message {
		t.Helper()
		reader, writer := pipe.New(pipe.WithoutSizeLimit())
		replies := make(capturedWrites, 4)
		target := net.UDPDestination(net.ParseAddress("192.0.2.53"), 53)
		wire := q
		if network == net.Network_TCP {
			target = net.TCPDestination(net.ParseAddress("192.0.2.53"), 53)
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(len(q)))
			wire = append(hdr[:], q...)
		}
		ctx := routing.ContextWithDNSContext(context.Background(), protectedKey)
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: target}})
		done := make(chan error, 1)
		go func() { done <- h.Process(ctx, &transport.Link{Reader: reader, Writer: replies}, d) }()
		common.Must(writer.WriteMultiBuffer(buf.MergeBytes(nil, wire)))
		var payload []byte
		select {
		case mb := <-replies:
			payload = []byte(mb.String())
			buf.ReleaseMulti(mb)
		case err := <-done:
			t.Fatalf("handler ended before reply: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for DNS reply")
		}
		writer.Close()
		<-done
		if network == net.Network_TCP {
			if len(payload) < 2 {
				t.Fatalf("short TCP DNS reply: %d bytes", len(payload))
			}
			payload = payload[2:]
		}
		var msg dnsmessage.Message
		common.Must(msg.Unpack(payload))
		return msg
	}

	rules := []*DNSRule{
		{action: RuleAction_Hijack, qTypes: []uint16{uint16(dnsmessage.TypeA), uint16(dnsmessage.TypeAAAA)}},
		{action: RuleAction_Return, qTypes: []uint16{64, 65}, rCode: dnsmessage.RCodeSuccess}, // SVCB=64, HTTPS=65
		{action: RuleAction_Direct},
	}

	for _, network := range []net.Network{net.Network_UDP, net.Network_TCP} {
		obs := &pr21SystemObserverClient{}
		h := &Handler{client: obs, timeout: time.Minute, rules: rules}
		dialer := &pr21Dialer{
			udpAddr:    udpSrv.LocalAddr().(*net.UDPAddr),
			tcpAddr:    tcpSrv.Addr().(*net.TCPAddr),
			forcedTags: make(chan string, 8),
		}

		// A and AAAA hijack via isolated F5 context; zero local/system hits.
		msgA := runQuery(t, h, dialer, network, namedQuery(1, "secret.corp.test.", dnsmessage.TypeA))
		if msgA.RCode != dnsmessage.RCodeSuccess || len(msgA.Answers) != 1 {
			t.Fatalf("%v A: rcode=%v answers=%d", network, msgA.RCode, len(msgA.Answers))
		}
		msgAAAA := runQuery(t, h, dialer, network, namedQuery(2, "secret.corp.test.", dnsmessage.TypeAAAA))
		if msgAAAA.RCode != dnsmessage.RCodeSuccess || len(msgAAAA.Answers) != 1 {
			t.Fatalf("%v AAAA: rcode=%v answers=%d", network, msgAAAA.RCode, len(msgAAAA.Answers))
		}

		// HTTPS (65) and SVCB (64) return empty NOERROR with zero upstream dial or local hit.
		for _, qt := range []dnsmessage.Type{dnsmessage.Type(65), dnsmessage.Type(64)} {
			msg := runQuery(t, h, dialer, network, namedQuery(3, "secret.corp.test.", qt))
			if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 0 {
				t.Fatalf("%v qType=%d: rcode=%v answers=%d", network, qt, msg.RCode, len(msg.Answers))
			}
		}

		// TXT forwards over pinned F5 egress (forcedOutboundTag == exit-a), NEVER local System DNS.
		msgTXT := runQuery(t, h, dialer, network, namedQuery(4, "secret.corp.test.", dnsmessage.TypeTXT))
		if msgTXT.RCode != dnsmessage.RCodeSuccess || len(msgTXT.Answers) != 1 {
			t.Fatalf("%v TXT: rcode=%v answers=%d", network, msgTXT.RCode, len(msgTXT.Answers))
		}
		if forced := <-dialer.forcedTags; forced != protectedKey.Member {
			t.Fatalf("%v TXT forcedOutboundTag = %q, want %q", network, forced, protectedKey.Member)
		}
		if obs.localHits.Load() != 0 {
			t.Fatalf("%v: protected name leaked to local/system DNS (%d hits)", network, obs.localHits.Load())
		}
	}

	// TCP-only exit rejecting UDP returns controlled SERVFAIL for both default and scoped forwards.
	for _, tc := range []struct {
		name   string
		domain string
		scoped net.Destination
	}{
		{"default-upstream", "secret.corp.test.", net.Destination{}},
		{"scoped-upstream", "scoped.corp.test.", net.UDPDestination(net.ParseAddress("192.0.2.77"), 53)},
	} {
		obs := &pr21SystemObserverClient{scopedDest: tc.scoped}
		h := &Handler{client: obs, timeout: time.Minute, rules: rules}
		dialer := &pr21Dialer{rejectUDP: true}
		msg := runQuery(t, h, dialer, net.Network_UDP, namedQuery(5, tc.domain, dnsmessage.TypeTXT))
		if msg.RCode != dnsmessage.RCodeServerFailure {
			t.Fatalf("%s on TCP-only UDP reject: rcode=%v, want SERVFAIL", tc.name, msg.RCode)
		}
		if obs.localHits.Load() != 0 {
			t.Fatalf("%s leaked to local/system DNS", tc.name)
		}
	}
}

// asyncDropDialer returns an in-memory TCP pipe whose server side reads answerCount queries and
// answers them, then reads one more query and closes the connection asynchronously without
// replying (Round 1 Finding 8).
type asyncDropDialer struct {
	answerCount int
}

func (*asyncDropDialer) DestIpAddress() net.IP                                 { return nil }
func (*asyncDropDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

var _ internet.Dialer = (*asyncDropDialer)(nil)

func (d *asyncDropDialer) Dial(_ context.Context, _ net.Destination) (stat.Connection, error) {
	client, server := gonet.Pipe()
	go func() {
		defer server.Close()
		reader := dns_proto.NewTCPReader(buf.NewReader(server))
		writer := &dns_proto.TCPWriter{Writer: buf.NewWriter(server)}
		for i := 0; i < d.answerCount; i++ {
			b, err := reader.ReadMessage()
			if err != nil {
				return
			}
			var q dnsmessage.Message
			err = q.Unpack(b.Bytes())
			b.Release()
			if err != nil || len(q.Questions) == 0 {
				return
			}
			reply := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: q.ID, Response: true, RecursionAvailable: true},
				Questions: q.Questions,
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: q.Questions[0].Type, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.TXTResource{TXT: []string{"ok"}},
				}},
			}
			packed, err := reply.Pack()
			if err != nil {
				return
			}
			out := buf.New()
			_, _ = out.Write(packed)
			if err := writer.WriteMessage(out); err != nil {
				return
			}
		}
		// Accept one more query and close asynchronously without answering.
		if b, err := reader.ReadMessage(); err == nil {
			b.Release()
		}
	}()
	return stat.Connection(client), nil
}

// Round 1 audit (Finding 8): when an upstream accepts a protected forwarded query and then
// closes asynchronously, both default and scoped protected forwarding must emit a controlled
// SERVFAIL without hanging and without sending duplicate replies for already-answered queries.
func TestProtectedDNSAsyncUpstreamFailureReturnsSERVFAILWithoutDuplicates(t *testing.T) {
	rules, err := buildRules(&Config{
		Rule: []*DNSRuleConfig{
			{Action: RuleAction_Hijack, QType: []int32{1, 28}},
			{Action: RuleAction_Direct},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	protectedKey := routing.DNSContextKey{
		Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-group-0"},
		Member:          "exit-a",
		OwnerGeneration: 1,
	}
	namedQuery := func(id uint16, name string, qt dnsmessage.Type) []byte {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: qt, Class: dnsmessage.ClassINET}},
		}
		raw, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	for _, tc := range []struct {
		name        string
		domain      string
		scopedDest  net.Destination
		answerFirst bool
	}{
		{"default-accept-then-close", "secret.corp.test.", net.Destination{}, false},
		{"scoped-accept-then-close", "scoped.corp.test.", net.TCPDestination(net.ParseAddress("192.0.2.77"), 53), false},
		{"default-answer-then-close-no-dup", "secret.corp.test.", net.Destination{}, true},
		{"scoped-answer-then-close-no-dup", "scoped.corp.test.", net.TCPDestination(net.ParseAddress("192.0.2.77"), 53), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answerCount := 0
			if tc.answerFirst {
				answerCount = 1
			}
			obs := &pr21SystemObserverClient{scopedDest: tc.scopedDest}
			h := &Handler{client: obs, timeout: 5 * time.Second, rules: rules}
			dialer := &asyncDropDialer{answerCount: answerCount}

			uplinkR, uplinkW := pipe.New()
			downlinkR, downlinkW := pipe.New()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun"})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.ParseAddress("192.0.2.53"), 53)}})
			ctx = routing.ContextWithDNSContext(ctx, protectedKey)

			done := make(chan error, 1)
			go func() {
				done <- h.Process(ctx, &transport.Link{Reader: uplinkR, Writer: downlinkW}, dialer)
			}()

			reqWriter := &dns_proto.TCPWriter{Writer: uplinkW}
			respReader := dns_proto.NewTCPReader(downlinkR)
			sendQ := func(id uint16) {
				b := buf.New()
				_, _ = b.Write(namedQuery(id, tc.domain, dnsmessage.TypeTXT))
				if err := reqWriter.WriteMessage(b); err != nil {
					t.Fatalf("WriteMessage(%d): %v", id, err)
				}
			}
			readMsg := func() dnsmessage.Message {
				t.Helper()
				ch := make(chan dnsmessage.Message, 1)
				errCh := make(chan error, 1)
				go func() {
					rb, err := respReader.ReadMessage()
					if err != nil {
						errCh <- err
						return
					}
					defer rb.Release()
					var msg dnsmessage.Message
					if err := msg.Unpack(rb.Bytes()); err != nil {
						errCh <- err
						return
					}
					ch <- msg
				}()
				select {
				case msg := <-ch:
					return msg
				case err := <-errCh:
					t.Fatalf("ReadMessage failed: %v", err)
				case <-time.After(2 * time.Second):
					t.Fatalf("timed out waiting for DNS reply (client hung instead of receiving SERVFAIL)")
				}
				return dnsmessage.Message{}
			}

			if tc.answerFirst {
				sendQ(101)
				first := readMsg()
				if first.ID != 101 || first.RCode != dnsmessage.RCodeSuccess || len(first.Answers) != 1 {
					t.Fatalf("first query = id %d rcode %v answers %d, want id 101 NOERROR with 1 TXT", first.ID, first.RCode, len(first.Answers))
				}
			}
			sendQ(102)
			failed := readMsg()
			if failed.ID != 102 || failed.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("async-closed query = id %d rcode %v, want id 102 SERVFAIL", failed.ID, failed.RCode)
			}

			// Verify no duplicate reply arrives for id 101 or 102.
			dupCh := make(chan dnsmessage.Message, 1)
			dupDone := make(chan struct{})
			go func() {
				defer close(dupDone)
				if rb, err := respReader.ReadMessage(); err == nil {
					var m dnsmessage.Message
					if m.Unpack(rb.Bytes()) == nil {
						dupCh <- m
					}
					rb.Release()
				}
			}()
			select {
			case dup := <-dupCh:
				t.Fatalf("unexpected duplicate reply after async failure: id=%d rcode=%v", dup.ID, dup.RCode)
			case <-time.After(150 * time.Millisecond):
			}
			_ = uplinkW.Close()
			cancel()
			<-done
			_ = downlinkW.Close()
			<-dupDone
		})
	}
}

type gatedByteReader struct {
	mu        sync.Mutex
	data      []byte
	offset    int
	entered   chan struct{}
	release   chan struct{}
	eofCh     chan struct{}
	onceEnter sync.Once
	onceEOF   sync.Once
}

func (r *gatedByteReader) Read(p []byte) (int, error) {
	r.onceEnter.Do(func() { close(r.entered) })
	<-r.release
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.offset >= len(r.data) {
		r.onceEOF.Do(func() { close(r.eofCh) })
		return 0, io.EOF
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	if r.offset >= len(r.data) {
		r.onceEOF.Do(func() { close(r.eofCh) })
	}
	return n, nil
}

type scopedOverlapConn struct {
	reader     *gatedByteReader
	mu         sync.Mutex
	firstWant  int // total TCP-framed bytes of query 101 (2 + payload)
	written    int
	wroteFirst chan struct{}
	onceFirst  sync.Once
}

func (c *scopedOverlapConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *scopedOverlapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.written >= c.firstWant {
		return 0, io.ErrClosedPipe
	}
	c.written += len(p)
	if c.written >= c.firstWant {
		c.onceFirst.Do(func() { close(c.wroteFirst) })
	}
	return len(p), nil
}

func (c *scopedOverlapConn) Close() error                     { return nil }
func (c *scopedOverlapConn) LocalAddr() gonet.Addr            { return &gonet.TCPAddr{} }
func (c *scopedOverlapConn) RemoteAddr() gonet.Addr           { return &gonet.TCPAddr{} }
func (c *scopedOverlapConn) SetDeadline(time.Time) error      { return nil }
func (c *scopedOverlapConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scopedOverlapConn) SetWriteDeadline(time.Time) error { return nil }

type scopedOverlapDialer struct {
	mu     sync.Mutex
	dialed bool
	conn   stat.Connection
}

func (d *scopedOverlapDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.dialed {
		return nil, io.ErrClosedPipe
	}
	d.dialed = true
	return d.conn, nil
}

func (d *scopedOverlapDialer) DestIpAddress() net.IP                                 { return nil }
func (d *scopedOverlapDialer) SetOutboundGateway(context.Context, *session.Outbound) {}

// Round 2 audit (Finding 8): deterministic overlapping-failure test verifying mutually exclusive
// single-reply ownership between reader delivery (`completeQuery`) and concurrent failure handling
// (`failClose`) for both default (`upstream`) and scoped (`Handler.Process` `pump` + `sendLoop`)
// protected queries, including TWO buffered TCP frames for the same failed query ID.
func TestProtectedDNSOverlappingFailureNeverDuplicatesReplies(t *testing.T) {
	packTCPFrame := func(id uint16, name string) []byte {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, Response: true, RCode: dnsmessage.RCodeSuccess},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		}
		raw, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		frame := make([]byte, 2+len(raw))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(raw)))
		copy(frame[2:], raw)
		return frame
	}
	packQuery := func(id uint16, name string) []byte {
		m := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
		}
		raw, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}

	t.Run("default-upstream-failClose-beats-reader-two-frames", func(t *testing.T) {
		var mu sync.Mutex
		counts := map[uint16]int{}
		record := func(id uint16) {
			mu.Lock()
			counts[id]++
			mu.Unlock()
		}

		// Two buffered TCP response frames for ID 101 through Xray's actual TCPReader.
		twoFrames := append(packTCPFrame(101, "secret.corp.test."), packTCPFrame(101, "secret.corp.test.")...)
		rawReader := &gatedByteReader{
			data:    twoFrames,
			entered: make(chan struct{}),
			release: make(chan struct{}),
			eofCh:   make(chan struct{}),
		}
		tcpReader := dns_proto.NewTCPReader(buf.NewReader(rawReader))

		conn := &outboundConn{connReady: make(chan struct{}, 1)}
		conn.connReady <- struct{}{}
		key := upstreamKey{
			ctx: routing.DNSContextKey{
				Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-group-0"},
				Member:          "exit-a",
				OwnerGeneration: 1,
			},
			dest: net.TCPDestination(net.ParseAddress("192.0.2.53"), 53),
		}
		up := &upstream{key: key, conn: conn}
		if !up.noteQueryMeta(101, 0, dnsmessage.TypeTXT, "secret.corp.test.", true) ||
			!up.noteQueryMeta(102, 0, dnsmessage.TypeTXT, "secret.corp.test.", true) {
			t.Fatal("failed to note pending queries")
		}
		us := &upstreams{
			srcNetwork:  net.Network_TCP,
			hasPolicies: true,
			open:        map[upstreamKey]*upstream{key: up},
			bySlot:      map[routing.DNSOwnerSlot]upstreamKey{upstreamSlotOf(key.ctx): key},
			replies: func(b *buf.Buffer) error {
				id := binary.BigEndian.Uint16(b.Bytes()[:2])
				b.Release()
				record(id)
				return nil
			},
			failReply: func(q pendingQuery) { record(q.id) },
			ended:     func(error) {},
		}

		readDone := make(chan struct{})
		go func() {
			defer close(readDone)
			us.read(key, up, tcpReader)
		}()

		<-rawReader.entered
		// Concurrent write failure closes up and claims both 101 and 102 for SERVFAIL.
		pending := us.failDrop(up)
		for _, pq := range pending {
			record(pq.id)
		}
		// Release BOTH buffered TCP frames for 101; failedIDs must drop both frames.
		close(rawReader.release)
		<-readDone

		mu.Lock()
		defer mu.Unlock()
		if counts[101] != 1 || counts[102] != 1 {
			t.Fatalf("default overlapping two-frame failure reply counts = %v, want map[101:1 102:1]", counts)
		}
	})

	t.Run("scoped-process-failClose-beats-pump-two-frames", func(t *testing.T) {
		rules, err := buildRules(&Config{
			Rule: []*DNSRuleConfig{
				{Action: RuleAction_Hijack, QType: []int32{1, 28}},
				{Action: RuleAction_Direct},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		twoFrames := append(packTCPFrame(101, "scoped.corp.test."), packTCPFrame(101, "scoped.corp.test.")...)
		rawReader := &gatedByteReader{
			data:    twoFrames,
			entered: make(chan struct{}),
			release: make(chan struct{}),
			eofCh:   make(chan struct{}),
		}
		overlapConn := &scopedOverlapConn{
			reader:     rawReader,
			firstWant:  2 + len(packQuery(101, "scoped.corp.test.")),
			wroteFirst: make(chan struct{}),
		}
		obs := &pr21SystemObserverClient{
			scopedDest: net.TCPDestination(net.ParseAddress("192.0.2.77"), 53),
		}
		h := &Handler{client: obs, timeout: 5 * time.Second, rules: rules}
		dialer := &scopedOverlapDialer{conn: overlapConn}

		uplinkR, uplinkW := pipe.New()
		downlinkR, downlinkW := pipe.New()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: "elarni-tun"})
		ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.ParseAddress("192.0.2.53"), 53)}})
		ctx = routing.ContextWithDNSContext(ctx, routing.DNSContextKey{
			Owner:           routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "elarni-policy-group-0"},
			Member:          "exit-a",
			OwnerGeneration: 1,
		})

		procDone := make(chan error, 1)
		go func() {
			procDone <- h.Process(ctx, &transport.Link{Reader: uplinkR, Writer: downlinkW}, dialer)
		}()

		reqWriter := &dns_proto.TCPWriter{Writer: uplinkW}
		respReader := dns_proto.NewTCPReader(downlinkR)
		sendQ := func(id uint16) {
			b := buf.New()
			_, _ = b.Write(packQuery(id, "scoped.corp.test."))
			if err := reqWriter.WriteMessage(b); err != nil {
				t.Fatalf("WriteMessage(%d): %v", id, err)
			}
		}

		// Query 101 writes successfully to the scoped upstream and starts pump blocked in Read.
		sendQ(101)
		<-overlapConn.wroteFirst
		<-rawReader.entered

		// Query 102 fails Write in sendLoop -> failClose claims BOTH 101 and 102 for SERVFAIL.
		sendQ(102)

		var mu sync.Mutex
		counts := map[uint16]int{}
		readReply := func() dnsmessage.Message {
			t.Helper()
			ch := make(chan dnsmessage.Message, 1)
			errCh := make(chan error, 1)
			go func() {
				rb, err := respReader.ReadMessage()
				if err != nil {
					errCh <- err
					return
				}
				defer rb.Release()
				var m dnsmessage.Message
				if err := m.Unpack(rb.Bytes()); err != nil {
					errCh <- err
					return
				}
				ch <- m
			}()
			select {
			case m := <-ch:
				return m
			case err := <-errCh:
				t.Fatalf("ReadMessage failed: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatalf("timed out waiting for scoped SERVFAIL")
			}
			return dnsmessage.Message{}
		}
		for range 2 {
			m := readReply()
			if m.RCode != dnsmessage.RCodeServerFailure {
				t.Fatalf("scoped failClose reply id=%d rcode=%v, want SERVFAIL", m.ID, m.RCode)
			}
			mu.Lock()
			counts[m.ID]++
			mu.Unlock()
		}

		// Release BOTH buffered TCP frames for 101 into the live scoped pump goroutine.
		close(rawReader.release)
		select {
		case <-rawReader.eofCh:
		case <-time.After(2 * time.Second):
			t.Fatal("scoped pump did not drain both buffered frames to EOF")
		}

		// Verify pump emitted ZERO duplicate replies for 101 or 102.
		extraCh := make(chan dnsmessage.Message, 1)
		extraDone := make(chan struct{})
		go func() {
			defer close(extraDone)
			if rb, err := respReader.ReadMessage(); err == nil {
				var m dnsmessage.Message
				if m.Unpack(rb.Bytes()) == nil {
					extraCh <- m
				}
				rb.Release()
			}
		}()
		select {
		case dup := <-extraCh:
			t.Fatalf("scoped pump forwarded duplicate buffered reply after failClose: id=%d rcode=%v", dup.ID, dup.RCode)
		case <-time.After(150 * time.Millisecond):
		}

		_ = uplinkW.Close()
		cancel()
		<-procDone
		_ = downlinkW.Close()
		<-extraDone

		mu.Lock()
		defer mu.Unlock()
		if counts[101] != 1 || counts[102] != 1 {
			t.Fatalf("scoped overlapping two-frame failure reply counts = %v, want map[101:1 102:1]", counts)
		}
	})

	t.Run("reader-completes-before-failClose-no-dup", func(t *testing.T) {
		u := &upstream{conn: &outboundConn{connReady: make(chan struct{}, 1)}}
		u.noteQueryMeta(101, 0, dnsmessage.TypeTXT, "secret.corp.test.", true)
		u.noteQueryMeta(102, 0, dnsmessage.TypeTXT, "secret.corp.test.", true)
		if _, deliver := u.completeQuery(101); !deliver {
			t.Fatal("expected deliver=true before failClose")
		}
		pending := u.failClose()
		if len(pending) != 1 || pending[0].id != 102 {
			t.Fatalf("failClose pending = %+v, want only id 102", pending)
		}

		su := &scopedUpstream{conn: &outboundConn{connReady: make(chan struct{}, 1)}, send: make(chan scopedQuery, 4)}
		su.enqueue(scopedQuery{msg: buf.New(), domain: "secret.corp.test.", qType: dnsmessage.TypeTXT, id: 101, protected: true})
		su.enqueue(scopedQuery{msg: buf.New(), domain: "secret.corp.test.", qType: dnsmessage.TypeTXT, id: 102, protected: true})
		(<-su.send).msg.Release()
		(<-su.send).msg.Release()
		if _, deliver := su.completeQuery(101); !deliver {
			t.Fatal("expected scoped deliver=true before failClose")
		}
		sPending := su.failClose()
		if len(sPending) != 1 || sPending[0].id != 102 {
			t.Fatalf("scoped failClose pending = %+v, want only id 102", sPending)
		}
	})
}
