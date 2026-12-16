package xdns

import (
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

// fakeResolver records the queries the client sends and hands it the answers a test injects.
type fakeResolver struct {
	addr *net.UDPAddr
	mu   sync.Mutex
	sent [][]byte
	// at has the time of each send; a send waits for gate, when there is one, or for Close, as for a socket,
	// before the question takes its turn to leave
	at   []time.Time
	gate chan struct{}
	// wrote has, by the clock now, when each question was sent, right after its turn to leave
	wrote []time.Time
	now   func() time.Time
	// fail, when there is one, tells of each send, by its number, whether it fails, and whether the question
	// takes its turn to leave before that
	fail    func(n int) (err error, departed bool)
	calls   int
	answers chan []byte
	closeCh chan struct{}
	once    sync.Once
}

func (f *fakeResolver) Addr() *net.UDPAddr { return f.addr }

func (f *fakeResolver) Read(p []byte) (int, error) {
	for {
		select {
		case <-f.closeCh:
			return 0, io.ErrClosedPipe
		case b := <-f.answers:
			if b != nil {
				return copy(p, b), nil
			}
		}
	}
}

func (f *fakeResolver) Send(p []byte, _ time.Time, depart func() error) error {
	f.mu.Lock()
	n := f.calls
	f.calls++
	f.mu.Unlock()
	if f.gate != nil {
		select {
		case <-f.gate:
		case <-f.closeCh:
		}
	}
	if f.fail != nil {
		if err, departed := f.fail(n); err != nil {
			if departed {
				_ = depart()
			}
			return err
		}
	}
	if err := depart(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, append([]byte(nil), p...))
	f.at = append(f.at, time.Now())
	if f.now != nil {
		f.wrote = append(f.wrote, f.now())
	}
	return nil
}

func (f *fakeResolver) sends() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *fakeResolver) Close() { f.once.Do(func() { close(f.closeCh) }) }

// answer hands the client one answer and returns once the client is done with it: its receive loop takes the
// nil marker only when it reads again.
func (f *fakeResolver) answer(t *testing.T, b []byte) {
	t.Helper()
	for _, a := range [][]byte{b, nil} {
		select {
		case f.answers <- a:
		case <-time.After(5 * time.Second):
			t.Fatal("the client does not read its resolver")
		}
	}
}

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// roomy are limits that refuse nothing a test of something else does, and delay nothing.
func roomy() Limits {
	return Limits{Rate: 1e6, Burst: 1 << 20, EndpointRate: 1e6, EndpointBurst: 1 << 20,
		InFlight: 1 << 20, EndpointInFlight: 1 << 20, Clients: 1 << 10, MaxWait: time.Second}
}

// newTestClient is a client of the account over the resolvers, each its own endpoint.
func newTestClient(a *account, domain *Domain, extraPoll int32, resolvers ...Resolver) *xdnsClient {
	a.admit()
	endpoints := make([]string, len(resolvers))
	for i := range endpoints {
		endpoints[i] = fmt.Sprint("test:", i)
	}
	return newClient(a, []*Domain{domain}, resolvers, endpoints, extraPoll, nil)
}

// eventually waits for what another goroutine is to do.
func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for tries, deadline := 0, time.Now().Add(5*time.Second); !done(); tries++ {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		if runtime.Gosched(); tries > 100 {
			time.Sleep(100 * time.Microsecond)
		}
	}
}

// clientHarness is a client over fake resolvers with a clock the test moves; got holds, in order, every
// packet the client delivers.
type clientHarness struct {
	t         *testing.T
	c         *xdnsClient
	acct      *account
	domain    *Domain
	resolvers []*fakeResolver
	clock     *testClock
	got       chan string
	readEnded chan struct{}
}

func newClientHarness(t *testing.T, resolvers int, types ...uint16) *clientHarness {
	t.Helper()
	clock := &testClock{t: time.Unix(1_700_000_000, 0)}
	return newHarnessOn(t, newAccount(roomy(), clock.now), clock, 0, resolvers, types...)
}

// newHarnessOn is a harness whose client is of the account a, which has the clock.
func newHarnessOn(t *testing.T, a *account, clock *testClock, extraPoll int32, resolvers int, types ...uint16) *clientHarness {
	t.Helper()
	domain, err := NewDomain("t.example.com", 255, 63, types, 0)
	if err != nil {
		t.Fatal(err)
	}
	h := &clientHarness{t: t, acct: a, domain: domain, clock: clock, got: make(chan string, 16), readEnded: make(chan struct{})}
	rs := make([]Resolver, resolvers)
	for i := range rs {
		f := &fakeResolver{addr: &net.UDPAddr{IP: net.IP{192, 0, 2, 53}, Port: 53 + i}, now: a.now, answers: make(chan []byte), closeCh: make(chan struct{})}
		h.resolvers = append(h.resolvers, f)
		rs[i] = f
	}
	h.c = newTestClient(a, domain, extraPoll, rs...)
	go func() {
		defer close(h.readEnded)
		b := make([]byte, 4096)
		for {
			n, _, err := h.c.ReadFrom(b)
			if err != nil {
				return
			}
			h.got <- string(b[:n])
		}
	}()
	t.Cleanup(func() {
		h.c.Close()
		select {
		case <-h.readEnded:
		case <-time.After(5 * time.Second):
			t.Error("ReadFrom still waits after Close")
		}
	})
	return h
}

// write sends payload through the client, waits for the pacer to send its query, and returns the resolver
// that got the query, and the query.
func (h *clientHarness) write(payload string) (at int, query dnsmessage.Message) {
	h.t.Helper()
	sends := func() (n int) {
		for _, f := range h.resolvers {
			n += f.sends()
		}
		return n
	}
	before := sends()
	if _, err := h.c.WriteTo([]byte(payload), nil); err != nil {
		h.t.Fatal(err)
	}
	eventually(h.t, fmt.Sprintf("no resolver got the query of %q", payload), func() bool {
		if sends() == before {
			return false
		}
		for i, f := range h.resolvers {
			f.mu.Lock()
			sent := f.sent
			f.mu.Unlock()
			for j := len(sent) - 1; j >= 0; j-- {
				var msg dnsmessage.Message
				if err := msg.Unpack(sent[j]); err != nil {
					h.t.Fatal(err)
				}
				var data [255]byte
				if n := h.domain.Decode(&data, msg.Questions[0].Name); n > 12 && data[8] == 3 && string(data[12:n]) == payload {
					at, query = i, msg
					return true
				}
			}
		}
		return false
	})
	return at, query
}

// answer builds the answer of the server to query, with payload as its one packet, and applies change to it.
func (h *clientHarness) answer(query dnsmessage.Message, payload string, change func(*dnsmessage.Message)) []byte {
	h.t.Helper()
	framed := append([]byte{0xC0 | byte(len(payload)>>8), byte(len(payload))}, payload...)
	b := NewResp(query, h.domain, 0).Encode(make([]byte, 0, 4096), framed)
	if change == nil {
		return b
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(b); err != nil {
		h.t.Fatal(err)
	}
	change(&msg)
	b, err := msg.Pack()
	if err != nil {
		h.t.Fatal(err)
	}
	return b
}

// expect fails unless want is the next packet the client delivers.
func (h *clientHarness) expect(want string) {
	h.t.Helper()
	select {
	case got := <-h.got:
		if got != want {
			h.t.Fatalf("the client delivered %q, want %q", got, want)
		}
	case <-time.After(5 * time.Second):
		h.t.Fatalf("the client delivered nothing, want %q", want)
	}
}

// roundTrip sends a query and answers it. That its packet is the next one delivered shows that no answer
// before it delivered anything.
func (h *clientHarness) roundTrip(payload string) {
	h.t.Helper()
	i, query := h.write(payload)
	h.resolvers[i].answer(h.t, h.answer(query, "re: "+payload, nil))
	h.expect("re: " + payload)
}

// waiting is the number of questions resolver i is still to answer.
func (h *clientHarness) waiting(i int) int {
	table := &h.c.pending[i]
	table.mu.Lock()
	defer table.mu.Unlock()
	return len(table.m)
}

func (h *clientHarness) sends(i int) uint32 { return h.c.resolverSends[i].Load() }

// otherName is a name under the tunnel suffix that no query of the test carries.
func (h *clientHarness) otherName() dnsmessage.Name {
	return h.domain.Encode([]byte("a name nobody asked for"))
}

func TestClientDeliversTheAnswerToItsQuestion(t *testing.T) {
	for _, qtype := range []uint16{TypeA, TypeCNAME, TypeTXT, TypeAAAA} {
		t.Run(dnsmessage.Type(qtype).String(), func(t *testing.T) {
			h := newClientHarness(t, 1, qtype)
			i, query := h.write("ping")
			if h.sends(i) != 1 || h.waiting(i) != 1 {
				t.Fatalf("after one query: %d sends counted, %d questions waiting", h.sends(i), h.waiting(i))
			}
			h.resolvers[i].answer(t, h.answer(query, "pong", nil))
			h.expect("pong")
			if h.sends(i) != 0 || h.waiting(i) != 0 {
				t.Fatalf("after its answer: %d sends counted, %d questions waiting", h.sends(i), h.waiting(i))
			}
		})
	}
}

// An answer that names no waiting question delivers nothing, leaves the scheduler alone and does not use up
// the question: its real answer still arrives.
func TestClientIgnoresAnswersToQuestionsItDidNotAsk(t *testing.T) {
	for _, tc := range []struct {
		name  string
		types []uint16
		forge func(h *clientHarness, query dnsmessage.Message) []byte
	}{
		{"another ID", []uint16{TypeTXT}, func(h *clientHarness, query dnsmessage.Message) []byte {
			return h.answer(query, "forged", func(m *dnsmessage.Message) { m.Header.ID++ })
		}},
		{"another name under the suffix", []uint16{TypeTXT}, func(h *clientHarness, query dnsmessage.Message) []byte {
			return h.answer(query, "forged", func(m *dnsmessage.Message) {
				m.Questions[0].Name = h.otherName()
				m.Answers[0].Header.Name = h.otherName()
			})
		}},
		{"another type", []uint16{TypeTXT, TypeA}, func(h *clientHarness, query dnsmessage.Message) []byte {
			other := dnsmessage.TypeA
			if query.Questions[0].Type == dnsmessage.TypeA {
				other = dnsmessage.TypeTXT
			}
			query.Questions = []dnsmessage.Question{{Name: query.Questions[0].Name, Type: other, Class: dnsmessage.ClassINET}}
			return h.answer(query, "forged", nil)
		}},
		{"class CH", []uint16{TypeTXT}, func(h *clientHarness, query dnsmessage.Message) []byte {
			return h.answer(query, "forged", func(m *dnsmessage.Message) { m.Questions[0].Class = dnsmessage.ClassCHAOS })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newClientHarness(t, 1, tc.types...)
			i, query := h.write("ping")
			h.resolvers[i].answer(t, tc.forge(h, query))
			if h.sends(i) != 1 || h.waiting(i) != 1 {
				t.Errorf("after the forged answer: %d sends counted, %d questions waiting, want 1 and 1", h.sends(i), h.waiting(i))
			}
			h.resolvers[i].answer(t, h.answer(query, "pong", nil))
			h.expect("pong")
		})
	}
}

func TestClientTakesOneAnswerPerQuestion(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	i, query := h.write("ping")
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
	h.resolvers[i].answer(t, h.answer(query, "pong again", nil))
	h.roundTrip("next")
}

// An answer to a waiting question uses the question up even when it carries nothing the client takes: the
// first answer is the answer. This holds for an answer whose record is under another name too.
func TestClientUsesUpTheQuestionOfAnAnswerItRefuses(t *testing.T) {
	rename := func(h *clientHarness, m *dnsmessage.Message) {
		for i := range m.Answers {
			m.Answers[i].Header.Name = h.otherName()
		}
	}
	for _, tc := range []struct {
		name   string
		qtype  uint16
		change func(h *clientHarness, m *dnsmessage.Message)
	}{
		{"truncated", TypeTXT, func(_ *clientHarness, m *dnsmessage.Message) { m.Header.Truncated = true }},
		{"SERVFAIL", TypeTXT, func(_ *clientHarness, m *dnsmessage.Message) { m.Header.RCode = dnsmessage.RCodeServerFailure }},
		{"TXT record under another name", TypeTXT, rename},
		{"A records under another name", TypeA, rename},
		{"CNAME records under another name", TypeCNAME, rename},
		{"AAAA records under another name", TypeAAAA, rename},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newClientHarness(t, 1, tc.qtype)
			i, query := h.write("ping")
			h.resolvers[i].answer(t, h.answer(query, "refused", func(m *dnsmessage.Message) { tc.change(h, m) }))
			if h.sends(i) != 1 || h.waiting(i) != 0 {
				t.Errorf("after the refused answer: %d sends counted, %d questions waiting, want 1 and 0", h.sends(i), h.waiting(i))
			}
			h.resolvers[i].answer(t, h.answer(query, "late", nil))
			h.roundTrip("next")
		})
	}
}

func TestClientMatchesAnswersOutOfOrderAndInAnotherCase(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	i1, first := h.write("one")
	i2, second := h.write("two")
	h.resolvers[i2].answer(t, h.answer(second, "second", nil))
	h.expect("second")
	h.resolvers[i1].answer(t, h.answer(first, "first", nil))
	h.expect("first")

	// a recursive resolver may change the case of the question (0x20) and keep the case of the record
	i, query := h.write("three")
	h.resolvers[i].answer(t, h.answer(query, "third", func(m *dnsmessage.Message) {
		ToUpper(m.Questions[0].Name.Data[:m.Questions[0].Name.Length])
	}))
	h.expect("third")
}

func TestClientRefusesAnAnswerFromAnotherResolver(t *testing.T) {
	h := newClientHarness(t, 2, TypeTXT)
	i, query := h.write("ping")
	other := 1 - i
	h.resolvers[other].answer(t, h.answer(query, "from the other resolver", nil))
	if h.sends(i) != 1 || h.waiting(i) != 1 {
		t.Errorf("after the other resolver's answer: %d sends counted, %d questions waiting, want 1 and 1", h.sends(i), h.waiting(i))
	}
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
}

func TestClientForgetsAQuestionAfterPendingTTL(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	i, query := h.write("ping")
	h.clock.advance(pendingTTL)
	h.resolvers[i].answer(t, h.answer(query, "too late", nil))
	if h.sends(i) != 1 || h.waiting(i) != 0 {
		t.Errorf("after the late answer: %d sends counted, %d questions waiting, want 1 and 0", h.sends(i), h.waiting(i))
	}

	i, query = h.write("pong")
	h.clock.advance(pendingTTL - time.Nanosecond)
	h.resolvers[i].answer(t, h.answer(query, "in time", nil))
	h.expect("in time")
}

func TestClientRemembersAtMostMaxPendingQuestionsPerResolver(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	var oldest, newest dnsmessage.Message
	for n := range maxPending + 1 {
		_, newest = h.write(fmt.Sprint("packet ", n))
		if n == 0 {
			oldest = newest
		}
	}
	if n := h.waiting(0); n != maxPending {
		t.Errorf("%d questions waiting, want %d", n, maxPending)
	}
	h.resolvers[0].answer(t, h.answer(oldest, "oldest", nil))
	h.resolvers[0].answer(t, h.answer(newest, "newest", nil))
	h.expect("newest")
}

// The receive loop resets the resolver's send count and wakes the poll loop only when read reports a packet.
func TestClientUnsolicitedAnswerDoesNotTouchTheScheduler(t *testing.T) {
	h := newClientHarness(t, 1, TypeTXT)
	i, query := h.write("ping")
	unsolicited := h.answer(dnsmessage.Message{
		Header:    dnsmessage.Header{ID: query.Header.ID + 1, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: h.otherName(), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET}},
	}, "unsolicited", nil)
	h.resolvers[i].answer(t, unsolicited)
	if h.sends(i) != 1 || len(h.c.poolCh) != 0 {
		t.Errorf("after the unsolicited answer: %d sends counted, %d poll wakeups, want 1 and 0", h.sends(i), len(h.c.poolCh))
	}
	if h.c.read(unsolicited, i) {
		t.Error("read reports a packet for an unsolicited answer")
	}
	h.resolvers[i].answer(t, h.answer(query, "pong", nil))
	h.expect("pong")
}

// Compression writes the shared tail of the CNAME targets once, so an answer that fits a datagram decodes to
// more than the 4 KiB buffer: the client drops it.
func TestClientRejectsACNAMEAnswerThatExpandsPastItsBuffer(t *testing.T) {
	h := newClientHarness(t, 1, TypeCNAME)
	i, query := h.write("ping")
	answer := h.answer(query, "expanded", func(m *dnsmessage.Message) {
		header := m.Answers[0].Header
		m.Answers = nil
		for n := range 40 {
			frag := make([]byte, h.domain.cap)
			frag[0], frag[1] = byte(n), 1
			m.Answers = append(m.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.CNAMEResource{CNAME: h.domain.Encode(frag)}})
		}
	})
	if decoded := 40 * (h.domain.cap - 2); len(answer) > 4096 || decoded <= 4096 {
		t.Fatalf("the answer is %d bytes and decodes to over %d: it must fit 4096 and decode to more", len(answer), decoded)
	}
	h.resolvers[i].answer(t, answer)
	h.roundTrip("next")
}

// A question that waits while many others come and go is kept, and the record of their order does not grow.
func TestPendingTableKeepsAQuestionWhileOthersComeAndGo(t *testing.T) {
	var table pendingTable
	now := time.Unix(1_700_000_000, 0)
	waiting, _ := table.add(1, now)
	for n := range 5 * maxPending {
		key := uint64(n) + 2
		id, dropped := table.add(key, now)
		if ok, gone := table.take(id, key, now); !ok || !gone || dropped != 0 {
			t.Fatalf("question %d did not wait for its answer", n)
		}
	}
	if len(table.m) != 1 || cap(table.ring) != 2*maxPending {
		t.Fatalf("%d questions waiting in a ring of %d, want 1 in %d", len(table.m), cap(table.ring), 2*maxPending)
	}
	if ok, _ := table.take(waiting, 1, now); !ok {
		t.Fatal("the question that waited is gone")
	}
}
