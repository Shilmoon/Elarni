package xdns

import (
	"bytes"
	"context"
	gonet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

// Leave both questions unanswered until both sockets have one. A sequential
// fallback or a duplicate of the first fragment on both sockets would fail.
func TestTwoResolversCarryDistinctQuestionsAndLargeReplies(t *testing.T) {
	domain, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 16384, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{QueriesPerSecond: 500, Domains: []*DomainProto{{Name: "t.example.com", LenLimit: 255, LabelLimit: 63, Types: []int32{16}, Edns0: 16384}}}
	servers := make(map[string]gonet.PacketConn)
	for range 2 {
		server, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		// The macOS default UDP send buffer is smaller than the advertised size.
		if err := server.(*gonet.UDPConn).SetWriteBuffer(2 * MaxEDNS0); err != nil {
			t.Fatal(err)
		}
		addr := server.LocalAddr().String()
		servers[addr] = server
		cfg.Resolvers = append(cfg.Resolvers, &ResolverProto{Type: "udp", Addr: addr})
	}
	dialer := &internet.MaskDialer{DialUDP: func(_ context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
		c, err := gonet.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, nil, err
		}
		return c, servers[dest.NetAddr()].LocalAddr(), nil
	}}
	conn, err := NewClient(context.Background(), cfg, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if conn.(*xdnsClient).budget.interval != 2*time.Millisecond {
		t.Fatal("configured rate did not reach UDP clients")
	}
	var replies []func()
	for _, s := range []string{"a", "b"} {
		if _, err := conn.WriteTo([]byte(s), nil); err != nil {
			t.Fatal(err)
		}
	}
	for i, res := range cfg.Resolvers {
		server := servers[res.Addr]
		server.SetReadDeadline(time.Now().Add(2 * time.Second))
		var wire [512]byte
		n, addr, err := server.ReadFrom(wire[:])
		if err != nil {
			t.Fatal(err)
		}
		var msg dnsmessage.Message
		if err := msg.Unpack(wire[:n]); err != nil {
			t.Fatal(err)
		}
		var payload [255]byte
		if len(msg.Additionals) != 1 || msg.Additionals[0].Header.Class != 16384 || domain.Decode(&payload, msg.Questions[0].Name) != 13 || payload[12] != byte('a'+i) {
			t.Fatalf("resolver %d received wrong question", i)
		}
		var data []byte
		for k := range 18 {
			hi := byte(3)
			if k == 17 {
				hi |= 0xc0
			}
			data = append(data, hi, 32)
			data = append(data, bytes.Repeat([]byte{byte(i*18 + k)}, 800)...)
		}
		response := NewResp(msg, domain, 16384).Encode(nil, data)
		if len(response) <= 4096 || len(response) > 16384 {
			t.Fatalf("response length %d", len(response))
		}
		replies = append(replies, func() {
			if _, err := server.WriteTo(response, addr); err != nil {
				t.Fatal(err)
			}
		})
	}
	for i, reply := range replies {
		reply()
		for k := range 18 {
			select {
			case packet := <-conn.(*xdnsClient).readCh:
				if !bytes.Equal(packet.p, bytes.Repeat([]byte{byte(i*18 + k)}, 800)) {
					t.Fatal("corrupt packet")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("missing packet from large answer")
			}
		}
	}
}

// Multiple mKCP clients of a handler share the same turn, including polls.
// Another handler has its own budget but cannot exceed the process ceiling.
func TestProviderRateAcrossClientsAndResolvers(t *testing.T) {
	clock := &testClock{t: accountStart}
	a := newProcessAccount(false, clock.now)
	client := func(m *Mask) *xdnsClient {
		c := reserver(resolverA, resolverB)
		c.budget = m.queryPace(a)
		return c
	}
	handler := (&Config{QueriesPerSecond: 250}).newMask()
	first, second := client(handler), client(handler)
	ordinary := client((&Config{}).newMask())
	other := client((&Config{QueriesPerSecond: 1000}).newMask())
	send := func(c *xdnsClient, endpoint string, wait time.Duration) {
		t.Helper()
		if got := a.depart(endpoint, c.budget); got != wait {
			t.Fatalf("wait %s, want %s", got, wait)
		}
		if wait > 0 {
			clock.advance(wait)
			if again := a.depart(endpoint, c.budget); again != 0 {
				t.Fatalf("extra wait %s", again)
			}
		}
		a.wrote(endpoint, c.budget)
		a.release(endpoint, 1)
	}
	if _, ok := a.reserve(first, 2, data); !ok || !one(a, second, poll) || !one(a, ordinary, control) || !one(a, other, control) {
		t.Fatal("reservation failed")
	}
	send(first, resolverA, 0)
	send(other, resolverA, time.Millisecond)
	send(ordinary, resolverA, time.Millisecond)
	send(first, resolverB, 2*time.Millisecond)
	send(second, resolverA, 4*time.Millisecond)
	anotherOrdinary := client((&Config{}).newMask())
	if !one(a, anotherOrdinary, poll) {
		t.Fatal("legacy reservation failed")
	}
	send(anotherOrdinary, resolverA, 4*time.Millisecond)
	if s := a.stats(); s.queued != 0 || s.writing != 0 || s.inFlight != 0 {
		t.Fatal(s)
	}

	slow := client((&Config{QueriesPerSecond: 2}).newMask())
	clock.advance(time.Second)
	if _, ok := a.reserve(slow, 3, data); ok {
		t.Fatal("slow rate exceeded data wait budget")
	}
	if !one(a, slow, control) || one(a, slow, poll) {
		t.Fatal("poll bypassed the queue")
	}
	a.unqueue(resolverA, 1, slow.budget)
	a.release(resolverA, 1)
	if !one(a, slow, poll) {
		t.Fatal("cancellation kept a queued turn")
	}
	send(slow, resolverB, 0)
	// A lower host ceiling still applies even to a fast provider.
	a.configure(paced(25, 1))
	clock.advance(time.Second)
	if _, ok := a.reserve(other, 2, data); !ok {
		t.Fatal("host override refused both questions")
	}
	send(other, resolverB, 0)
	send(other, resolverA, 40*time.Millisecond)
}

// A full segment must fit even when domain selection picks the smaller
// capacity. Simulate all its departures without sleeping through the rate.
func TestProviderSegmentFitsTheDataWindow(t *testing.T) {
	small, err := NewDomain("longer.t.example.com", 180, 63, []uint16{TypeTXT}, 1232, "")
	if err != nil {
		t.Fatal(err)
	}
	large, err := NewDomain("t.example.com", 255, 63, []uint16{TypeTXT}, 1232, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ rate, questions int }{{1, 1}, {2, 2}, {4, 4}, {10, 8}, {13, 10}, {14, 11}} {
		clock := &testClock{t: accountStart}
		a := newProcessAccount(false, clock.now)
		c := reserver(resolverA, resolverB)
		c.acct = a
		c.budget = (&Config{QueriesPerSecond: int32(tc.rate)}).newMask().queryPace(a)
		c.domains = []*Domain{large, small}
		size := c.MaxKCPPacketSize()
		c.domains = []*Domain{small}
		if err := c.enqueue(make([]byte, size), data); err != nil || len(c.queue) != tc.questions {
			t.Fatalf("%d q/s: %d bytes in %d questions, want %d: %v", tc.rate, size, len(c.queue), tc.questions, err)
		}
		for i, q := range c.queue {
			endpoint := c.endpoints[q.resolver]
			if i > 0 {
				wait := a.depart(endpoint, c.budget)
				if wait < time.Second/time.Duration(tc.rate) {
					t.Fatalf("%d q/s: next turn in %s", tc.rate, wait)
				}
				clock.advance(wait)
			}
			if wait := a.depart(endpoint, c.budget); wait != 0 {
				t.Fatal(wait)
			}
			a.wrote(endpoint, c.budget)
			a.release(endpoint, 1)
		}
		if clock.now().Sub(accountStart) > 750*time.Millisecond {
			t.Fatal("data window exceeded")
		}
	}
}
