package tun

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// BenchmarkUDPNewSession measures what one new UDP flow costs the
// inbound while it stays open: QUIC and DNS open many short flows, and each
// one lives until the connection idle timeout.
func BenchmarkUDPNewSession(b *testing.B) {
	u := newUdpConnectionHandler(func(conn net.Conn, dest net.Destination) {}, nil)
	dst := net.UDPDestination(net.ParseAddress("1.1.1.1"), 443)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src := net.UDPDestination(net.IPAddress([]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), net.Port(1024+i%60000))
		u.HandlePacket(src, dst, &buf.Buffer{})
	}
}

func TestPacketQueueOrderAndClose(t *testing.T) {
	q := newPacketQueue(udpQueueLimit)
	for i := 0; i < 3; i++ {
		b := buf.New()
		b.WriteByte(byte(i))
		if !q.push(b) {
			t.Fatalf("push %d rejected", i)
		}
	}
	for i := 0; i < 3; i++ {
		b, ok := q.pop()
		if !ok || b.Byte(0) != byte(i) {
			t.Fatalf("pop %d: got %v, %v", i, b, ok)
		}
		b.Release()
	}
	q.close()
	if _, ok := q.pop(); ok {
		t.Fatal("pop after close returned a packet")
	}
	if q.push(&buf.Buffer{}) {
		t.Fatal("push after close accepted")
	}
}

func TestPacketQueueLimit(t *testing.T) {
	q := newPacketQueue(udpQueueLimit)
	for i := 0; i < udpQueueLimit; i++ {
		if !q.push(&buf.Buffer{}) {
			t.Fatalf("push %d rejected below the limit", i)
		}
	}
	if q.push(&buf.Buffer{}) {
		t.Fatal("push above the limit accepted")
	}
}

func TestPacketQueueCloseUnblocksReader(t *testing.T) {
	q := newPacketQueue(udpQueueLimit)
	done := make(chan bool)
	go func() {
		_, ok := q.pop()
		done <- ok
	}()
	q.close()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("blocked pop returned a packet after close")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not wake the reader")
	}
}

func TestPacketQueueDropsDrainedStorage(t *testing.T) {
	q := newPacketQueue(udpQueueLimit)
	for i := 0; i < 100; i++ {
		q.push(&buf.Buffer{})
	}
	for i := 0; i < 100; i++ {
		q.pop()
	}
	if q.items != nil {
		t.Fatalf("drained queue still holds %d slots", cap(q.items))
	}
}

// A flow's reader takes every queued datagram at once, so the outbound can write them in one go.
func TestPacketQueuePopAllTakesTheBacklogInOrder(t *testing.T) {
	q := newPacketQueue(udpQueueLimit)
	for i := 0; i < udpQueueLimit; i++ {
		b := buf.New()
		b.WriteByte(byte(i))
		q.push(b)
	}
	mb, ok := q.popAll()
	if !ok || len(mb) != udpQueueLimit {
		t.Fatalf("popAll: %d packets, %v", len(mb), ok)
	}
	for i, b := range mb {
		if b.Byte(0) != byte(i) {
			t.Fatalf("packet %d out of order: %d", i, b.Byte(0))
		}
	}
	buf.ReleaseMulti(mb)
	if !q.push(&buf.Buffer{}) {
		t.Fatal("a drained queue rejected a packet")
	}
	if mb, ok := q.popAll(); !ok || len(mb) != 1 {
		t.Fatalf("popAll after refill: %d packets, %v", len(mb), ok)
	}
	done := make(chan bool)
	go func() {
		_, ok := q.popAll()
		done <- ok
	}()
	select {
	case <-done:
		t.Fatal("popAll on an empty queue did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	q.close()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("popAll returned packets after close")
		}
	case <-time.After(time.Second):
		t.Fatal("close did not wake popAll")
	}
}

// With checkPeers enabled (TUN and Apple bridge), port-53 DNS datagrams still stay strictly
// isolated from non-DNS full-cone flows regardless of arrival order.
func TestUDPPeerRoutingPort53IsolationWithCheckPeers(t *testing.T) {
	for _, dnsFirst := range []bool{true, false} {
		name := "non_dns_first"
		if dnsFirst {
			name = "dns_first"
		}
		t.Run(name, func(t *testing.T) {
			started := make(chan *udpConn, 8)
			h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
				started <- conn.(*udpConn)
			}, func([]byte, net.Destination, net.Destination) error { return nil })
			h.checkPeers = true
			h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return true }
			t.Cleanup(h.Close)

			src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 41000)
			dns1 := net.UDPDestination(net.ParseAddress("203.0.113.1"), 53)
			dns2 := net.UDPDestination(net.ParseAddress("203.0.113.2"), 53)
			web1 := net.UDPDestination(net.ParseAddress("203.0.113.1"), 443)
			web2 := net.UDPDestination(net.ParseAddress("203.0.113.2"), 443)

			var order []net.Destination
			if dnsFirst {
				order = []net.Destination{dns1, web1, dns2, web2}
			} else {
				order = []net.Destination{web1, dns1, web2, dns2}
			}
			for _, dst := range order {
				h.HandlePacket(src, dst, buf.FromBytes([]byte("p")))
			}

			flows := map[net.Destination]*udpConn{}
			for range 3 {
				c := startedFlow(t, started)
				flows[c.dst] = c
			}
			if flows[dns1] == nil || flows[dns2] == nil || flows[web1] == nil {
				t.Fatalf("unexpected flows started: %v", flows)
			}
			// web1 and web2 must share one non-DNS flow; dns1 and dns2 each get their own flow.
			if got := sent(t, flows[web1], 2); len(got) != 2 {
				t.Fatalf("non-DNS flow got %q, want 2 packets", got)
			}
			if got := sent(t, flows[dns1], 1); got[0] != "p to 203.0.113.1:53" {
				t.Fatalf("dns1 flow got %q", got)
			}
			if got := sent(t, flows[dns2], 1); got[0] != "p to 203.0.113.2:53" {
				t.Fatalf("dns2 flow got %q", got)
			}
			select {
			case extra := <-started:
				t.Fatalf("unexpected extra flow started for %v", extra.dst)
			case <-time.After(30 * time.Millisecond):
			}
		})
	}
}

// High peer churn across many incompatible routes bounds concurrent flows per socket to
// maxSocketFlows, evicts least-recently-active flows while preserving active ones, unlinks closed
// flows immediately, and cleans up cleanly on Close without leaks or races.
func TestUDPPeerRoutingBoundedFlowsLRUEvictionAndExpiry(t *testing.T) {
	started := make(chan *udpConn, maxSocketFlows+20)
	var exited atomic.Int32
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
		c := conn.(*udpConn)
		started <- c
		defer func() {
			_ = c.Close()
			exited.Add(1)
		}()
		for {
			mb, err := c.ReadMultiBuffer()
			if err != nil {
				if err != io.EOF {
					t.Errorf("unexpected read error: %v", err)
				}
				return
			}
			buf.ReleaseMulti(mb)
		}
	}, func([]byte, net.Destination, net.Destination) error { return nil })
	h.checkPeers = true
	// Every distinct peer port gets an incompatible route so each new peer opens a split flow.
	h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return false }
	t.Cleanup(h.Close)

	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 42000)
	hotPeer := net.UDPDestination(net.ParseAddress("203.0.113.1"), 1000)
	h.HandlePacket(src, hotPeer, buf.FromBytes([]byte("hot")))
	hotFlow := startedFlow(t, started)

	allFlows := []*udpConn{hotFlow}
	totalChurn := maxSocketFlows + 10
	for i := 1; i <= totalChurn; i++ {
		time.Sleep(time.Millisecond)
		peer := net.UDPDestination(net.ParseAddress("203.0.113.2"), net.Port(2000+i))
		h.HandlePacket(src, peer, buf.FromBytes([]byte("churn")))
		allFlows = append(allFlows, startedFlow(t, started))

		// Periodically send on hotPeer so LRU eviction keeps hotFlow alive.
		if i%2 == 0 {
			time.Sleep(time.Millisecond)
			h.HandlePacket(src, hotPeer, buf.FromBytes([]byte("hot")))
		}

		h.RLock()
		count := 0
		for f := h.udpConns[udpFlowKey{src: src}]; f != nil; f = f.former.Load() {
			count++
		}
		h.RUnlock()
		if count > maxSocketFlows {
			t.Fatalf("socket flow chain grew to %d, exceeds maxSocketFlows %d", count, maxSocketFlows)
		}
	}

	if hotFlow.over.Load() {
		t.Fatal("actively used hotFlow was evicted by LRU churn")
	}

	// Explicitly closing a middle flow must unlink it from the chain immediately.
	h.RLock()
	head := h.udpConns[udpFlowKey{src: src}]
	var middle *udpConn
	if head != nil {
		middle = head.former.Load()
	}
	h.RUnlock()
	if middle == nil {
		t.Fatal("expected at least 2 live flows in chain")
	}
	_ = middle.Close()
	h.RLock()
	for f := h.udpConns[udpFlowKey{src: src}]; f != nil; f = f.former.Load() {
		if f == middle {
			h.RUnlock()
			t.Fatal("closed middle flow remained linked in chain")
		}
	}
	h.RUnlock()

	// Closing the handler must close every remaining flow and leave zero maps populated.
	h.Close()
	deadline := time.Now().Add(2 * time.Second)
	for int(exited.Load()) < len(allFlows) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := int(exited.Load()); got != len(allFlows) {
		t.Fatalf("%d of %d flow goroutines exited after Close", got, len(allFlows))
	}
	h.RLock()
	connsLen, pendingLen, sockPendingLen := len(h.udpConns), len(h.pending), len(h.socketPending)
	h.RUnlock()
	if connsLen != 0 || pendingLen != 0 || sockPendingLen != 0 {
		t.Fatalf("post-Close maps non-empty: udpConns=%d pending=%d socketPending=%d", connsLen, pendingLen, sockPendingLen)
	}
}

// High peer churn against one compatible route bounds flow.names.peers at peerLimit, and concurrent
// peer storms while routing evaluation blocks bound pending maps at maxPendingPerSocket and clean up
// safely on Close without double-release or races.
func TestUDPPeerRoutingBoundedPeerMapAndPendingCapUnderChurn(t *testing.T) {
	t.Run("bounded_peers_map_and_no_overflow_migration", func(t *testing.T) {
		var received atomic.Int64
		var alikeAllow atomic.Bool
		alikeAllow.Store(true)
		started := make(chan *udpConn, maxSocketFlows+4)
		h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
			c := conn.(*udpConn)
			started <- c
			for {
				mb, err := c.ReadMultiBuffer()
				if err != nil {
					return
				}
				received.Add(int64(len(mb)))
				buf.ReleaseMulti(mb)
			}
		}, func([]byte, net.Destination, net.Destination) error { return nil })
		h.checkPeers = true
		h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool {
			return alikeAllow.Load()
		}
		t.Cleanup(h.Close)

		src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 43000)
		totalPeers := peerLimit + 200
		peers := make([]net.Destination, totalPeers)
		for i := range totalPeers {
			peers[i] = net.UDPDestination(net.IPAddress([]byte{203, 0, byte(i / 250), byte(1 + i%250)}), net.Port(10000+i))
		}
		h.HandlePacket(src, peers[0], buf.FromBytes([]byte("m")))
		primary := startedFlow(t, started)

		// Pace submissions below maxPendingPerSocket so concurrent settlements never drop
		// peers under CPU contention; every peer must settle and be recorded deterministically.
		const batchSize = maxPendingPerSocket / 2
		for start := 1; start < totalPeers; start += batchSize {
			end := min(start+batchSize, totalPeers)
			for i := start; i < end; i++ {
				h.HandlePacket(src, peers[i], buf.FromBytes([]byte("m")))
			}
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				h.RLock()
				pendingLen := len(h.pending)
				h.RUnlock()
				if pendingLen == 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
		}

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			h.RLock()
			pendingLen := len(h.pending)
			h.RUnlock()
			if pendingLen == 0 && received.Load() >= int64(totalPeers) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		// Collect all flows opened while admitting peerLimit+200 compatible peers.
		// Once primary hits peerLimit, overflow peers must open a fresh bounded flow rather than
		// riding primary unrecorded.
		flows := []*udpConn{primary}
		for {
			select {
			case extra := <-started:
				flows = append(flows, extra)
			default:
				goto checkedFlows
			}
		}
	checkedFlows:
		if len(flows) < 2 || len(flows) > maxSocketFlows {
			t.Fatalf("opened %d flows for %d peers, want 2..%d", len(flows), totalPeers, maxSocketFlows)
		}
		for idx, fl := range flows {
			if names := fl.names.Load(); names != nil {
				names.Lock()
				peerCount := len(names.peers)
				names.Unlock()
				if peerCount > peerLimit {
					t.Fatalf("flow %d names.peers grew to %d, exceeds peerLimit %d", idx, peerCount, peerLimit)
				}
			}
		}

		// Simulate a policy switch (alike now returns false for new peers): every previously
		// admitted peer — including all overflow peers past peerLimit — MUST stay on its live flow
		// without opening any new flow or migrating.
		alikeAllow.Store(false)
		beforeRecv := received.Load()
		for i := peerLimit - 10; i < totalPeers; i++ {
			h.HandlePacket(src, peers[i], buf.FromBytes([]byte("s")))
		}
		deadline = time.Now().Add(5 * time.Second)
		wantRecv := beforeRecv + int64(totalPeers-(peerLimit-10))
		for time.Now().Before(deadline) && received.Load() < wantRecv {
			time.Sleep(5 * time.Millisecond)
		}
		if received.Load() < wantRecv {
			t.Fatalf("post-switch packets received = %d, want %d", received.Load()-beforeRecv, totalPeers-(peerLimit-10))
		}
		select {
		case extra := <-started:
			t.Fatalf("admitted overflow peer silently migrated to new flow %v after switch", extra.dst)
		case <-time.After(30 * time.Millisecond):
		}
	})

	t.Run("bounded_pending_cap_and_close_race", func(t *testing.T) {
		gate := make(chan struct{})
		var gateOnce sync.Once
		started := make(chan *udpConn, 4)
		h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
			started <- conn.(*udpConn)
		}, func([]byte, net.Destination, net.Destination) error { return nil })
		h.checkPeers = true
		h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool {
			<-gate
			return false
		}

		src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 43001)
		h.HandlePacket(src, net.UDPDestination(net.ParseAddress("203.0.113.1"), 443), buf.FromBytes([]byte("first")))
		_ = startedFlow(t, started)

		// Blast more than maxPendingPerSocket distinct peers while alike() is blocked.
		for i := range maxPendingPerSocket + 40 {
			peer := net.UDPDestination(net.IPAddress([]byte{203, 0, byte(10 + i/250), byte(1 + i%250)}), net.Port(20000+i))
			for range fakeNameBacklog + 2 {
				h.HandlePacket(src, peer, buf.FromBytes([]byte("burst")))
			}
		}

		h.RLock()
		pendingLen := len(h.pending)
		sockPending := h.socketPending[src]
		h.RUnlock()
		if pendingLen > maxPendingPerSocket || sockPending > maxPendingPerSocket {
			t.Fatalf("pending=%d socketPending=%d exceeded maxPendingPerSocket=%d", pendingLen, sockPending, maxPendingPerSocket)
		}
		if pendingLen != maxPendingPerSocket {
			t.Fatalf("pending=%d, want %d saturated slots", pendingLen, maxPendingPerSocket)
		}

		// Close handler while all settlePeer goroutines are still blocked in alike(), then unblock them.
		h.Close()
		gateOnce.Do(func() { close(gate) })
		// Wait briefly for in-flight settlePeer goroutines to unwind cleanly under -race.
		time.Sleep(30 * time.Millisecond)

		h.RLock()
		if len(h.pending) != 0 || len(h.socketPending) != 0 || len(h.udpConns) != 0 {
			h.RUnlock()
			t.Fatalf("post-Close maps not empty: pending=%d socketPending=%d udpConns=%d", len(h.pending), len(h.socketPending), len(h.udpConns))
		}
		h.RUnlock()
	})
}

// LRU eviction must cancel the evicted flow's dispatch context (so outbounds blocked on ctx.Done(),
// such as blackhole, terminate immediately) and discard/release any unread queued buffers.
func TestUDPPeerRoutingLRUEvictionCancelsDispatchAndDiscardsBuffers(t *testing.T) {
	started := make(chan *udpConn, maxSocketFlows+8)
	var active atomic.Int32
	var canceled atomic.Int32
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
		c := conn.(*udpConn)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if !c.attachCancel(cancel) {
			canceled.Add(1)
			_ = c.Close()
			return
		}
		active.Add(1)
		started <- c
		defer func() {
			active.Add(-1)
			_ = c.Close()
		}()
		// Simulate blackhole: do not read c.queue, block only on ctx.Done().
		<-ctx.Done()
		canceled.Add(1)
	}, func([]byte, net.Destination, net.Destination) error { return nil })
	h.checkPeers = true
	h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return false }
	t.Cleanup(h.Close)

	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 44000)
	total := maxSocketFlows + 4
	flows := make([]*udpConn, 0, total)
	for i := range total {
		time.Sleep(time.Millisecond)
		peer := net.UDPDestination(net.ParseAddress("203.0.113.10"), net.Port(5000+i))
		h.HandlePacket(src, peer, buf.FromBytes([]byte("blocked")))
		flows = append(flows, startedFlow(t, started))
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if active.Load() <= int32(maxSocketFlows) && canceled.Load() >= int32(total-maxSocketFlows) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := active.Load(); got > int32(maxSocketFlows) {
		t.Fatalf("active blocked outbounds = %d, want <= %d after LRU eviction", got, maxSocketFlows)
	}
	if got := canceled.Load(); got < int32(total-maxSocketFlows) {
		t.Fatalf("canceled evicted outbounds = %d, want >= %d", got, total-maxSocketFlows)
	}
	// Every evicted flow must have drained its unread packet queue.
	for _, fl := range flows {
		if !fl.over.Load() {
			continue
		}
		fl.queue.mu.Lock()
		remaining := len(fl.queue.items)
		fl.queue.mu.Unlock()
		if remaining != 0 {
			t.Fatalf("evicted flow %v retained %d unread queued buffers", fl.dst, remaining)
		}
	}
}

// A domain/FakeDNS-first flow must derive its address family strictly from authoritative outbound
// resolution (FlowRoute.Resolved() or latched remoteFirst), never speculative local DNS: peers
// arriving before authoritative resolution split cleanly, and once IPv4/IPv6 is published, only
// compatible-family peers share the full-cone flow.
func TestUDPPeerRoutingDomainFirstFlowSeparatesResolvedAddressFamily(t *testing.T) {
	cases := []struct {
		name         string
		domain       string
		resolvedIP   string
		sameFamPeer  net.Destination
		otherFamPeer net.Destination
	}{
		{
			name:         "IPv4ResolvedSplitsIPv6Literal",
			domain:       "v4.example.test",
			resolvedIP:   "198.51.100.1",
			sameFamPeer:  net.UDPDestination(net.ParseAddress("198.51.100.2"), 443),
			otherFamPeer: net.UDPDestination(net.ParseAddress("2001:db8::1"), 443),
		},
		{
			name:         "IPv6ResolvedSplitsIPv4Literal",
			domain:       "v6.example.test",
			resolvedIP:   "2001:db8::10",
			sameFamPeer:  net.UDPDestination(net.ParseAddress("2001:db8::20"), 443),
			otherFamPeer: net.UDPDestination(net.ParseAddress("198.51.100.20"), 443),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := make(chan *udpConn, 4)
			h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
				c := conn.(*udpConn)
				if c.dst.Address.Family().IsDomain() && c.route != nil {
					c.route.Resolve(net.ParseAddress(tc.resolvedIP))
				}
				started <- c
			}, func([]byte, net.Destination, net.Destination) error { return nil })
			h.checkPeers = true
			h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return true }
			t.Cleanup(h.Close)

			src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 44100)
			firstDst := net.UDPDestination(net.DomainAddress(tc.domain), 443)
			h.HandlePacket(src, firstDst, buf.FromBytes([]byte("first")))
			firstFlow := startedFlow(t, started)
			if got := sent(t, firstFlow, 1); got[0] != "first to "+tc.domain+":443" {
				t.Fatalf("first flow got %v", got)
			}

			// Same-family literal peer must share the domain-first flow.
			h.HandlePacket(src, tc.sameFamPeer, buf.FromBytes([]byte("same")))
			if got := sent(t, firstFlow, 1); got[0] != "same to "+tc.sameFamPeer.NetAddr() {
				t.Fatalf("same-family literal did not share domain flow: got %v", got)
			}

			// Opposite-family literal peer must split onto its own flow.
			h.HandlePacket(src, tc.otherFamPeer, buf.FromBytes([]byte("other")))
			splitFlow := startedFlow(t, started)
			if splitFlow == firstFlow || splitFlow.dst != tc.otherFamPeer {
				t.Fatalf("opposite-family literal peer got flow dst=%v, want split flow for %v", splitFlow.dst, tc.otherFamPeer)
			}
			if got := sent(t, splitFlow, 1); got[0] != "other to "+tc.otherFamPeer.NetAddr() {
				t.Fatalf("split flow got %v", got)
			}
		})
	}

	// Regression for late outbound resolution: local DNS predicts IPv6 for the domain-first flow
	// while FlowRoute.Resolve later publishes IPv4. Before Resolve runs, an IPv6 literal MUST split
	// instead of trusting local DNS; once Resolve publishes IPv4, IPv4 literals share the flow.
	t.Run("LateResolveOverridesSpeculativeIPv6DNS", func(t *testing.T) {
		started := make(chan *udpConn, 8)
		h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
			started <- conn.(*udpConn)
		}, func([]byte, net.Destination, net.Destination) error { return nil })
		h.checkPeers = true
		h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return true }
		h.realDomain = func(_ context.Context, addr net.Address, _ net.AddressFamily) (net.Address, error) {
			if addr.Family().IsDomain() && addr.Domain() == "dual.example.test" {
				return net.ParseAddress("2001:db8::1"), nil
			}
			return nil, io.EOF
		}
		t.Cleanup(h.Close)

		src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 44101)
		firstDst := net.UDPDestination(net.DomainAddress("dual.example.test"), 443)
		earlyV6 := net.UDPDestination(net.ParseAddress("2001:db8::2"), 443)
		laterV4 := net.UDPDestination(net.ParseAddress("198.51.100.2"), 443)
		laterV6 := net.UDPDestination(net.ParseAddress("2001:db8::3"), 443)

		h.HandlePacket(src, firstDst, buf.FromBytes([]byte("first")))
		firstFlow := startedFlow(t, started)
		if got := sent(t, firstFlow, 1); got[0] != "first to dual.example.test:443" {
			t.Fatalf("first flow got %v", got)
		}

		// Before FlowRoute.Resolve runs, earlyV6 must split despite local DNS predicting IPv6.
		h.HandlePacket(src, earlyV6, buf.FromBytes([]byte("early-v6")))
		v6Flow := startedFlow(t, started)
		if v6Flow == firstFlow || v6Flow.dst != earlyV6 {
			t.Fatalf("early IPv6 literal was not split before Resolve: flow dst=%v", v6Flow.dst)
		}
		if got := sent(t, v6Flow, 1); got[0] != "early-v6 to [2001:db8::2]:443" {
			t.Fatalf("v6 split flow got %v", got)
		}

		// Outbound later publishes IPv4 via FlowRoute.Resolve.
		firstFlow.route.Resolve(net.ParseAddress("198.51.100.1"))

		// Compatible IPv4 literal now shares firstFlow.
		h.HandlePacket(src, laterV4, buf.FromBytes([]byte("later-v4")))
		if got := sent(t, firstFlow, 1); got[0] != "later-v4 to 198.51.100.2:443" {
			t.Fatalf("post-Resolve IPv4 literal did not share domain flow: got %v", got)
		}

		// A new IPv6 literal splits (shares v6Flow, never firstFlow).
		h.HandlePacket(src, laterV6, buf.FromBytes([]byte("later-v6")))
		if got := sent(t, v6Flow, 1); got[0] != "later-v6 to [2001:db8::3]:443" {
			t.Fatalf("post-Resolve IPv6 literal did not stay isolated from IPv4 domain flow: got %v", got)
		}
	})
}

// Concurrent resolutions of the same domain on ports 443 and 8443 returning distinct IPs
// (192.0.2.1 and 192.0.2.2) must key forward translations by full (addr, port) so neither port
// overwrites the other's forward or reverse mapping.
func TestUDPPeerRoutingConcurrentCrossPortTranslationsIsolated(t *testing.T) {
	started := make(chan *udpConn, 4)
	h := newUdpConnectionHandler(func(conn net.Conn, _ net.Destination) {
		started <- conn.(*udpConn)
	}, func([]byte, net.Destination, net.Destination) error { return nil })
	h.checkPeers = true
	h.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return true }

	// Synchronize both concurrent lookups so they overlap before either commits.
	var entered atomic.Int32
	bothIn := make(chan struct{})
	h.realDomain = func(_ context.Context, addr net.Address, _ net.AddressFamily) (net.Address, error) {
		idx := entered.Add(1)
		if idx == 2 {
			close(bothIn)
		} else {
			select {
			case <-bothIn:
			case <-time.After(5 * time.Second):
				return nil, io.EOF
			}
		}
		if idx == 1 {
			return net.ParseAddress("192.0.2.1"), nil
		}
		return net.ParseAddress("192.0.2.2"), nil
	}
	t.Cleanup(h.Close)

	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 44200)
	firstLiteral := net.UDPDestination(net.ParseAddress("198.51.100.1"), 5000)
	h.HandlePacket(src, firstLiteral, buf.FromBytes([]byte("init")))
	flow := startedFlow(t, started)
	if got := sent(t, flow, 1); got[0] != "init to 198.51.100.1:5000" {
		t.Fatalf("init got %v", got)
	}

	dom443 := net.UDPDestination(net.DomainAddress("multi.example.test"), 443)
	dom8443 := net.UDPDestination(net.DomainAddress("multi.example.test"), 8443)

	// Launch both ports concurrently.
	h.HandlePacket(src, dom443, buf.FromBytes([]byte("p443-1")))
	h.HandlePacket(src, dom8443, buf.FromBytes([]byte("p8443-1")))

	firstBatch := sent(t, flow, 2)
	resolvedByPort := map[string]string{}
	for _, entry := range firstBatch {
		// format: "<payload> to <ip>:<port>"
		switch {
		case len(entry) > 10 && entry[:10] == "p443-1 to ":
			resolvedByPort["443"] = entry[10:]
		case len(entry) > 11 && entry[:11] == "p8443-1 to ":
			resolvedByPort["8443"] = entry[11:]
		default:
			t.Fatalf("unexpected first batch entry %q", entry)
		}
	}
	if resolvedByPort["443"] == "" || resolvedByPort["8443"] == "" {
		t.Fatalf("missing initial translated packets: %v", resolvedByPort)
	}
	ip443, _, _ := net.SplitHostPort(resolvedByPort["443"])
	ip8443, _, _ := net.SplitHostPort(resolvedByPort["8443"])
	if ip443 == ip8443 {
		t.Fatalf("expected distinct IPs across ports 443 (%s) and 8443 (%s)", ip443, ip8443)
	}

	// Follow-up packets on both ports must keep their exact per-port translations (no overwrite!).
	h.HandlePacket(src, dom443, buf.FromBytes([]byte("p443-2")))
	h.HandlePacket(src, dom8443, buf.FromBytes([]byte("p8443-2")))
	followBatch := sent(t, flow, 2)
	for _, entry := range followBatch {
		switch {
		case len(entry) > 10 && entry[:10] == "p443-2 to ":
			if got := entry[10:]; got != resolvedByPort["443"] {
				t.Fatalf("port 443 translation overwritten: got %s, want %s", got, resolvedByPort["443"])
			}
		case len(entry) > 11 && entry[:11] == "p8443-2 to ":
			if got := entry[11:]; got != resolvedByPort["8443"] {
				t.Fatalf("port 8443 translation overwritten: got %s, want %s", got, resolvedByPort["8443"])
			}
		default:
			t.Fatalf("unexpected follow-up entry %q", entry)
		}
	}

	// Reverse mappings for both (ip, port) endpoints must restore multi.example.test:<port>.
	if got := flow.appPeer(net.UDPDestination(net.ParseAddress(ip443), 443)); got != dom443 {
		t.Fatalf("appPeer(%s:443) = %v, want %v", ip443, got, dom443)
	}
	if got := flow.appPeer(net.UDPDestination(net.ParseAddress(ip8443), 8443)); got != dom8443 {
		t.Fatalf("appPeer(%s:8443) = %v, want %v", ip8443, got, dom8443)
	}
}
