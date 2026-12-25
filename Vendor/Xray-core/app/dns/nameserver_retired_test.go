package dns

import (
	"context"
	"fmt"
	gonet "net"
	"net/url"
	"runtime"
	"sync"
	"testing"
	"time"
	"weak"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/net/dns/dnsmessage"
)

// Elarni: what a name server retired for a grace closes with the name server, not when the grace
// has passed: until then it held the whole core that closed.
func TestWhatANameServerRetiredClosesWithIt(t *testing.T) {
	var held retired
	closed := map[string]int{}
	held.after(time.Hour, func() { closed["waiting"]++ })
	done := make(chan struct{})
	held.after(time.Millisecond, func() { close(done) })
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("what was retired did not close after its grace")
	}
	if closed["waiting"] != 0 {
		t.Fatal("what was retired closed before its grace and before the name server")
	}
	held.closeNow()
	if closed["waiting"] != 1 {
		t.Fatalf("the name server closed, and what it retired closed %d times", closed["waiting"])
	}
	held.after(time.Hour, func() { closed["late"]++ })
	if closed["late"] != 1 {
		t.Fatal("what a closed name server retired stays open")
	}
	held.closeNow()
	if closed["waiting"] != 1 || closed["late"] != 1 {
		t.Fatalf("closed again: %v", closed)
	}
}

// The runtime keeps the function of a timer that was stopped until the timer's deadline, among
// enough timers that are due later: a name server that closed must not be held through it for
// the grace, which is the whole core it belonged to.
func TestWhatANameServerRetiredIsNotHeldByItsStoppedTimer(t *testing.T) {
	for range 256 {
		defer time.AfterFunc(time.Hour, func() {}).Stop()
	}
	var held retired
	retire := func() weak.Pointer[[1 << 20]byte] {
		connection := new([1 << 20]byte)
		held.after(time.Hour, func() { connection[0]++ })
		return weak.Make(connection)
	}
	connection := retire()
	held.closeNow()
	deadline := time.Now().Add(3 * time.Second)
	for connection.Value() != nil {
		if time.Now().After(deadline) {
			t.Fatal("what a closed name server retired is still held")
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// Elarni F5 (PR 20): retiring an active DNS context during in-flight DoH/UDP/TCP lookups drains
// healthy queries to completion, forcibly cancels hung queries when the drain deadline elapses,
// never retains retired contexts via stopped timers, and keeps active/retiring counts, connections,
// and goroutines strictly bounded across repeated switches.
func TestF5DNSContextRetireDrainsInFlightAndReclaimsResources(t *testing.T) {
	for _, tc := range []struct {
		name       string
		serverAddr string
	}{
		{"udp", "192.0.2.53"},
		{"doh", "h2c://192.0.2.53:443/dns-query"},
		{"tcp", "tcp://192.0.2.53:53"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inFlightEntered := make(chan struct{}, 2)
			releaseHealthy := make(chan struct{})
			hungEntered := make(chan struct{}, 2)
			releaseHung := make(chan struct{})
			var closeHungOnce sync.Once
			unblockHung := func() { closeHungOnce.Do(func() { close(releaseHung) }) }
			defer unblockHung()

			disp := newF5TestDispatcher(func(exit, _ string) controlledDNSAnswer {
				switch exit {
				case "exit-slow":
					return controlledDNSAnswer{ip: [4]byte{10, 1, 0, 1}}
				case "exit-fast":
					return controlledDNSAnswer{ip: [4]byte{10, 2, 0, 2}}
				case "exit-g2":
					return controlledDNSAnswer{ip: [4]byte{10, 9, 0, 9}}
				default:
					return controlledDNSAnswer{ip: [4]byte{10, 3, 0, 3}}
				}
			})
			disp.onQuery = func(exit, qname string) {
				switch {
				case exit == "exit-slow" && qname == "healthy.test.":
					inFlightEntered <- struct{}{}
					<-releaseHealthy
				case exit == "exit-hung" && qname == "stalled.test.":
					hungEntered <- struct{}{}
					<-releaseHung
				}
			}

			instance, err := core.New(&core.Config{})
			common.Must(err)
			common.Must(instance.AddFeature(disp))
			ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
			root, err := New(ctx, makeF5DNSConfig("dns-drain", tc.serverAddr, false))
			common.Must(err)
			root.contextPool().drainGrace = 150 * time.Millisecond
			common.Must(root.Start())
			t.Cleanup(func() { _ = root.Close() })

			netGen := internet.PathGeneration()
			g2Key := routing.DNSContextKey{
				Owner:  routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g2"},
				Member: "exit-g2", OwnerGeneration: 1, NetworkGeneration: netGen,
			}
			g1Key := func(member string, gen uint64) routing.DNSContextKey {
				return routing.DNSContextKey{
					Owner:  routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"},
					Member: member, OwnerGeneration: gen, NetworkGeneration: netGen,
				}
			}

			// Warm G2 so we also prove G2 stays untouched across drains.
			if got := f5LookupIP(t, root, g2Key, "g2.test", false); got != "10.9.0.9" {
				t.Fatalf("g2 = %s", got)
			}

			// 1. Healthy in-flight lookup on G1 gen 1 drains cleanly after G1 switches to gen 2.
			healthyRes := make(chan string, 1)
			healthyErr := make(chan error, 1)
			go func() {
				ips, _, lerr := root.LookupIPContext(
					routing.ContextWithDNSContext(context.Background(), g1Key("exit-slow", 1)),
					"healthy.test", dns.IPOption{IPv4Enable: true},
				)
				if lerr != nil {
					healthyErr <- lerr
					return
				}
				healthyRes <- ips[0].String()
			}()
			select {
			case <-inFlightEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("in-flight G1 gen 1 query never reached dispatcher")
			}

			// Switch G1 to gen 2 while gen 1 is in flight.
			if got := f5LookupIP(t, root, g1Key("exit-fast", 2), "healthy.test", false); got != "10.2.0.2" {
				t.Fatalf("G1 gen 2 = %s, want 10.2.0.2", got)
			}
			if root.RetiringContextCount() != 1 {
				t.Fatalf("expected 1 draining G1 gen 1 context, got %d", root.RetiringContextCount())
			}

			close(releaseHealthy)
			select {
			case err := <-healthyErr:
				t.Fatalf("draining healthy lookup failed: %v", err)
			case got := <-healthyRes:
				if got != "10.1.0.1" {
					t.Fatalf("draining healthy lookup = %s, want 10.1.0.1", got)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("draining healthy lookup did not complete")
			}

			// Once last in-flight lookup completes, retired context closes immediately.
			deadline := time.Now().Add(2 * time.Second)
			for root.RetiringContextCount() != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if root.RetiringContextCount() != 0 {
				t.Fatalf("retired context stayed open after drain: retiring=%d", root.RetiringContextCount())
			}

			// 2. Hung in-flight lookup on G1 gen 3 is forcibly aborted when drain grace elapses.
			hungDone := make(chan error, 1)
			go func() {
				_, _, lerr := root.LookupIPContext(
					routing.ContextWithDNSContext(context.Background(), g1Key("exit-hung", 3)),
					"stalled.test", dns.IPOption{IPv4Enable: true},
				)
				hungDone <- lerr
			}()
			select {
			case <-hungEntered:
			case <-time.After(5 * time.Second):
				t.Fatal("hung G1 gen 3 query never reached dispatcher")
			}
			// Proactive retirement (as Router.UpdatePolicySelections invokes) must enforce drain deadline.
			root.RetirePolicyGroup("g1", 4)
			select {
			case lerr := <-hungDone:
				if lerr == nil {
					t.Fatal("hung lookup unexpectedly succeeded after drain deadline")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("hung lookup was not forcibly terminated on drain deadline")
			}
			deadline = time.Now().Add(2 * time.Second)
			for root.RetiringContextCount() != 0 && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if root.RetiringContextCount() != 0 {
				t.Fatalf("hung retired context leaked: retiring=%d", root.RetiringContextCount())
			}
			// Even while the remote hung responder is still blocked, the client must have
			// closed the hung connection (leaving at most G2's live connection open).
			deadline = time.Now().Add(2 * time.Second)
			for disp.openConn.Load() > 1 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if open := disp.openConn.Load(); open > 1 {
				t.Fatalf("hung connection was not closed on drain deadline: openConn=%d", open)
			}
			unblockHung()

			// G2 must still be cached and untouched.
			if got := f5LookupIP(t, root, g2Key, "g2.test", false); got != "10.9.0.9" {
				t.Fatalf("g2 after drains = %s", got)
			}
			if disp.queryCount("exit-g2") != 1 {
				t.Fatalf("g2 was re-queried %d times during G1 drains, want 1", disp.queryCount("exit-g2"))
			}

			// 3. Repeated switches (40x) converge to bounded active/retiring counts and zero leaked conns/goroutines.
			runtime.GC()
			baseGoroutines := runtime.NumGoroutine()
			for sw := uint64(4); sw < 44; sw++ {
				m := "exit-fast"
				if sw%2 == 1 {
					m = "exit-slow"
				}
				_ = f5LookupIP(t, root, g1Key(m, sw), "burst.test", false)
			}
			if root.ActiveContextCount() != 2 || root.RetiringContextCount() != 0 {
				t.Fatalf("after 40 switches: active=%d retiring=%d, want 2 and 0",
					root.ActiveContextCount(), root.RetiringContextCount())
			}

			common.Must(root.Close())
			deadline = time.Now().Add(3 * time.Second)
			for disp.openConn.Load() != 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			if open := disp.openConn.Load(); open != 0 {
				t.Fatalf("%d resolver connections remained open after DNS.Close()", open)
			}
			deadline = time.Now().Add(2 * time.Second)
			for runtime.NumGoroutine() > baseGoroutines+8 && time.Now().Before(deadline) {
				runtime.GC()
				time.Sleep(10 * time.Millisecond)
			}
			if got := runtime.NumGoroutine(); got > baseGoroutines+8 {
				t.Fatalf("goroutine leak after 40 switches + Close(): before=%d after=%d", baseGoroutines, got)
			}
		})
	}
}

// A retired F5 DNS context whose drain timer was stopped on completion must be reclaimable by GC
// immediately, even when the configured drain grace is long.
func TestRetiredF5DNSContextIsNotHeldByStoppedTimer(t *testing.T) {
	for range 256 {
		defer time.AfterFunc(time.Hour, func() {}).Stop()
	}
	disp := newF5TestDispatcher(func(_, _ string) controlledDNSAnswer {
		return controlledDNSAnswer{ip: [4]byte{10, 5, 0, 1}}
	})
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	var once sync.Once
	disp.onQuery = func(exit, _ string) {
		if exit == "exit-gc" {
			once.Do(func() {
				entered <- struct{}{}
				<-release
			})
		}
	}
	instance, err := core.New(&core.Config{})
	common.Must(err)
	common.Must(instance.AddFeature(disp))
	ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
	root, err := New(ctx, makeF5DNSConfig("dns-gc", "192.0.2.53", false))
	common.Must(err)
	root.contextPool().drainGrace = time.Hour
	common.Must(root.Start())
	defer root.Close()

	netGen := internet.PathGeneration()
	k1 := routing.DNSContextKey{
		Owner:  routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"},
		Member: "exit-gc", OwnerGeneration: 1, NetworkGeneration: netGen,
	}
	k2 := k1
	k2.Member = "exit-next"
	k2.OwnerGeneration = 2

	var weakCtx weak.Pointer[dnsContext]
	done := make(chan error, 1)
	go func() {
		_, _, lerr := root.LookupIPContext(routing.ContextWithDNSContext(context.Background(), k1), "gc.test", dns.IPOption{IPv4Enable: true})
		done <- lerr
	}()
	<-entered

	// Capture weak pointer to the active k1 context before superseding it.
	pool := root.contextPool()
	pool.mu.Lock()
	weakCtx = weak.Make(pool.active[k1])
	pool.mu.Unlock()

	// Supersede k1 with k2 so k1 starts its 1-hour drain timer.
	_ = f5LookupIP(t, root, k2, "gc.test", false)
	close(release)
	if lerr := <-done; lerr != nil {
		t.Fatalf("k1 lookup failed: %v", lerr)
	}

	deadline := time.Now().Add(3 * time.Second)
	for weakCtx.Value() != nil {
		if time.Now().After(deadline) {
			t.Fatal("retired F5 dnsContext is still held after drain completed and timer stopped")
		}
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
}

// Regression for Round 1 Finding #1: Close() racing with periodic cleanup Start() in
// CacheController.updateRecord and ClassicNameServer.addPendingRequest must never panic.
func TestPeriodicCleanupStartRacingCloseDoesNotPanic(t *testing.T) {
	t.Run("cache_controller_synchronized_close", func(t *testing.T) {
		cc := NewCacheController("test-cc", false, false, 0)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		origExec := cc.cacheCleanup.Execute
		cc.cacheCleanup.Execute = func() error {
			once.Do(func() {
				close(entered)
				<-release
			})
			return origExec()
		}

		panicCh := make(chan any, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					panicCh <- r
				}
			}()
			cc.updateRecord(
				&dnsRequest{domain: "site.test.", reqType: dnsmessage.TypeA, start: time.Now()},
				&IPRecord{IP: []net.IP{net.ParseIP("10.0.0.1")}, Expire: time.Now().Add(time.Minute)},
			)
		}()

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("cacheCleanup.Execute never entered")
		}
		common.Must(cc.Close())
		close(release)

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("updateRecord did not finish")
		}
		select {
		case p := <-panicCh:
			t.Fatalf("updateRecord panicked during concurrent Close(): %v", p)
		default:
		}
	})

	t.Run("classic_udp_synchronized_close", func(t *testing.T) {
		disp := newF5TestDispatcher(func(_, _ string) controlledDNSAnswer {
			return controlledDNSAnswer{ip: [4]byte{10, 0, 0, 1}}
		})
		udpNS := NewClassicNameServer(net.UDPDestination(net.ParseAddress("192.0.2.53"), 53), disp, false, false, 0, nil)
		entered := make(chan struct{})
		release := make(chan struct{})
		var once sync.Once
		origExec := udpNS.requestsCleanup.Execute
		udpNS.requestsCleanup.Execute = func() error {
			once.Do(func() {
				close(entered)
				<-release
			})
			return origExec()
		}

		panicCh := make(chan any, 1)
		resCh := make(chan bool, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					panicCh <- r
				}
			}()
			ok := udpNS.addPendingRequest(&udpDnsRequest{
				dnsRequest: dnsRequest{msg: &dnsmessage.Message{Header: dnsmessage.Header{ID: 42}}},
				ctx:        context.Background(),
			})
			resCh <- ok
		}()

		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("requestsCleanup.Execute never entered")
		}
		common.Must(udpNS.Close())
		close(release)

		select {
		case p := <-panicCh:
			t.Fatalf("addPendingRequest panicked during concurrent Close(): %v", p)
		case ok := <-resCh:
			if ok {
				t.Fatal("addPendingRequest returned true after Close()")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("addPendingRequest did not finish")
		}
	})
}

// Regression for Round 1 Finding #5: QUICNameServer must not hold its mutex across handshakes,
// so direct Close() returns promptly and F5 context retirement vacates within the 20 ms drain grace
// even against a silent loopback UDP peer.
func TestQUICNameServerRetireAndCloseDoNotBlockOnSilentPeer(t *testing.T) {
	silentPeer, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silentPeer.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, rerr := silentPeer.ReadFrom(buf); rerr != nil {
				return
			}
		}
	}()
	port := silentPeer.LocalAddr().(*gonet.UDPAddr).Port
	rawURL := fmt.Sprintf("quic+local://127.0.0.1:%d", port)

	t.Run("direct_close_during_stalled_handshake", func(t *testing.T) {
		u, err := url.Parse(rawURL)
		common.Must(err)
		ns, err := NewQUICNameServer(u, false, false, 0, nil)
		common.Must(err)

		queryErr := make(chan error, 1)
		go func() {
			_, _, qerr := ns.QueryIP(context.Background(), "silent.test", dns.IPOption{IPv4Enable: true})
			queryErr <- qerr
		}()

		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			ns.RLock()
			dialing := ns.dialing != nil
			ns.RUnlock()
			if dialing {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		ns.RLock()
		dialing := ns.dialing != nil
		ns.RUnlock()
		if !dialing {
			t.Fatal("QUICNameServer never entered handshake")
		}

		start := time.Now()
		common.Must(ns.Close())
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("QUICNameServer.Close() blocked for %v during stalled handshake, want < 500ms", elapsed)
		}
		select {
		case qerr := <-queryErr:
			if qerr == nil {
				t.Fatal("stalled QUIC query unexpectedly succeeded after Close()")
			}
		case <-time.After(time.Second):
			t.Fatal("stalled QUIC query did not exit promptly after Close()")
		}
	})

	t.Run("context_retire_vacates_within_20ms_drain_grace", func(t *testing.T) {
		disp := newF5TestDispatcher(func(_, _ string) controlledDNSAnswer {
			return controlledDNSAnswer{ip: [4]byte{10, 0, 0, 1}}
		})
		instance, err := core.New(&core.Config{})
		common.Must(err)
		common.Must(instance.AddFeature(disp))
		ctx := context.WithValue(context.Background(), core.XrayKey(1), instance)
		root, err := New(ctx, makeF5DNSConfig("dns-quic", rawURL, false))
		common.Must(err)
		root.contextPool().drainGrace = 20 * time.Millisecond
		common.Must(root.Start())
		t.Cleanup(func() { _ = root.Close() })

		k1 := routing.DNSContextKey{
			Owner:             routing.FlowOwnerKey{Role: routing.FlowOwnerPolicyGroup, PolicyGroup: "g1"},
			Member:            "exit-silent",
			OwnerGeneration:   1,
			NetworkGeneration: internet.PathGeneration(),
		}
		lookupDone := make(chan error, 1)
		go func() {
			_, _, lerr := root.LookupIPContext(routing.ContextWithDNSContext(context.Background(), k1), "silent.test", dns.IPOption{IPv4Enable: true})
			lookupDone <- lerr
		}()

		pool := root.contextPool()
		var qns *QUICNameServer
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			pool.mu.Lock()
			if dc := pool.active[k1]; dc != nil {
				for _, cl := range dc.clients {
					if s, ok := cl.server.(*QUICNameServer); ok {
						qns = s
						break
					}
				}
			}
			pool.mu.Unlock()
			if qns != nil {
				qns.RLock()
				dialing := qns.dialing != nil
				qns.RUnlock()
				if dialing {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
		}
		if qns == nil {
			t.Fatal("QUIC context never became active")
		}

		start := time.Now()
		root.RetirePolicyGroup("g1", 2)

		vacateDeadline := time.Now().Add(500 * time.Millisecond)
		for root.RetiringContextCount() != 0 && time.Now().Before(vacateDeadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if retiring := root.RetiringContextCount(); retiring != 0 {
			t.Fatalf("retired QUIC context remained in retiring pool (%d) after %v (drain grace 20ms)", retiring, time.Since(start))
		}
		select {
		case lerr := <-lookupDone:
			if lerr == nil {
				t.Fatal("stalled QUIC lookup unexpectedly succeeded after drain grace")
			}
		case <-time.After(time.Second):
			t.Fatal("stalled QUIC lookup did not return promptly after drain grace")
		}
	})

	t.Run("transport_retire_cancels_stalled_handshake_and_unblocks_new_queries", func(t *testing.T) {
		u, err := url.Parse(rawURL)
		common.Must(err)
		ns, err := NewQUICNameServer(u, false, false, 0, nil)
		common.Must(err)
		t.Cleanup(func() { _ = ns.Close() })

		q1Done := make(chan error, 1)
		go func() {
			_, _, qerr := ns.QueryIP(context.Background(), "silent1.test", dns.IPOption{IPv4Enable: true})
			q1Done <- qerr
		}()

		var oldDialing chan struct{}
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			ns.RLock()
			oldDialing = ns.dialing
			ns.RUnlock()
			if oldDialing != nil {
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		if oldDialing == nil {
			t.Fatal("QUICNameServer never started initial handshake")
		}

		start := time.Now()
		ns.retire(20 * time.Millisecond)

		// Previous dialing channel must be closed immediately so new queries never wait on it.
		select {
		case <-oldDialing:
		case <-time.After(100 * time.Millisecond):
			t.Fatal("old dialing channel remained open after retire()")
		}

		// A new query after retire starts a fresh-generation handshake instead of waiting on q1.
		q2Ctx, q2Cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer q2Cancel()
		q2Done := make(chan error, 1)
		go func() {
			_, _, qerr := ns.QueryIP(q2Ctx, "silent2.test", dns.IPOption{IPv4Enable: true})
			q2Done <- qerr
		}()

		// q1's retired handshake must terminate promptly after the 20 ms grace (well below 500 ms).
		select {
		case qerr := <-q1Done:
			if qerr == nil {
				t.Fatal("retired stalled QUIC query unexpectedly succeeded")
			}
			if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
				t.Fatalf("retired QUIC handshake took %v after retire(20ms), want < 400ms", elapsed)
			}
		case <-time.After(450 * time.Millisecond):
			t.Fatal("retired QUIC handshake still pending >450ms after retire(20ms)")
		}

		select {
		case qerr := <-q2Done:
			if qerr == nil {
				t.Fatal("q2 against silent peer unexpectedly succeeded")
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("new-generation QUIC query did not exit promptly on its own deadline")
		}
	})
}
