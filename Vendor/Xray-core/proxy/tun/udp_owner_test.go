package tun

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	routing_session "github.com/xtls/xray-core/features/routing/session"
)

// Elarni: on Android the flows of a UDP socket belong to the app that owned the socket as they began
// (udp_owner.go). Its port may be another app's before they end.

// ownedFlows is fakeFlows whose sockets belong to app, -1 for one that is not known; hold, when set,
// keeps a lookup from giving its answer. Their clock is ahead by as much as a test lets pass. Every peer of a socket is routed alike, so only the owner starts a new flow.
type ownedFlows struct {
	*udpConnectionHandler
	started chan *udpConn
	app     atomic.Int64
	lookups atomic.Int64
	answers atomic.Int64 // lookups that know the app
	ahead   atomic.Int64
	hold    atomic.Pointer[chan struct{}]
}

func newOwnedFlows(t *testing.T) *ownedFlows {
	f := &ownedFlows{}
	f.udpConnectionHandler, f.started = fakeFlows(t, nil, nil)
	f.checkPeers = true
	f.clock = func() time.Time { return time.Now().Add(time.Duration(f.ahead.Load())) }
	f.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool { return true }
	f.owner = func(net.Destination, net.Destination) *net.SocketOwner {
		f.lookups.Add(1)
		return net.NewSocketOwner(func() (int, string, string, error) {
			uid := int(f.app.Load())
			f.answers.Add(1)
			if hold := f.hold.Load(); hold != nil {
				<-*hold
			}
			return uid, strconv.Itoa(uid), "", nil
		})
	}
	return f
}

func (f *ownedFlows) send(src, dst net.Destination, payload string) {
	f.HandlePacket(src, dst, buf.FromBytes([]byte(payload)))
}

func (f *ownedFlows) ownedBy(t *testing.T, conn *udpConn, app int) {
	t.Helper()
	if uid, _, _, _ := conn.owner.Find(); uid != app {
		t.Fatalf("the flow to %s belongs to %d, want %d", conn.dst.NetAddr(), uid, app)
	}
}

// pause makes the socket's newest flow one that heard nothing for as long as a port takes to change hands.
func pause(conn *udpConn) { conn.heard.Store(conn.handler.uptime() - int64(ownerPause)) }

func ended(t *testing.T, conn *udpConn) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !conn.over.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the last app's flow goes on for a port that is not its own any more")
		}
	}
}

func TestUDPPortTakenByAnotherAppStartsAFlowOfItsOwn(t *testing.T) {
	src := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000)
	server, other := peerAt(1, 3478), peerAt(2, 3478)
	for _, c := range []struct {
		name string
		next int
		to   net.Destination
	}{
		{"an app that is not known sends to a new peer", -1, other},
		{"another known app sends to a new peer", 10200, other},
		{"an app that is not known sends to the same peer after a pause", -1, server},
		{"another known app sends to the same peer after a pause", 10200, server},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newOwnedFlows(t)
			f.app.Store(10123)
			f.send(src, server, "a")
			first := startedFlow(t, f.started)
			sent(t, first, 1)
			f.ownedBy(t, first, 10123)

			f.app.Store(int64(c.next))
			if c.to == server {
				pause(first)
			}
			f.send(src, c.to, "b")
			second := startedFlow(t, f.started)
			if got := sent(t, second, 1); got[0] != "b to "+c.to.NetAddr() {
				t.Fatalf("the new flow got %q", got)
			}
			f.ownedBy(t, second, c.next)
			ended(t, first)
		})
	}
}

// An app that takes the port before a pause is found out while it keeps sending.
func TestUDPPortTakenWithoutAPauseLosesTheFlow(t *testing.T) {
	f := newOwnedFlows(t)
	f.app.Store(10123)
	src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 3478)
	f.send(src, server, "a")
	first := startedFlow(t, f.started)
	sent(t, first, 1)
	f.ownedBy(t, first, 10123)

	f.app.Store(-1)
	first.asked.Store(f.uptime() - int64(ownerPause))
	f.send(src, server, "b")
	ended(t, first)
	f.send(src, server, "c")
	second := startedFlow(t, f.started)
	if got := sent(t, second, 1); got[0] != "c to "+server.NetAddr() {
		t.Fatalf("the new flow got %q", got)
	}
	f.ownedBy(t, second, -1)
}

func TestUDPSocketKeepsItsFlowWhileItIsTheSameApps(t *testing.T) {
	f := newOwnedFlows(t)
	f.app.Store(10123)
	src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 50000)
	f.send(src, server, "a")
	flow := startedFlow(t, f.started)
	sent(t, flow, 1)
	f.send(src, server, "b")
	sent(t, flow, 1)
	if n := f.lookups.Load(); n != 1 {
		t.Fatalf("%d lookups for a socket that keeps sending", n)
	}
	f.send(src, peerAt(2, 50000), "c")
	sent(t, flow, 1)

	// After a pause everything the app sends waits for the one lookup, more than a new peer may have
	// waiting, and arrives in order.
	hold := make(chan struct{})
	f.hold.Store(&hold)
	pause(flow)
	before := f.lookups.Load()
	var want []string
	for i := range fakeNameBacklog * 2 {
		f.send(src, server, fmt.Sprint(i))
		want = append(want, fmt.Sprint(i, " to ", server.NetAddr()))
	}
	close(hold)
	if got := sent(t, flow, len(want)); !slices.Equal(got, want) {
		t.Fatalf("after a pause the flow got %q", got)
	}
	if n := f.lookups.Load() - before; n != 1 {
		t.Fatalf("%d lookups after one pause", n)
	}
	if len(f.started) != 0 {
		t.Fatal("a second flow started for one app's socket")
	}
}

func TestDNSFlowTakesOnlyItsAppsQueries(t *testing.T) {
	for _, answered := range []bool{false, true} {
		t.Run(fmt.Sprint("answered ", answered), func(t *testing.T) {
			f := newOwnedFlows(t)
			f.app.Store(10123)
			src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 53)
			f.send(src, server, "a")
			first := startedFlow(t, f.started)
			sent(t, first, 1)
			f.send(src, server, "again") // the app asks again from the same socket
			sent(t, first, 1)
			if answered {
				for range 2 {
					if _, err := first.Write([]byte("answer")); err != nil {
						t.Fatal(err)
					}
				}
			}
			f.app.Store(-1)
			f.send(src, server, "b")
			second := startedFlow(t, f.started)
			if got := sent(t, second, 1); got[0] != "b to "+server.NetAddr() {
				t.Fatalf("the next app's query went with %q", got)
			}
			f.ownedBy(t, second, -1)
			ended(t, first)
		})
	}
}

// However many queries an app sends from one socket, one lookup is under way for them.
func TestDNSQueriesWaitForOneLookup(t *testing.T) {
	f := newOwnedFlows(t)
	f.app.Store(10123)
	src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 53)
	f.send(src, server, "a")
	flow := startedFlow(t, f.started)
	sent(t, flow, 1)
	f.ownedBy(t, flow, 10123)

	hold := make(chan struct{})
	f.hold.Store(&hold)
	before := f.lookups.Load()
	var want []string
	for i := range udpQueueLimit + 10 {
		f.send(src, server, fmt.Sprint(i))
		if i < udpQueueLimit {
			want = append(want, fmt.Sprint(i, " to ", server.NetAddr()))
		}
	}
	close(hold)
	if got := sent(t, flow, len(want)); !slices.Equal(got, want) {
		t.Fatalf("the flow got %d queries, or not in order", len(got))
	}
	if n := f.lookups.Load() - before; n != 1 {
		t.Fatalf("%d lookups for the queries of one socket", n)
	}
}

// Datagrams to a new peer, or queries, may wait longer than the answer to whose they are holds. When the
// port is another app's by then, they go with neither app's flow; else they arrive as ever.
func TestUDPPortTakenWhileDatagramsWait(t *testing.T) {
	src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 3478)
	fake := net.UDPDestination(net.ParseAddress("198.18.0.6"), 3478)
	for _, wait := range []string{"for a name", "for routing", "for the owner of a DNS flow"} {
		for _, next := range []int{10123, 10200, -1} {
			t.Run(fmt.Sprint(wait, ", then the port is of ", next), func(t *testing.T) {
				f := newOwnedFlows(t)
				waiting, on := make(chan struct{}, 1), make(chan struct{})
				first, to := server, fake
				switch wait {
				case "for a name":
					f.real = func(context.Context, net.Address) (net.Address, error) {
						waiting <- struct{}{}
						<-on
						return net.ParseAddress("203.0.113.6"), nil
					}
				case "for routing":
					to = peerAt(2, 3478)
					f.alike = func(context.Context, *routing_session.FlowRoute, net.Destination) bool {
						waiting <- struct{}{}
						<-on
						return false
					}
				default:
					first, to = peerAt(1, 53), peerAt(1, 53)
				}
				f.app.Store(10123)
				f.send(src, first, "a")
				flow := startedFlow(t, f.started)
				sent(t, flow, 1)
				f.ownedBy(t, flow, 10123)

				if to == first {
					f.hold.Store(&on)
				}
				before := f.answers.Load()
				f.send(src, to, "b")
				if to != first {
					<-waiting
				}
				for f.answers.Load() == before {
					time.Sleep(time.Millisecond)
				}
				f.app.Store(int64(next))
				f.ahead.Add(int64(ownerPause))
				f.send(src, to, "c")
				close(on)

				want := "bc"
				if next != 10123 {
					want = "d"
					ended(t, flow)
					for held := 1; held != 0; time.Sleep(time.Millisecond) {
						f.RLock()
						held = len(f.pending)
						f.RUnlock()
					}
					f.send(src, to, "d")
				}
				if next != 10123 || wait == "for routing" {
					flow = startedFlow(t, f.started)
				}
				got := ""
				for _, datagram := range sent(t, flow, len(want)) {
					got += datagram[:1]
				}
				if f.ownedBy(t, flow, next); got != want {
					t.Fatalf("the flow of %d got %q, want %q", next, got, want)
				}
			})
		}
	}
}

// setBack is now after the device's clock was set back by an hour: its monotonic reading, which
// package time keeps beside the wall clock's seconds, goes on.
func setBack(t *testing.T, now time.Time) time.Time {
	back := now
	(*struct{ wall uint64 })(unsafe.Pointer(&back)).wall -= 3600 << 30
	if back.Sub(now) != 0 || back.Unix() != now.Unix()-3600 {
		t.Error("package time keeps its readings in another way")
	}
	return back
}

func TestUDPPortTakenAsTheClockIsSetBack(t *testing.T) {
	src, server := net.UDPDestination(net.ParseAddress("10.0.0.2"), 40000), peerAt(1, 3478)
	for _, pauses := range []bool{true, false} {
		t.Run(fmt.Sprint("after a pause ", pauses), func(t *testing.T) {
			f := newOwnedFlows(t)
			var back atomic.Bool
			clock := f.clock
			f.clock = func() time.Time {
				if back.Load() {
					return setBack(t, clock())
				}
				return clock()
			}
			f.app.Store(10123)
			f.send(src, server, "a")
			flow := startedFlow(t, f.started)
			sent(t, flow, 1)
			f.ownedBy(t, flow, 10123)

			back.Store(true)
			f.app.Store(-1)
			for range 2 {
				f.ahead.Add(int64(ownerPause / 2))
				if !pauses {
					f.send(src, server, "b")
				}
			}
			f.send(src, server, "c")
			ended(t, flow)
		})
	}
}
