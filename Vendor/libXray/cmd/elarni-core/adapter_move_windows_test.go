//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// The tests below make up the routes and use two real interfaces, which bind accepts: the loopback
// interface and an adapter that is up. No packet is sent: the documentation addresses only select routes.

// testAdapter is a real interface whose routes a test makes up.
type testAdapter struct {
	index uint32
	luid  winipcfg.LUID
	name  string
}

func (a testAdapter) route(prefix string, metric uint64) physicalRoute {
	return physicalRoute{prefix: netip.MustParsePrefix(prefix), index: a.index, metric: metric, luid: a.luid}
}

// testAdapters returns the loopback interface and an up adapter beside it with an address of the family.
func testAdapters(t *testing.T, ipv6 bool) (loopback, other testAdapter) {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		luid, err := winipcfg.LUIDFromIndex(uint32(iface.Index))
		if err != nil {
			continue
		}
		adapter := testAdapter{index: uint32(iface.Index), luid: luid, name: iface.Name}
		if iface.Flags&net.FlagLoopback != 0 {
			if loopback.index == 0 {
				loopback = adapter
			}
			continue
		}
		if other.index != 0 {
			continue
		}
		if row, err := luid.Interface(); err != nil || row.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if prefix, ok := address.(*net.IPNet); ok && (prefix.IP.To4() == nil) == ipv6 {
				other = adapter
				break
			}
		}
	}
	if loopback.index == 0 {
		t.Fatalf("this test needs the loopback interface: got %+v", loopback)
	}
	if other.index == 0 {
		t.Skipf("no up adapter with an address of the family (IPv6: %v)", ipv6)
	}
	return loopback, other
}

// moveFixture is a physical network whose routes the test sets, installed as the core's binder and mover.
type moveFixture struct {
	cache  *physicalNetworkCache
	routes atomic.Pointer[[]physicalRoute]
	loads  atomic.Int32
}

func newMoveFixture(t *testing.T, routes ...physicalRoute) *moveFixture {
	f := &moveFixture{cache: &physicalNetworkCache{}}
	f.cache.load = func() (*physicalNetworkSnapshot, error) {
		f.loads.Add(1)
		return &physicalNetworkSnapshot{routes: *f.routes.Load()}, nil
	}
	f.set(routes...)
	control, move := internet.RequiredSocketController, internet.MovePacketSocket
	t.Cleanup(func() { internet.RequiredSocketController, internet.MovePacketSocket = control, move })
	internet.RequiredSocketController, internet.MovePacketSocket = f.cache.bind, f.cache.move
	return f
}

// set replaces the routes, as the watcher's read after a change does.
func (f *moveFixture) set(routes ...physicalRoute) {
	f.routes.Store(&routes)
	f.cache.snapshot.Store(&physicalNetworkSnapshot{routes: routes, captured: time.Now()})
}

// dialUDP opens a UDP socket to address through the system dialer, as an outbound does.
func dialUDP(t *testing.T, ctx context.Context, address string, sockopt *internet.SocketConfig) *net.UDPConn {
	t.Helper()
	conn, err := tryDialUDP(ctx, address, sockopt)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func tryDialUDP(ctx context.Context, address string, sockopt *internet.SocketConfig) (*net.UDPConn, error) {
	target := netip.MustParseAddrPort(address)
	conn, err := internet.DialSystem(ctx, xnet.UDPDestination(xnet.IPAddress(target.Addr().AsSlice()), xnet.Port(target.Port())), sockopt)
	if err != nil {
		return nil, err
	}
	return conn.(*xnet.PacketConnWrapper).PacketConn.(*net.UDPConn), nil
}

// boundIndex reads the interface the socket sends to destinations of the family by.
func boundIndex(t *testing.T, conn *net.UDPConn, ipv6 bool) uint32 {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	index, ok := boundInterface(raw, ipv6)
	if !ok {
		t.Fatal("the socket's interface could not be read")
	}
	return index
}

func socketClosed(conn *net.UDPConn) bool {
	raw, err := conn.SyscallConn()
	return err != nil || raw.Control(func(uintptr) {}) != nil
}

var moveFamilies = []struct {
	name, dest, anywhere string
	ipv6                 bool
}{
	{"IPv4", "192.0.2.1:443", "0.0.0.0/0", false},
	{"IPv6", "[2001:db8::1]:443", "::/0", true},
}

// Regression: a QUIC socket kept the adapter it was bound to when it opened. After that adapter lost its
// routes (Wi-Fi gone, Ethernet now carries the default route), the connection sent into the lost adapter
// until it timed out. It now moves to the adapter that routes its server.
func TestPathChangeMovesALostAdapterSocket(t *testing.T) {
	for _, family := range moveFamilies {
		t.Run(family.name, func(t *testing.T) {
			loopback, other := testAdapters(t, family.ipv6)
			f := newMoveFixture(t, other.route(family.anywhere, 10))
			conn := dialUDP(t, internet.ContextWithMovableSocket(context.Background()), family.dest, nil)
			if got := boundIndex(t, conn, family.ipv6); got != other.index {
				t.Fatalf("socket opened on interface %d, want %d", got, other.index)
			}
			f.set(loopback.route(family.anywhere, 10)) // the first adapter lost its routes
			loadsBefore := f.loads.Load()
			internet.SocketPathChanged()
			if got := f.loads.Load(); got != loadsBefore {
				t.Fatalf("SocketPathChanged enumerated routes %d times during move, want 0", got-loadsBefore)
			}
			if got := boundIndex(t, conn, family.ipv6); got != loopback.index {
				t.Fatalf("socket on interface %d after its adapter was lost, want %d", got, loopback.index)
			}
			if socketClosed(conn) {
				t.Fatal("the moved socket was closed")
			}
		})
	}
}

// Control: an adapter that still routes the server keeps its socket when another one is preferred now:
// the old path may still work while the new one drops the server's traffic.
func TestPathChangeKeepsASocketWhoseAdapterStillRoutes(t *testing.T) {
	for _, family := range moveFamilies {
		t.Run(family.name, func(t *testing.T) {
			loopback, other := testAdapters(t, family.ipv6)
			f := newMoveFixture(t, other.route(family.anywhere, 50))
			conn := dialUDP(t, internet.ContextWithMovableSocket(context.Background()), family.dest, nil)
			f.set(other.route(family.anywhere, 50), loopback.route(family.anywhere, 5))
			internet.SocketPathChanged()
			if got := boundIndex(t, conn, family.ipv6); got != other.index {
				t.Fatalf("socket moved to interface %d while its adapter %d still routes", got, other.index)
			}
			if fresh := dialUDP(t, context.Background(), family.dest, nil); boundIndex(t, fresh, family.ipv6) != loopback.index {
				t.Fatal("the other adapter is not the preferred one: the test shows nothing")
			}
		})
	}
}

// Regression: a direct UDP flow (Freedom, DNS) stayed on the lost adapter and went silent. Its socket,
// which may not move (the app's peer knows it by its address), is closed after its flow ends, so the app's
// next datagram opens one on the new adapter.
func TestLostAdapterClosesAFreedomSocket(t *testing.T) {
	loopback, other := testAdapters(t, false)
	f := newMoveFixture(t, other.route("0.0.0.0/0", 10))
	flowEnded := make(chan struct{})
	var once sync.Once
	direct := dialUDP(t, internet.ContextWithPathLoss(context.Background(), func() { once.Do(func() { close(flowEnded) }) }), "192.0.2.1:53", nil)
	quic := dialUDP(t, internet.ContextWithMovableSocket(context.Background()), "192.0.2.1:443", nil)
	f.set(loopback.route("0.0.0.0/0", 10))
	internet.SocketPathChanged()
	select {
	case <-flowEnded:
	default:
		t.Fatal("the flow of the socket on the lost adapter was not ended")
	}
	if !socketClosed(direct) {
		t.Fatal("the direct socket on the lost adapter was not closed")
	}
	if socketClosed(quic) || boundIndex(t, quic, false) != loopback.index {
		t.Fatal("the movable socket beside it did not move")
	}
}

// Regression: a socket bound on the old adapter that entered the set after a change copied it stayed
// there. It is reconciled as it enters: a movable one moves, an unmovable one never reaches its caller.
func TestSocketOpenedAcrossAChangeIsReconciled(t *testing.T) {
	loopback, other := testAdapters(t, false)
	f := newMoveFixture(t, other.route("0.0.0.0/0", 10))
	var changed atomic.Bool
	internet.RequiredSocketController = func(network, address string, conn syscall.RawConn) error {
		err := f.cache.bind(network, address, conn)
		if changed.CompareAndSwap(false, true) {
			f.set(loopback.route("0.0.0.0/0", 10))
			internet.SocketPathChanged()
		}
		return err
	}
	conn := dialUDP(t, internet.ContextWithMovableSocket(context.Background()), "192.0.2.1:443", nil)
	if got := boundIndex(t, conn, false); got != loopback.index {
		t.Fatalf("socket opened across a change on interface %d, want %d", got, loopback.index)
	}
	f.set(other.route("0.0.0.0/0", 10))
	changed.Store(false)
	if direct, err := tryDialUDP(context.Background(), "192.0.2.1:53", nil); err == nil {
		direct.Close()
		t.Fatal("the dial handed out a direct socket whose adapter was lost while it opened")
	}
}

// Control: a socket its dial pinned to an interface stays there.
func TestPinnedSocketIsLeftAlone(t *testing.T) {
	loopback, other := testAdapters(t, false)
	f := newMoveFixture(t, other.route("0.0.0.0/0", 10))
	conn := dialUDP(t, internet.ContextWithMovableSocket(context.Background()), "192.0.2.1:443", &internet.SocketConfig{Interface: other.name})
	f.set(loopback.route("0.0.0.0/0", 10))
	internet.SocketPathChanged()
	if socketClosed(conn) || boundIndex(t, conn, false) != other.index {
		t.Fatal("the pinned socket was moved or closed")
	}
}

// Sockets open, close and move while changes come in a burst (run with -race); after the last change each
// movable socket is on the adapter that routes, each unmovable one there or closed.
func TestAdapterMovesDuringABurstOfChanges(t *testing.T) {
	loopback, other := testAdapters(t, false)
	onA := []physicalRoute{other.route("0.0.0.0/0", 10)}
	onB := []physicalRoute{loopback.route("0.0.0.0/0", 10)}
	f := newMoveFixture(t, onA...)
	stop := make(chan struct{})
	var changes sync.WaitGroup
	changes.Add(1)
	go func() {
		defer changes.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			if i%2 == 0 {
				f.set(onB...)
			} else {
				f.set(onA...)
			}
			internet.SocketPathChanged()
		}
	}()
	type keptSocket struct {
		conn    *net.UDPConn
		movable bool
	}
	var mu sync.Mutex
	var kept []keptSocket
	var dials sync.WaitGroup
	for worker := range 8 {
		dials.Add(1)
		go func() {
			defer dials.Done()
			for i := range 25 {
				movable := (worker+i)%2 == 0
				ctx := context.Background()
				if movable {
					ctx = internet.ContextWithMovableSocket(ctx)
				}
				conn, err := tryDialUDP(ctx, "192.0.2.1:443", nil)
				if err != nil {
					continue // no route in that instant, or lost as it opened
				}
				if i%3 == 0 {
					conn.Close()
					continue
				}
				mu.Lock()
				kept = append(kept, keptSocket{conn, movable})
				mu.Unlock()
			}
		}()
	}
	dials.Wait()
	close(stop)
	changes.Wait()
	t.Cleanup(func() {
		for _, s := range kept {
			s.conn.Close()
		}
	})
	f.set(onB...)
	internet.SocketPathChanged()
	movable := 0
	for _, s := range kept {
		if s.movable {
			movable++
			if socketClosed(s.conn) || boundIndex(t, s.conn, false) != loopback.index {
				t.Fatal("a movable socket is not on the adapter that routes after the last change")
			}
		} else if !socketClosed(s.conn) && boundIndex(t, s.conn, false) != loopback.index {
			t.Fatal("an unmovable socket stayed open on a lost adapter")
		}
	}
	if movable == 0 {
		t.Fatal("no movable socket was kept: the test shows nothing")
	}
}

// Regression: the IPv4 interface was read in the byte order bind sets it in, which turned index 4 into
// 67108864, so the mover judged a socket by an adapter it was not on. Windows takes the index in network
// byte order and returns it in host byte order. It accepts only the index of an interface that exists.
func TestBoundInterfaceReadsTheIndexBindSet(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	set := 0
	for _, iface := range interfaces {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		want := uint32(iface.Index)
		var setErr error
		raw.Control(func(fd uintptr) {
			var index [4]byte
			binary.BigEndian.PutUint32(index[:], want)
			setErr = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, 31, int(binary.NativeEndian.Uint32(index[:])))
		})
		if setErr == nil {
			set++
			if got, ok := boundInterface(raw, false); !ok || got != want {
				t.Errorf("interface %d (%s) read back as %d (ok %v)", want, iface.Name, got, ok)
			}
		}
		conn.Close()
	}
	if set == 0 {
		t.Fatal("no interface index could be set: the test shows nothing")
	}
}

// Regression: the IPv4 interface was read as the smaller of its two byte orders (and before that in network
// byte order), which is right for every index a test machine has but turns interface 65536 into 256. The
// mover then found no route on 256 and closed or rebound a socket whose adapter still routed its server.
// Windows cannot bind a socket to an interface that does not exist, so the option read returns 65536 here.
func TestMoverReadsAHighInterfaceIndexInHostOrder(t *testing.T) {
	const high = 65536 // 256 in the other byte order
	read := getsockoptInt
	t.Cleanup(func() { getsockoptInt = read })
	getsockoptInt = func(fd windows.Handle, level, option int) (int, error) {
		if level == windows.IPPROTO_IP && option == 31 {
			return high, nil // host byte order, as Windows returns IP_UNICAST_IF
		}
		return read(fd, level, option)
	}
	for _, movable := range []bool{false, true} {
		cache := &physicalNetworkCache{}
		routes := []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: high, metric: 10}}
		var loads atomic.Int32
		cache.load = func() (*physicalNetworkSnapshot, error) {
			loads.Add(1) // only bind reads the routes again: the mover rebinds
			return &physicalNetworkSnapshot{routes: routes}, nil
		}
		cache.snapshot.Store(&physicalNetworkSnapshot{routes: routes, captured: time.Now()})
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero})
		if err != nil {
			t.Fatal(err)
		}
		raw, err := conn.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := boundInterface(raw, false); !ok || got != high {
			t.Errorf("movable %v: the socket read as on interface %d (ok %v), want %d", movable, got, ok, high)
		}
		moved, lost := cache.move(&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 443}, raw, movable)
		if moved || lost || loads.Load() != 0 {
			t.Errorf("movable %v: the mover judged the socket by interface 256 (moved %v, lost %v, rebinds %d), want it left on %d",
				movable, moved, lost, loads.Load(), high)
		}
		conn.Close()
	}
}
