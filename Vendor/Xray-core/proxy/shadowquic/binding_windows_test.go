package shadowquic

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// interfaceForFamily picks an interface that has an address of the requested family.
// On IPv4-only Windows hosts, IPv6 subtests skip instead of failing on IPV6_UNICAST_IF.
func interfaceForFamily(t *testing.T, ipv6 bool) uint32 {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) == 0 {
		t.Fatalf("no interfaces: %v", err)
	}
	var fallback uint32
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipnet, ok := addr.(*net.IPNet); ok && (ipnet.IP.To4() == nil) == ipv6 {
				if iface.Flags&net.FlagUp != 0 {
					return uint32(iface.Index)
				}
				if fallback == 0 {
					fallback = uint32(iface.Index)
				}
			}
		}
	}
	if fallback != 0 {
		return fallback
	}
	if ipv6 {
		t.Skip("no interface with an IPv6 address on this host")
	}
	t.Fatal("no interface with an IPv4 address on this host")
	return 0
}

// A socket bound the way the core binds its own (transport/internet/sockopt_windows.go:
// the IPv4 option takes the index in network byte order, the IPv6 option in host byte
// order) reports that interface, for both families.
func TestReadBindingReportsTheInterfaceOfABoundSocket(t *testing.T) {
	for _, family := range []struct {
		network string
		ipv6    bool
	}{{"udp4", false}, {"udp6", true}} {
		t.Run(family.network, func(t *testing.T) {
			index := interfaceForFamily(t, family.ipv6)
			conn, err := net.ListenUDP(family.network, nil)
			if err != nil {
				t.Fatalf("%s: %v", family.network, err)
			}
			defer conn.Close()
			raw, err := conn.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			if bound := readBinding(raw, family.ipv6); bound != (binding{}) {
				t.Fatalf("%s: an unbound socket reports %+v", family.network, bound)
			}
			var failure error
			if err := raw.Control(func(fd uintptr) {
				if family.ipv6 {
					failure = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, unicastInterface, int(index))
					return
				}
				var bytes [4]byte
				binary.BigEndian.PutUint32(bytes[:], index)
				failure = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, unicastInterface, int(binary.NativeEndian.Uint32(bytes[:])))
			}); err != nil || failure != nil {
				t.Fatalf("%s: binding to interface %d: %v %v", family.network, index, err, failure)
			}
			if bound := readBinding(raw, family.ipv6); bound.index != index {
				t.Fatalf("%s: bound to interface %d, read %d", family.network, index, bound.index)
			}
		})
	}
}

// The index is taken in whichever byte order names an interface of this machine.
func TestInterfaceIndexAcceptsEitherByteOrder(t *testing.T) {
	only := func(index uint32) func(uint32) bool { return func(asked uint32) bool { return asked == index } }
	for _, index := range []uint32{1, 3, 27, 300} {
		if got := interfaceIndex(index, only(index)); got != index {
			t.Fatalf("host order %d read as %d", index, got)
		}
		if got := interfaceIndex(bits.ReverseBytes32(index), only(index)); got != index {
			t.Fatalf("network order %d read as %d", index, got)
		}
	}
	if got := interfaceIndex(0, only(0)); got != 0 {
		t.Fatalf("no binding read as %d", got)
	}
	// An index no interface has is passed on as reported, so the client names it in its error.
	if got := interfaceIndex(9, only(3)); got != 9 {
		t.Fatalf("unknown index 9 read as %d", got)
	}
}

// Whether a client's interface is lost is the embedder's rule for the core's own sockets, asked with a
// socket bound to that interface for the client's server, which the rule never moves.
func TestInterfaceLostAsksTheEmbeddersRule(t *testing.T) {
	saved := internet.MovePacketSocket
	t.Cleanup(func() { internet.MovePacketSocket = saved })
	for _, family := range []struct {
		name   string
		server netip.AddrPort
		ipv6   bool
	}{
		{"IPv4", netip.MustParseAddrPort("192.0.2.1:443"), false},
		{"IPv6", netip.MustParseAddrPort("[2001:db8::1]:443"), true},
	} {
		t.Run(family.name, func(t *testing.T) {
			index := interfaceForFamily(t, family.ipv6)
			internet.MovePacketSocket = nil
			if interfaceLost(binding{index: index}, family.server) {
				t.Fatal("an interface is lost where the embedder moves no sockets")
			}
			for _, routed := range []bool{true, false} {
				asked := 0
				internet.MovePacketSocket = func(dest *net.UDPAddr, conn syscall.RawConn, movable bool) (bool, bool) {
					asked++
					if movable {
						t.Errorf("%v: the probe may be moved", family.server)
					}
					if dest.AddrPort() != family.server {
						t.Errorf("asked for %v, not %v", dest, family.server)
					}
					if bound := readBinding(conn, family.ipv6); bound.index != index {
						t.Errorf("%v: the rule saw interface %d, not %d", family.server, bound.index, index)
					}
					return false, !routed
				}
				if lost := interfaceLost(binding{index: index}, family.server); lost == routed || asked != 1 {
					t.Fatalf("%v: lost %v with a route %v, asked %d times", family.server, lost, routed, asked)
				}
			}
			// A client bound to no interface follows the routes.
			internet.MovePacketSocket = func(*net.UDPAddr, syscall.RawConn, bool) (bool, bool) {
				t.Errorf("%v: asked for a client bound to no interface", family.server)
				return false, true
			}
			if interfaceLost(binding{}, family.server) {
				t.Fatalf("%v: a client bound to no interface is lost", family.server)
			}
		})
	}
}
