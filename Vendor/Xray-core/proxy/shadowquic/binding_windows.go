package shadowquic

import (
	"encoding/binary"
	"math/bits"
	"net"
	"net/netip"
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
)

// IP_UNICAST_IF and IPV6_UNICAST_IF.
const unicastInterface = 31

// readBinding reads the interface a socket of the core is bound to.
func readBinding(socket syscall.RawConn, ipv6 bool) (bound binding) {
	level := windows.IPPROTO_IP
	if ipv6 {
		level = windows.IPPROTO_IPV6
	}
	_ = socket.Control(func(fd uintptr) {
		if index, err := windows.GetsockoptInt(windows.Handle(fd), level, unicastInterface); err == nil {
			bound.index = interfaceIndex(uint32(index), func(index uint32) bool {
				_, err := net.InterfaceByIndex(int(index))
				return err == nil
			})
		}
	})
	return bound
}

// interfaceIndex turns what the option reports into an interface index. The IPv4 option
// is set in network byte order, yet Windows Server 2022 reports it, like the IPv6 one, in
// host byte order. The order that names an interface of this machine is the index, so
// either answer binds the client.
func interfaceIndex(reported uint32, exists func(uint32) bool) uint32 {
	if reported == 0 || exists(reported) {
		return reported
	}
	if swapped := bits.ReverseBytes32(reported); exists(swapped) {
		return swapped
	}
	return reported
}

// interfaceLost tells whether the interface a client was bound to no longer reaches its server (Elarni).
// The rule is the one the embedder applies to the core's own UDP sockets after a network change
// (internet.MovePacketSocket: the adapter has no route to the server any more), asked with a socket bound
// as the client's is and never moved. Without the embedder's rule, or when a socket cannot be bound, the
// interface counts as lost only when it is gone.
func interfaceLost(bound binding, server netip.AddrPort) bool {
	move := internet.MovePacketSocket
	if move == nil || bound.index == 0 || !server.IsValid() {
		return false
	}
	ipv6 := server.Addr().Is6()
	network := "udp4"
	if ipv6 {
		network = "udp6"
	}
	probe, err := net.ListenUDP(network, nil)
	if err != nil {
		return false
	}
	defer probe.Close()
	raw, err := probe.SyscallConn()
	if err != nil {
		return false
	}
	var refused error
	if err := raw.Control(func(fd uintptr) { refused = bindToInterface(windows.Handle(fd), bound.index, ipv6) }); err != nil {
		return false
	}
	if refused != nil {
		_, err := net.InterfaceByIndex(int(bound.index))
		return err != nil
	}
	_, lost := move(net.UDPAddrFromAddrPort(server), raw, false)
	return lost
}

// bindToInterface binds a socket to an interface the way the core binds its own: the IPv4 option takes the
// index in network byte order, the IPv6 option in host byte order.
func bindToInterface(socket windows.Handle, index uint32, ipv6 bool) error {
	if ipv6 {
		return windows.SetsockoptInt(socket, windows.IPPROTO_IPV6, unicastInterface, int(index))
	}
	var order [4]byte
	binary.BigEndian.PutUint32(order[:], index)
	return windows.SetsockoptInt(socket, windows.IPPROTO_IP, unicastInterface, int(binary.NativeEndian.Uint32(order[:])))
}
