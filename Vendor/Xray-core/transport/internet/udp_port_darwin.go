package internet

import (
	"context"
	goerrors "errors"
	"syscall"

	"github.com/xtls/xray-core/common/net"
)

// listenAnyUDPPort opens the UDP socket of a dial at address, whose port is 0, on a port of the system's choice.
//
// Elarni: a socket of both families is an IPv6 one, and for it an Apple system picks a port without a look at the
// IPv4 sockets. On a port that one of them holds, in any process, IPv4 answers go there and this socket hears nothing.
// So an IPv4 socket picks the port, which avoids both, and holds it until this one has it.
func listenAnyUDPPort(ctx context.Context, lc *net.ListenConfig, address *net.UDPAddr) (net.PacketConn, error) {
	if address.IP.IsUnspecified() {
		if holder, err := net.ListenUDP("udp4", nil); err == nil {
			defer holder.Close()
			picked := &net.UDPAddr{IP: address.IP, Port: holder.LocalAddr().(*net.UDPAddr).Port}
			conn, err := lc.ListenPacket(ctx, "udp", picked.String())
			// Taken for IPv6 alone, or a system without IPv6, where the socket is an IPv4 one.
			if !goerrors.Is(err, syscall.EADDRINUSE) {
				return conn, err
			}
		}
	}
	return lc.ListenPacket(ctx, "udp", address.String())
}
