//go:build !darwin

package internet

import (
	"context"

	"github.com/xtls/xray-core/common/net"
)

// listenAnyUDPPort opens the UDP socket of a dial at address, whose port is 0, on a port of the system's choice.
func listenAnyUDPPort(ctx context.Context, lc *net.ListenConfig, address *net.UDPAddr) (net.PacketConn, error) {
	return lc.ListenPacket(ctx, "udp", address.String())
}
