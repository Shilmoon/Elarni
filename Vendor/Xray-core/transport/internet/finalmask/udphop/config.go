package udphop

import (
	"context"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func (c *Config) HandleDial() {}

// SendsToDialedAddress marks a mask that a UDP transport may try each address of a server's name with (Elarni).
func (c *Config) SendsToDialedAddress() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewUDPHopConn(ctx, c, dest, dialer)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("udphop: client only")
}
