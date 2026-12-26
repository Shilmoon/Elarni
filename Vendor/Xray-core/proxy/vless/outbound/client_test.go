package outbound

import (
	"context"
	"testing"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/internal/outboundtest"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vless"
)

// newOutbound makes an outbound to server whose connections dial opens. The account gets an id.
func newOutbound(t *testing.T, server net.Destination, account *vless.Account, dial outboundtest.Dial) *proxyman.Handler {
	t.Helper()
	id := uuid.New()
	account.Id = id.String()
	return outboundtest.New(t, outboundtest.Outbound{Dial: dial}, func(ctx context.Context) (proxy.Outbound, error) {
		return New(ctx, &Config{Vnext: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(server.Address),
			Port:    uint32(server.Port),
			User:    &protocol.User{Account: serial.ToTypedMessage(account)},
		}})
	})
}
