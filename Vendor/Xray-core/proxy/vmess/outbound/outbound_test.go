package outbound

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/internal/outboundtest"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/vmess"
)

func TestVMessOutboundRejectsAuthenticatedLengthBeforeDialing(t *testing.T) {
	id := uuid.New()
	h := outboundtest.New(t, outboundtest.Outbound{Dial: func(context.Context, net.Destination) (net.Conn, error) {
		t.Error("dialed before the rejection")
		return nil, errors.New("test dial refused")
	}}, func(ctx context.Context) (proxy.Outbound, error) {
		return New(ctx, &Config{Receiver: &protocol.ServerEndpoint{
			Address: net.NewIPOrDomain(net.LocalHostIP),
			Port:    1,
			User: &protocol.User{Account: serial.ToTypedMessage(&vmess.Account{
				Id:               id.String(),
				SecuritySettings: &protocol.SecurityConfig{Type: protocol.SecurityType_AES128_GCM},
				TestsEnabled:     "AuthenticatedLength",
			})},
		}})
	})
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.LocalHostIP, 80)},
	})
	err := h.Proxy.Process(ctx, &buf.Link{})
	if err == nil {
		t.Fatal("expected AuthenticatedLength outbound to fail")
	}
	if !strings.Contains(err.Error(), "AuthenticatedLength") {
		t.Fatalf("unexpected error: %v", err)
	}
}
