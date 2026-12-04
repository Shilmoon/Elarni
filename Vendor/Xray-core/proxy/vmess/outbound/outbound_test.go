package outbound

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/transport"
)

func TestVMessOutboundRejectsAuthenticatedLengthBeforeDialing(t *testing.T) {
	h := &Handler{
		server: &protocol.ServerSpec{
			Destination: net.TCPDestination(net.LocalHostIP, 1),
			User: &protocol.MemoryUser{
				Account: &vmess.MemoryAccount{
					Security:                      protocol.SecurityType_AES128_GCM,
					AuthenticatedLengthExperiment: true,
				},
			},
		},
	}
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
		{Target: net.TCPDestination(net.LocalHostIP, 80)},
	})
	// Passing nil dialer proves rejection happens before any dial attempt.
	err := h.Process(ctx, &transport.Link{}, nil)
	if err == nil {
		t.Fatal("expected AuthenticatedLength outbound to fail")
	}
	if !strings.Contains(err.Error(), "AuthenticatedLength") {
		t.Fatalf("unexpected error: %v", err)
	}
}
