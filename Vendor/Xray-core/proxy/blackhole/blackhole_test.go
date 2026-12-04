package blackhole

import (
	"context"
	"io"
	stdnet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func TestBlackholeClosesReplyCleanlyWithoutReset(t *testing.T) {
	origDelay := responseDelay
	responseDelay = 0
	t.Cleanup(func() { responseDelay = origDelay })

	for _, tc := range []struct {
		name     string
		respType string
		wantBody string
	}{
		{name: "none", respType: "none", wantBody: ""},
		{name: "http", respType: "http", wantBody: "HTTP/1.1 403 Forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := New(context.Background(), &Config{
				Response: &Response{Type: tc.respType},
			})
			if err != nil {
				t.Fatal(err)
			}
			ln, err := stdnet.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			client, err := stdnet.Dial("tcp4", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetDeadline(time.Now().Add(2 * time.Second))

			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}

			upR, upW := pipe.New()
			defer upW.Close()
			ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{
				{Target: net.TCPDestination(net.LocalHostIP, 80)},
			})

			go func() {
				defer server.Close()
				_ = h.Process(ctx, &transport.Link{
					Reader: upR,
					Writer: proxy.NewReplyWriter(server),
				}, nil)
			}()

			got, err := io.ReadAll(client)
			if err != nil {
				t.Fatalf("blackhole (%s) ended client with %v; want clean FIN (EOF)", tc.name, err)
			}
			if tc.wantBody != "" && !strings.Contains(string(got), tc.wantBody) {
				t.Fatalf("blackhole (%s) wrote %q; want substring %q", tc.name, got, tc.wantBody)
			}
		})
	}
}
