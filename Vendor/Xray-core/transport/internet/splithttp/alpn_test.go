package splithttp_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// With TLS the server's ALPN chooses the HTTP version. Packet-up works over both, and only an HTTP/2
// connection is checked after a network change: the check's PING would break an HTTP/1.1 stream.
func TestPacketUpFollowsTheServersALPN(t *testing.T) {
	backend, err := splithttp.ListenXH(context.Background(), net.LocalHostIP, freePort(t), &internet.MemoryStreamConfig{
		ProtocolName:     "xhttp",
		ProtocolSettings: xhttpSettings(t, `{"path":"/x"}`),
	}, func(_ context.Context, conn stat.Connection) {
		go func() {
			defer conn.Close()
			io.Copy(conn, conn)
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { backend.Close() })
	for protocol, major := range map[string]int32{"http/1.1": 1, "h2": 2} {
		t.Run(protocol, func(t *testing.T) {
			var requests, others atomic.Int32
			proxy := &httputil.ReverseProxy{FlushInterval: -1, Rewrite: func(r *httputil.ProxyRequest) {
				r.SetURL(&url.URL{Scheme: "http", Host: backend.Addr().String()})
			}}
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if int32(r.ProtoMajor) != major {
					others.Add(1)
				}
				proxy.ServeHTTP(w, r)
			}))
			server.EnableHTTP2 = protocol == "h2"
			server.StartTLS()
			t.Cleanup(server.Close)
			addr := server.Listener.Addr().String()
			conn := dialXHTTP(t, context.Background(), destination(t, addr), xhttpClient(t, false, `{"path":"/x","mode":"packet-up"}`))
			for b := range byte(5) {
				if err := echo(conn, b); err != nil {
					t.Fatalf("round trip %d: %v", b, err)
				}
			}
			if requests.Load() < 6 || others.Load() != 0 {
				t.Fatalf("%d of %d requests were not HTTP/%d", others.Load(), requests.Load(), major)
			}
			if _, checked := splithttp.PathCheckState(addr); checked != (protocol == "h2") {
				t.Fatalf("a connection of %s is registered for path checks: %v", protocol, checked)
			}
			conn.Close()
		})
	}
}
