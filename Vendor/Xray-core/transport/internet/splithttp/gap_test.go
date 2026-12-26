package splithttp_test

import (
	"context"
	gonet "net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
)

// Wi-Fi gone, mobile data not up yet: no route leads anywhere for a few seconds. The XHTTP/3 connection would
// carry on once the next network is up (its socket follows the routes), but its check heard nothing and
// closed it, ending every session on it.
func TestXHTTP3SurvivesAGapWithoutARoute(t *testing.T) {
	t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
	dest, client, drop, _ := pathFixture(t, true)
	old := dialXHTTP(t, context.Background(), dest, client)
	if err := echo(old, 1); err != nil {
		t.Fatal(err)
	}
	drop.Store(true)
	restore := internet.SetRouteStateProbeForTest(func(*gonet.UDPAddr) internet.RouteState { return internet.RouteMissing })
	t.Cleanup(restore)
	internet.SocketPathChanged()
	time.Sleep(1500 * time.Millisecond) // three answer windows
	restore()
	drop.Store(false)
	if err := echo(old, 2); err != nil {
		t.Fatalf("a session did not go on after the gap: %v", err)
	}
}

// The same gap for XHTTP/2: its TCP connection waits out the seconds without any route and carries on with
// the same tuple, but its check heard no answer to its PING and closed it, ending every session on it.
func TestXHTTP2SurvivesAGapWithoutARoute(t *testing.T) {
	t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
	held := new(atomic.Bool)
	relay, _ := tcpRelay(t, echoServer(t, false, nil), nil, held)
	dest := destination(t, relay)
	client := xhttpClient(t, false, `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`)
	old := dialXHTTP(t, context.Background(), dest, client)
	if err := echo(old, 1); err != nil {
		t.Fatal(err)
	}
	held.Store(true)
	restore := internet.SetRouteStateProbeForTest(func(*gonet.UDPAddr) internet.RouteState { return internet.RouteMissing })
	t.Cleanup(restore)
	internet.SocketPathChanged()
	time.Sleep(1500 * time.Millisecond) // three answer windows
	held.Store(false)
	restore()
	if err := echo(old, 2); err != nil {
		t.Fatalf("a session did not go on after the gap: %v", err)
	}
}
