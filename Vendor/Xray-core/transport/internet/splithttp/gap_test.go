package splithttp_test

import (
	"context"
	gonet "net"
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
