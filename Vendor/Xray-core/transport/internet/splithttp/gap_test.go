package splithttp_test

import (
	"context"
	gonet "net"
	"sync"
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

// heldRelay forwards TCP connections to target; while held is set it holds their bytes both ways, as a
// gap without any network does to a TCP connection that waits it out: nothing is lost, it arrives late.
func heldRelay(t *testing.T, target string) (addr string, held *atomic.Bool) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	held = new(atomic.Bool)
	var mu sync.Mutex
	var open []gonet.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			c.Close()
		}
	})
	forward := func(dst, src gonet.Conn) {
		defer dst.Close()
		b := make([]byte, 32<<10)
		for {
			n, err := src.Read(b)
			if err != nil {
				return
			}
			for held.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			if _, err := dst.Write(b[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := gonet.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			mu.Lock()
			open = append(open, c, up)
			mu.Unlock()
			go forward(up, c)
			go forward(c, up)
		}
	}()
	return ln.Addr().String(), held
}

// The same gap for XHTTP/2: its TCP connection waits out the seconds without any route and carries on with
// the same tuple, but its check heard no answer to its PING and closed it, ending every session on it.
func TestXHTTP2SurvivesAGapWithoutARoute(t *testing.T) {
	t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
	relay, held := heldRelay(t, echoServer(t, false, nil))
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
