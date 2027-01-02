package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"golang.org/x/net/proxy"
)

// stopWatching takes back what watchMemory set.
func stopWatching() {
	dispatcher.OnOpen.Store(nil)
	dispatcher.EndPart.Store(nil)
}

// socksEcho starts an echo server and a core with a SOCKS inbound of apps, and returns the server and a dialer to it
// through the core. held is how many connections the server has.
func socksEcho(t *testing.T) (echo net.Listener, held *atomic.Int64, dial func() (net.Conn, error)) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	held = new(atomic.Int64)
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			held.Add(1)
			go func() {
				defer held.Add(-1)
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	socks := freePort(t)
	config, _ := json.Marshal(map[string]any{
		"inbounds":  []any{map[string]any{"tag": "elarni-socks", "listen": "127.0.0.1", "port": socks, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}}},
		"outbounds": []any{map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"finalRules": []any{map[string]any{"action": "allow"}}}}},
		"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}}},
	})
	if err := RunXrayFromJSON(string(config)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socks), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return echo, held, func() (net.Conn, error) { return dialer.Dial("tcp", echo.Addr().String()) }
}

func say(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		return err
	}
	_, err := io.ReadFull(c, make([]byte, 4))
	return err
}

// With little memory left, a new connection makes the core end an idle one, whose app sees its server close the
// connection. The new one, those in use and the core's own stay.
func TestLittleMemoryEndsAnIdleConnection(t *testing.T) {
	echo, _, dial := socksEcho(t)
	open := func() net.Conn {
		t.Helper()
		c, err := dial()
		if err == nil {
			err = say(c)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// As in the extension, it watches before the first connection. 6 MiB are left, 2 less than wanted, from little on
	// until a connection has ended.
	var little, ended atomic.Bool
	watchMemory(func() uint64 {
		if !little.Load() || ended.Load() {
			return 20 << 20
		}
		return 6 << 20
	}, 250*time.Millisecond)
	defer stopWatching()
	target, _ := xnet.ParseDestination("tcp:" + echo.Addr().String())
	check, err := core.Dial(context.Background(), runningCore().(*core.Instance), target)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	if err := say(check); err != nil {
		t.Fatal(err)
	}
	idle, used, sees := open(), open(), make(chan error, 1)
	time.Sleep(300 * time.Millisecond)
	if err := say(used); err != nil {
		t.Fatal(err)
	}

	go func() {
		_, err := idle.Read(make([]byte, 1))
		ended.Store(true)
		sees <- err
	}()
	little.Store(true)
	fresh := open()

	// The packet bridge passes a reset on to the app.
	if err := <-sees; !errors.Is(err, syscall.ECONNRESET) && !errors.Is(err, syscall.Errno(10054)) { // WSAECONNRESET
		t.Errorf("the app of the idle connection sees %v, not a reset", err)
	}
	for name, c := range map[string]net.Conn{"the used connection": used, "the new connection": fresh, "the core's own connection": check} {
		if err := say(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Next to the limit the connections of a stopping core end a few at a time, and not all in the same moment.
func TestLittleMemoryStopsTheCoreInParts(t *testing.T) {
	_, held, dial := socksEcho(t)
	var little atomic.Bool
	var mu sync.Mutex
	var seen []int64 // what the server holds whenever the stop looks at the free memory, each number once
	watchMemory(func() uint64 {
		if !little.Load() {
			return 40 << 20
		}
		mu.Lock()
		defer mu.Unlock()
		if now := held.Load(); !slices.Contains(seen, now) {
			seen = append(seen, now)
		}
		return 0
	}, time.Minute)
	defer stopWatching()
	for range 20 {
		c, err := dial()
		if err == nil {
			err = say(c)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	little.Store(true)
	if err := StopXray(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	// Three parts: 8, 8 and 4. The server may see the end of a connection a moment later.
	if len(seen) < 3 || seen[0] != 20 || slices.Min(seen) < 4 {
		t.Errorf("the server held %v connections as the core stopped, want them to go in three parts", seen)
	}
}

// Hundreds of apps connect again in the moment after a change of server, and next to the limit they get their turn one
// after another. The core's own checks do not wait.
func TestLittleMemorySpreadsNewConnections(t *testing.T) {
	echo, _, dial := socksEcho(t)
	// Enough that no connection is ended, and not enough to open more at once.
	watchMemory(func() uint64 { return 9 << 19 }, time.Hour)
	defer stopWatching()
	start := time.Now()
	errs := make(chan error)
	for range 100 {
		go func() {
			c, err := dial()
			if err == nil {
				defer c.Close()
				err = say(c)
			}
			errs <- err
		}()
	}
	time.Sleep(20 * time.Millisecond)
	target, _ := xnet.ParseDestination("tcp:" + echo.Addr().String())
	// The check of IPv6 (proxy/dns) has the tag of the inbound that it is for.
	tagged := session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "elarni-socks"})
	for name, ctx := range map[string]context.Context{"own": context.Background(), "IPv6": tagged} {
		check, err := core.Dial(ctx, runningCore().(*core.Instance), target)
		if err == nil {
			defer check.Close()
			err = say(check)
		}
		if took := time.Since(start); err != nil || took > 400*time.Millisecond {
			t.Errorf("the core's %s check: %v after %v, which the apps take 500 ms for", name, err, took)
		}
	}
	for range 100 {
		if err := <-errs; err != nil {
			t.Errorf("an app's connection: %v", err)
		}
	}
	if took := time.Since(start); took < 500*time.Millisecond {
		t.Errorf("100 connections opened within %v", took)
	}
}

// Connections that wait for their turn take memory only afterwards, when no new one may come and make the core look.
func TestLittleMemoryIsSeenAfterTheWait(t *testing.T) {
	_, _, dial := socksEcho(t)
	var room atomic.Uint64
	room.Store(12 << 20) // enough for about 70 more at once, so the core has no reason to look again by itself
	watchMemory(room.Load, time.Hour)
	defer stopWatching()
	ended := make(chan struct{}, 150)
	for range 150 {
		go func() {
			c, err := dial()
			if err != nil {
				return
			}
			defer c.Close()
			if say(c) != nil {
				return // it never worked, so its end tells nothing
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err = c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
				ended <- struct{}{}
			}
		}()
	}
	time.Sleep(200 * time.Millisecond) // all have come, and about 40 of them still wait
	room.Store(3 << 20)
	select {
	case <-ended:
	case <-time.After(4 * time.Second):
		t.Error("no connection was ended though next to nothing was left")
	}
	room.Store(40 << 20)
}
