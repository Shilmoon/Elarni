package xray

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"golang.org/x/net/proxy"
)

// With little memory left, a new connection makes the core end an idle one, whose app sees its server close the
// connection. The new one, those in use and the core's own stay.
func TestLittleMemoryEndsAnIdleConnection(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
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
	defer StopXray()
	say := func(c net.Conn) error {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Write([]byte("ping")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 4))
		return err
	}
	open := func() net.Conn {
		t.Helper()
		dialer, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", socks), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		c, err := dialer.Dial("tcp", echo.Addr().String())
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
	defer dispatcher.OnOpen.Store(nil)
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
