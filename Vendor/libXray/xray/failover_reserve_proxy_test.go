//go:build (darwin && !ios) || windows || (linux && !android)

package xray

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A reload that restores a missing server as a SOCKS proxy on this device, with a process rule that
// sends this program to it, guards that rule against this program, which serves the proxy: its own
// connections take the next rule instead of going back into itself.
func TestReserveRestoringReloadGuardsTheRestoredProxysOwner(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(self); err == nil {
		self = resolved
	}
	proxy, accepted := acceptAll(t)
	port := proxy.Addr().(*net.TCPAddr).Port
	c := newReserveCore(t, "a")
	status := c.startMissing(reserveTimings(), "a")
	next := c.reconfigured(func(config map[string]any) {
		config["outbounds"].([]any)[0] = map[string]any{"tag": "a", "protocol": "socks",
			"settings": map[string]any{"servers": []any{map[string]any{"address": "127.0.0.1", "port": port}}}}
		routing := config["routing"].(map[string]any)
		routing["rules"] = append([]any{map[string]any{"type": "field", "inboundTag": []string{"in"}, "process": []string{self},
			"outboundTag": "a"}}, routing["rules"].([]any)...)
	})
	if err := ReloadRoutingRestoring(next, status.RestoreToken); err != nil {
		t.Fatal(err)
	}
	if answer := c.fetch("site.test", "/", 2*time.Second); answer != status.Active {
		t.Errorf("through the core: %q", answer)
	}
	// The guard's own probe of the proxy's port sends nothing; a SOCKS client's greeting begins with 5.
	for {
		select {
		case connection := <-accepted:
			_ = connection.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			first := make([]byte, 1)
			if n, _ := connection.Read(first); n == 1 && first[0] == 5 {
				t.Fatal("this program's own connection went to the proxy it serves")
			}
		default:
			return
		}
	}
}
