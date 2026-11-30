//go:build (darwin && !ios) || windows || (linux && !android)

package xray

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// acceptAll is a fixture listener; each connection it takes goes to the channel.
func acceptAll(t *testing.T) (net.Listener, <-chan net.Conn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	return listener, accepted
}

// ended waits for the program to report that its connection ended, long before its own read
// deadline would end it.
func (h *heldConnection) ended(t *testing.T) {
	t.Helper()
	line := make(chan string, 1)
	go func() {
		text, err := h.lines.ReadString('\n')
		if err != nil {
			text += err.Error()
		}
		line <- text
	}()
	select {
	case text := <-line:
		if !strings.HasPrefix(text, "closed ") || strings.Contains(text, "timeout") {
			t.Fatalf("%s: %q, want its connection ended", filepath.Base(h.path), text)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s's connection is still open", filepath.Base(h.path))
	}
}

// A per-app change while connected ends the open connections of the apps whose target it
// changes, here from Direct to a server and then to Block, so they reconnect by the new rule.
// The connections of the apps whose per-app decision stays, listed or not, stay open and carry
// data, and the connections view keeps what it listed.
func TestAReloadEndsTheConnectionsWhosePerAppDecisionItChanges(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := resolvedTempDir(t)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	moved := filepath.Join(dir, "moved"+suffix)     // listed: Direct, then a server
	blocked := filepath.Join(dir, "blocked"+suffix) // listed: Direct, then Block
	other := filepath.Join(dir, "other"+suffix)     // not listed: normal routing all along
	for _, path := range []string{moved, blocked, other} {
		if err := os.WriteFile(path, binary, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	direct, throughDirect := acceptAll(t)
	server, throughServer := acceptAll(t)
	inbound := freePort(t)
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(inbound))

	// The per-app gate as the app compiles it, in front of normal routing, which sends the rest
	// direct. The dokodemo inbound stands for the TUN: it routes to its own address, which the
	// process lookup matches to the app's socket, and the outbounds dial the fixtures instead.
	listed := func(index int, processes []string, target string) any {
		return map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "network": "tcp,udp", "process": processes,
			"outboundTag": target, "ruleTag": fmt.Sprintf("elarni-per-app-listed-%d", index)}
	}
	config := func(withServer bool, gate ...any) string {
		outbounds := []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom", "settings": map[string]any{"redirect": direct.Addr().String()}},
			map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
			map[string]any{"tag": "elarni-block", "protocol": "blackhole"},
		}
		if withServer {
			outbounds = append(outbounds, map[string]any{"tag": "elarni-app-0", "protocol": "freedom",
				"settings": map[string]any{"redirect": server.Addr().String()}})
		}
		rules := []any{map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "network": "tcp,udp", "port": 53,
			"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-dns"}}
		rules = append(rules, gate...)
		rules = append(rules,
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "network": "tcp,udp",
				"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-other"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-apps-0"}, "outboundTag": "elarni-direct"})
		raw, err := json.Marshal(map[string]any{
			"log": map[string]any{"loglevel": "none"},
			"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": inbound, "protocol": "dokodemo-door",
				"settings": map[string]any{"network": "tcp"}}},
			"outbounds": outbounds,
			"routing":   map[string]any{"rules": rules},
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	if err := RunXrayFromJSON(config(false, listed(0, []string{moved, blocked}, "elarni-direct"))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = StopXray() })
	movedApp := holdThrough(t, moved, address, throughDirect)
	blockedApp := holdThrough(t, blocked, address, throughDirect)
	otherApp := holdThrough(t, other, address, throughDirect)
	for _, app := range []*heldConnection{movedApp, blockedApp, otherApp} {
		app.alive(t)
	}
	before, err := ReadConnections(0, 0)
	if err != nil || len(before.Connections) != 3 {
		t.Fatalf("connections %+v %v", before, err)
	}

	// The first app goes from Direct to a server. Its rule and the second app's are numbered
	// anew, which changes no decision.
	if err := ReloadRouting(config(true, listed(0, []string{moved}, "elarni-app-0"), listed(1, []string{blocked}, "elarni-direct"))); err != nil {
		t.Fatal(err)
	}
	movedApp.ended(t)
	blockedApp.alive(t)
	otherApp.alive(t)
	if after, err := ReadConnections(before.Epoch, before.Seq); err != nil || len(after.Connections) != 0 {
		t.Fatalf("ending a connection changed the connections view: %+v %v", after, err)
	}
	// The app reconnects, by its new rule.
	reconnected := holdThrough(t, moved, address, throughServer)
	reconnected.alive(t)

	// The second app is blocked.
	if err := ReloadRouting(config(true, listed(0, []string{moved}, "elarni-app-0"), listed(1, []string{blocked}, "elarni-block"))); err != nil {
		t.Fatal(err)
	}
	blockedApp.ended(t)
	reconnected.alive(t)
	otherApp.alive(t)
}
