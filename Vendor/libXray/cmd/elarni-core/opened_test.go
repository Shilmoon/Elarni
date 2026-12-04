//go:build windows || linux

package main

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	xnet "github.com/xtls/xray-core/common/net"
)

func startMinimalOpenedCore(t *testing.T) {
	t.Helper()
	cfg := map[string]any{
		"inbounds": []any{map[string]any{
			"tag":      "elarni-tun",
			"listen":   "127.0.0.1",
			"port":     0,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9},
		}},
		"outbounds": []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-other"},
		}},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := xray.RunXrayFromJSON(string(raw)); err != nil {
		t.Fatalf("RunXrayFromJSON: %v", err)
	}
}

func TestMoveOpenedConnectionsFencesSecondPassAcrossTunnelRestart(t *testing.T) {
	startMinimalOpenedCore(t)
	defer func() { _ = xray.StopXray() }()

	prevSleep := openedSleep
	t.Cleanup(func() { openedSleep = prevSleep })

	// 1. Same generation: both passes run and invoke keep twice.
	sameGenKeep := 0
	openedSleep = func(time.Duration) {}
	moveOpenedConnections(
		func(netip.Addr) bool { return false },
		nil,
		func([]xnet.TCPConnection) { sameGenKeep++ },
		nil,
	)
	if sameGenKeep != 2 {
		t.Fatalf("same-generation keep calls = %d, want 2", sameGenKeep)
	}

	// 2. Restart between pass 1 and pass 2: pass 2 MUST abort instead of acting on the new tunnel.
	restartedKeep := 0
	openedSleep = func(time.Duration) {
		if err := xray.StopXray(); err != nil {
			t.Errorf("StopXray during settle: %v", err)
			return
		}
		startMinimalOpenedCore(t)
	}
	moveOpenedConnections(
		func(netip.Addr) bool { return false },
		nil,
		func([]xnet.TCPConnection) { restartedKeep++ },
		nil,
	)
	if restartedKeep != 1 {
		t.Fatalf("post-restart keep calls = %d, want 1 (pass 2 must be fenced out)", restartedKeep)
	}
}
