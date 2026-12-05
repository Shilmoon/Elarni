//go:build windows || linux

package main

import (
	"context"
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
	openedSleep = func(context.Context, time.Duration) bool { return true }
	moveOpenedConnections(
		context.Background(),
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
	openedSleep = func(context.Context, time.Duration) bool {
		if err := xray.StopXray(); err != nil {
			t.Errorf("StopXray during settle: %v", err)
			return false
		}
		startMinimalOpenedCore(t)
		return true
	}
	moveOpenedConnections(
		context.Background(),
		func(netip.Addr) bool { return false },
		nil,
		func([]xnet.TCPConnection) { restartedKeep++ },
		nil,
	)
	if restartedKeep != 1 {
		t.Fatalf("post-restart keep calls = %d, want 1 (pass 2 must be fenced out)", restartedKeep)
	}
}

func TestMoveOpenedConnectionsAbortsSettleOnCancel(t *testing.T) {
	startMinimalOpenedCore(t)
	defer func() { _ = xray.StopXray() }()

	saved := openedSettle
	openedSettle = 5 * time.Second
	t.Cleanup(func() { openedSettle = saved })

	ctx, cancel := context.WithCancel(context.Background())
	passes := 0
	started := time.Now()
	moveOpenedConnectionsWith(ctx, func(netip.Addr) bool { return true }, nil, nil, nil,
		func(xray.TunnelGeneration, []netip.Prefix, func(netip.Addr) bool, func(netip.Addr) bool, *xray.PerAppGate) (int, int, []xnet.TCPConnection) {
			passes++
			cancel()
			return 0, 0, nil
		})
	if passes != 1 {
		t.Fatalf("ran %d passes, want 1", passes)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("moveOpenedConnections waited %v after cancel", elapsed)
	}
}
