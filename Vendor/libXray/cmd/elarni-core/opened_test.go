//go:build windows || linux

package main

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestMoveOpenedConnectionsAbortsSettleOnCancel(t *testing.T) {
	saved := openedSettle
	openedSettle = 5 * time.Second
	t.Cleanup(func() { openedSettle = saved })

	ctx, cancel := context.WithCancel(context.Background())
	passes := 0
	started := time.Now()
	moveOpenedConnectionsWith(ctx, func(netip.Addr) bool { return true }, nil, nil, nil,
		func([]netip.Prefix, func(netip.Addr) bool, func(netip.Addr) bool, *xray.PerAppGate) (int, int, []xnet.TCPConnection) {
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
