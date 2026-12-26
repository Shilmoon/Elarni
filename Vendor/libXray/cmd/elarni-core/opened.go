//go:build windows || linux

package main

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/flightrecorder"
	xnet "github.com/xtls/xray-core/common/net"
)

// openedSettle is how long after the tunnel is up a connection that was being opened outside it
// may still complete.
var openedSettle = time.Second

// openedSleep waits between mover passes, returning false if ctx cancels first;
// tests replace it to synchronize without sleeping.
var openedSleep = func(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// movePass lets one mover pass run at a time: each hands keep the outside list it found, which
// must not be replaced by the list of a pass that looked earlier.
var movePass sync.Mutex

// tunnelPrefixes are the tunnel's own addresses: its gateways (share.WindowsTunnelConfig, also on
// Linux).
func tunnelPrefixes() []netip.Prefix {
	tunnel := make([]netip.Prefix, 0, 2)
	for _, gateway := range []string{share.TunGateway4, share.TunGateway6} {
		if prefix, err := netip.ParsePrefix(gateway); err == nil {
			tunnel = append(tunnel, prefix.Masked())
		}
	}
	return tunnel
}

// moveOpenedConnections resets the listed apps' connections that were open before the tunnel,
// so they reconnect through it; the connections view lists them.
//
// ctx is scoped to the running tunnel so a stopped tunnel aborts the settle wait immediately
// and never runs a stale pass against a subsequent tunnel.
//
// routed is set on Windows, which keeps every program's connection on the network it was opened
// on, and on Linux while a per-app gate keeps them there too (linuxNetwork.KeepOlder): see
// xray.MoveOpenedConnections. A second pass then takes those whose handshake ended after the first.
//
// cut is set on Linux, whose firewall moves a connection it does not keep into the tunnel, which
// cuts it; keep, set with KeepOlder, gets each pass's list of the connections it leaves outside
// the tunnel, which alone the firewall keeps there: see xray.MoveOpenedConnectionsForGeneration.
//
// since is set after a reload, to the per-app gate it replaced: only the programs the reload put
// into the tunnel are looked at, see xray.MoveOpenedConnectionsForGeneration.
func moveOpenedConnections(ctx context.Context, routed, cut func(netip.Addr) bool, keep func([]xnet.TCPConnection), since *xray.PerAppGate) {
	moveOpenedConnectionsWith(ctx, routed, cut, keep, since, xray.MoveOpenedConnectionsForGeneration)
}

func moveOpenedConnectionsWith(ctx context.Context, routed, cut func(netip.Addr) bool, keep func([]xnet.TCPConnection), since *xray.PerAppGate,
	move func(xray.TunnelGeneration, []netip.Prefix, func(netip.Addr) bool, func(netip.Addr) bool, *xray.PerAppGate) (int, int, []xnet.TCPConnection)) {
	tunnel := tunnelPrefixes()
	gen := xray.CurrentTunnelGeneration()
	passes := 1
	if routed != nil {
		passes = 2
	}
	for pass := range passes {
		if pass > 0 {
			if !openedSleep(ctx, openedSettle) {
				return
			}
		}
		if ctx.Err() != nil || !gen.Active() {
			return
		}
		movePass.Lock()
		if ctx.Err() != nil || !gen.Active() {
			movePass.Unlock()
			return
		}
		reset, kept, outside := move(gen, tunnel, routed, cut, since)
		// A pass that could not tell leaves the list as it was.
		if keep != nil && outside != nil && ctx.Err() == nil && gen.Active() {
			keep(outside)
		}
		movePass.Unlock()
		if flightrecorder.Enabled() && reset+kept > 0 {
			flightrecorder.Record(flightrecorder.Event{Name: "opened_connections", Values: map[string]int64{"reset": int64(reset), "kept": int64(kept)}})
		}
	}
}
