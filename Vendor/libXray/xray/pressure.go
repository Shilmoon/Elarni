package xray

import (
	"context"
	"time"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/session"
)

// appInbounds are what the traffic of apps comes in through. The core's own health checks and lookups come from elsewhere.
var appInbounds = []string{"elarni-tun", "elarni-socks", "elarni-http"}

// watchMemory ends idle connections of apps while the process may take only little more memory (memory.Pressure): it
// looks when a connection opens and at each tick, so it wakes nothing by itself. While there may be no memory for all
// that open, it spreads those of apps (memory.Openings), and the connections of a stopping core end in parts (Elarni).
func watchMemory(available func() uint64, idleFor time.Duration) (tick func()) {
	pressure := &memory.Pressure{Available: available, IdleFor: idleFor, CloseIdlest: closeIdlestConnections}
	look := make(chan struct{}, 1)
	tick = func() {
		select {
		case look <- struct{}{}:
		default:
		}
	}
	go func() {
		for range look {
			pressure.Relieve()
		}
	}()
	openings := &memory.Openings{Available: available}
	opened := func(ctx context.Context) {
		tick()
		if obs := session.OutboundsFromContext(ctx); len(obs) > 0 && dispatcher.OfApp(session.InboundFromContext(ctx), obs[len(obs)-1], appInbounds) && openings.Wait(ctx) {
			tick() // the last look was before it, and nothing else may open
		}
	}
	dispatcher.OnOpen.Store(&opened)
	endPart := func(left int) int { return memory.EndPart(available, left) }
	dispatcher.EndPart.Store(&endPart)
	return tick
}

func closeIdlestConnections(n int, idleFor time.Duration) (ended int, wait func()) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer != nil {
		if open, ok := coreServer.Dispatcher.(*dispatcher.DefaultDispatcher); ok {
			if ended, wait = open.CloseIdlest(n, idleFor, appInbounds...); ended > 0 {
				errors.LogWarning(context.Background(), "ended ", ended, " idle connections: little memory is left")
			}
			return ended, wait
		}
	}
	return 0, func() {}
}
