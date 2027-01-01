package xray

import (
	"context"
	"time"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/errors"
)

// appInbounds are what the traffic of apps comes in through. The core's own health checks and lookups come from elsewhere.
var appInbounds = []string{"elarni-tun", "elarni-socks", "elarni-http"}

// watchMemory ends idle connections of apps while the process may take only little more memory (memory.Pressure): it
// looks when a connection opens and at each tick, so it wakes nothing by itself (Elarni).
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
	dispatcher.OnOpen.Store(&tick)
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
