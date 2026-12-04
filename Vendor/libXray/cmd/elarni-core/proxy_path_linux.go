package main

import (
	"sync"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/xtls/xray-core/transport/internet"
)

// Elarni: a core this process runs itself, the local proxy without a tunnel, has no tunnel worker
// to watch the network it dials through (vpn_linux.go has the tunnel's watch). Its failover would
// keep what it holds against the servers, their cooldowns and the time of its next try, after the
// device moved to a network where they answer.

var localProxyPath sync.Once

// watchLocalProxyPath tells the core of each change of its network path, from now on: the
// process lives as long as its core.
func watchLocalProxyPath() {
	localProxyPath.Do(func() { go watchProxyPath(nil, time.Second, internet.SocketPathChanged) })
}

// watchProxyPath calls moved each time the route the kernel picks for the core's sockets changed,
// or the system resumed from sleep, until done closes. A burst of route notifications is read
// once, after settle. The routes are read on the caller's thread.
func watchProxyPath(done <-chan struct{}, settle time.Duration, moved func()) {
	events := newPathEvents()
	routes := make(chan netlink.RouteUpdate, 16)
	if netlink.RouteSubscribe(routes, done) != nil {
		routes = nil
		events.down.Store(1)
	}
	go func() {
		sleep := newResumeClock(linuxSuspended)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case update, open := <-routes:
				if !open {
					// The subscription ended, with done or by itself: the routes are read by the clock.
					routes = nil
					events.down.Store(1)
					continue
				}
				events.record(linuxRouteLoss(update))
			case <-ticker.C:
				if sleep.resumed() {
					events.resume()
				}
			}
		}
	}()
	physical := func() [2]linuxRoute {
		path := linuxPhysicalPath(0)
		events.publish(linuxPathScope(path))
		return path
	}
	watchPath(events, done, physical(), settle, 10*time.Second, physical, moved)
}
