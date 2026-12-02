package main

import (
	"sync"
	"sync/atomic"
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
	wake := make(chan struct{}, 1)
	var resumed atomic.Bool
	routes := make(chan netlink.RouteUpdate, 16)
	subscribed := netlink.RouteSubscribe(routes, done) == nil
	go func() {
		// The only sender, so it may close.
		defer close(wake)
		notify := func() {
			select {
			case wake <- struct{}{}:
			default:
			}
		}
		sleep := newResumeClock(linuxSuspended)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for read := 0; ; {
			select {
			case <-done:
				return
			case _, open := <-routes:
				if !open {
					// The subscription ended, with done or by itself: the routes are read by the clock.
					routes, subscribed = nil, false
					continue
				}
				notify()
			case <-ticker.C:
				if sleep.resumed() {
					resumed.Store(true)
					notify()
				} else if read++; !subscribed && read%10 == 0 {
					notify()
				}
			}
		}
	}()
	physical := func() [2]linuxRoute { return linuxPhysicalPath(0) }
	watchSocketPath(wake, &resumed, physical(), settle, physical, moved)
}
