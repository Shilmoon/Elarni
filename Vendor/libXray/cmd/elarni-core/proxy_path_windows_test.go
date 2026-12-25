//go:build windows

package main

import (
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// A local proxy's core has no tunnel whose owner watches the network. The helper watches it: a
// default route that moved to another interface reaches the core, so its failover asks its
// servers again. The cache here is the test's own: the process's one hears the PC's real route
// changes, through callbacks that stay registered for the life of the process.
func TestWatchedNetworkTellsThatItsDefaultRouteMoved(t *testing.T) {
	var index atomic.Uint32
	index.Store(7)
	network := &physicalNetworkCache{load: func() (*physicalNetworkSnapshot, error) {
		return &physicalNetworkSnapshot{routes: []physicalRoute{{prefix: netip.MustParsePrefix("0.0.0.0/0"), index: index.Load()}}}, nil
	}}
	const settle = 10 * time.Millisecond
	moved := make(chan struct{}, 8)
	network.wake = make(chan struct{}, 1)
	go watchPath(&network.pathEvents, nil, network.defaultPath(), settle, defaultPathTiming.poll, network.defaultPath, func() {
		select {
		case moved <- struct{}{}:
		default:
		}
	})
	// A notification with the routes as they were is no move.
	network.invalidate()
	select {
	case <-moved:
		t.Fatal("a move was told while the default route stayed")
	case <-time.After(20 * settle):
	}
	index.Store(9)
	network.invalidate()
	select {
	case <-moved:
	case <-time.After(5 * time.Second):
		t.Fatal("a default route that moved was never told")
	}
}

// The local proxy's sockets are not bound for the watch: a local proxy follows the system's
// routes, another VPN's among them. Only a tunnel's are bound (bindPhysicalRoutes).
func TestLocalProxyWatchBindsNoSocket(t *testing.T) {
	before := reflect.ValueOf(internet.RequiredSocketController).Pointer()
	watchLocalProxyPath()
	if reflect.ValueOf(internet.RequiredSocketController).Pointer() != before {
		t.Fatal("the local proxy's watch changed what binds the core's sockets")
	}
}
