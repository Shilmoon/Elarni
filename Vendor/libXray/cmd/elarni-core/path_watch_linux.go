//go:build linux

package main

import (
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// linuxRouteLoss tells a notification that took away a default route. Only the default routes are
// watched: a route to one server (/32, /128) that comes or goes moves nothing here.
func linuxRouteLoss(update netlink.RouteUpdate) bool {
	if update.Type != unix.RTM_DELROUTE {
		return false
	}
	if update.Dst == nil {
		return true
	}
	ones, _ := update.Dst.Mask.Size()
	return ones == 0
}

// linuxAddressLoss tells a notification that took away an address.
func linuxAddressLoss(update netlink.AddrUpdate) bool { return !update.NewAddr }

// linuxPathSubscriptions are the route and address subscriptions a path watcher keeps; neither needs
// a privilege. routeSeen, when set, hears each route notification too.
func linuxPathSubscriptions(routeSeen func()) []pathSubscribe {
	return []pathSubscribe{
		func(notify func(bool)) (<-chan struct{}, func(), error) {
			updates, done := make(chan netlink.RouteUpdate, 64), make(chan struct{})
			if err := netlink.RouteSubscribe(updates, done); err != nil {
				close(done)
				return nil, nil, err
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				for update := range updates {
					if routeSeen != nil {
						routeSeen()
					}
					notify(linuxRouteLoss(update))
				}
			}()
			var once sync.Once
			return ended, func() { once.Do(func() { close(done) }) }, nil
		},
		func(notify func(bool)) (<-chan struct{}, func(), error) {
			updates, done := make(chan netlink.AddrUpdate, 64), make(chan struct{})
			if err := netlink.AddrSubscribe(updates, done); err != nil {
				close(done)
				return nil, nil, err
			}
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				for update := range updates {
					notify(linuxAddressLoss(update))
				}
			}()
			var once sync.Once
			return ended, func() { once.Do(func() { close(done) }) }, nil
		},
	}
}

// proxyPathWatch watches the default paths for the live proxy core, whose sockets carry no mark:
// they follow the main routing.
var proxyPathWatch = func(moved func()) (stop func()) {
	return observePath(pathSource[[2]linuxRoute]{read: func() [2]linuxRoute { return linuxPhysicalPath(0) },
		subscriptions: linuxPathSubscriptions(nil), suspended: linuxSuspended}, defaultPathTiming, moved)
}
