package main

import (
	"context"
	"errors"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

// Elarni: a change of server stopped the tunnel and started another, and in that gap the apps' traffic went to
// the network directly. A switch ("switchVPN") gives the running tunnel the configuration of another server: its
// worker (Linux) or child (Windows) starts that server's core over the same TUN device (xray.SwitchXrayFromJSON),
// and the tunnel's addresses, routes, DNS and firewall stay as they are. The reply is the switch's outcome:
// switched (ready, "switched"), refused with vpn_reload_restart (the old core runs on, and the app restarts the
// tunnel as before), or any other error, after which no tunnel runs, as after a failed start.

// switchCore is xray.SwitchXrayFromJSON; a test replaces it.
var switchCore = xray.SwitchXrayFromJSON

// switchWait bounds a switch as a start's core start is bounded; a test shortens it.
var switchWait = 30 * time.Second

type switchOutcome int

const (
	switched      switchOutcome = iota
	switchRefused               // nothing changed: the old core runs on
	switchFailed                // no core runs, and the device is closed
	switchCut                   // the tunnel ends while the switch may still run and hold the core's lock
)

// runSwitch runs a switch as a start runs its core: until run ends, the tunnel's input closes, ctx ends or
// switchWait passes. The last three return at once; the caller must not wait for the core then.
func runSwitch(ctx context.Context, closed <-chan struct{}, run func() error) switchOutcome {
	done := make(chan error, 1)
	go func() { done <- run() }()
	select {
	case err := <-done:
		switch {
		case err == nil:
			return switched
		case errors.Is(err, xray.ErrRestartNeeded):
			return switchRefused
		}
		return switchFailed
	case <-ctx.Done():
	case <-closed:
	case <-awakeAfter(switchWait):
	}
	return switchCut
}

// switchable reports whether a tunnel that runs running takes next by a switch: they differ in nothing but what
// strip clears (the configuration and its failover servers, as for a reload), the Kill switch is off, and no
// reserve policy asks for a start's wait for a server that works.
func switchable[T any](running, next T, strip func(*T), policy *share.WindowsRoutePolicy, failover *xray.FailoverSpec) bool {
	return sameSession(running, next, strip) && (policy == nil || !policy.BlockWithoutVPN) && (failover == nil || len(failover.Reserve) == 0)
}

// forgetReplacedCore drops what a broker relays of the core a switch replaced, as a start does: its selector's
// status and the connections not sent yet. Each broker calls it where it reads the switch's reply, before the new
// core's first event.
func forgetReplacedCore() {
	relayFailover(nil)
	relayedConnections.take()
}
