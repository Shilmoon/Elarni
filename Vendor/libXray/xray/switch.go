package xray

import (
	"errors"
	"fmt"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/dns/fakedns"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/tun"
)

// Elarni: a change of server on the desktop stopped the tunnel and started another one, and in that gap the
// apps' traffic went to the network directly. A switch replaces the core in this process over the same TUN
// device, which keeps its addresses, routes and DNS meanwhile (proxy/tun hold.go).

// SwitchXrayFromJSON replaces the running core by one of configJSON, which takes over its TUN device, its FakeDNS
// addresses and the names of its QUIC connections. It refuses with ErrRestartNeeded, the running core untouched,
// when no core runs, the per-app gate differs, either configuration has a policy (rules or groups with servers of
// their own, whose session a restart renews) or configJSON does not load. started is called once the new core
// runs, before it reads the device and without the core's locks: the selector starts there. Any other error ends
// the tunnel: no core runs and the device is closed, as after StopXray.
func SwitchXrayFromJSON(configJSON string, started func()) error {
	if marked, err := HasPolicyMarker(configJSON); err != nil || marked {
		return ErrRestartNeeded
	}
	rules, rest := perAppGate(configJSON)
	coreServerMu.Lock()
	previous := coreServer
	takes := func() bool {
		return coreServer != nil && coreServer == previous && coreServer.IsHealthy() && corePolicy == nil && samePerAppGate(tunnelRules, tunnelRest, rules, rest)
	}
	running := takes()
	coreServerMu.Unlock()
	if !running {
		return ErrRestartNeeded
	}
	// Loading needs nothing of the running core, and geodata makes it slow: the core's lock is taken after it.
	var (
		config  *core.Config
		section *ruleSetsSection
	)
	err := share.ValidateClientFileAccess([]byte(configJSON))
	if err != nil {
		err = coreFailure("xray_config_invalid", err)
	} else {
		err = WithAssetScope(nil, func() (err error) {
			config, section, err = loadCore(configJSON)
			return err
		})
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRestartNeeded, err)
	}

	coreLifecycleMu.Lock()
	coreServerMu.Lock()
	running = takes()
	coreServerMu.Unlock()
	if !running {
		coreLifecycleMu.Unlock()
		return ErrRestartNeeded
	}
	hold := tun.HoldDevice()
	_ = stopCore()
	err = runCore(configJSON, func() (*core.Instance, *ruleSets, *PolicySession, error) {
		return startLoaded(configJSON, config, section, nil, nil, previous)
	})
	coreServerMu.Lock()
	server := coreServer
	coreServerMu.Unlock()
	coreLifecycleMu.Unlock()
	if err != nil {
		return errors.Join(err, hold.End())
	}
	if started != nil {
		started()
	}
	coreLifecycleMu.Lock()
	defer coreLifecycleMu.Unlock()
	coreServerMu.Lock()
	stopped := coreServer != server
	coreServerMu.Unlock()
	if stopped {
		return errors.Join(errors.New("xray was stopped during the switch"), hold.End())
	}
	if err := hold.Resume(); err != nil {
		_ = stopCore()
		return errors.Join(err, hold.End())
	}
	return nil
}

// takeOverFakeDNS gives next, before it starts, the FakeDNS addresses previous gave out.
func takeOverFakeDNS(next, previous *core.Instance) {
	fakedns.TakeOver(next.GetFeature((*dns.FakeDNSEngine)(nil)), previous.GetFeature((*dns.FakeDNSEngine)(nil)))
}

// takeOverQUICNames gives next, once started, the names of the QUIC connections previous routed.
func takeOverQUICNames(next, previous *core.Instance) {
	d, ok := next.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	old, known := previous.GetFeature(routing.DispatcherType()).(*dispatcher.DefaultDispatcher)
	if ok && known {
		d.TakeQUICNames(old)
	}
}
