package xray

import (
	"bytes"
	"errors"
	"fmt"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/core"
	featurestats "github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
)

var (
	coreServerMu sync.Mutex
	coreServer   *core.Instance
	memoryLimit  atomic.Int64
)

var ErrAlreadyRunning = errors.New("xray is already running")

type RuntimeMetrics struct {
	HeapAllocBytes    uint64 `json:"heapAllocBytes"`
	HeapSysBytes      uint64 `json:"heapSysBytes"`
	MemoryLimitBytes  int64  `json:"memoryLimitBytes"`
	UplinkBytes       int64  `json:"uplinkBytes"`
	DownlinkBytes     int64  `json:"downlinkBytes"`
	ActiveTCPSessions int64  `json:"activeTcpSessions"`
	ActiveUDPSessions int64  `json:"activeUdpSessions"`
}

func SetMemoryLimit(bytes int64) int64 {
	previous := debug.SetMemoryLimit(bytes)
	memoryLimit.Store(bytes)
	return previous
}

func GetRuntimeMetrics() (RuntimeMetrics, error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil {
		return RuntimeMetrics{}, errors.New("xray is not running")
	}
	// runtime/metrics, unlike ReadMemStats, does not stop the world; the desktop relays call this every second.
	heap := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}, {Name: "/memory/classes/heap/unused:bytes"},
		{Name: "/memory/classes/heap/free:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(heap)
	result := RuntimeMetrics{MemoryLimitBytes: memoryLimit.Load()}
	for i, sample := range heap {
		if sample.Value.Kind() != metrics.KindUint64 {
			continue
		}
		if i == 0 {
			result.HeapAllocBytes = sample.Value.Uint64() // MemStats.HeapAlloc
		}
		result.HeapSysBytes += sample.Value.Uint64() // MemStats.HeapSys = objects + unused + free + released
	}
	manager, ok := coreServer.GetFeature(featurestats.ManagerType()).(featurestats.Manager)
	if !ok {
		return result, nil
	}
	value := func(name string) int64 {
		if counter := manager.GetCounter(name); counter != nil {
			return counter.Value()
		}
		return 0
	}
	for _, tag := range []string{"elarni-tun", "elarni-socks", "elarni-http"} {
		result.UplinkBytes += value("inbound>>>" + tag + ">>>traffic>>>uplink")
		result.DownlinkBytes += value("inbound>>>" + tag + ">>>traffic>>>downlink")
	}
	result.ActiveTCPSessions = value("inbound>>>elarni-tun>>>sessions>>>tcp")
	result.ActiveUDPSessions = value("inbound>>>elarni-tun>>>sessions>>>udp")
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{Name: "core_metrics", Values: map[string]int64{"uplink_bytes": result.UplinkBytes, "downlink_bytes": result.DownlinkBytes, "tcp_sessions": result.ActiveTCPSessions, "udp_sessions": result.ActiveUDPSessions, "memory_limit": result.MemoryLimitBytes}})
	}
	return result, nil
}

func StartXrayFromJSON(configJSON string) (*core.Instance, error) {
	server, _, err := startCore(configJSON)
	return server, err
}

// startCore starts a core, with the rule sets its configuration holds for its backup servers.
func startCore(configJSON string) (*core.Instance, *ruleSets, error) {
	if err := share.ValidateClientFileAccess([]byte(configJSON)); err != nil {
		return nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
	}
	return startLoaded(configJSON, nil, nil, nil)
}

// loadCore loads a core's configuration and the rule sets it holds; the caller holds the asset scope.
func loadCore(configJSON string) (*core.Config, *ruleSetsSection, error) {
	config, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
	}
	section, err := readRuleSets(configJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
	}
	return config, section, nil
}

// startLoaded is startCore once file access is checked: config and section are configJSON loaded already, or nil.
// previous is the core a switch replaces (switch.go), which the new one takes over from; nil for a start.
func startLoaded(configJSON string, config *core.Config, section *ruleSetsSection, previous *core.Instance) (_ *core.Instance, _ *ruleSets, startErr error) {
	if flightrecorder.Enabled() {
		started := time.Now()
		flightrecorder.Record(flightrecorder.Event{Name: "core_start"})
		defer func() {
			flightrecorder.Record(flightrecorder.Event{Name: "core_start_done", Code: probe.Code(startErr), Values: map[string]int64{"elapsed_ms": time.Since(started).Milliseconds()}})
		}()
	}
	var (
		server *core.Instance
		sets   *ruleSets
	)
	if err := WithAssetScope(nil, func() error {
		if config == nil {
			var err error
			if config, section, err = loadCore(configJSON); err != nil {
				return err
			}
		}
		var err error
		server, err = core.New(config)
		if err != nil {
			return fmt.Errorf("xray_initialization_failed: %w", err)
		}
		// Before the listeners serve: the first connection is routed by the server the core starts on.
		sets = installRuleSets(server, configJSON, section)
		return nil
	}); err != nil {
		return nil, nil, err
	}
	if previous != nil {
		takeOverFakeDNS(server, previous)
	}
	if err := server.Start(); err != nil {
		_ = server.Close()
		// Elarni: it took the system dialer when it was made
		server.ForgetSystemDialer()
		return nil, nil, fmt.Errorf("xray_start_failed: %w", err)
	}
	if previous != nil {
		takeOverQUICNames(server, previous)
	}
	return server, sets, nil
}

// Run Xray instance with JSON configuration string.
// configJSON means the JSON configuration string.
func RunXrayFromJSON(configJSON string) (err error) {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer != nil {
		return ErrAlreadyRunning
	}
	return runCore(configJSON, func() (*core.Instance, *ruleSets, error) { return startCore(configJSON) })
}

// runCore makes the core that start starts, of configJSON, the running one; the caller holds coreServerMu, and no
// core runs.
func runCore(configJSON string, start func() (*core.Instance, *ruleSets, error)) (err error) {
	memory.InitForceFree()
	server, sets, err := start()
	if err != nil {
		return
	}
	coreServer, coreRuleSets = server, sets
	// A tun that is gone ends the core for the apps: they are told rather than left to ask.
	server.OnInboundFailure(coreChanged)
	runningConfig = configJSON
	tunnelRules, tunnelRest = perAppGate(configJSON)
	keptOpened = nil

	debug.FreeOSMemory()
	return nil
}

// Get Xray State
func GetXrayState() bool {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	// A core whose TUN inbound stopped reading carries nothing: the apps take it as stopped.
	return coreServer != nil && coreServer.IsHealthy()
}

// Stop Xray instance.
func StopXray() error {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	return stopCore()
}

// stopCore stops the running core, if one runs; the caller holds coreServerMu.
func stopCore() error {
	if coreServer != nil {
		// The selector's loop takes no lock of this file, so it is waited for here.
		selector := coreFailover
		coreFailover = nil
		selector.stop()
		err := coreServer.Close()
		// What the core held is given back now: a change of server that is a restart builds the next
		// core in this process, and on the iPhone the two together were the peak of the change. The
		// system dialer held the core until the next one started.
		coreServer.ForgetSystemDialer()
		coreServer, coreRuleSets, tunnelRules, keptOpened, runningConfig, replacedGate = nil, nil, nil, nil, "", nil
		debug.FreeOSMemory()
		if err != nil {
			return err
		}
	}
	return nil
}

// Xray's version
func XrayVersion() string {
	return core.Version()
}
