package xray

import (
	"bytes"
	"encoding/json"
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
	"github.com/xtls/xray-core/transport/internet"
)

var (
	// coreLifecycleMu serializes core startup and teardown so StopXray() can drop coreServerMu
	// before calling selector.stop(), scheduler.Stop(), and server.Close() without racing a
	// concurrent RunXrayFromJSON or deadlocking callbacks that acquire coreServerMu.
	coreLifecycleMu    sync.Mutex
	coreServerMu       sync.Mutex
	coreServer         *core.Instance
	coreSessionID      string
	coreProbeScheduler *ProbeScheduler
	coreProbePathUnsub func()
	memoryLimit        atomic.Int64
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
	server, _, _, err := startCore(configJSON, nil, false)
	return server, err
}

// StartXrayFromJSONWithPolicy validates manifestRaw against configJSON and installs the
// verified policy groups into the core's router strictly before listeners start.
func StartXrayFromJSONWithPolicy(configJSON string, manifestRaw json.RawMessage) (*core.Instance, *PolicySession, error) {
	server, _, policy, err := startCore(configJSON, manifestRaw, true)
	return server, policy, err
}

// startCore starts a core, with the rule sets its configuration holds for its backup servers
// and, when hasManifest is true, the validated policy manifest installed before server.Start().
func startCore(configJSON string, manifestRaw json.RawMessage, hasManifest bool) (_ *core.Instance, _ *ruleSets, _ *PolicySession, startErr error) {
	var (
		manifest *PolicyManifest
		graph    *compiledPolicyGraph
	)
	if hasManifest {
		caps := ActivePolicyReleaseCapabilities()
		if caps.Manifest < PolicyManifestVersion {
			return nil, nil, nil, fmt.Errorf("%w: policy manifest disabled in this release stage", ErrPolicyRuntimeUnsupported)
		}
		var err error
		manifest, err = DecodePolicyManifest(manifestRaw)
		if err != nil {
			return nil, nil, nil, err
		}
		if caps.Selection < 1 && len(manifest.Groups) > 0 {
			return nil, nil, nil, fmt.Errorf("%w: policy groups disabled in this release stage", ErrPolicyRuntimeUnsupported)
		}
		if err := share.ValidateClientFileAccessWithPolicy([]byte(configJSON)); err != nil {
			return nil, nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
		}
		graph, err = parseCompiledPolicyGraph(configJSON)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
		}
		if err := validatePolicyGraph(configJSON, graph, manifest); err != nil {
			return nil, nil, nil, err
		}
	} else {
		if marked, err := HasPolicyMarker(configJSON); err == nil && marked {
			return nil, nil, nil, fmt.Errorf("%w: %w: configuration carries policy markers without a policyManifest", ErrPolicyInvalid, ErrPolicyManifestRequired)
		}
		if err := share.ValidateClientFileAccess([]byte(configJSON)); err != nil {
			return nil, nil, nil, fmt.Errorf("xray_config_invalid: %w", err)
		}
	}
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
		policy *PolicySession
	)
	if err := WithAssetScope(nil, func() error {
		config, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
		if err != nil {
			return fmt.Errorf("xray_config_invalid: %w", err)
		}
		section, err := readRuleSets(configJSON)
		if err != nil {
			return fmt.Errorf("xray_config_invalid: %w", err)
		}
		server, err = core.New(config)
		if err != nil {
			return fmt.Errorf("xray_initialization_failed: %w", err)
		}
		// Before the listeners serve: the first connection is routed by the server the core starts on.
		sets = installRuleSets(server, configJSON, section)
		if manifest != nil {
			policy, err = installPolicyManifest(server, sets, graph, manifest)
			if err != nil {
				_ = server.Close()
				server.ForgetSystemDialer()
				server = nil
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, nil, nil, err
	}
	if err := server.Start(); err != nil {
		_ = server.Close()
		server.ForgetSystemDialer()
		return nil, nil, nil, fmt.Errorf("xray_start_failed: %w", err)
	}
	return server, sets, policy, nil
}

// Run Xray instance with JSON configuration string.
// configJSON means the JSON configuration string.
func RunXrayFromJSON(configJSON string) (err error) {
	return runXrayFromJSON(configJSON, nil, false)
}

// RunXrayFromJSONWithPolicy validates manifestRaw against configJSON, installs the policy
// groups into the router strictly before listeners start, and publishes the running core.
func RunXrayFromJSONWithPolicy(configJSON string, manifestRaw json.RawMessage) error {
	return runXrayFromJSON(configJSON, manifestRaw, true)
}

func runXrayFromJSON(configJSON string, manifestRaw json.RawMessage, hasManifest bool) error {
	coreLifecycleMu.Lock()
	defer coreLifecycleMu.Unlock()

	coreServerMu.Lock()
	alreadyRunning := coreServer != nil
	coreServerMu.Unlock()
	if alreadyRunning {
		return ErrAlreadyRunning
	}

	memory.InitForceFree()
	server, sets, policy, err := startCore(configJSON, manifestRaw, hasManifest)
	if err != nil {
		return err
	}
	sessionID := ""
	if policy != nil {
		sessionID = policy.SessionID()
	} else {
		sessionID = newRandomSessionID()
	}
	scheduler := NewProbeScheduler(DefaultProbeSchedulerOptions(sessionID, internet.PathGeneration()))
	if policy != nil {
		policy.scheduler = scheduler
	}
	pathUnsub := internet.OnSocketPathChange(func() {
		scheduler.SyncNetworkGeneration(internet.PathGeneration())
		notifyPolicyFallbackNetworkChanged()
		notifyPolicyLatencyNetworkChanged()
	})
	rules, rest := perAppGate(configJSON)

	coreServerMu.Lock()
	coreConfigSeq++
	scheduler.UpdateConfigDescriptorsVersioned(configJSON, coreConfigSeq)
	coreServer, coreRuleSets, corePolicy, corePolicyFallback, corePolicyLatency = server, sets, policy, nil, nil
	coreSessionID, coreProbeScheduler, coreProbePathUnsub = sessionID, scheduler, pathUnsub
	// A tun that is gone ends the core for the apps: they are told rather than left to ask.
	server.OnInboundFailure(coreChanged)
	runningConfig = configJSON
	tunnelRules, tunnelRest = rules, rest
	keptOpened = nil
	coreServerMu.Unlock()

	debug.FreeOSMemory()
	return nil
}

// ActiveCoreSessionID returns the active running core's session ID, or "" when stopped.
func ActiveCoreSessionID() string {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return ""
	}
	return coreSessionID
}

// ActiveProbeScheduler returns the running core's shared ProbeScheduler, or nil when stopped.
func ActiveProbeScheduler() *ProbeScheduler {
	coreServerMu.Lock()
	defer coreServerMu.Unlock()
	if coreServer == nil || !coreServer.IsHealthy() {
		return nil
	}
	if coreProbeScheduler != nil && runningConfig != "" {
		coreProbeScheduler.UpdateConfigDescriptorsVersioned(runningConfig, coreConfigSeq)
	}
	return coreProbeScheduler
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
	coreLifecycleMu.Lock()
	defer coreLifecycleMu.Unlock()

	coreServerMu.Lock()
	if coreServer == nil {
		coreServerMu.Unlock()
		return nil
	}
	server := coreServer
	selector := coreFailover
	fallback := corePolicyFallback
	latency := corePolicyLatency
	scheduler := coreProbeScheduler
	pathUnsub := coreProbePathUnsub
	coreFailover = nil
	corePolicyFallback = nil
	corePolicyLatency = nil
	coreProbeScheduler, coreProbePathUnsub, coreSessionID = nil, nil, ""
	coreServer, coreRuleSets, corePolicy, tunnelRules, keptOpened, runningConfig, replacedGate = nil, nil, nil, nil, nil, "", nil
	coreServerMu.Unlock()

	// Stop background workers and close the core AFTER releasing coreServerMu so in-flight
	// scheduler-owned probe callbacks (e.g., coalescible policy probes re-validating under
	// coreServerMu) observe coreServer == nil and exit promptly without AB-BA deadlock.
	if pathUnsub != nil {
		pathUnsub()
	}
	latency.stop()
	fallback.stop()
	selector.stop()
	scheduler.Stop()
	err := server.Close()
	// What the core held is given back now: a change of server that is a restart builds the next
	// core in this process, and on the iPhone the two together were the peak of the change. The
	// system dialer held the core until the next one started.
	server.ForgetSystemDialer()
	debug.FreeOSMemory()
	if err != nil {
		return err
	}
	return nil
}

// Xray's version
func XrayVersion() string {
	return core.Version()
}
