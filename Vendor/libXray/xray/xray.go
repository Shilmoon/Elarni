package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/core"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	featurestats "github.com/xtls/xray-core/features/stats"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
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

// outboundFacts is what a check of the running core knows of an outbound: whether it carries XDNS,
// and whether it leads to a server, which one that goes direct, drops, answers DNS or leads back
// into the core does not.
type outboundFacts struct{ xdns, server bool }

// With coreServer, under coreServerMu. coreGeneration grows when a core is installed, stopped or
// given new routing: an answer that began under another number says nothing about this core. It is
// read without the lock too, by the selector's loop, which StopXray waits for while it holds it.
// coreOutbounds holds the running configuration's outbounds by their tags, and is replaced whole.
var (
	coreGeneration atomic.Uint64
	coreOutbounds  map[string]outboundFacts
)

// routingCommitMu orders what the selector makes of its checks with a routing reload, a short step of
// each: ReloadRouting holds it from replacing the rules until coreGeneration has grown, and the
// selector from the end of each check, where it validates the generation the check ran under, through
// what it applies and publishes of it, a round's move included (settles). So that comes under the
// rules the check ran under or sees the new generation. The selector's loop cannot take coreServerMu,
// which StopXray holds while it waits for that loop. Neither holds it for a probe, a transfer, a round
// or a wait for the selector. Lock order: coreServerMu, routingCommitMu, probeStartup (WithAssetScope),
// the router's own lock, failover.mu.
var routingCommitMu sync.Mutex

// noteCoreFacts records a change of the running core, to configJSON or, with "", to none. The
// caller holds coreServerMu.
func noteCoreFacts(configJSON string) {
	coreGeneration.Add(1)
	coreOutbounds = nil
	if configJSON == "" {
		return
	}
	var config struct {
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
		} `json:"outbounds"`
	}
	_ = json.Unmarshal([]byte(configJSON), &config)
	// A configuration whose carriers cannot be read is taken as all XDNS: its checks name a tag.
	carriers, err := share.XDNSCarrierTags([]byte(configJSON))
	coreOutbounds = map[string]outboundFacts{}
	for _, outbound := range config.Outbounds {
		local := false
		// As Xray reads a protocol, with its two short names.
		switch strings.ToLower(outbound.Protocol) {
		case "freedom", "direct", "blackhole", "block", "dns", "loopback":
			local = true
		}
		coreOutbounds[outbound.Tag] = outboundFacts{xdns: err != nil || carriers[outbound.Tag], server: !local}
	}
}

// noteRunningConfig records configJSON as what the running core runs, for its checks and its probe scheduler. The
// caller holds coreServerMu.
func noteRunningConfig(configJSON string) {
	runningConfig = configJSON
	coreConfigSeq++
	if coreProbeScheduler != nil {
		coreProbeScheduler.UpdateConfigDescriptorsVersioned(configJSON, coreConfigSeq)
	}
	noteCoreFacts(configJSON)
}

var ErrAlreadyRunning = errors.New("xray is already running")

type RuntimeMetrics struct {
	HeapAllocBytes    uint64 `json:"heapAllocBytes"`
	HeapSysBytes      uint64 `json:"heapSysBytes"`
	MemoryLimitBytes  int64  `json:"memoryLimitBytes"`
	UplinkBytes       int64  `json:"uplinkBytes"`
	DownlinkBytes     int64  `json:"downlinkBytes"`
	ActiveTCPSessions int64  `json:"activeTcpSessions"`
	ActiveUDPSessions int64  `json:"activeUdpSessions"`
	// XDNS adds up the transport counts of the running core's XDNS handlers, left out without one (Elarni)
	XDNS xdns.Counters `json:"xdns,omitzero"`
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
	result := RuntimeMetrics{MemoryLimitBytes: memoryLimit.Load(), XDNS: xdnsCounters(coreServer)}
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

// xdnsCounters adds up the XDNS counts of the handlers the core has now: not those of a handler it no longer has
// or of another core, as the account of the process would (Elarni).
func xdnsCounters(server *core.Instance) (counters xdns.Counters) {
	manager, ok := server.GetFeature(featureoutbound.ManagerType()).(featureoutbound.Manager)
	if !ok {
		return counters
	}
	for _, handler := range manager.ListHandlers(context.Background()) {
		if owner, ok := handler.(interface{ UDPMasks() []finalmask.UDPMask }); ok {
			xdns.AddCounters(&counters, owner.UDPMasks())
		}
	}
	return counters
}

func StartXrayFromJSON(configJSON string) (*core.Instance, error) {
	server, _, _, err := startCore(configJSON, nil, false)
	return server, err
}

// startCore starts a core, with the rule sets its configuration holds for its backup servers
// and, when hasManifest is true, the validated policy manifest installed before server.Start().
func startCore(configJSON string, manifestRaw json.RawMessage, hasManifest bool) (*core.Instance, *ruleSets, *PolicySession, error) {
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
			return nil, nil, nil, coreFailure("xray_config_invalid", err)
		}
		graph, err = parseCompiledPolicyGraph(configJSON)
		if err != nil {
			return nil, nil, nil, coreFailure("xray_config_invalid", err)
		}
		if err := validatePolicyGraph(configJSON, graph, manifest); err != nil {
			return nil, nil, nil, err
		}
	} else {
		if marked, err := HasPolicyMarker(configJSON); err == nil && marked {
			return nil, nil, nil, fmt.Errorf("%w: %w: configuration carries policy markers without a policyManifest", ErrPolicyInvalid, ErrPolicyManifestRequired)
		}
		if err := share.ValidateClientFileAccess([]byte(configJSON)); err != nil {
			return nil, nil, nil, coreFailure("xray_config_invalid", err)
		}
	}
	return startLoaded(configJSON, nil, nil, graph, manifest, nil)
}

// loadCore loads a core's configuration and the rule sets it holds; the caller holds the asset scope.
func loadCore(configJSON string) (*core.Config, *ruleSetsSection, error) {
	config, err := core.LoadConfig("json", bytes.NewReader([]byte(configJSON)))
	if err != nil {
		return nil, nil, coreFailure("xray_config_invalid", err)
	}
	section, err := readRuleSets(configJSON)
	if err != nil {
		return nil, nil, coreFailure("xray_config_invalid", err)
	}
	return config, section, nil
}

// startLoaded is startCore once file access and the policy are checked: config and section are configJSON loaded
// already, or nil; graph and manifest are its policy, or nil.
// previous is the core a switch replaces (switch.go), which the new one takes over from; nil for a start.
func startLoaded(configJSON string, config *core.Config, section *ruleSetsSection, graph *compiledPolicyGraph, manifest *PolicyManifest,
	previous *core.Instance) (_ *core.Instance, _ *ruleSets, _ *PolicySession, startErr error) {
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
		if config == nil {
			var err error
			if config, section, err = loadCore(configJSON); err != nil {
				return err
			}
		}
		var err error
		server, err = core.New(config)
		if err != nil {
			return coreFailure("xray_initialization_failed", err)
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
	if previous != nil {
		takeOverFakeDNS(server, previous)
	}
	if err := server.Start(); err != nil {
		_ = server.Close()
		// Elarni: it took the system dialer when it was made
		server.ForgetSystemDialer()
		return nil, nil, nil, coreFailure("xray_start_failed", err)
	}
	if previous != nil {
		takeOverQUICNames(server, previous)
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
	return runCore(configJSON, func() (*core.Instance, *ruleSets, *PolicySession, error) {
		return startCore(configJSON, manifestRaw, hasManifest)
	})
}

// runCore makes the core that start starts, of configJSON, the running one; the caller holds coreLifecycleMu, not
// coreServerMu, and no core runs.
func runCore(configJSON string, start func() (*core.Instance, *ruleSets, *PolicySession, error)) error {
	memory.InitForceFree()
	server, sets, policy, err := start()
	if err != nil {
		return err
	}
	sessionID := ""
	if policy != nil {
		sessionID = policy.SessionID()
	} else {
		sessionID = randomHex(8)
	}
	scheduler := NewProbeScheduler(ProbeSchedulerOptions{SessionID: sessionID, InitialNetworkGeneration: internet.PathGeneration()})
	pathUnsub := internet.OnSocketPathChange(func() {
		scheduler.NotifyNetworkChanged()
		notifyPolicyFallbackNetworkChanged()
		notifyPolicyLatencyNetworkChanged()
	})
	rules, rest := perAppGate(configJSON)

	coreServerMu.Lock()
	coreServer, coreRuleSets, corePolicy, corePolicyFallback, corePolicyLatency = server, sets, policy, nil, nil
	coreSessionID, coreProbeScheduler, coreProbePathUnsub = sessionID, scheduler, pathUnsub
	// A tun that is gone ends the core for the apps: they are told rather than left to ask.
	server.OnInboundFailure(coreChanged)
	noteRunningConfig(configJSON)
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
	return stopCore()
}

// stopCore stops the running core, if one runs; the caller holds coreLifecycleMu, not coreServerMu.
func stopCore() error {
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
	noteCoreFacts("")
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
