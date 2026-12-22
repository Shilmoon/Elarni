// elarni-core owns one import or one running local proxy. Closing the parent
// input pipe ends the process, including when the parent dies during startup.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	libxray "github.com/xtls/libxray"
	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

const maxMessage = 16 * 1024 * 1024

type response struct {
	text    string
	run     bool
	hold    bool // A storage lease lives until the parent's pipe closes.
	session bool // Windows may reuse its elevated owner until parent EOF.
}

func dispatch(raw string) (result response) {
	result.text = `{"success":false,"error":"invalid_request"}`
	defer func() {
		if recover() != nil {
			result = response{text: `{"success":false,"error":"core_failed"}`}
		}
	}()
	var request libxray.LibXrayInvokeRequest
	if len(raw) > maxMessage || json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 {
		return
	}
	diagnosticsRequest(string(request.Method), request.Payload)
	if request.Method == "diagnostics" {
		data, err := recordingRequest(request.Payload)
		result.text = nativeResponse(data, err)
		return
	}
	if data, err, handled := updateRequest(string(request.Method), request.Payload); handled {
		result.text = nativeResponse(data, err)
		return
	}
	if data, err, handled := platformRequest(string(request.Method), request.Payload); handled {
		result.text = nativeResponse(data, err)
		result.hold = string(request.Method) == "acquireCatalog" && err == nil
		result.run = string(request.Method) == "runVPN" && err == nil
		if string(request.Method) == "runVPN" {
			var options struct {
				ReuseSession bool `json:"reuseSession"`
			}
			_ = json.Unmarshal(request.Payload, &options)
			// A failed runVPN may leave a live elevated owner for the next connect.
			result.session = options.ReuseSession
		}
		return
	}
	if data, err, handled := dataRequest(string(request.Method), request.Payload); handled {
		result.text = nativeResponse(data, err)
		return
	}
	var code string
	var failover *xray.FailoverSpec
	switch request.Method {
	case libxray.LibXrayMethodImportClientProfiles, libxray.LibXrayMethodNormalizeClientInput, libxray.LibXrayMethodComposeServer:
		code = "unsupported_profile"
	case libxray.LibXrayMethodProfileHostMappings:
		code = "invalid_profile"
	case libxray.LibXrayMethodClientQR, libxray.LibXrayMethodConvertXrayJsonToShareLinks:
		code = "sharing_failed"
	case "validateSubscriptionFetchOptions":
		code = "invalid_settings"
	case "subscriptionDeviceID":
		code = "invalid_target"
	case "sealCatalogBackup", "openCatalogBackup", "validateCatalogBackup":
		code = "invalid_backup"
	case libxray.LibXrayMethodCheckProcessRules:
		code = "invalid_rules"
	case libxray.LibXrayMethodRunXrayFromJson:
		code = "connection_failed"
		var limits struct {
			MemoryLimitMB int                `json:"memoryLimitMB"`
			LogLevel      string             `json:"logLevel"`
			Failover      *xray.FailoverSpec `json:"failover"`
		}
		if json.Unmarshal(request.Payload, &limits) != nil || limits.MemoryLimitMB < 0 || limits.MemoryLimitMB > 4096 ||
			limits.LogLevel != "" && xray.SetLogLevel(limits.LogLevel) != nil {
			return
		}
		// This local-proxy process has no DNS redirect. Ask the OS resolver for
		// scoped names, leaving the separate VPN workers to provide their own adapter.
		if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
			libdns.UseNetResolverForSystemDNS(&net.Resolver{})
		}
		failover = limits.Failover
		if limits.MemoryLimitMB > 0 {
			xray.SetMemoryLimit(int64(limits.MemoryLimitMB) * 1024 * 1024)
		}
	case libxray.LibXrayMethodPing:
		code = "ping_failed"
	case libxray.LibXrayMethodRestoreFailover:
		// A running local proxy core's restore (serve); its outcome shows in the failover status.
		code = "failover_restore_failed"
	default:
		return
	}
	result.text = libxray.InvokeRequest(request)
	var reply struct {
		Success bool   `json:"success"`
		Error   string `json:"error"`
	}
	if json.Unmarshal([]byte(result.text), &reply) != nil || !reply.Success {
		// The one import failure whose reason the user can act on keeps its own code.
		if code == "unsupported_profile" && reply.Error == "unencrypted_server" {
			code = reply.Error
		}
		// Clash and WireGuard refusals keep a fixed category the apps word apart, never the core's text.
		if request.Method == libxray.LibXrayMethodImportClientProfiles && code == "unsupported_profile" {
			if category := importFailureCategory(reply.Error); category != "" {
				result.text = fmt.Sprintf(`{"success":false,"error":%q,"category":%q}`, code, category)
				return
			}
		}
		if request.Method == libxray.LibXrayMethodPing {
			// Probe diagnostics contain typed codes and stages, never endpoints.
			var parsed struct {
				Data *libxray.PingResponse `json:"data"`
			}
			if json.Unmarshal([]byte(result.text), &parsed) == nil && parsed.Data != nil {
				encoded, _ := json.Marshal(map[string]any{"success": false, "error": code, "data": parsed.Data})
				result.text = string(encoded)
				return
			}
		}
		result.text = fmt.Sprintf(`{"success":false,"error":%q}`, code)
		return
	}
	result.run = request.Method == libxray.LibXrayMethodRunXrayFromJson
	if result.run && !xray.GetXrayState() {
		return response{text: `{"success":false,"error":"connection_failed"}`}
	}
	if result.run && failover != nil && proxyPathWatch == nil {
		// The request started the selector with the core (libXray's invoke). No tunnel worker
		// watches the network of a core this process runs itself.
		watchLocalProxyPath()
	}
	return
}

// importFailureCategory is the part of an import refusal the Apple app words on its own (SubscriptionStore
// readImport), read from the core's text as the app reads it from the linked core on iOS.
func importFailureCategory(detail string) string {
	switch {
	case strings.Contains(detail, "Clash"):
		return "clash"
	case strings.Contains(detail, "WireGuard"), strings.Contains(detail, "Amnezia"):
		return "wireguard"
	}
	return ""
}

func nativeResponse(data any, err error) string {
	if err != nil {
		// Native operations return fixed error codes, never OS/path diagnostics.
		response := map[string]any{"success": false, "error": err.Error()}
		if data != nil {
			response["data"] = data
		}
		encoded, _ := json.Marshal(response)
		return string(encoded)
	}
	encoded, err := json.Marshal(map[string]any{"success": true, "data": data})
	if err != nil || len(encoded) > maxMessage {
		return `{"success":false,"error":"response_too_large"}`
	}
	return string(encoded)
}

func serve(input io.Reader, output io.Writer, invoke func(string) response, stop func() error, running, up func() bool) int {
	logCursor := xray.LastLogSeq()
	// EOF detection cannot wait for Invoke: startup can hold the core mutex.
	requests := make(chan string, 1)
	restores := make(chan string, 1)
	closed := make(chan struct{})
	// Written before the first request is sent, read after it is received.
	var request struct {
		Method  string `json:"method"`
		Payload struct {
			ReuseSession  bool `json:"reuseSession"`
			StreamMetrics bool `json:"streamMetrics"`
		} `json:"payload"`
	}
	go func() {
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 64*1024), maxMessage+1)
		if scanner.Scan() {
			raw := scanner.Text()
			_ = json.Unmarshal([]byte(raw), &request)
			requests <- raw
			if request.Method == "runVPN" && request.Payload.ReuseSession || request.Method == "acquireCatalog" {
				for scanner.Scan() {
					select {
					case requests <- scanner.Text():
					default: // Only one outstanding session or lease command is allowed.
						close(closed)
						return
					}
				}
			} else if request.Method == "runXrayFromJson" {
				// A running local proxy core takes the outbounds of a reserve policy's missing
				// servers (xray.RestoreFailover); any other command is a protocol violation.
				for scanner.Scan() {
					line := scanner.Text()
					var next struct {
						Method string `json:"method"`
					}
					if json.Unmarshal([]byte(line), &next) != nil || next.Method != "restoreFailover" {
						break
					}
					select {
					case restores <- line:
					default: // One restore at a time; the core asks again for the next.
					}
				}
			} else {
				scanner.Scan() // A second one-shot command is a protocol violation.
			}
		}
		close(closed)
	}()
	defer func() {
		done := make(chan struct{})
		go func() { _ = stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			// Returning from main also ends a stuck startup/shutdown goroutine.
		}
	}()
	var raw string
	select {
	case raw = <-requests:
	case <-closed:
		return 0
	}
	// Elarni: the live proxy core hears network changes itself, from before its start until it stops
	// (with the VPN, its helper does): a reserve policy's start waits in the request for a first
	// verdict, which a change meanwhile must void (xray/failover.go).
	if proxyPathWatch != nil && request.Method == string(libxray.LibXrayMethodRunXrayFromJson) {
		defer proxyPathWatch(internet.SocketPathChanged)()
	}
	results := make(chan response, 1)
	go func() { results <- invoke(raw) }()
	var result response
	select {
	case result = <-results:
	case <-closed:
		return 0
	}
	written := make(chan error, 1)
	go func() { _, err := fmt.Fprintln(output, result.text); written <- err }()
	select {
	case err := <-written:
		if err != nil {
			return 1
		}
	case <-closed:
		return 0
	}
	if result.session && (result.run || running()) {
		return serveVPNSession(requests, closed, output, invoke, running, up, result.run, request.Payload.StreamMetrics, logCursor)
	}
	if result.hold {
		return serveCatalogLease(requests, closed, output, invoke)
	}
	if !result.run {
		return 0
	}
	// The app hears each path generation of the live proxy core, first the one it is on now, so a
	// check measured on an older path counts for nothing.
	var pathChanged chan struct{}
	if proxyPathWatch != nil {
		pathChanged = make(chan struct{}, 1)
		pathChanged <- struct{}{}
		defer internet.OnSocketPathChange(func() {
			select {
			case pathChanged <- struct{}{}:
			default:
			}
		})()
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var gate metricsGate
	var connections connectionsCursor
	var failover failoverCursor
	for {
		select {
		case <-closed:
			return 0
		case raw := <-restores:
			// Its outcome shows in the failover status the app reads; nothing answers it.
			if result.run {
				go invoke(raw)
			}
		case <-pathChanged:
			if !request.Payload.StreamMetrics {
				continue
			}
			event := pathEvent(internet.PathGeneration())
			go func() { written <- json.NewEncoder(output).Encode(event) }()
			select {
			case err := <-written:
				if err != nil {
					return 1
				}
			case <-closed:
				return 0
			}
		case now := <-ticker.C:
			if result.run && !running() {
				return 1
			}
			var events []any
			logs := logEvent(&logCursor)
			if result.run && request.Payload.StreamMetrics {
				metrics, err := platformMetrics()
				if err != nil {
					metrics, err = xray.GetRuntimeMetrics()
				}
				if err == nil && gate.due(metrics, logs != nil, now) {
					events = append(events, map[string]any{"event": "metrics", "data": metrics})
				}
			}
			if logs != nil {
				events = append(events, logs)
			}
			if result.run && request.Payload.StreamMetrics {
				if event := connectionsEvent(&connections); event != nil {
					events = append(events, event)
				}
			}
			if event := failoverEvent(&failover); result.run && event != nil {
				events = append(events, event)
			}
			for _, event := range events {
				go func() { written <- json.NewEncoder(output).Encode(event) }()
				select {
				case err := <-written:
					if err != nil {
						return 1
					}
				case <-closed:
					return 0
				}
			}
		}
	}
}

// sessionTick is how often a tunnel session looks for events to send; a test shortens it.
var sessionTick = time.Second

// A session only accepts tunnel start/stop operations. All other native methods
// keep their one-shot lifetime, including probes with independent Xray globals.
// Its elevated owner outlives a tunnel that failed or ended by itself, so the next
// connect needs no new consent: running reports the owner, up its tunnel.
func serveVPNSession(requests <-chan string, closed <-chan struct{}, output io.Writer, invoke func(string) response, running, up func() bool, active, streamMetrics bool, logCursor int64) int {
	ticker := time.NewTicker(sessionTick)
	defer ticker.Stop()
	var gate metricsGate
	var connections connectionsCursor
	var failover failoverCursor
	// The path generation of the running tunnel last reported to the app.
	var pathReported bool
	var pathLast uint64
	// What the app last heard of System DNS on the running tunnel.
	var systemDNSReported bool
	var systemDNSLast string
	write := func(value any) bool {
		done := make(chan error, 1)
		go func() { done <- json.NewEncoder(output).Encode(value) }()
		select {
		case err := <-done:
			return err == nil
		case <-closed:
			return false
		}
	}
	for {
		select {
		case <-closed:
			return 0
		case raw := <-requests:
			var request struct {
				APIVersion int    `json:"apiVersion"`
				Method     string `json:"method"`
				Payload    struct {
					StreamMetrics bool `json:"streamMetrics"`
				} `json:"payload"`
			}
			if json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 ||
				(request.Method != "runVPN" && request.Method != "stopVPN" && request.Method != "reloadVPN" && request.Method != "switchVPN") || request.Method == "runVPN" && active {
				return 1
			}
			if (request.Method == "reloadVPN" || request.Method == "switchVPN") && !active {
				// The tunnel ended while the app asked: there is nothing to reload, and the app starts one.
				if !write(json.RawMessage(`{"success":false,"error":"vpn_reload_restart"}`)) {
					return 1
				}
				continue
			}
			done := make(chan response, 1)
			go func() { done <- invoke(raw) }()
			select {
			case result := <-done:
				if !write(json.RawMessage(result.text)) {
					select {
					case <-closed:
						return 0
					default:
						return 1
					}
				}
				var reply struct {
					Success bool   `json:"success"`
					Error   string `json:"error"`
				}
				if (json.Unmarshal([]byte(result.text), &reply) != nil || !reply.Success) && !running() {
					return 1
				}
				if request.Method == "reloadVPN" {
					// The tunnel runs on, with the new routing or the old.
					continue
				}
				if request.Method == "switchVPN" {
					// Switched, the new core reports anew on the same path; refused, the old one runs on. Any
					// other answer ended the tunnel (switch.go).
					if reply.Success {
						gate, connections, failover = metricsGate{}, connectionsCursor{}, failoverCursor{}
					} else if reply.Error != "vpn_reload_restart" {
						active = false
					}
					continue
				}
				active = result.run
				streamMetrics = request.Payload.StreamMetrics
				gate = metricsGate{} // a new tunnel reports at once
				pathReported = false
				systemDNSReported = false
			case <-closed:
				return 0
			}
		case now := <-ticker.C:
			if !running() {
				return 1
			}
			logs := logEvent(&logCursor)
			if active && streamMetrics {
				if metrics, err := platformMetrics(); err == nil && gate.due(metrics, logs != nil, now) &&
					!write(map[string]any{"event": "metrics", "data": metrics}) {
					return 1
				}
			}
			if active && logs != nil && !write(logs) {
				return 1
			}
			if active && streamMetrics {
				if event := connectionsEvent(&connections); event != nil && !write(event) {
					return 1
				}
				if generation, known := platformPath(); known && (!pathReported || generation != pathLast) {
					if !write(pathEvent(generation)) {
						return 1
					}
					pathReported, pathLast = true, generation
				}
			}
			if active {
				if event := failoverEvent(&failover); event != nil && !write(event) {
					return 1
				}
				if reason, known := platformSystemDNSState(); known && (!systemDNSReported || reason != systemDNSLast) {
					if !write(systemDNSEvent(reason)) {
						return 1
					}
					systemDNSReported, systemDNSLast = true, reason
				}
			}
			if active && !up() {
				// The app reports the drop and may reconnect through this owner. The
				// tunnel's last lines, logged before its loss, say why it ended.
				active = false
				if event := logEvent(&logCursor); event != nil && !write(event) {
					return 1
				}
				if !write(map[string]any{"event": "stopped"}) {
					return 1
				}
			}
		}
	}
}

// metricsHeartbeat is how long an unchanged metrics frame is held back. The desktop app counts metrics older
// than 25 s as unavailable (runtimeMetrics in lib/desktop_proxy_commands.dart), so that bound must stay above
// two heartbeats: the worker's gate and the session's gate each add up to one.
const metricsHeartbeat = 10 * time.Second

// metricsGate passes a frame when traffic or sessions changed, logs came, or a heartbeat passed. An idle tunnel then
// wakes the supervisor, the session and the app every 10 s instead of every second; heap sizes ride along.
type metricsGate struct {
	last xray.RuntimeMetrics
	at   time.Time
	sent bool
}

func (gate *metricsGate) due(metrics xray.RuntimeMetrics, logs bool, now time.Time) bool {
	// XDNS polls move its counts on an idle tunnel: they ride along too
	metrics.HeapAllocBytes, metrics.HeapSysBytes, metrics.XDNS = 0, 0, xdns.Counters{}
	if gate.sent && !logs && metrics == gate.last && now.Sub(gate.at) < metricsHeartbeat {
		return false
	}
	gate.last, gate.at, gate.sent = metrics, now, true
	return true
}

// platformPath is the path generation of the running tunnel's helper, which watches the network.
var platformPath = platformPathGeneration

// platformSystemDNSState is why System DNS is unavailable on the running tunnel ("" when it is
// available), as its helper last said (windows_system_dns.go); a test replaces it.
var platformSystemDNSState = platformSystemDNS

// systemDNSEvent tells the app why System DNS is unavailable ("" when it is available).
func systemDNSEvent(reason string) any {
	return map[string]any{"event": "systemDNS", "data": map[string]any{"unavailable": reason}}
}

// pathEvent reports the core's path generation: SocketPathChanged calls so far.
func pathEvent(generation uint64) any {
	return map[string]any{"event": "path", "data": map[string]any{"generation": generation}}
}

// logEvent carries the lines recorded after the cursor and moves it past them.
func logEvent(cursor *int64) any {
	logs := xray.ReadLogs(*cursor)
	if len(logs.Entries) == 0 {
		return nil
	}
	*cursor = logs.Entries[len(logs.Entries)-1].Seq
	return map[string]any{"event": "logs", "data": logs}
}

// What a held lease serves. On Windows the app sends each storage method of
// lib/desktop_proxy_runtime.dart to its lease, so every one of them is here.
var catalogLeaseMethods = []string{"loadCatalog", "saveCatalog", "setAsideCatalog", "staleVPNGuard", "otherVPNNames", "otherVPNs"}

// The storage lease also serves its owner's catalog reads and writes, one at a
// time, so they need no core launch each. They keep the same lock, revision
// check and atomic replacement; a reset sets an unreadable catalog aside the
// same way. It also answers the unelevated DNS guard check before each Windows
// connect, the system proxy's question for the names of other VPNs' networks and
// a connection's question for the other VPNs that are up. Any other command ends the lease.
func serveCatalogLease(requests <-chan string, closed <-chan struct{}, output io.Writer, invoke func(string) response) int {
	for {
		select {
		case <-closed:
			return 0
		case raw := <-requests:
			var request struct {
				APIVersion int    `json:"apiVersion"`
				Method     string `json:"method"`
			}
			if json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 || !slices.Contains(catalogLeaseMethods, request.Method) {
				return 1
			}
			done := make(chan response, 1)
			go func() { done <- invoke(raw) }()
			var result response
			select {
			case result = <-done:
			case <-closed:
				return 0
			}
			written := make(chan error, 1)
			go func() { _, err := fmt.Fprintln(output, result.text); written <- err }()
			select {
			case err := <-written:
				if err != nil {
					return 1
				}
			case <-closed:
				return 0
			}
		}
	}
}

func main() {
	if handled, code := diagnosticsMain(); handled {
		os.Exit(code)
	}
	if handled, code := platformMain(); handled {
		diagnosticsFlush()
		os.Exit(code)
	}
	protocol := os.Stdout
	os.Stdout = os.Stderr // Reserve the original stdout for protocol responses.
	code := serve(os.Stdin, protocol, dispatch, func() error { platformStop(); return xray.StopXray() },
		func() bool { return platformRunning() || xray.GetXrayState() }, platformTunnelUp)
	diagnosticsFlush()
	os.Exit(code)
}
