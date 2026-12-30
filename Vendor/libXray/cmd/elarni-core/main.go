// elarni-core owns one import or one running local proxy. Closing the parent
// input pipe ends the process, including when the parent dies during startup.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	libxray "github.com/xtls/libxray"
	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
)

const (
	maxMessage             = 16 * 1024 * 1024
	maxControlPayloadBytes = 32 * 1024
)

var vpnControlMethods = []string{
	"readPolicyGroups",
	"selectPolicyMember",
	"checkPolicyGroup",
	"reserveProbeStart",
	"releaseProbeStart",
	"readConnections",
	"readFailover",
}

var proxySessionMethods = append([]string{
	"reloadRoutingWithPolicy",
}, vpnControlMethods...)

type response struct {
	text    string
	run     bool
	hold    bool // A storage lease lives until the parent's pipe closes.
	session bool // Windows may reuse its elevated owner until parent EOF.
	pings   pingServer
}

func dispatch(raw string) (result response) {
	result.text = `{"success":false,"error":"invalid_request"}`
	defer func() {
		if recover() != nil {
			result = response{text: `{"success":false,"error":"core_failed"}`}
		}
	}()
	var request libxray.LibXrayInvokeRequest
	if oversized([]byte(raw)) || json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 {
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
		if pings, ok := data.(pingServer); ok {
			return response{text: nativeResponse(map[string]any{}, nil), pings: pings}
		}
		limit := maxMessage
		if request.Method == "loadCatalog" {
			limit = maxCatalogMessage
		}
		result.text = nativeResponseWithin(data, err, limit)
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
	if data, err, handled := validatePolicyConfigRequest(string(request.Method), request.Payload); handled {
		result.text = nativeResponse(data, err)
		return
	}
	if data, err, handled := dataRequest(string(request.Method), request.Payload); handled {
		result.text = nativeResponse(data, err)
		return
	}
	if data, err, handled := handleLocalSessionControl(string(request.Method), request.Payload); handled {
		if err != nil {
			result.text = nativeResponse(nil, errors.New(controlErrorCode(string(request.Method), err)))
		} else {
			result.text = nativeResponse(data, nil)
		}
		return
	}
	var code string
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
	case libxray.LibXrayMethodPolicyCapabilities:
		code = "policy_runtime_unsupported"
	case libxray.LibXrayMethodCheckProcessRules:
		code = "invalid_rules"
	case libxray.LibXrayMethodRunXrayFromJson:
		code = "connection_failed"
		var limits struct {
			MemoryLimitMB int                `json:"memoryLimitMB"`
			LogLevel      string             `json:"logLevel"`
			AssetRevision string             `json:"assetRevision"`
			Failover      *xray.FailoverSpec `json:"failover"` // the core reads it; a malformed one is refused here
		}
		if json.Unmarshal(request.Payload, &limits) != nil || limits.MemoryLimitMB < 0 || limits.MemoryLimitMB > 4096 ||
			limits.LogLevel != "" && xray.SetLogLevel(limits.LogLevel) != nil {
			return
		}
		proxyAssetRevision = limits.AssetRevision
		// This local-proxy process has no DNS redirect. Ask the OS resolver for
		// scoped names, leaving the separate VPN workers to provide their own adapter.
		if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
			libdns.UseNetResolverForSystemDNS(&net.Resolver{})
		}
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
		// The import failures the apps treat apart keep their own code.
		if code == "unsupported_profile" && (reply.Error == "unencrypted_server" || reply.Error == share.ErrPolicyGroupImportDisabled.Error()) {
			code = reply.Error
		}
		if code == "invalid_backup" && reply.Error == "invalid_backup_password" {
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
			result.text = pingReply(result.text)
			return
		}
		if request.Method == libxray.LibXrayMethodRunXrayFromJson {
			if mapped := policyErrorFromText(reply.Error); mapped != "" {
				code = mapped
			}
		}
		result.text = fmt.Sprintf(`{"success":false,"error":%q}`, code)
		return
	}
	result.run = request.Method == libxray.LibXrayMethodRunXrayFromJson
	if result.run && !xray.GetXrayState() {
		return response{text: `{"success":false,"error":"connection_failed"}`}
	}
	if result.run {
		data := map[string]any{"session": xray.ActiveCoreSessionID()}
		if snap, err := xray.ReadPolicyGroups(); err == nil {
			data["policy"] = snap
		}
		result.text = nativeResponse(data, nil)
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

func attachReplyID(text, id string) string {
	if id == "" || len(id) > 64 {
		return text
	}
	for i := 0; i < len(id); i++ {
		if id[i] < 0x20 || id[i] >= 0x7f {
			return text
		}
	}
	trimmed := strings.TrimSpace(text)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return text
	}
	encodedID, err := json.Marshal(id)
	if err != nil {
		return text
	}
	if len(trimmed) == 2 {
		return `{"id":` + string(encodedID) + `}`
	}
	return `{"id":` + string(encodedID) + `,` + trimmed[1:]
}

func nativeResponse(data any, err error) string {
	return nativeResponseWithin(data, err, maxMessage)
}

func nativeResponseWithin(data any, err error, limit int) string {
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
	if err != nil || len(encoded) > limit {
		return `{"success":false,"error":"response_too_large"}`
	}
	return string(encoded)
}

// oversized reports whether raw is longer than its method may be: only a whole catalog may pass maxMessage.
func oversized(raw []byte) bool {
	if len(raw) <= maxMessage {
		return false
	}
	var request struct {
		Method string `json:"method"`
	}
	return len(raw) > maxCatalogMessage || json.Unmarshal(raw, &request) != nil || request.Method != "saveCatalog"
}

// releaseWait bounds how long the end of serve waits for a quit's release to reach the VPN helper, so that
// the stop behind it still runs in the time the core has to end.
var releaseWait = 2 * time.Second

// whileIdle does what the first request may need, in a core that got none for idleWait: the app keeps
// such a core for its first connect. It needs no rights and no elevated process relies on it.
var (
	idleWait  = 300 * time.Millisecond
	whileIdle = platformIdle
)

// A quit does not wait for a start or a command to end: it asks for the stop and closes the input at once.
// The reader notes that stop, whether or not a session still takes it, and it reaches the VPN helper before
// the helper's input ends. The helper takes a second one as nothing.
func serve(input io.Reader, output io.Writer, invoke func(string) response, stop func() error, running, up func() bool) int {
	logCursor := xray.LastLogSeq()
	// EOF detection cannot wait for Invoke: startup can hold the core mutex.
	requests := make(chan string, 1)
	restores := make(chan string, 1)
	closed := make(chan struct{})
	var released atomic.Bool // the last request was a stop that releases the VPN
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
		scanner.Buffer(make([]byte, 64*1024), maxCatalogMessage+1)
		// A line over its limit ends the input, as one the scanner cannot hold does.
		scan := func() bool { return scanner.Scan() && !oversized(scanner.Bytes()) }
		if scan() {
			raw := scanner.Text()
			_ = json.Unmarshal([]byte(raw), &request)
			requests <- raw
			if request.Method == "runVPN" && request.Payload.ReuseSession ||
				request.Method == "acquireCatalog" {
				for scan() {
					raw := scanner.Text()
					released.Store(releasesVPN(raw))
					select {
					case requests <- raw:
					default: // Only one outstanding session or lease command is allowed.
						close(closed)
						return
					}
				}
			} else if request.Method == string(libxray.LibXrayMethodRunXrayFromJson) {
				// A running local proxy core accepts both fire-and-forget reserve restores
				// (xray.RestoreFailover) and session-scoped control/reload commands.
				for scan() {
					line := scanner.Text()
					var next struct {
						Method string `json:"method"`
					}
					if json.Unmarshal([]byte(line), &next) == nil && next.Method == "restoreFailover" {
						select {
						case restores <- line:
						default: // One restore at a time; the core asks again for the next.
						}
						continue
					}
					select {
					case requests <- line:
					default: // Only one outstanding session command is allowed.
						close(closed)
						return
					}
				}
			} else if request.Method == "servePings" {
				for scanner.Scan() {
					requests <- scanner.Text()
				}
			} else {
				scanner.Scan() // A second one-shot command is a protocol violation.
			}
		}
		close(closed)
	}()
	defer func() {
		done := make(chan struct{})
		go func() {
			if released.Load() {
				sent := make(chan struct{})
				go func() { releaseVPN(); close(sent) }()
				select {
				case <-sent:
				case <-time.After(releaseWait):
				}
			}
			_ = stop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(8 * time.Second):
			// Returning from main also ends a stuck startup/shutdown goroutine.
		}
	}()
	var raw string
	idle := time.AfterFunc(idleWait, whileIdle)
	select {
	case raw = <-requests:
	case <-closed:
		return 0
	}
	idle.Stop()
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
	if code, ok := sendLine(closed, output, result.text); !ok {
		return code
	}
	if result.session && (result.run || running()) {
		return serveVPNSession(requests, closed, output, invoke, running, up, result.run, request.Payload.StreamMetrics, logCursor)
	}
	if result.pings != nil {
		return servePings(requests, closed, output, result.pings)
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
	var policy policyCursor
	for {
		select {
		case <-closed:
			return 0
		case raw := <-restores:
			// Its outcome shows in the failover status the app reads; nothing answers it.
			go invoke(raw)
		case raw := <-requests:
			var next struct {
				APIVersion int    `json:"apiVersion"`
				Method     string `json:"method"`
				ID         string `json:"id"`
			}
			if json.Unmarshal([]byte(raw), &next) != nil || next.APIVersion != 1 || !slices.Contains(proxySessionMethods, next.Method) {
				return 1
			}
			done := make(chan response, 1)
			go func() { done <- invoke(raw) }()
			select {
			case res := <-done:
				if code, ok := sendLine(closed, output, attachReplyID(res.text, next.ID)); !ok {
					return code
				}
			case <-closed:
				return 0
			}
		case <-pathChanged:
			if !request.Payload.StreamMetrics {
				continue
			}
			if code, ok := sendJSON(closed, output, pathEvent(internet.PathGeneration())); !ok {
				return code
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
			if event := policyEvent(&policy); result.run && event != nil {
				events = append(events, event)
			}
			for _, event := range events {
				if code, ok := sendJSON(closed, output, event); !ok {
					return code
				}
			}
		}
	}
}

// send writes in the background, so that a reader that stopped reading does not hide the end of the input.
// ok is false when the write failed or the input closed first; code is then the exit code: 0 for a closed input.
func send(closed <-chan struct{}, write func() error) (code int, ok bool) {
	done := make(chan error, 1)
	go func() { done <- write() }()
	select {
	case err := <-done:
		if err == nil {
			return 0, true
		}
		select {
		case <-closed:
			return 0, false
		default:
			return 1, false
		}
	case <-closed:
		return 0, false
	}
}

func sendLine(closed <-chan struct{}, output io.Writer, line string) (code int, ok bool) {
	return send(closed, func() error { _, err := fmt.Fprintln(output, line); return err })
}

func sendJSON(closed <-chan struct{}, output io.Writer, value any) (code int, ok bool) {
	return send(closed, func() error { return json.NewEncoder(output).Encode(value) })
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
	var policy policyCursor
	// The path generation of the running tunnel last reported to the app.
	var pathReported bool
	var pathLast uint64
	// What the app last heard of System DNS on the running tunnel.
	var systemDNSReported bool
	var systemDNSLast string
	write := func(value any) bool {
		_, ok := sendJSON(closed, output, value)
		return ok
	}
	for {
		select {
		case <-closed:
			return 0
		case raw := <-requests:
			var request struct {
				APIVersion int    `json:"apiVersion"`
				Method     string `json:"method"`
				ID         string `json:"id"`
				Payload    struct {
					StreamMetrics bool `json:"streamMetrics"`
				} `json:"payload"`
			}
			if json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 {
				return 1
			}
			isControl := slices.Contains(vpnControlMethods, request.Method)
			if (request.Method != "runVPN" && request.Method != "stopVPN" && request.Method != "reloadVPN" && request.Method != "switchVPN" && !isControl) ||
				request.Method == "runVPN" && active {
				return 1
			}
			if (request.Method == "reloadVPN" || request.Method == "switchVPN") && !active {
				// The tunnel ended while the app asked: there is nothing to reload, and the app starts one.
				if code, ok := sendJSON(closed, output, json.RawMessage(attachReplyID(`{"success":false,"error":"vpn_reload_restart"}`, request.ID))); !ok {
					return code
				}
				continue
			}
			if isControl && !active {
				if code, ok := sendJSON(closed, output, json.RawMessage(attachReplyID(inactiveVPNControlReply(request.Method), request.ID))); !ok {
					return code
				}
				continue
			}
			done := make(chan response, 1)
			go func() { done <- invoke(raw) }()
			select {
			case result := <-done:
				if code, ok := sendJSON(closed, output, json.RawMessage(attachReplyID(result.text, request.ID))); !ok {
					return code
				}
				var reply struct {
					Success bool   `json:"success"`
					Error   string `json:"error"`
				}
				if (json.Unmarshal([]byte(result.text), &reply) != nil || !reply.Success) && !running() {
					return 1
				}
				if request.Method == "reloadVPN" || isControl {
					// The tunnel runs on, with the new routing, selection, or the old.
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
				if event := policyEvent(&policy); event != nil && !write(event) {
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
			if code, ok := sendLine(closed, output, result.text); !ok {
				return code
			}
		}
	}
}

// releaseVPN is platformRelease unless a test replaces it.
var releaseVPN = platformRelease

// releasesVPN reports whether raw is a request dispatch takes for a stop that lifts the kill switch: hold wins.
func releasesVPN(raw string) bool {
	var request struct {
		APIVersion int    `json:"apiVersion"`
		Method     string `json:"method"`
		Payload    struct {
			Hold    bool `json:"hold"`
			Release bool `json:"release"`
		} `json:"payload"`
	}
	return json.Unmarshal([]byte(raw), &request) == nil && request.APIVersion == 1 && request.Method == "stopVPN" &&
		request.Payload.Release && !request.Payload.Hold
}

// outliveTerminal keeps a process of the core running when the terminal the daemon was started in sends Ctrl+C or
// closes. A terminal signals every program started from it at once, and the daemon's stop, which lifts the kill
// switch, must still find the core and its helpers: they end with their input. The signals are taken, not ignored:
// the programs started from here would inherit that. They do inherit what nohup ignored.
func outliveTerminal() {
	taken := make(chan os.Signal, 1)
	signal.Notify(taken, os.Interrupt)
	if !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(taken, syscall.SIGHUP)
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
	outliveTerminal()
	protocol := os.Stdout
	os.Stdout = os.Stderr // Reserve the original stdout for protocol responses.
	code := serve(os.Stdin, protocol, dispatch, func() error { platformStop(); return xray.StopXray() },
		func() bool { return platformRunning() || xray.GetXrayState() }, platformTunnelUp)
	diagnosticsFlush()
	os.Exit(code)
}

func policyErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, xray.ErrRestartNeeded):
		return "vpn_reload_restart"
	}
	// The error's type first: its text can quote a name from the configuration.
	for _, known := range policyErrors {
		if errors.Is(err, known.err) {
			return known.code
		}
	}
	return policyErrorFromText(err.Error())
}

// policyErrors pairs the core's policy and probe errors with the codes the apps know. The first one found
// decides: an error may wrap policy_invalid beside a more exact one.
var policyErrors = []struct {
	err  error
	code string
}{
	{xray.ErrPolicyManifestVersion, "policy_runtime_unsupported"},
	{xray.ErrPolicyRuntimeUnsupported, "policy_runtime_unsupported"},
	{xray.ErrPolicyManifestOversized, "policy_budget_exceeded"},
	{share.ErrTunnelBudgetExceeded, "policy_budget_exceeded"},
	{xray.ErrPolicySessionChanged, "policy_session_changed"},
	{xray.ErrPolicyRevisionConflict, "policy_revision_conflict"},
	{xray.ErrPolicyStrategyUnsupported, "policy_strategy_unsupported"},
	{xray.ErrPolicyMemberUnavailable, "policy_member_unavailable"},
	{xray.ErrPolicyManifestRequired, "policy_invalid"},
	{xray.ErrPolicyInstallFailed, "policy_invalid"},
	{xray.ErrPolicyInvalid, "policy_invalid"},
	{xray.ErrProbeQueueTimeout, "probe_queue_timeout"},
	{xray.ErrProbeRateLimited, "probe_rate_limited"},
	{xray.ErrProbeCancelled, "probe_cancelled"},
	{xray.ErrProbeNetworkChanged, "probe_network_changed"},
	{xray.ErrProbeSchedulerClosed, "probe_scheduler_closed"},
	{errors.New("vpn_reload_restart"), "vpn_reload_restart"},
}

// policyErrorFromText finds the code in the text of an error that crossed a process.
func policyErrorFromText(text string) string {
	for _, known := range policyErrors {
		if strings.Contains(text, known.err.Error()) {
			return known.code
		}
	}
	return ""
}

func tunnelConfigErrorCode(err error) string {
	if code := policyErrorCode(err); code != "" {
		return code
	}
	return "invalid_vpn_config"
}

func reloadPolicyErrorCode(err error) string {
	if code := policyErrorCode(err); code != "" {
		return code
	}
	return reloadCode(err)
}

func controlErrorCode(method string, err error) string {
	if err == nil {
		return ""
	}
	if method == "reloadRoutingWithPolicy" {
		return reloadPolicyErrorCode(err)
	}
	if code := policyErrorCode(err); code != "" {
		return code
	}
	if method == "readConnections" || method == "readFailover" {
		return "not_running"
	}
	return "policy_invalid"
}

var proxyAssetRevision string

func rebindPolicyManifestDigest(manifest *xray.PolicyManifest, configJSON []byte) (json.RawMessage, error) {
	rebound := *manifest
	sum := sha256.Sum256(configJSON)
	rebound.ConfigDigest = hex.EncodeToString(sum[:])
	encoded, err := json.Marshal(&rebound)
	if err != nil {
		return nil, xray.ErrPolicyInvalid
	}
	if len(encoded) > xray.MaxPolicyManifestBytes {
		return nil, xray.ErrPolicyManifestOversized
	}
	return encoded, nil
}

// prepareTunnelConfigWithPolicy validates the caller's config and optional PolicyManifest before
// applying the platform TUN transform (which enforces elevation invariants and post-TUN-DNS
// outbound/byte budgets), then rebinds only ConfigDigest and re-validates the transformed graph.
func prepareTunnelConfigWithPolicy(
	rawConfig string,
	manifestRaw json.RawMessage,
	transform func([]byte) ([]byte, error),
) ([]byte, json.RawMessage, error) {
	if !xray.HasPolicyManifest(manifestRaw) {
		if marked, err := xray.HasPolicyMarker(rawConfig); err != nil || marked {
			return nil, nil, xray.ErrPolicyManifestRequired
		}
		rewritten, err := transform([]byte(rawConfig))
		return rewritten, nil, err
	}
	manifest, err := xray.DecodePolicyManifest(manifestRaw)
	if err != nil {
		return nil, nil, err
	}
	if err := share.ValidateClientFileAccessWithPolicy([]byte(rawConfig)); err != nil {
		return nil, nil, xray.ErrPolicyInvalid
	}
	if err := xray.ValidatePolicyManifestConfig(rawConfig, manifest); err != nil {
		return nil, nil, err
	}
	rewritten, err := transform([]byte(rawConfig))
	if err != nil {
		return nil, nil, err
	}
	reboundRaw, err := rebindPolicyManifestDigest(manifest, rewritten)
	if err != nil {
		return nil, nil, err
	}
	reboundManifest, err := xray.DecodePolicyManifest(reboundRaw)
	if err != nil {
		return nil, nil, err
	}
	if err := xray.ValidatePolicyManifestConfig(string(rewritten), reboundManifest); err != nil {
		return nil, nil, err
	}
	return rewritten, reboundRaw, nil
}

func validatePolicyConfigRequest(method string, payload json.RawMessage) (any, error, bool) {
	if method != "validateConfig" {
		return nil, nil, false
	}
	var probe struct {
		ConfigJSON     string          `json:"configJSON"`
		AssetRevision  string          `json:"assetRevision"`
		PolicyManifest json.RawMessage `json:"policyManifest"`
	}
	if decodeStrictJSON(payload, &probe) != nil {
		return nil, nil, false
	}
	if !xray.HasPolicyManifest(probe.PolicyManifest) {
		return nil, nil, false
	}
	if probe.ConfigJSON == "" {
		return nil, errors.New("invalid_configuration"), true
	}
	manifest, err := xray.DecodePolicyManifest(probe.PolicyManifest)
	if err != nil {
		return nil, errors.New(policyErrorCode(err)), true
	}
	if err := share.ValidateClientFileAccessWithPolicy([]byte(probe.ConfigJSON)); err != nil {
		return nil, errors.New("invalid_configuration"), true
	}
	if err := xray.ValidatePolicyManifestConfig(probe.ConfigJSON, manifest); err != nil {
		return nil, errors.New(policyErrorCode(err)), true
	}
	if _, err := core.LoadConfig("json", bytes.NewReader([]byte(probe.ConfigJSON))); err != nil {
		return nil, errors.New("invalid_configuration"), true
	}
	return map[string]bool{"valid": true}, nil, true
}

// checkAssetRevision refuses a reload whose geofiles are not the ones the running core was started with.
func checkAssetRevision(revision string) error {
	if revision != "" && !assetRevision.MatchString(revision) {
		return xray.ErrPolicyInvalid
	}
	if revision != "" && proxyAssetRevision != "" && revision != proxyAssetRevision {
		return xray.ErrRestartNeeded
	}
	return nil
}

func handleLocalSessionControl(method string, payload json.RawMessage) (any, error, bool) {
	switch method {
	case "readConnections":
		var req libxray.ReadConnectionsRequest
		if len(payload) > 0 && string(payload) != "null" && share.DecodeClosedJSON(payload, &req) != nil || req.Epoch < 0 {
			return nil, xray.ErrPolicyInvalid, true
		}
		if !xray.GetXrayState() {
			return &xray.ConnectionsResult{}, nil, true
		}
		res, err := xray.ReadConnections(req.Epoch, req.After)
		if err != nil {
			return nil, err, true
		}
		return &res, nil, true
	case "readFailover":
		if err := xray.DecodeEmptyPayload(payload, method); err != nil {
			return nil, err, true
		}
		status, running := xray.ReadFailover()
		if !running {
			return &libxray.ReadFailoverResponse{Running: false}, nil, true
		}
		return &libxray.ReadFailoverResponse{Running: true, Status: &status}, nil, true
	case "reloadRoutingWithPolicy":
		var req struct {
			libxray.ReloadRoutingWithPolicyRequest
			AssetRevision string `json:"assetRevision"`
		}
		if share.DecodeClosedJSON(payload, &req) != nil {
			return nil, xray.ErrPolicyInvalid, true
		}
		if err := checkAssetRevision(req.AssetRevision); err != nil {
			return nil, err, true
		}
		snap, err := req.Run()
		if err != nil {
			return nil, err, true
		}
		return &snap, nil, true
	default:
		return xray.RunPolicyCommand(method, payload)
	}
}

func inactiveVPNControlReply(method string) string {
	switch method {
	case "readConnections":
		return nativeResponse(&xray.ConnectionsResult{}, nil)
	case "readFailover":
		return nativeResponse(&libxray.ReadFailoverResponse{Running: false}, nil)
	default:
		return `{"success":false,"error":"policy_session_changed"}`
	}
}

var relayedPolicy struct {
	sync.Mutex
	snapshot *xray.PolicyGroupsSnapshot
}

func relayPolicy(snapshot *xray.PolicyGroupsSnapshot) {
	relayedPolicy.Lock()
	relayedPolicy.snapshot = snapshot
	relayedPolicy.Unlock()
}

type policyCursor struct {
	session  string
	revision uint64
	seq      uint64
}

func (c *policyCursor) read() *xray.PolicyGroupsSnapshot {
	snap, err := xray.ReadPolicyGroups()
	if err != nil || !c.news(snap) {
		return nil
	}
	return &snap
}

func (c *policyCursor) news(snap xray.PolicyGroupsSnapshot) bool {
	if snap.Session == c.session && snap.Revision == c.revision && snap.PolicySequence == c.seq {
		return false
	}
	c.session, c.revision, c.seq = snap.Session, snap.Revision, snap.PolicySequence
	return true
}

func policyEvent(cursor *policyCursor) any {
	relayedPolicy.Lock()
	snap := relayedPolicy.snapshot
	relayedPolicy.Unlock()
	if snap == nil {
		snap = cursor.read()
	} else if !cursor.news(*snap) {
		snap = nil
	}
	if snap == nil {
		return nil
	}
	return map[string]any{"event": "policyGroups", "data": snap}
}
