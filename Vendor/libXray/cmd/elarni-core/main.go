// elarni-core owns one import or one running local proxy. Closing the parent
// input pipe ends the process, including when the parent dies during startup.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	libxray "github.com/xtls/libxray"
	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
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
	"reloadRouting",
	"reloadRoutingWithPolicy",
}, vpnControlMethods...)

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
	case "sealCatalogBackup", "openCatalogBackup", "validateCatalogBackup",
		libxray.LibXrayMethodSanitizeCatalogBackupV2, libxray.LibXrayMethodSealCatalogBackupV2,
		libxray.LibXrayMethodOpenCatalogBackupV2, libxray.LibXrayMethodValidateCatalogBackupV2:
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
			Failover      *xray.FailoverSpec `json:"failover"`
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
	if result.run && (failover != nil || xray.ActivePolicySession() != nil) && proxyPathWatch == nil {
		// The request started the selector with the core (libXray's invoke). No tunnel worker
		// watches the network of a core this process runs itself.
		watchLocalProxyPath()
	}
	if result.run {
		data := map[string]any{
			"session":           xray.ActiveCoreSessionID(),
			"networkGeneration": internet.PathGeneration(),
		}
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
			if request.Method == "runVPN" && request.Payload.ReuseSession ||
				request.Method == "acquireCatalog" {
				for scanner.Scan() {
					select {
					case requests <- scanner.Text():
					default: // Only one outstanding session or lease command is allowed.
						close(closed)
						return
					}
				}
			} else if request.Method == string(libxray.LibXrayMethodRunXrayFromJson) {
				// A running local proxy core accepts both fire-and-forget reserve restores
				// (xray.RestoreFailover) and session-scoped control/reload commands.
				for scanner.Scan() {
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
	var policy policyCursor
	for {
		select {
		case <-closed:
			return 0
		case raw := <-restores:
			// Its outcome shows in the failover status the app reads; nothing answers it.
			if result.run {
				go invoke(raw)
			}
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
				replyText := attachReplyID(res.text, next.ID)
				go func() { _, err := fmt.Fprintln(output, replyText); written <- err }()
				select {
				case err := <-written:
					if err != nil {
						return 1
					}
				case <-closed:
					return 0
				}
			case <-closed:
				return 0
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
			if event := policyEvent(&policy); result.run && event != nil {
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
	var policy policyCursor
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
				ID         string `json:"id"`
				Payload    struct {
					StreamMetrics bool `json:"streamMetrics"`
				} `json:"payload"`
			}
			if json.Unmarshal([]byte(raw), &request) != nil || request.APIVersion != 1 {
				return 1
			}
			isControl := slices.Contains(vpnControlMethods, request.Method)
			if (request.Method != "runVPN" && request.Method != "stopVPN" && request.Method != "reloadVPN" && !isControl) ||
				request.Method == "runVPN" && active {
				return 1
			}
			if request.Method == "reloadVPN" && !active {
				// The tunnel ended while the app asked: there is nothing to reload, and the app starts one.
				if !write(json.RawMessage(attachReplyID(`{"success":false,"error":"vpn_reload_restart"}`, request.ID))) {
					select {
					case <-closed:
						return 0
					default:
						return 1
					}
				}
				continue
			}
			if isControl && !active {
				if !write(json.RawMessage(attachReplyID(inactiveVPNControlReply(request.Method), request.ID))) {
					select {
					case <-closed:
						return 0
					default:
						return 1
					}
				}
				continue
			}
			done := make(chan response, 1)
			go func() { done <- invoke(raw) }()
			select {
			case result := <-done:
				if !write(json.RawMessage(attachReplyID(result.text, request.ID))) {
					select {
					case <-closed:
						return 0
					default:
						return 1
					}
				}
				var reply struct {
					Success bool `json:"success"`
				}
				if (json.Unmarshal([]byte(result.text), &reply) != nil || !reply.Success) && !running() {
					return 1
				}
				if request.Method == "reloadVPN" || isControl {
					// The tunnel runs on, with the new routing, selection, or the old.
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
	metrics.HeapAllocBytes, metrics.HeapSysBytes = 0, 0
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

func policyErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, xray.ErrRestartNeeded):
		return "vpn_reload_restart"
	case errors.Is(err, xray.ErrPolicyManifestVersion):
		return "policy_runtime_unsupported"
	case errors.Is(err, xray.ErrPolicyManifestOversized), errors.Is(err, share.ErrTunnelBudgetExceeded):
		return "policy_budget_exceeded"
	case errors.Is(err, xray.ErrPolicySessionChanged):
		return "policy_session_changed"
	case errors.Is(err, xray.ErrPolicyRevisionConflict):
		return "policy_revision_conflict"
	case errors.Is(err, xray.ErrPolicyStrategyUnsupported):
		return "policy_strategy_unsupported"
	case errors.Is(err, xray.ErrPolicyMemberUnavailable):
		return "policy_member_unavailable"
	case errors.Is(err, xray.ErrPolicyInvalid), errors.Is(err, xray.ErrPolicyManifestRequired), errors.Is(err, xray.ErrPolicyInstallFailed):
		return "policy_invalid"
	case errors.Is(err, xray.ErrProbeQueueTimeout):
		return "probe_queue_timeout"
	case errors.Is(err, xray.ErrProbeRateLimited):
		return "probe_rate_limited"
	case errors.Is(err, xray.ErrProbeCancelled):
		return "probe_cancelled"
	case errors.Is(err, xray.ErrProbeNetworkChanged):
		return "probe_network_changed"
	case errors.Is(err, xray.ErrProbeSchedulerClosed):
		return "probe_scheduler_closed"
	default:
		return policyErrorFromText(err.Error())
	}
}

func policyErrorFromText(text string) string {
	switch {
	case strings.Contains(text, "policy_manifest_unsupported_version"), strings.Contains(text, "policy_runtime_unsupported"):
		return "policy_runtime_unsupported"
	case strings.Contains(text, "policy_manifest_oversized"), strings.Contains(text, "policy_budget_exceeded"):
		return "policy_budget_exceeded"
	case strings.Contains(text, "policy_session_changed"):
		return "policy_session_changed"
	case strings.Contains(text, "policy_revision_conflict"):
		return "policy_revision_conflict"
	case strings.Contains(text, "policy_strategy_unsupported"):
		return "policy_strategy_unsupported"
	case strings.Contains(text, "policy_member_unavailable"):
		return "policy_member_unavailable"
	case strings.Contains(text, "policy_manifest_required"), strings.Contains(text, "policy_install_failed"), strings.Contains(text, "policy_invalid"):
		return "policy_invalid"
	case strings.Contains(text, "probe_queue_timeout"):
		return "probe_queue_timeout"
	case strings.Contains(text, "probe_rate_limited"):
		return "probe_rate_limited"
	case strings.Contains(text, "probe_cancelled"):
		return "probe_cancelled"
	case strings.Contains(text, "probe_network_changed"):
		return "probe_network_changed"
	case strings.Contains(text, "probe_scheduler_closed"):
		return "probe_scheduler_closed"
	case strings.Contains(text, "vpn_reload_restart"):
		return "vpn_reload_restart"
	default:
		return ""
	}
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
	if method == "reloadRouting" || method == "reloadRoutingWithPolicy" {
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
	trimmed := bytes.TrimSpace(manifestRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		if marked, err := xray.HasPolicyMarker(rawConfig); err != nil || marked {
			return nil, nil, xray.ErrPolicyManifestRequired
		}
		rewritten, err := transform([]byte(rawConfig))
		return rewritten, nil, err
	}
	manifest, err := xray.DecodePolicyManifest(trimmed)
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

func validatePolicySpecs(hasManifest bool, fb *xray.PolicyFallbackSpec, lt *xray.PolicyLatencySpec) error {
	if fb != nil {
		if !hasManifest {
			return xray.ErrPolicyInvalid
		}
		if err := xray.ValidatePolicyFallbackSpec(*fb); err != nil {
			return err
		}
	}
	if lt != nil {
		if !hasManifest {
			return xray.ErrPolicyInvalid
		}
		if err := xray.ValidatePolicyLatencySpec(*lt); err != nil {
			return err
		}
	}
	return nil
}

func startPolicyControllers(fb *xray.PolicyFallbackSpec, lt *xray.PolicyLatencySpec, failover *xray.FailoverSpec) error {
	if xray.ActivePolicyHasStrategy(xray.PolicyStrategyFallback) {
		if fb != nil {
			if err := xray.StartPolicyFallback(*fb); err != nil {
				return err
			}
		} else if failover != nil && len(failover.Targets) > 0 {
			if err := xray.StartPolicyFallback(xray.PolicyFallbackSpec{Targets: failover.Targets, Transfers: failover.Transfers}); err != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "Ordered policy fallback could not start: " + err.Error()})
			}
		}
	}
	if xray.ActivePolicyHasStrategy(xray.PolicyStrategyURLTest) {
		if lt != nil {
			if err := xray.StartPolicyLatency(*lt); err != nil {
				return err
			}
		} else if fb != nil && len(fb.Targets) > 0 {
			if err := xray.StartPolicyLatency(xray.PolicyLatencySpec{Targets: fb.Targets, Transfers: fb.Transfers}); err != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "Latency policy selection could not start: " + err.Error()})
			}
		} else if failover != nil && len(failover.Targets) > 0 {
			if err := xray.StartPolicyLatency(xray.PolicyLatencySpec{Targets: failover.Targets, Transfers: failover.Transfers}); err != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning, Content: "Latency policy selection could not start: " + err.Error()})
			}
		}
	}
	return nil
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
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&probe) != nil {
		return nil, nil, false
	}
	trimmed := bytes.TrimSpace(probe.PolicyManifest)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil, false
	}
	if probe.ConfigJSON == "" {
		return nil, errors.New("invalid_configuration"), true
	}
	manifest, err := xray.DecodePolicyManifest(trimmed)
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

func decodeEmptyClosedPayload(payload json.RawMessage) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 1024 {
		return xray.ErrPolicyInvalid
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return xray.ErrPolicyInvalid
	}
	obj, ok := val.(map[string]any)
	if !ok || len(obj) != 0 {
		return xray.ErrPolicyInvalid
	}
	return nil
}

type checkPolicyGroupRequest struct {
	Session  string
	Revision uint64
	Group    int
}

func parseStrictUint64Number(val any) (uint64, bool) {
	num, ok := val.(json.Number)
	if !ok {
		return 0, false
	}
	s := num.String()
	if s == "" || strings.ContainsAny(s, ".-+eE") {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func decodeCheckPolicyGroupRequest(payload json.RawMessage) (checkPolicyGroupRequest, error) {
	var out checkPolicyGroupRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || len(trimmed) > 4096 || bytes.Equal(trimmed, []byte("null")) {
		return out, xray.ErrPolicyInvalid
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return out, xray.ErrPolicyInvalid
	}
	obj, ok := val.(map[string]any)
	if !ok || len(obj) != 3 {
		return out, xray.ErrPolicyInvalid
	}
	session, ok := obj["session"].(string)
	if !ok || session == "" || len(session) > 128 || strings.IndexFunc(session, unicode.IsControl) >= 0 {
		return out, xray.ErrPolicyInvalid
	}
	rev, ok := parseStrictUint64Number(obj["revision"])
	if !ok {
		return out, xray.ErrPolicyInvalid
	}
	grp, ok := parseStrictUint64Number(obj["group"])
	if !ok || grp > 1024 {
		return out, xray.ErrPolicyInvalid
	}
	return checkPolicyGroupRequest{Session: session, Revision: rev, Group: int(grp)}, nil
}

type reloadPolicyRequest struct {
	ConfigJSON       string
	PolicyManifest   json.RawMessage
	Session          string
	ExpectedRevision uint64
}

func decodeReloadPolicyPayload(payload json.RawMessage) (reloadPolicyRequest, error) {
	var out reloadPolicyRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return out, xray.ErrPolicyInvalid
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return out, xray.ErrPolicyInvalid
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return out, xray.ErrPolicyInvalid
	}
	for k := range obj {
		switch k {
		case "configJSON", "policyManifest", "session", "expectedRevision", "assetRevision":
		default:
			return out, xray.ErrPolicyInvalid
		}
	}
	cfg, ok := obj["configJSON"].(string)
	if !ok || cfg == "" {
		return out, xray.ErrPolicyInvalid
	}
	session, ok := obj["session"].(string)
	if !ok || session == "" || len(session) > 128 || strings.IndexFunc(session, unicode.IsControl) >= 0 {
		return out, xray.ErrPolicyInvalid
	}
	rev, ok := parseStrictUint64Number(obj["expectedRevision"])
	if !ok {
		return out, xray.ErrPolicyInvalid
	}
	if ar, has := obj["assetRevision"]; has && ar != nil {
		s, ok := ar.(string)
		if !ok || (s != "" && !assetRevision.MatchString(s)) {
			return out, xray.ErrPolicyInvalid
		}
		if s != "" && proxyAssetRevision != "" && s != proxyAssetRevision {
			return out, xray.ErrRestartNeeded
		}
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawFields); err != nil {
		return out, xray.ErrPolicyInvalid
	}
	manifestRaw := bytes.TrimSpace(rawFields["policyManifest"])
	if len(manifestRaw) == 0 || manifestRaw[0] != '{' {
		return out, xray.ErrPolicyInvalid
	}
	if len(manifestRaw) > xray.MaxPolicyManifestBytes {
		return out, xray.ErrPolicyManifestOversized
	}
	return reloadPolicyRequest{
		ConfigJSON:       cfg,
		PolicyManifest:   manifestRaw,
		Session:          session,
		ExpectedRevision: rev,
	}, nil
}

func decodeReadConnectionsPayload(payload json.RawMessage) (libxray.ReadConnectionsRequest, error) {
	var out libxray.ReadConnectionsRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return out, nil
	}
	if len(trimmed) > 1024 {
		return out, xray.ErrPolicyInvalid
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return out, xray.ErrPolicyInvalid
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return out, xray.ErrPolicyInvalid
	}
	for k, v := range obj {
		switch k {
		case "epoch":
			n, ok := parseStrictUint64Number(v)
			if !ok || n > 1<<62 {
				return out, xray.ErrPolicyInvalid
			}
			out.Epoch = int64(n)
		case "after":
			n, ok := parseStrictUint64Number(v)
			if !ok {
				return out, xray.ErrPolicyInvalid
			}
			out.After = n
		default:
			return out, xray.ErrPolicyInvalid
		}
	}
	return out, nil
}

func handleCheckPolicyGroup(req checkPolicyGroupRequest) (*xray.PolicyGroupsSnapshot, error) {
	if libxray.CurrentReleasePolicyCapabilities().Selection < 1 {
		return nil, xray.ErrPolicyRuntimeUnsupported
	}
	pol := xray.ActivePolicySession()
	if pol == nil || pol.SessionID() != req.Session {
		return nil, xray.ErrPolicySessionChanged
	}
	if pol.Revision() != req.Revision {
		return nil, xray.ErrPolicyRevisionConflict
	}
	group, ok := pol.GroupBySlot(req.Group)
	if !ok {
		return nil, xray.ErrPolicyInvalid
	}
	switch group.Strategy {
	case xray.PolicyStrategyFallback:
		if err := xray.CheckPolicyFallbackGroup(req.Group); err != nil {
			return nil, err
		}
	case xray.PolicyStrategyURLTest:
		if err := xray.CheckPolicyLatencyGroup(req.Group); err != nil {
			return nil, err
		}
	default:
		return nil, xray.ErrPolicyStrategyUnsupported
	}
	snap, err := xray.ReadPolicyGroups()
	if err != nil {
		return nil, err
	}
	return &snap, nil
}

func handleLocalSessionControl(method string, payload json.RawMessage) (any, error, bool) {
	switch method {
	case "readPolicyGroups":
		if err := decodeEmptyClosedPayload(payload); err != nil {
			return nil, err, true
		}
		snap, err := xray.ReadPolicyGroups()
		if err != nil {
			return nil, err, true
		}
		return &snap, nil, true
	case "selectPolicyMember":
		req, err := xray.DecodePolicySelectRequest(payload)
		if err != nil {
			return nil, err, true
		}
		snap, err := xray.SelectPolicyMember(req)
		if err != nil {
			return nil, err, true
		}
		return &snap, nil, true
	case "checkPolicyGroup":
		req, err := decodeCheckPolicyGroupRequest(payload)
		if err != nil {
			return nil, err, true
		}
		snap, err := handleCheckPolicyGroup(req)
		return snap, err, true
	case "reserveProbeStart":
		req, err := xray.DecodeProbeReserveRequest(payload)
		if err != nil {
			return nil, err, true
		}
		ctx, cancel := context.WithTimeout(context.Background(), xray.MaxExternalQueueWait+2*time.Second)
		defer cancel()
		res, err := xray.ReserveProbeStart(ctx, req)
		if err != nil {
			return nil, err, true
		}
		return &res, nil, true
	case "releaseProbeStart":
		req, err := xray.DecodeProbeReleaseRequest(payload)
		if err != nil {
			return nil, err, true
		}
		res, err := xray.ReleaseProbeStart(req)
		if err != nil {
			return nil, err, true
		}
		return &res, nil, true
	case "readConnections":
		req, err := decodeReadConnectionsPayload(payload)
		if err != nil {
			return nil, err, true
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
		if err := decodeEmptyClosedPayload(payload); err != nil {
			return nil, err, true
		}
		status, running := xray.ReadFailover()
		if !running {
			return &libxray.ReadFailoverResponse{Running: false}, nil, true
		}
		return &libxray.ReadFailoverResponse{Running: true, Status: &status}, nil, true
	case "reloadRouting":
		trimmed := bytes.TrimSpace(payload)
		val, err := share.DecodeStrictJSONNumbers(trimmed)
		if err != nil {
			return nil, xray.ErrPolicyInvalid, true
		}
		obj, ok := val.(map[string]any)
		if !ok {
			return nil, xray.ErrPolicyInvalid, true
		}
		for k := range obj {
			if k != "configJSON" && k != "assetRevision" {
				return nil, xray.ErrPolicyInvalid, true
			}
		}
		if ar, has := obj["assetRevision"]; has && ar != nil {
			s, ok := ar.(string)
			if !ok || (s != "" && !assetRevision.MatchString(s)) {
				return nil, xray.ErrPolicyInvalid, true
			}
			if s != "" && proxyAssetRevision != "" && s != proxyAssetRevision {
				return nil, xray.ErrRestartNeeded, true
			}
		}
		cfg, ok := obj["configJSON"].(string)
		if !ok || cfg == "" {
			return nil, xray.ErrPolicyInvalid, true
		}
		if err := xray.ReloadRouting(cfg); err != nil {
			return nil, err, true
		}
		return map[string]any{}, nil, true
	case "reloadRoutingWithPolicy":
		req, err := decodeReloadPolicyPayload(payload)
		if err != nil {
			return nil, err, true
		}
		snap, err := xray.ReloadRoutingWithPolicy(req.ConfigJSON, req.PolicyManifest, req.Session, req.ExpectedRevision)
		if err != nil {
			return nil, err, true
		}
		return &snap, nil, true
	default:
		return nil, nil, false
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
