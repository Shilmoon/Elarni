package libXray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"sync"
	"time"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/nodep"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/probe"
	"github.com/xtls/xray-core/transport/internet"
)

type invokeResponse struct {
	Success bool   `json:"success"`
	Data    any    `json:"data"`
	Err     string `json:"error"`
}

const (
	maxInvokeJSONSizeMiB  = 16
	maxInvokeJSONBytes    = maxInvokeJSONSizeMiB * 1024 * 1024
	internalErrorResponse = `{"success":false,"data":null,"error":"internal_error"}`
)

var invokeRequestDispatch = invokeRequest

func logRecoveredPanic(boundary string, recovered any) {
	stack := string(debug.Stack())
	log.Record(&log.GeneralMessage{
		Severity: log.Severity_Error,
		Content:  fmt.Sprintf("%s recovered panic (%T): %v\n%s", boundary, recovered, recovered, stack),
	})
	stdlog.Printf("%s recovered panic (%T): %v\n%s", boundary, recovered, recovered, stack)
}

func Invoke(requestJSON string) (response string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logRecoveredPanic("libXray.Invoke", recovered)
			response = internalErrorResponse
		}
	}()
	if len(requestJSON) > maxInvokeJSONBytes {
		return encodeInvokeResponse(nil, errors.New(invokeJSONSizeLimitMessage("request")))
	}
	var request LibXrayInvokeRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return InvokeRequest(request)
}

// InvokeRequest runs a request its caller parsed, within Invoke's size limit.
func InvokeRequest(request LibXrayInvokeRequest) (response string) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logRecoveredPanic("libXray.InvokeRequest", recovered)
			response = internalErrorResponse
		}
	}()
	return invokeRequestDispatch(request)
}

func invokeRequest(request LibXrayInvokeRequest) string {
	if err := validateAPIVersion(request.APIVersion); err != nil {
		return encodeInvokeResponse(nil, err)
	}

	switch request.Method {
	case "diagnostics":
		result, err := flightrecorder.Command(request.Payload)
		if errors.Is(err, flightrecorder.ErrEmpty) {
			err = errors.New("recording_empty") // the apps tell the user to record first
		}
		return encodeInvokeResponse(result, err)
	case LibXrayMethodGetFreePorts:
		return invokeGetFreePorts(request.Payload)
	case LibXrayMethodCheckProcessRules:
		return invokeCheckProcessRules(request.Payload)
	case LibXrayMethodConvertShareLinksToXrayJson:
		return invokeConvertShareLinksToXrayJson(request.Payload)
	case LibXrayMethodImportClientProfiles:
		payload, err := decodePayload[ClientImportRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid client import payload"))
		}
		result, err := share.ImportFeedProfiles(payload.Text, payload.SourceURL)
		if payload.MigrationHeaders == nil && payload.Headers != nil {
			payload.MigrationHeaders = map[string]string{}
			for _, key := range []string{"new-url", "new-domain", "fallback-url"} {
				if value, ok := payload.Headers[key]; ok {
					payload.MigrationHeaders[key] = value
				}
			}
		}
		if err == nil && payload.Headers != nil {
			result.Provider = share.ReadProviderReply(payload.Headers, result)
		}
		if err == nil && payload.SourceURL != "" {
			// An invalid move hint is ignored so the parsed servers still apply.
			if newURL, hintErr := share.SubscriptionMigrationURL(payload.SourceURL, result.Migration, payload.MigrationHeaders); hintErr == nil {
				result.NewSourceURL = newURL
			}
			result.FallbackURL = share.SubscriptionFallbackURL(payload.SourceURL, result.Migration, payload.MigrationHeaders)
		}
		return encodeInvokeResponse(result, err)
	case LibXrayMethodNormalizeClientInput:
		payload, err := decodePayload[ConvertShareLinksToXrayJsonRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid client import payload"))
		}
		result, err := share.NormalizeClientInput(payload.Text)
		return encodeInvokeResponse(result, err)
	case LibXrayMethodComposeServer:
		payload, err := decodePayload[ComposeServerRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid server payload"))
		}
		return encodeInvokeResponse(share.ComposeServer(payload.Fields, payload.Text), nil)
	case LibXrayMethodClientQR:
		payload, err := decodePayload[ConvertShareLinksToXrayJsonRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid sharing payload"))
		}
		result, err := share.ClientQR(payload.Text)
		return encodeInvokeResponse(result, err)
	case LibXrayMethodProfileHostMappings:
		payload, err := decodePayload[struct {
			ConfigJSON            string   `json:"configJSON"`
			Hosts                 []string `json:"hosts"`
			AndroidAssetDirectory *string  `json:"androidAssetDirectory,omitempty"`
			AssetDirectory        *string  `json:"assetDirectory,omitempty"`
		}](request.Payload)
		if err != nil || (payload.AndroidAssetDirectory != nil && payload.AssetDirectory != nil) {
			return encodeInvokeResponse(nil, errors.New("invalid profile hosts payload"))
		}
		if !share.ProfileHostMappingsNeedsAssets(payload.ConfigJSON) {
			result, err := share.ProfileHostMappings(payload.ConfigJSON, payload.Hosts)
			return encodeInvokeResponse(result, err)
		}
		var result map[string]any
		err = xray.WithAssetScope(func() (func(), error) {
			if payload.AndroidAssetDirectory != nil {
				return prepareProbeAssets(payload.AndroidAssetDirectory)
			}
			if payload.AssetDirectory != nil {
				alt := platform.NormalizeEnvName(platform.AssetLocation)
				prev, hadPrev := os.LookupEnv(platform.AssetLocation)
				prevAlt, hadAlt := os.LookupEnv(alt)
				restore := func() {
					if hadPrev {
						_ = os.Setenv(platform.AssetLocation, prev)
					} else {
						_ = os.Unsetenv(platform.AssetLocation)
					}
					if hadAlt {
						_ = os.Setenv(alt, prevAlt)
					} else {
						_ = os.Unsetenv(alt)
					}
				}
				if *payload.AssetDirectory == "" {
					if err := os.Unsetenv(platform.AssetLocation); err != nil {
						restore()
						return nil, err
					}
					if err := os.Unsetenv(alt); err != nil {
						restore()
						return nil, err
					}
				} else if err := os.Setenv(platform.AssetLocation, *payload.AssetDirectory); err != nil {
					restore()
					return nil, err
				}
				return restore, nil
			}
			return nil, nil
		}, func() error {
			var callErr error
			result, callErr = share.ProfileHostMappings(payload.ConfigJSON, payload.Hosts)
			return callErr
		})
		return encodeInvokeResponse(result, err)
	case LibXrayMethodConvertXrayJsonToShareLinks:
		return invokeConvertXrayJsonToShareLinks(request.Payload)
	case LibXrayMethodCountGeoData:
		return invokeCountGeoData(request.Payload)
	case LibXrayMethodPing:
		return invokePing(request.Payload)
	case LibXrayMethodPrepareProbe, LibXrayMethodCancelProbe, LibXrayMethodReleaseProbe:
		return invokeProbeOperation(request.Method, request.Payload)
	case LibXrayMethodFetchSubscription, LibXrayMethodSubscriptionAccountInfo, LibXrayMethodFetchResource, LibXrayMethodCheckUpdate, LibXrayMethodDownloadUpdate, LibXrayMethodPrepareRoutingAssets, LibXrayMethodRetireRoutingAssets, LibXrayMethodPrepareFetch, LibXrayMethodCancelFetch, LibXrayMethodReleaseFetch:
		return invokeFetch(request.Method, request.Payload)
	case "validateSubscriptionFetchOptions":
		payload, err := decodePayload[share.SubscriptionFetchRequest](request.Payload)
		if err == nil {
			err = payload.ValidateOptions()
		}
		return encodeInvokeResponse(map[string]bool{"valid": err == nil}, err)
	case "subscriptionDeviceID":
		payload, err := decodePayload[share.SubscriptionFetchRequest](request.Payload)
		id := ""
		if err == nil {
			id, err = share.SubscriptionDeviceID(payload)
		}
		return encodeInvokeResponse(map[string]string{"deviceId": id}, err)
	case "sealCatalogBackup", "openCatalogBackup":
		payload, err := decodePayload[struct {
			Catalog  json.RawMessage `json:"catalog"`
			Text     string          `json:"text"`
			Password string          `json:"password"`
		}](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid_backup"))
		}
		if request.Method == "sealCatalogBackup" {
			text, err := share.SealCatalogBackup(payload.Catalog, payload.Password)
			return encodeInvokeResponse(map[string]string{"text": text}, err)
		}
		catalog, err := share.OpenCatalogBackup(payload.Text, payload.Password)
		return encodeInvokeResponse(map[string]any{"catalog": catalog}, err)
	case "validateCatalogBackup":
		payload, err := decodePayload[struct {
			Catalog json.RawMessage `json:"catalog"`
		}](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, errors.New("invalid_backup"))
		}
		catalog, err := share.ValidateCatalogBackup(payload.Catalog)
		return encodeInvokeResponse(map[string]any{"catalog": catalog}, err)
	case LibXrayMethodRunXrayFromJson:
		return invokeRunXrayFromJSON(request.Payload)
	case LibXrayMethodStopXray:
		return encodeInvokeNoDataResponse(xray.StopXray())
	case LibXrayMethodXrayVersion:
		return encodeInvokeResponse(&XrayVersionResponse{Version: xray.XrayVersion()}, nil)
	case LibXrayMethodGetXrayState:
		return encodeInvokeResponse(&GetXrayStateResponse{Running: xray.GetXrayState()}, nil)
	case LibXrayMethodSetMemoryLimit:
		return invokeSetMemoryLimit(request.Payload)
	case LibXrayMethodGetRuntimeMetrics:
		metrics, err := xray.GetRuntimeMetrics()
		return encodeInvokeResponse(&metrics, err)
	case LibXrayMethodSetLogLevel:
		request, err := decodePayload[SetLogLevelRequest](request.Payload)
		if err == nil {
			err = xray.SetLogLevel(request.Level)
		}
		return encodeInvokeResponse(map[string]string{"level": xray.LogLevel()}, err)
	case LibXrayMethodReadLogs:
		request, err := decodePayload[ReadLogsRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, err)
		}
		logs := xray.ReadLogs(request.After)
		return encodeInvokeResponse(&logs, nil)
	case LibXrayMethodReadConnections:
		request, err := decodePayload[ReadConnectionsRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, err)
		}
		connections, err := xray.ReadConnections(request.Epoch, request.After)
		if err != nil {
			return encodeInvokeResponse(nil, err)
		}
		return encodeInvokeResponse(&connections, nil)
	case LibXrayMethodMoveOpenedConnections:
		request, err := decodePayload[MoveOpenedConnectionsRequest](request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, err)
		}
		tunnel := make([]netip.Prefix, 0, len(request.Tunnel))
		for _, text := range request.Tunnel {
			prefix, err := netip.ParsePrefix(text)
			if err != nil {
				return encodeInvokeResponse(nil, err)
			}
			tunnel = append(tunnel, prefix.Masked())
		}
		reset, kept := xray.MoveOpenedConnections(tunnel, nil)
		return encodeInvokeResponse(&MoveOpenedConnectionsResponse{Reset: reset, Kept: kept}, nil)
	case LibXrayMethodSocketPathChanged:
		// The Apple path monitor: sockets would now leave through another interface.
		internet.SocketPathChanged()
		return encodeInvokeNoDataResponse(nil)
	case LibXrayMethodReadFailover:
		response := &ReadFailoverResponse{}
		if status, running := xray.ReadFailover(); running {
			response.Running, response.Status = true, &status
		}
		return encodeInvokeResponse(response, nil)
	default:
		return encodeInvokeResponse(nil, errors.New("unknown method"))
	}
}

func invokeSetMemoryLimit(payload json.RawMessage) string {
	request, err := decodePayload[SetMemoryLimitRequest](payload)
	if err != nil || request.Bytes <= 0 {
		if err == nil {
			err = errors.New("memory limit must be positive")
		}
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&SetMemoryLimitResponse{
		PreviousBytes: xray.SetMemoryLimit(request.Bytes),
	}, nil)
}
func validateAPIVersion(version int) error {
	if version == 0 || version == 1 {
		return nil
	}
	return errors.New("unsupported apiVersion")
}

func decodePayload[T any](payload json.RawMessage) (T, error) {
	var request T
	if len(payload) == 0 {
		return request, nil
	}
	err := json.Unmarshal(payload, &request)
	return request, err
}

func encodeInvokeResponse(data any, err error) string {
	response := invokeResponse{Data: data}
	if err != nil {
		response.Success = false
		response.Err = err.Error()
	} else {
		response.Success = true
	}
	raw, err := json.Marshal(&response)
	if err != nil {
		return `{"success":false,"data":null,"error":"failed to encode response"}`
	}
	if len(raw) > maxInvokeJSONBytes {
		return encodeInvokeFailure(invokeJSONSizeLimitMessage("response"))
	}
	return string(raw)
}

func invokeJSONSizeLimitMessage(kind string) string {
	return fmt.Sprintf(
		"invoke %s exceeds the %d MiB size limit",
		kind,
		maxInvokeJSONSizeMiB,
	)
}

func encodeInvokeFailure(message string) string {
	raw, err := json.Marshal(&invokeResponse{Err: message})
	if err != nil {
		return `{"success":false,"data":null,"error":"failed to encode response"}`
	}
	return string(raw)
}

func encodeInvokeNoDataResponse(err error) string {
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(struct{}{}, nil)
}

func invokeGetFreePorts(payload json.RawMessage) string {
	request, err := decodePayload[GetFreePortsRequest](payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	ports, err := nodep.GetFreePorts(request.Count)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&GetFreePortsResponse{Ports: ports}, nil)
}

func invokeConvertShareLinksToXrayJson(payload json.RawMessage) string {
	request, err := decodePayload[ConvertShareLinksToXrayJsonRequest](payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	xrayJson, err := share.ConvertShareLinksToXrayJson(request.Text)
	return encodeInvokeResponse(xrayJson, err)
}

func invokeConvertXrayJsonToShareLinks(payload json.RawMessage) string {
	request, err := decodePayload[ConvertXrayJsonToShareLinksRequest](payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	links, err := share.ConvertXrayJsonToShareLinks([]byte(request.XrayJson))
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&ConvertXrayJsonToShareLinksResponse{Links: links}, nil)
}

func invokeCountGeoData(payload json.RawMessage) string {
	request, err := decodePayload[CountGeoDataRequest](payload)
	if err != nil {
		return encodeInvokeNoDataResponse(err)
	}
	if request.DatDir == "" {
		return encodeInvokeNoDataResponse(errors.New("missing datDir"))
	}
	err = geo.CountGeoData(request.DatDir, request.Name, request.GeoType)
	return encodeInvokeNoDataResponse(err)
}

type probeOperation struct {
	ctx     context.Context
	cancel  context.CancelFunc
	started bool
}

const maxConcurrentProbes = 32

var probeOperations = struct {
	sync.Mutex
	items map[string]*probeOperation
}{items: make(map[string]*probeOperation)}

// Registration precedes dispatch, so cancellation cannot race a future start.
func invokeProbeOperation(method LibXrayMethod, payload json.RawMessage) string {
	request, err := decodePayload[PingRequest](payload)
	if err != nil || len(request.OperationID) != 36 {
		return encodeInvokeResponse(nil, errors.New("invalid_probe_operation"))
	}
	for _, c := range request.OperationID {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == '-') {
			return encodeInvokeResponse(nil, errors.New("invalid_probe_operation"))
		}
	}
	probeOperations.Lock()
	defer probeOperations.Unlock()
	op := probeOperations.items[request.OperationID]
	if method == LibXrayMethodPrepareProbe {
		if op != nil || len(probeOperations.items) >= maxConcurrentProbes || request.Timeout < 1 || request.Timeout > 15 ||
			request.Samples < 0 || request.Samples > 5 || request.Transfer && request.Samples != 0 {
			return encodeInvokeResponse(nil, errors.New("probe_admission_failed"))
		}
		// A sampled probe's requests keep the timeout each; prepare it with the same samples.
		limit := nodep.ProbeLimit(request.Timeout, request.Samples, request.Mode)
		if request.Transfer {
			limit = time.Duration(request.Timeout)*time.Second + transferStartMargin
		}
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		probeOperations.items[request.OperationID] = &probeOperation{ctx: ctx, cancel: cancel}
	} else if op != nil {
		op.cancel()
		if method == LibXrayMethodReleaseProbe && !op.started {
			delete(probeOperations.items, request.OperationID)
		}
	}
	return encodeInvokeResponse(map[string]bool{"accepted": true}, nil)
}

func invokePing(payload json.RawMessage) string {
	request, err := decodePayload[PingRequest](payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	if request.Transfer {
		// A transfer check is one download: it takes no latency samples.
		if request.Method != "GET" || request.Trace || request.Samples != 0 || request.Timeout < 1 || request.Timeout > 15 ||
			request.TransferIdleMs != 0 && (request.TransferIdleMs < 100 || request.TransferIdleMs > 4000 ||
				request.TransferIdleMs >= request.Timeout*1000) {
			return encodeInvokeResponse(nil, errors.New("invalid_transfer_check"))
		}
	} else if request.ExpectedStatus < 200 || request.ExpectedStatus >= 300 || request.ExpectedBody == nil ||
		len(*request.ExpectedBody) > 4096 || request.Timeout < 1 || request.Timeout > 15 ||
		(request.Method != "GET" && request.Method != "HEAD") ||
		(request.Method == "HEAD" && *request.ExpectedBody != "") ||
		(request.Trace && request.Method != "GET") ||
		request.Samples < 0 || request.Samples > 5 {
		return encodeInvokeResponse(nil, errors.New("invalid_response_contract"))
	}
	// A transfer check names no response contract.
	expected := &nodep.ExpectedResponse{Status: request.ExpectedStatus}
	if request.ExpectedBody != nil {
		expected.Body = *request.ExpectedBody
	}
	if request.Trace {
		expected.Trace = &nodep.Exit{}
	}
	// Only a passed check names the exit; Trace is nil unless asked for.
	exit := func(err error) *nodep.Exit {
		if err != nil {
			return nil
		}
		return expected.Trace
	}
	limit := time.Duration(request.Timeout) * time.Second
	if request.Transfer {
		// The check keeps its whole limit; a temporary core starts within the margin.
		limit += transferStartMargin
	} else {
		limit = nodep.ProbeLimit(request.Timeout, request.Samples, request.Mode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	if request.OperationID != "" {
		probeOperations.Lock()
		op := probeOperations.items[request.OperationID]
		if op == nil || op.started {
			probeOperations.Unlock()
			return encodeInvokeResponse(nil, errors.New("invalid_probe_operation"))
		}
		op.started = true
		ctx = op.ctx
		probeOperations.Unlock()
		defer func() {
			probeOperations.Lock()
			op.cancel()
			delete(probeOperations.items, request.OperationID)
			probeOperations.Unlock()
		}()
		if request.ConfigJSON == "" && !request.PacketPath {
			return encodeInvokeResponse(nil, errors.New("invalid_probe_operation"))
		}
	}
	if err := ctx.Err(); err != nil {
		return encodeInvokeResponse(nil, errors.New(probe.Code(err)))
	}
	if request.Transfer {
		return invokeTransfer(ctx, request)
	}
	if request.RunningCore {
		if request.ConfigJSON != "" || request.Proxy != "" || request.PacketPath {
			return encodeInvokeResponse(nil, errors.New("invalid_running_core_probe"))
		}
		delay, delays, err := xray.PingRunningCore(ctx, request.Timeout, request.URL, request.Method, request.Samples, expected)
		return encodeInvokeResponse(&PingResponse{Delay: delay, Exit: exit(err), Delays: delays}, err)
	}
	if request.PacketPath {
		if request.ConfigJSON != "" || request.Proxy != "" {
			return encodeInvokeResponse(nil, errors.New("invalid_packet_probe"))
		}
		ctx, recorder := probe.New(ctx, "")
		probe.Emit(ctx, "request_begin", nil, 0)
		delay, delays, err := nodep.MeasureContext(ctx, request.Timeout, request.URL, "", request.Method, request.Mode, request.Samples, expected)
		probe.Emit(ctx, "request_end", err, 0)
		id, events := recorder.Snapshot()
		stage, code := packetProbeFailure(err)
		diagnostic := &xray.ProbeDiagnostics{
			ProbeID: id, Events: events, Code: code, Stage: stage,
			TransportCode: probe.Code(err), CleanupState: "not_started",
		}
		for _, event := range events {
			if event.Stage == "target_response" {
				diagnostic.HTTPStatus = event.Status
			}
		}
		if err != nil {
			err = errors.New(diagnostic.Code)
		}
		return encodeInvokeResponse(&PingResponse{Delay: delay, Diagnostics: diagnostic, Exit: exit(err), Delays: delays}, err)
	}
	delay, delays, diagnostic, err := xray.PingJSONWithPreparation(ctx, request.ConfigJSON, request.Timeout, request.URL, request.Proxy, request.Method, request.Mode, request.DiagnosticVariant, request.Samples,
		func() (func(), error) { return prepareProbeAssets(request.AndroidAssetDirectory) }, expected)
	if err != nil {
		err = fmt.Errorf("%s", diagnostic.Code)
	}
	return encodeInvokeResponse(&PingResponse{Delay: delay, Diagnostics: diagnostic, Exit: exit(err), Delays: delays}, err)
}

const transferStartMargin = 2 * time.Second

// invokeTransfer runs a transfer check on the probe path the request names: the running core, the
// device's packet path, or a temporary core. A check that ran answers with its verdict, whatever it is.
func invokeTransfer(ctx context.Context, request PingRequest) string {
	limits := nodep.DefaultTransferLimits
	limits.Total = time.Duration(request.Timeout) * time.Second
	if request.TransferIdleMs > 0 {
		limits.Idle = time.Duration(request.TransferIdleMs) * time.Millisecond
	}
	respond := func(result nodep.TransferResult, diagnostic *xray.ProbeDiagnostics, err error) string {
		return encodeInvokeResponse(&PingResponse{Delay: result.Elapsed, Diagnostics: diagnostic,
			Verdict: result.Verdict, TransferBytes: result.Bytes}, err)
	}
	if request.RunningCore {
		if request.ConfigJSON != "" || request.Proxy != "" || request.PacketPath {
			return encodeInvokeResponse(nil, errors.New("invalid_running_core_probe"))
		}
		result, err := xray.TransferRunningCore(ctx, request.URL, limits)
		return respond(result, nil, err)
	}
	if request.PacketPath {
		if request.ConfigJSON != "" || request.Proxy != "" {
			return encodeInvokeResponse(nil, errors.New("invalid_packet_probe"))
		}
		return respond(nodep.MeasureTransferContext(ctx, request.URL, "", limits), nil, nil)
	}
	result, diagnostic, err := xray.TransferJSONWithPreparation(ctx, request.ConfigJSON,
		request.Timeout+int(transferStartMargin/time.Second), request.URL, request.Proxy, limits,
		func() (func(), error) { return prepareProbeAssets(request.AndroidAssetDirectory) })
	if err != nil {
		err = fmt.Errorf("%s", diagnostic.Code)
	}
	return respond(result, diagnostic, err)
}

func packetProbeFailure(err error) (string, string) {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "target_dns", "target_dns_failed"
	}
	return "target_request", probe.Code(err)
}

func invokeRunXrayFromJSON(payload json.RawMessage) string {
	request, hasPolicyManifest, err := decodeRunXrayFromJSONPayload(payload)
	if err != nil {
		return encodeInvokeNoDataResponse(err)
	}
	if hasPolicyManifest {
		err = xray.RunXrayFromJSONWithPolicy(request.ConfigJSON, request.PolicyManifest)
	} else {
		err = xray.RunXrayFromJSON(request.ConfigJSON)
	}
	if err == nil && request.Failover != nil {
		// A selector the core cannot take costs the tunnel nothing but the failover: a line says
		// why, and the app, which then reads no status, changes servers as it did before.
		if refused := xray.StartFailover(*request.Failover); refused != nil {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
				Content: "The core does not change servers by itself: " + refused.Error()})
		}
	}
	return encodeInvokeNoDataResponse(err)
}

// decodeRunXrayFromJSONPayload decodes runXrayFromJson's top-level payload strictly: rejecting
// duplicate, case-folded, Unicode-folded, or unknown keys, trailing tokens, and explicit null
// policyManifest values while preserving existing elarni-core passthrough options.
func decodeRunXrayFromJSONPayload(payload json.RawMessage) (RunXrayFromJSONRequest, bool, error) {
	var request RunXrayFromJSONRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return request, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return request, false, errors.New("invalid runXrayFromJson payload")
	}
	seen := map[string]bool{}
	hasPolicyManifest := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return request, false, errors.New("invalid runXrayFromJson payload")
		}
		key, ok := keyTok.(string)
		if !ok {
			return request, false, errors.New("invalid runXrayFromJson payload")
		}
		folded, ambiguous := share.FoldJSONKey(key)
		if seen[folded] || ambiguous {
			return request, false, fmt.Errorf("%w: duplicate or ambiguous runXrayFromJson field %q", xray.ErrPolicyInvalid, key)
		}
		seen[folded] = true
		var rawVal json.RawMessage
		if err := dec.Decode(&rawVal); err != nil {
			return request, false, errors.New("invalid runXrayFromJson payload")
		}
		valTrimmed := bytes.TrimSpace(rawVal)
		switch key {
		case "configJSON":
			if bytes.Equal(valTrimmed, []byte("null")) {
				return request, false, errors.New("invalid runXrayFromJson configJSON")
			}
			if err := json.Unmarshal(valTrimmed, &request.ConfigJSON); err != nil {
				return request, false, err
			}
		case "failover":
			if !bytes.Equal(valTrimmed, []byte("null")) {
				var spec xray.FailoverSpec
				if err := json.Unmarshal(valTrimmed, &spec); err != nil {
					return request, false, err
				}
				request.Failover = &spec
			}
		case "policyManifest":
			hasPolicyManifest = true
			if len(valTrimmed) == 0 || bytes.Equal(valTrimmed, []byte("null")) || valTrimmed[0] != '{' {
				return request, false, fmt.Errorf("%w: policyManifest must be a JSON object", xray.ErrPolicyInvalid)
			}
			request.PolicyManifest = rawVal
		case "memoryLimitMB", "logLevel", "streamMetrics", "recordDiagnostics", "assetRevision", "reuseSession":
			// Wrapper options consumed by cmd/elarni-core before forwarding to InvokeRequest.
		default:
			return request, false, fmt.Errorf("%w: unknown runXrayFromJson field %q", xray.ErrPolicyInvalid, key)
		}
	}
	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return request, false, errors.New("invalid runXrayFromJson payload")
	}
	if _, err := dec.Token(); err != io.EOF {
		return request, false, errors.New("unexpected trailing token in runXrayFromJson payload")
	}
	return request, hasPolicyManifest, nil
}
