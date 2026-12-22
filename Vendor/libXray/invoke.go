package libXray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	stdlog "log"
	"net"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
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

// policyReleaseStage is configured strictly at build time via:
//
//	-ldflags "-X github.com/xtls/libxray.policyReleaseStage=legacy|fixed|groups"
//
// Never overridden by environment variables, CLI flags, preferences, or IPC payloads.
// Unset/empty, "legacy", and any unrecognized value fail closed to "legacy" (all zeros).
var policyReleaseStage = ""

func init() {
	xray.SetPolicyReleaseStageProvider(func() string { return policyReleaseStage })
}

// CurrentReleasePolicyCapabilities returns the build-time intersected policy capability vector.
func CurrentReleasePolicyCapabilities() xray.PolicyCapabilities {
	return xray.ActivePolicyReleaseCapabilities()
}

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
	request, err := decodeEnvelope([]byte(requestJSON))
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return InvokeRequest(request)
}

// everyValue keeps what each repetition of a name says.
type everyValue []json.RawMessage

func (values *everyValue) UnmarshalJSON(raw []byte) error {
	*values = append(*values, slices.Clone(raw))
	return nil
}

// decodeEnvelope reads a request closed when it names a policy method, an import or a start with a policy, and as
// encoding/json does when it names none of them.
func decodeEnvelope(raw []byte) (LibXrayInvokeRequest, error) {
	var request LibXrayInvokeRequest
	if share.DecodeClosedJSON(raw, &request) == nil {
		return request, nil
	}
	refused := fmt.Errorf("%w: invalid request", xray.ErrPolicyInvalid)
	var said struct{ Method, Payload everyValue }
	if json.Unmarshal(raw, &said) != nil {
		return LibXrayInvokeRequest{}, refused
	}
	bringsPolicy := slices.ContainsFunc(said.Payload, func(payload json.RawMessage) bool {
		var start struct{ PolicyManifest json.RawMessage }
		return json.Unmarshal(payload, &start) == nil && len(start.PolicyManifest) > 0
	})
	for _, name := range said.Method {
		var method LibXrayMethod
		_ = json.Unmarshal(name, &method)
		if isStrictPolicyMethod(method) || method == LibXrayMethodImportClientProfiles || method == LibXrayMethodRunXrayFromJson && bringsPolicy {
			return LibXrayInvokeRequest{}, refused
		}
	}
	request = LibXrayInvokeRequest{}
	return request, json.Unmarshal(raw, &request)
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
	if isStrictPolicyMethod(request.Method) {
		if request.APIVersion != 1 {
			return encodeInvokeResponse(nil, fmt.Errorf("%w: unsupported apiVersion", xray.ErrPolicyInvalid))
		}
	} else if err := validateAPIVersion(request.APIVersion); err != nil {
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
		payload, err := decodeClientImportPayload(request.Payload)
		if err != nil {
			return encodeInvokeResponse(nil, err)
		}
		if payload.PolicyGroupImportVersion > 0 && CurrentReleasePolicyCapabilities().ClashGroupImport < 1 {
			return encodeInvokeResponse(nil, fmt.Errorf("%w: policy_runtime_unsupported", share.ErrUnsupportedPolicyGroupImport))
		}
		opts := share.ClientImportOptions{
			PolicyGroupImportVersion:      payload.PolicyGroupImportVersion,
			AllowBuiltinProbeSubstitution: payload.AllowBuiltinProbeSubstitution,
		}
		result, err := share.ImportFeedProfilesWithOptions(payload.Text, payload.SourceURL, opts)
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
		defer holdProbeAssets(payload.AndroidAssetDirectory)()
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
		return invokeRunXrayFromJSON(request.APIVersion, request.Payload)
	case LibXrayMethodStopXray:
		return encodeInvokeNoDataResponse(xray.StopXray())
	case LibXrayMethodXrayVersion:
		return encodeInvokeResponse(&XrayVersionResponse{Version: xray.XrayVersion()}, nil)
	case LibXrayMethodGetXrayState:
		// Older bridges silently ignore outboundTag. The host checks this
		// capability before asking the running core for a member-bound check.
		running := xray.GetXrayState()
		return encodeInvokeResponse(&GetXrayStateResponse{Running: running, SupportsOutboundTag: running}, nil)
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
	case LibXrayMethodRestoreFailover:
		restore, err := decodePayload[RestoreFailoverRequest](request.Payload)
		if err == nil {
			err = xray.RestoreFailover(restore.RestoreToken, restore.Outbounds)
		}
		return encodeInvokeNoDataResponse(err)
	case LibXrayMethodPolicyCapabilities:
		return invokePolicyCapabilities(request.Payload)
	case LibXrayMethodReadPolicyGroups, LibXrayMethodSelectPolicyMember, LibXrayMethodCheckPolicyGroup,
		LibXrayMethodReserveProbeStart, LibXrayMethodReleaseProbeStart:
		return invokePolicyCommand(request.Method, request.Payload)
	case LibXrayMethodReloadRoutingWithPolicy:
		return invokeReloadRoutingWithPolicy(request.Payload)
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

func decodeClientImportPayload(payload json.RawMessage) (ClientImportRequest, error) {
	var request ClientImportRequest
	if len(payload) > 0 && share.DecodeClosedJSON(payload, &request) != nil {
		return request, errors.New("invalid client import payload")
	}
	if version := request.PolicyGroupImportVersion; version != share.PolicyGroupImportDisabled && version != share.PolicyGroupImportV1 {
		return request, fmt.Errorf("%w: %d", share.ErrUnsupportedPolicyGroupImport, version)
	}
	return request, nil
}

func encodeInvokeResponse(data any, err error) string {
	response := invokeResponse{Data: data}
	if err != nil {
		response.Success = false
		response.Err = err.Error()
	} else {
		response.Success = true
	}
	// Without the escapes for HTML: they make a character of a catalog or profile six times as long.
	var raw bytes.Buffer
	encoder := json.NewEncoder(&raw)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(&response) != nil {
		return `{"success":false,"data":null,"error":"failed to encode response"}`
	}
	if raw.Len() > maxInvokeJSONBytes {
		return encodeInvokeFailure(invokeJSONSizeLimitMessage("response"))
	}
	return string(bytes.TrimSuffix(raw.Bytes(), []byte("\n")))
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
	// Only a check of the running core goes through an outbound it names.
	if request.OutboundTag != "" && !request.RunningCore {
		return encodeInvokeResponse(nil, errors.New("invalid_running_core_probe"))
	}
	// Before the wait for the probe's start, so that a batch reads its geofiles once.
	defer holdProbeAssets(request.AndroidAssetDirectory)()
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
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)
	if request.RunningCore {
		// Running-core probes run through coreProbeScheduler, which separates admission wait from
		// the per-request network timeout / transfer limits started strictly after admission.
		ctx, cancel = context.WithCancel(context.Background())
	} else {
		ctx, cancel = context.WithTimeout(context.Background(), limit)
	}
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
		delay, delays, err := xray.PingRunningCore(ctx, request.OutboundTag, request.Timeout, request.URL, request.Method, request.Samples, expected)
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
		result, err := xray.TransferRunningCore(ctx, request.OutboundTag, request.URL, limits)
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

func invokeRunXrayFromJSON(apiVersion int, payload json.RawMessage) string {
	// elarni-core has read the settings of its own process.
	var request struct {
		RunXrayFromJSONRequest
		Failover          json.RawMessage `json:"failover"`
		MemoryLimitMB     json.RawMessage `json:"memoryLimitMB"`
		LogLevel          json.RawMessage `json:"logLevel"`
		StreamMetrics     json.RawMessage `json:"streamMetrics"`
		RecordDiagnostics json.RawMessage `json:"recordDiagnostics"`
		AssetRevision     json.RawMessage `json:"assetRevision"`
		ReuseSession      json.RawMessage `json:"reuseSession"`
	}
	if len(payload) > 0 && share.DecodeClosedJSON(payload, &request) != nil {
		return encodeInvokeNoDataResponse(fmt.Errorf("%w: invalid runXrayFromJson payload", xray.ErrPolicyInvalid))
	}
	var failover *xray.FailoverSpec
	if len(request.Failover) > 0 {
		if err := json.Unmarshal(request.Failover, &failover); err != nil {
			return encodeInvokeNoDataResponse(err)
		}
	}
	hasPolicyManifest := len(request.PolicyManifest) > 0
	if hasPolicyManifest && apiVersion != 1 {
		return encodeInvokeNoDataResponse(fmt.Errorf("%w: unsupported apiVersion", xray.ErrPolicyInvalid))
	}
	err := xray.ValidatePolicySpecs(request.PolicyManifest, request.PolicyFallback, request.PolicyLatency)
	if err != nil {
		return encodeInvokeNoDataResponse(err)
	}
	if hasPolicyManifest {
		caps := CurrentReleasePolicyCapabilities()
		if caps.Manifest < xray.PolicyManifestVersion {
			return encodeInvokeNoDataResponse(fmt.Errorf("%w: policy manifest disabled in this release stage", xray.ErrPolicyRuntimeUnsupported))
		}
		if caps.Selection < 1 && (request.PolicyFallback != nil || request.PolicyLatency != nil) {
			return encodeInvokeNoDataResponse(fmt.Errorf("%w: policy groups disabled in this release stage", xray.ErrPolicyRuntimeUnsupported))
		}
		err = xray.RunXrayFromJSONWithPolicy(request.ConfigJSON, request.PolicyManifest)
	} else {
		err = xray.RunXrayFromJSON(request.ConfigJSON)
	}
	if err == nil && failover != nil {
		// A selector the core cannot take costs the tunnel nothing but the failover: a line says
		// why, and the app, which then reads no status, changes servers as it did before.
		refused := xray.StartFailover(*failover)
		if refused != nil && !errors.Is(refused, xray.ErrFailoverNoServer) {
			log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
				Content: "The core does not change servers by itself: " + refused.Error()})
		} else if refused != nil || !xray.FailoverStartWorks() {
			// A provider's reserve policy has no server whose outbound is open, or found none that
			// works: the start fails, as one on a server that does not answer does, rather than say
			// it is connected.
			xray.StopFailover()
			_ = xray.StopXray()
			err = errors.New("connection_failed")
		}
	}
	if err == nil && hasPolicyManifest {
		if err = xray.StartPolicyControllers(request.PolicyFallback, request.PolicyLatency, failover); err != nil {
			_ = xray.StopXray()
		}
	}
	return encodeInvokeNoDataResponse(err)
}

func isStrictPolicyMethod(method LibXrayMethod) bool {
	switch method {
	case LibXrayMethodPolicyCapabilities,
		LibXrayMethodReadPolicyGroups,
		LibXrayMethodSelectPolicyMember,
		LibXrayMethodCheckPolicyGroup,
		LibXrayMethodReloadRoutingWithPolicy,
		LibXrayMethodReserveProbeStart,
		LibXrayMethodReleaseProbeStart:
		return true
	default:
		return false
	}
}

func invokePolicyCapabilities(payload json.RawMessage) string {
	if err := xray.DecodeEmptyPayload(payload, string(LibXrayMethodPolicyCapabilities)); err != nil {
		return encodeInvokeResponse(nil, err)
	}
	caps := CurrentReleasePolicyCapabilities()
	return encodeInvokeResponse(&caps, nil)
}

func invokePolicyCommand(method LibXrayMethod, payload json.RawMessage) string {
	reply, err, _ := xray.RunPolicyCommand(string(method), payload)
	return encodeInvokeResponse(reply, err)
}

func invokeReloadRoutingWithPolicy(payload json.RawMessage) string {
	var request ReloadRoutingWithPolicyRequest
	if share.DecodeClosedJSON(payload, &request) != nil {
		return encodeInvokeResponse(nil, fmt.Errorf("%w: invalid reloadRoutingWithPolicy payload", xray.ErrPolicyInvalid))
	}
	snap, err := request.Run()
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&snap, nil)
}

// Run is the reload the request asks for.
func (request ReloadRoutingWithPolicyRequest) Run() (xray.PolicyGroupsSnapshot, error) {
	if request.ConfigJSON == "" || !bytes.HasPrefix(request.PolicyManifest, []byte("{")) || request.ExpectedRevision == nil {
		return xray.PolicyGroupsSnapshot{}, fmt.Errorf("%w: reloadRoutingWithPolicy payload missing required fields", xray.ErrPolicyInvalid)
	}
	return xray.ReloadRoutingWithPolicy(request.ConfigJSON, request.PolicyManifest, request.Session, *request.ExpectedRevision)
}
