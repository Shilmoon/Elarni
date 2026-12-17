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
	"strconv"
	"sync"
	"time"
	"unsafe"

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
	if len(requestJSON) > 0 {
		// Read-only zero-copy byte view of requestJSON so policy requests enforce strict closed
		// outer envelopes and MaxPolicyManifestBytes before copying or materializing payload bytes.
		src := unsafe.Slice(unsafe.StringData(requestJSON), len(requestJSON))
		if req, handled, err := scanPolicyInvokeEnvelope(src); handled {
			if err != nil {
				return encodeInvokeResponse(nil, err)
			}
			return InvokeRequest(req)
		}
	}
	var request LibXrayInvokeRequest
	if err := json.Unmarshal([]byte(requestJSON), &request); err != nil {
		return encodeInvokeResponse(nil, err)
	}
	if isStrictPolicyMethod(request.Method) ||
		request.Method == LibXrayMethodImportClientProfiles ||
		(request.Method == LibXrayMethodRunXrayFromJson && payloadHasPolicyManifestKey(request.Payload)) {
		return encodeInvokeResponse(nil, errInvalidPolicyEnvelope)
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
	case LibXrayMethodRestoreFailover:
		restore, err := decodePayload[RestoreFailoverRequest](request.Payload)
		if err == nil {
			err = xray.RestoreFailover(restore.RestoreToken, restore.Outbounds)
		}
		return encodeInvokeNoDataResponse(err)
	case LibXrayMethodPolicyCapabilities:
		return invokePolicyCapabilities(request.Payload)
	case LibXrayMethodReadPolicyGroups:
		return invokeReadPolicyGroups(request.Payload)
	case LibXrayMethodSelectPolicyMember:
		return invokeSelectPolicyMember(request.Payload)
	case LibXrayMethodReloadRoutingWithPolicy:
		return invokeReloadRoutingWithPolicy(request.Payload)
	case LibXrayMethodReserveProbeStart:
		return invokeReserveProbeStart(request.Payload)
	case LibXrayMethodReleaseProbeStart:
		return invokeReleaseProbeStart(request.Payload)
	case LibXrayMethodSanitizeCatalogBackupV2, LibXrayMethodSealCatalogBackupV2,
		LibXrayMethodOpenCatalogBackupV2, LibXrayMethodValidateCatalogBackupV2:
		return invokeCatalogBackupV2(request.Method, request.Payload)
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

// decodeClientImportPayload strictly decodes the closed importClientProfiles payload so duplicate,
// case-folded, unknown, or out-of-range capability fields are rejected before import begins.
func decodeClientImportPayload(payload json.RawMessage) (ClientImportRequest, error) {
	var req ClientImportRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return req, nil
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return req, errors.New("invalid client import payload")
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return req, errors.New("invalid client import payload")
	}
	decodeStringMap := func(raw any) (map[string]string, error) {
		if raw == nil {
			return nil, nil
		}
		m, ok := raw.(map[string]any)
		if !ok {
			return nil, errors.New("invalid client import payload")
		}
		out := make(map[string]string, len(m))
		for k, v := range m {
			s, ok := v.(string)
			if !ok {
				return nil, errors.New("invalid client import payload")
			}
			out[k] = s
		}
		return out, nil
	}
	for key, raw := range obj {
		switch key {
		case "text":
			if raw == nil {
				continue
			}
			s, ok := raw.(string)
			if !ok {
				return req, errors.New("invalid client import payload")
			}
			req.Text = s
		case "sourceURL":
			if raw == nil {
				continue
			}
			s, ok := raw.(string)
			if !ok {
				return req, errors.New("invalid client import payload")
			}
			req.SourceURL = s
		case "migrationHeaders":
			m, err := decodeStringMap(raw)
			if err != nil {
				return req, err
			}
			req.MigrationHeaders = m
		case "headers":
			m, err := decodeStringMap(raw)
			if err != nil {
				return req, err
			}
			req.Headers = m
		case "policyGroupImportVersion":
			num, ok := raw.(json.Number)
			if !ok {
				return req, errors.New("invalid client import payload")
			}
			version, ok := parseStrictIntToken(num.String())
			if !ok {
				return req, errors.New("invalid client import payload")
			}
			if version != share.PolicyGroupImportDisabled && version != share.PolicyGroupImportV1 {
				return req, fmt.Errorf("%w: %d", share.ErrUnsupportedPolicyGroupImport, version)
			}
			req.PolicyGroupImportVersion = int(version)
		case "allowBuiltinProbeSubstitution":
			b, ok := raw.(bool)
			if !ok {
				return req, errors.New("invalid client import payload")
			}
			req.AllowBuiltinProbeSubstitution = b
		default:
			return req, errors.New("invalid client import payload")
		}
	}
	return req, nil
}

func parseStrictIntToken(raw string) (int64, bool) {
	if raw == "" {
		return 0, false
	}
	start := 0
	if raw[0] == '-' {
		start = 1
		if len(raw) == 1 {
			return 0, false
		}
	}
	if len(raw)-start > 1 && raw[start] == '0' {
		return 0, false
	}
	if start == 1 && raw[1] == '0' {
		return 0, false
	}
	for i := start; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	return v, err == nil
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

func encodeInvokeResponseNoEscape(data any, err error) string {
	response := invokeResponse{Data: data}
	if err != nil {
		response.Success = false
		response.Err = err.Error()
	} else {
		response.Success = true
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(&response); err != nil {
		return `{"success":false,"data":null,"error":"failed to encode response"}`
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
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

func invokeRunXrayFromJSON(apiVersion int, payload json.RawMessage) string {
	request, hasPolicyManifest, err := decodeRunXrayFromJSONPayload(payload)
	if err != nil {
		return encodeInvokeNoDataResponse(err)
	}
	if hasPolicyManifest && apiVersion != 1 {
		return encodeInvokeNoDataResponse(fmt.Errorf("%w: unsupported apiVersion", xray.ErrPolicyInvalid))
	}
	if request.PolicyFallback != nil {
		if !hasPolicyManifest {
			return encodeInvokeNoDataResponse(fmt.Errorf("%w: policyFallback requires policyManifest", xray.ErrPolicyInvalid))
		}
		if err := xray.ValidatePolicyFallbackSpec(*request.PolicyFallback); err != nil {
			return encodeInvokeNoDataResponse(err)
		}
	}
	if request.PolicyLatency != nil {
		if !hasPolicyManifest {
			return encodeInvokeNoDataResponse(fmt.Errorf("%w: policyLatency requires policyManifest", xray.ErrPolicyInvalid))
		}
		if err := xray.ValidatePolicyLatencySpec(*request.PolicyLatency); err != nil {
			return encodeInvokeNoDataResponse(err)
		}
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
	if err == nil && hasPolicyManifest && xray.ActivePolicyHasStrategy(xray.PolicyStrategyFallback) {
		if request.PolicyFallback != nil {
			if fbErr := xray.StartPolicyFallback(*request.PolicyFallback); fbErr != nil {
				_ = xray.StopXray()
				return encodeInvokeNoDataResponse(fbErr)
			}
		} else if request.Failover != nil && len(request.Failover.Targets) > 0 {
			derived := xray.PolicyFallbackSpec{
				Targets:   request.Failover.Targets,
				Transfers: request.Failover.Transfers,
			}
			if refused := xray.StartPolicyFallback(derived); refused != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
					Content: "Ordered policy fallback could not start: " + refused.Error()})
			}
		}
	}
	if err == nil && hasPolicyManifest && xray.ActivePolicyHasStrategy(xray.PolicyStrategyURLTest) {
		if request.PolicyLatency != nil {
			if ltErr := xray.StartPolicyLatency(*request.PolicyLatency); ltErr != nil {
				_ = xray.StopXray()
				return encodeInvokeNoDataResponse(ltErr)
			}
		} else if request.PolicyFallback != nil && len(request.PolicyFallback.Targets) > 0 {
			derived := xray.PolicyLatencySpec{
				Targets:   request.PolicyFallback.Targets,
				Transfers: request.PolicyFallback.Transfers,
			}
			if refused := xray.StartPolicyLatency(derived); refused != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
					Content: "Latency policy selection could not start: " + refused.Error()})
			}
		} else if request.Failover != nil && len(request.Failover.Targets) > 0 {
			derived := xray.PolicyLatencySpec{
				Targets:   request.Failover.Targets,
				Transfers: request.Failover.Transfers,
			}
			if refused := xray.StartPolicyLatency(derived); refused != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
					Content: "Latency policy selection could not start: " + refused.Error()})
			}
		}
	}
	if err == nil && request.Failover != nil {
		// A selector the core cannot take costs the tunnel nothing but the failover: a line says
		// why, and the app, which then reads no status, changes servers as it did before.
		refused := xray.StartFailover(*request.Failover)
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
	return encodeInvokeNoDataResponse(err)
}

const maxRunXrayJSONDepth = 128

var (
	errInvalidRunXrayPayload       = errors.New("invalid runXrayFromJson payload")
	errTrailingRunXrayPayload      = errors.New("unexpected trailing token in runXrayFromJson payload")
	errInvalidPolicyEnvelope       = fmt.Errorf("%w: invalid invoke envelope", xray.ErrPolicyInvalid)
	errTrailingPolicyEnvelope      = fmt.Errorf("%w: unexpected trailing token in invoke envelope", xray.ErrPolicyInvalid)
	errUnsupportedPolicyAPIVersion = fmt.Errorf("%w: unsupported apiVersion", xray.ErrPolicyInvalid)
	errJSONNestingDepthExceeded    = fmt.Errorf("%w: JSON nesting depth exceeds limit", xray.ErrPolicyInvalid)
	errInvalidReloadPolicyPayload  = fmt.Errorf("%w: invalid reloadRoutingWithPolicy payload", xray.ErrPolicyInvalid)
	errTrailingReloadPolicyPayload = fmt.Errorf("%w: unexpected trailing token in reloadRoutingWithPolicy payload", xray.ErrPolicyInvalid)
)

func isStrictPolicyMethod(method LibXrayMethod) bool {
	switch method {
	case LibXrayMethodPolicyCapabilities,
		LibXrayMethodReadPolicyGroups,
		LibXrayMethodSelectPolicyMember,
		LibXrayMethodReloadRoutingWithPolicy,
		LibXrayMethodReserveProbeStart,
		LibXrayMethodReleaseProbeStart,
		LibXrayMethodSanitizeCatalogBackupV2,
		LibXrayMethodSealCatalogBackupV2,
		LibXrayMethodOpenCatalogBackupV2,
		LibXrayMethodValidateCatalogBackupV2:
		return true
	default:
		return false
	}
}

func decodeInvokeMethodSpan(valSlice []byte) (LibXrayMethod, bool) {
	if len(valSlice) < 2 || valSlice[0] != '"' || valSlice[len(valSlice)-1] != '"' {
		return "", false
	}
	switch {
	case bytes.Equal(valSlice, []byte(`"policyCapabilities"`)):
		return LibXrayMethodPolicyCapabilities, true
	case bytes.Equal(valSlice, []byte(`"readPolicyGroups"`)):
		return LibXrayMethodReadPolicyGroups, true
	case bytes.Equal(valSlice, []byte(`"selectPolicyMember"`)):
		return LibXrayMethodSelectPolicyMember, true
	case bytes.Equal(valSlice, []byte(`"reloadRoutingWithPolicy"`)):
		return LibXrayMethodReloadRoutingWithPolicy, true
	case bytes.Equal(valSlice, []byte(`"reserveProbeStart"`)):
		return LibXrayMethodReserveProbeStart, true
	case bytes.Equal(valSlice, []byte(`"releaseProbeStart"`)):
		return LibXrayMethodReleaseProbeStart, true
	case bytes.Equal(valSlice, []byte(`"sanitizeCatalogBackupV2"`)):
		return LibXrayMethodSanitizeCatalogBackupV2, true
	case bytes.Equal(valSlice, []byte(`"sealCatalogBackupV2"`)):
		return LibXrayMethodSealCatalogBackupV2, true
	case bytes.Equal(valSlice, []byte(`"openCatalogBackupV2"`)):
		return LibXrayMethodOpenCatalogBackupV2, true
	case bytes.Equal(valSlice, []byte(`"validateCatalogBackupV2"`)):
		return LibXrayMethodValidateCatalogBackupV2, true
	case bytes.Equal(valSlice, []byte(`"runXrayFromJson"`)):
		return LibXrayMethodRunXrayFromJson, true
	case bytes.Equal(valSlice, []byte(`"importClientProfiles"`)):
		return LibXrayMethodImportClientProfiles, true
	case bytes.IndexByte(valSlice, '\\') >= 0:
		var s string
		if err := json.Unmarshal(valSlice, &s); err != nil {
			return "", false
		}
		return LibXrayMethod(s), true
	default:
		return "", true
	}
}

// payloadHasPolicyManifestKey scans a JSON object zero-copy to detect whether any top-level key
// matches or folds to "policymanifest" without scanning or copying its value bytes.
func payloadHasPolicyManifestKey(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return false
	}
	pos := skipJSONWS(trimmed, 1)
	if pos >= len(trimmed) || trimmed[pos] == '}' {
		return false
	}
	for {
		if pos >= len(trimmed) || trimmed[pos] != '"' {
			return false
		}
		keyStart := pos
		keyEnd, _, err := scanJSONString(trimmed, pos)
		if err != nil {
			return false
		}
		keyRaw := trimmed[keyStart:keyEnd]
		if bytes.Equal(keyRaw, []byte(`"policyManifest"`)) {
			return true
		}
		needsFoldCheck := bytes.IndexByte(keyRaw, '\\') >= 0 || len(keyRaw) == len(`"policyManifest"`)
		if !needsFoldCheck {
			for i := 1; i < len(keyRaw)-1; i++ {
				if keyRaw[i] >= 0x80 {
					needsFoldCheck = true
					break
				}
			}
		}
		if needsFoldCheck {
			var key string
			if json.Unmarshal(keyRaw, &key) == nil {
				if folded, _ := share.FoldJSONKey(key); folded == "policymanifest" {
					return true
				}
			}
		}
		pos = skipJSONWS(trimmed, keyEnd)
		if pos >= len(trimmed) || trimmed[pos] != ':' {
			return false
		}
		pos = skipJSONWS(trimmed, pos+1)
		_, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
		if err != nil {
			return false
		}
		pos = skipJSONWS(trimmed, valEnd)
		if pos >= len(trimmed) {
			return false
		}
		if trimmed[pos] == ',' {
			pos = skipJSONWS(trimmed, pos+1)
			continue
		}
		return false
	}
}

// scanPolicyInvokeEnvelope performs a zero-copy scan of Invoke's outer JSON envelope.
// When the request targets a policy method (or runXrayFromJson carrying policyManifest), it
// enforces closed outer keys (no duplicate, case/Unicode-folded, or unknown keys), explicit
// apiVersion == 1, and returns a zero-copy Payload slice so downstream policy decoders enforce
// MaxPolicyManifestBytes before any payload copy. Unrelated legacy requests return handled=false.
func scanPolicyInvokeEnvelope(src []byte) (LibXrayInvokeRequest, bool, error) {
	trimmed := bytes.TrimSpace(src)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return LibXrayInvokeRequest{}, false, nil
	}
	pos := skipJSONWS(trimmed, 1)
	if pos >= len(trimmed) || trimmed[pos] == '}' {
		return LibXrayInvokeRequest{}, false, nil
	}
	var (
		seenAPIVersion, seenMethod, seenPayload bool
		hasExactAPIVersion, apiVersionIsOne     bool
		apiVersionSpan                          []byte
		hasExactMethod                          bool
		method                                  LibXrayMethod
		payloadSlice                            json.RawMessage
		sawPolicyMethod                         bool
		sawRunXray                              bool
		sawPolicyManifest                       bool
		sawImportClientProfiles                 bool
		strictErr                               error
	)
	recordStrict := func(err error) {
		if strictErr == nil {
			strictErr = err
		}
	}
	syntaxFail := func() (LibXrayInvokeRequest, bool, error) {
		if sawPolicyMethod || (sawRunXray && sawPolicyManifest) {
			return LibXrayInvokeRequest{}, true, errInvalidPolicyEnvelope
		}
		if sawImportClientProfiles {
			return LibXrayInvokeRequest{}, true, errors.New("invalid client import payload")
		}
		return LibXrayInvokeRequest{}, false, nil
	}
	for {
		if pos >= len(trimmed) || trimmed[pos] != '"' {
			return syntaxFail()
		}
		keyStart := pos
		keyEnd, _, err := scanJSONString(trimmed, pos)
		if err != nil {
			return syntaxFail()
		}
		keyRaw := trimmed[keyStart:keyEnd]
		var (
			key       string
			folded    string
			ambiguous bool
		)
		switch {
		case bytes.Equal(keyRaw, []byte(`"apiVersion"`)):
			key, folded = "apiVersion", "apiversion"
		case bytes.Equal(keyRaw, []byte(`"method"`)):
			key, folded = "method", "method"
		case bytes.Equal(keyRaw, []byte(`"payload"`)):
			key, folded = "payload", "payload"
		default:
			if err := json.Unmarshal(keyRaw, &key); err != nil {
				return syntaxFail()
			}
			folded, ambiguous = share.FoldJSONKey(key)
		}
		if ambiguous {
			recordStrict(fmt.Errorf("%w: ambiguous invoke envelope field", xray.ErrPolicyInvalid))
		}
		switch folded {
		case "apiversion":
			if seenAPIVersion {
				recordStrict(fmt.Errorf("%w: duplicate invoke envelope field", xray.ErrPolicyInvalid))
			}
			seenAPIVersion = true
			if key != "apiVersion" {
				recordStrict(fmt.Errorf("%w: unknown invoke envelope field", xray.ErrPolicyInvalid))
			}
		case "method":
			if seenMethod {
				recordStrict(fmt.Errorf("%w: duplicate invoke envelope field", xray.ErrPolicyInvalid))
			}
			seenMethod = true
			if key != "method" {
				recordStrict(fmt.Errorf("%w: unknown invoke envelope field", xray.ErrPolicyInvalid))
			}
		case "payload":
			if seenPayload {
				recordStrict(fmt.Errorf("%w: duplicate invoke envelope field", xray.ErrPolicyInvalid))
			}
			seenPayload = true
			if key != "payload" {
				recordStrict(fmt.Errorf("%w: unknown invoke envelope field", xray.ErrPolicyInvalid))
			}
		default:
			recordStrict(fmt.Errorf("%w: unknown invoke envelope field", xray.ErrPolicyInvalid))
		}

		pos = skipJSONWS(trimmed, keyEnd)
		if pos >= len(trimmed) || trimmed[pos] != ':' {
			return syntaxFail()
		}
		pos = skipJSONWS(trimmed, pos+1)
		if pos >= len(trimmed) {
			return syntaxFail()
		}
		valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
		if err != nil {
			if errors.Is(err, errJSONNestingDepthExceeded) {
				return LibXrayInvokeRequest{}, true, err
			}
			return syntaxFail()
		}
		valSlice := trimmed[valStart:valEnd]
		switch folded {
		case "apiversion":
			if key == "apiVersion" {
				hasExactAPIVersion = true
				apiVersionSpan = valSlice
				apiVersionIsOne = bytes.Equal(valSlice, []byte("1"))
			}
		case "method":
			if m, ok := decodeInvokeMethodSpan(valSlice); ok {
				if isStrictPolicyMethod(m) {
					sawPolicyMethod = true
				} else if m == LibXrayMethodRunXrayFromJson {
					sawRunXray = true
				} else if m == LibXrayMethodImportClientProfiles {
					sawImportClientProfiles = true
				}
				if key == "method" {
					hasExactMethod = true
					method = m
				}
			}
		case "payload":
			if !sawPolicyMethod && payloadHasPolicyManifestKey(valSlice) {
				sawPolicyManifest = true
			}
			if key == "payload" {
				payloadSlice = valSlice
			}
		}

		pos = skipJSONWS(trimmed, valEnd)
		if pos >= len(trimmed) {
			return syntaxFail()
		}
		if trimmed[pos] == ',' {
			pos = skipJSONWS(trimmed, pos+1)
			continue
		}
		if trimmed[pos] == '}' {
			if skipJSONWS(trimmed, pos+1) != len(trimmed) {
				recordStrict(errTrailingPolicyEnvelope)
			}
			break
		}
		return syntaxFail()
	}

	if !sawPolicyMethod && !(sawRunXray && sawPolicyManifest) && !sawImportClientProfiles {
		return LibXrayInvokeRequest{}, false, nil
	}
	if sawImportClientProfiles && !sawPolicyMethod && !(sawRunXray && sawPolicyManifest) {
		if strictErr != nil || !hasExactMethod {
			return LibXrayInvokeRequest{}, true, errors.New("invalid client import payload")
		}
		apiVersion := 0
		if hasExactAPIVersion {
			v, ok := parseStrictIntToken(string(apiVersionSpan))
			if !ok {
				return LibXrayInvokeRequest{}, true, errors.New("invalid client import payload")
			}
			if v != 0 && v != 1 {
				return LibXrayInvokeRequest{}, true, errors.New("unsupported apiVersion")
			}
			apiVersion = int(v)
		}
		return LibXrayInvokeRequest{
			APIVersion: apiVersion,
			Method:     method,
			Payload:    payloadSlice,
		}, true, nil
	}
	if strictErr != nil {
		return LibXrayInvokeRequest{}, true, strictErr
	}
	if !hasExactAPIVersion || !apiVersionIsOne {
		return LibXrayInvokeRequest{}, true, errUnsupportedPolicyAPIVersion
	}
	if !hasExactMethod {
		return LibXrayInvokeRequest{}, true, errInvalidPolicyEnvelope
	}
	return LibXrayInvokeRequest{
		APIVersion: 1,
		Method:     method,
		Payload:    payloadSlice,
	}, true, nil
}

// scanStrictJSONObject walks a closed top-level JSON object zero-copy, rejecting duplicate,
// case-folded, or Unicode-folded keys and trailing tokens while delegating each value span to onField.
func scanStrictJSONObject(trimmed []byte, fieldLabel string, invalidErr, trailingErr error, onField func(key string, valPos int) (int, error)) error {
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return invalidErr
	}
	pos := skipJSONWS(trimmed, 1)
	if pos >= len(trimmed) {
		return invalidErr
	}
	if trimmed[pos] == '}' {
		if skipJSONWS(trimmed, pos+1) != len(trimmed) {
			return trailingErr
		}
		return nil
	}
	seen := map[string]bool{}
	for {
		if pos >= len(trimmed) || trimmed[pos] != '"' {
			return invalidErr
		}
		keyStart := pos
		keyEnd, _, err := scanJSONString(trimmed, pos)
		if err != nil {
			return invalidErr
		}
		var key string
		if err := json.Unmarshal(trimmed[keyStart:keyEnd], &key); err != nil {
			return invalidErr
		}
		folded, ambiguous := share.FoldJSONKey(key)
		if seen[folded] || ambiguous {
			return fmt.Errorf("%w: duplicate or ambiguous %s field", xray.ErrPolicyInvalid, fieldLabel)
		}
		seen[folded] = true
		pos = skipJSONWS(trimmed, keyEnd)
		if pos >= len(trimmed) || trimmed[pos] != ':' {
			return invalidErr
		}
		pos = skipJSONWS(trimmed, pos+1)
		if pos >= len(trimmed) {
			return invalidErr
		}
		pos, err = onField(key, pos)
		if err != nil {
			return err
		}
		pos = skipJSONWS(trimmed, pos)
		if pos >= len(trimmed) {
			return invalidErr
		}
		if trimmed[pos] == ',' {
			pos = skipJSONWS(trimmed, pos+1)
			continue
		}
		if trimmed[pos] == '}' {
			if skipJSONWS(trimmed, pos+1) != len(trimmed) {
				return trailingErr
			}
			return nil
		}
		return invalidErr
	}
}

// decodeRunXrayFromJSONPayload decodes runXrayFromJson's top-level payload strictly: rejecting
// duplicate, case-folded, Unicode-folded, or unknown keys, trailing tokens, explicit null
// policyManifest values, and oversized policyManifest payloads (enforced during scanning before
// copying or decoding the manifest) while preserving existing elarni-core passthrough options.
func decodeRunXrayFromJSONPayload(payload json.RawMessage) (RunXrayFromJSONRequest, bool, error) {
	var request RunXrayFromJSONRequest
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return request, false, nil
	}
	var (
		hasPolicyManifest  bool
		configSpan         []byte
		failoverSpan       []byte
		policyFallbackSpan []byte
		policyLatencySpan  []byte
	)
	err := scanStrictJSONObject(trimmed, "runXrayFromJson", errInvalidRunXrayPayload,
		errTrailingRunXrayPayload,
		func(key string, pos int) (int, error) {
			switch key {
			case "configJSON":
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				valSlice := trimmed[valStart:valEnd]
				if bytes.Equal(valSlice, []byte("null")) {
					return pos, errors.New("invalid runXrayFromJson configJSON")
				}
				configSpan = valSlice
				return valEnd, nil
			case "failover":
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				valSlice := trimmed[valStart:valEnd]
				if !bytes.Equal(valSlice, []byte("null")) {
					failoverSpan = valSlice
				}
				return valEnd, nil
			case "policyManifest":
				hasPolicyManifest = true
				if trimmed[pos] != '{' {
					return pos, fmt.Errorf("%w: policyManifest must be a JSON object", xray.ErrPolicyInvalid)
				}
				valStart, valEnd, exceeded, err := scanJSONValueSpan(trimmed, pos, xray.MaxPolicyManifestBytes)
				if exceeded {
					return pos, fmt.Errorf("%w: %w: manifest exceeds %d bytes",
						xray.ErrPolicyInvalid, xray.ErrPolicyManifestOversized, xray.MaxPolicyManifestBytes)
				}
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				request.PolicyManifest = trimmed[valStart:valEnd]
				return valEnd, nil
			case "policyFallback":
				if trimmed[pos] != '{' {
					return pos, fmt.Errorf("%w: policyFallback must be a JSON object", xray.ErrPolicyInvalid)
				}
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				policyFallbackSpan = trimmed[valStart:valEnd]
				return valEnd, nil
			case "policyLatency":
				if trimmed[pos] != '{' {
					return pos, fmt.Errorf("%w: policyLatency must be a JSON object", xray.ErrPolicyInvalid)
				}
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				policyLatencySpan = trimmed[valStart:valEnd]
				return valEnd, nil
			case "memoryLimitMB", "logLevel", "streamMetrics", "recordDiagnostics", "assetRevision", "reuseSession":
				// Wrapper options consumed by cmd/elarni-core before forwarding to InvokeRequest.
				_, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, errInvalidRunXrayPayload
				}
				return valEnd, nil
			default:
				return pos, fmt.Errorf("%w: unknown runXrayFromJson field", xray.ErrPolicyInvalid)
			}
		})
	if err != nil {
		return request, false, err
	}
	if len(configSpan) > 0 {
		if err := json.Unmarshal(configSpan, &request.ConfigJSON); err != nil {
			return request, false, err
		}
	}
	if len(failoverSpan) > 0 {
		var spec xray.FailoverSpec
		if err := json.Unmarshal(failoverSpan, &spec); err != nil {
			return request, false, err
		}
		request.Failover = &spec
	}
	if len(policyFallbackSpan) > 0 {
		targets, transfers, err := decodePolicyProbeSpec(policyFallbackSpan, "policyFallback")
		if err != nil {
			return request, false, err
		}
		request.PolicyFallback = &xray.PolicyFallbackSpec{Targets: targets, Transfers: transfers}
	}
	if len(policyLatencySpan) > 0 {
		targets, transfers, err := decodePolicyProbeSpec(policyLatencySpan, "policyLatency")
		if err != nil {
			return request, false, err
		}
		request.PolicyLatency = &xray.PolicyLatencySpec{Targets: targets, Transfers: transfers}
	}
	return request, hasPolicyManifest, nil
}

func decodePolicyProbeSpec(raw []byte, label string) ([]xray.FailoverTarget, []xray.FailoverTarget, error) {
	var targets, transfers []xray.FailoverTarget
	trimmed := bytes.TrimSpace(raw)
	invalidErr := fmt.Errorf("%w: invalid %s", xray.ErrPolicyInvalid, label)
	trailingErr := fmt.Errorf("%w: unexpected trailing token in %s", xray.ErrPolicyInvalid, label)
	decodeTargets := func(arr []byte) ([]xray.FailoverTarget, error) {
		var elems []json.RawMessage
		if err := json.Unmarshal(arr, &elems); err != nil {
			return nil, invalidErr
		}
		out := make([]xray.FailoverTarget, 0, len(elems))
		for _, elem := range elems {
			var target xray.FailoverTarget
			var hasURL bool
			elemTrimmed := bytes.TrimSpace(elem)
			if err := scanStrictJSONObject(elemTrimmed, label+" target", invalidErr, trailingErr, func(key string, pos int) (int, error) {
				if key != "url" {
					return pos, fmt.Errorf("%w: unknown %s target field", xray.ErrPolicyInvalid, label)
				}
				valStart, valEnd, _, err := scanJSONValueSpan(elemTrimmed, pos, 0)
				if err != nil || valStart >= valEnd || elemTrimmed[valStart] != '"' {
					return pos, invalidErr
				}
				if err := json.Unmarshal(elemTrimmed[valStart:valEnd], &target.URL); err != nil {
					return pos, invalidErr
				}
				hasURL = true
				return valEnd, nil
			}); err != nil {
				return nil, err
			}
			if !hasURL {
				return nil, invalidErr
			}
			out = append(out, target)
		}
		return out, nil
	}
	err := scanStrictJSONObject(trimmed, label, invalidErr, trailingErr, func(key string, pos int) (int, error) {
		switch key {
		case "targets", "transfers":
			if trimmed[pos] != '[' {
				return pos, invalidErr
			}
			valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
			if err != nil {
				return pos, invalidErr
			}
			parsed, err := decodeTargets(trimmed[valStart:valEnd])
			if err != nil {
				return pos, err
			}
			if key == "targets" {
				targets = parsed
			} else {
				transfers = parsed
			}
			return valEnd, nil
		default:
			return pos, fmt.Errorf("%w: unknown %s field", xray.ErrPolicyInvalid, label)
		}
	})
	if err != nil {
		return nil, nil, err
	}
	return targets, transfers, nil
}

func skipJSONWS(src []byte, pos int) int {
	for pos < len(src) {
		switch src[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func scanJSONValueSpan(src []byte, start int, maxLen int) (int, int, bool, error) {
	window := src
	hasLimit := false
	if maxLen > 0 && start+maxLen < len(src) {
		window = src[:start+maxLen]
		hasLimit = true
	}
	end, truncated, err := scanJSONValue(window, start, 0)
	if err != nil {
		if truncated && hasLimit {
			return start, end, true, nil
		}
		return start, end, false, err
	}
	return start, end, false, nil
}

func scanJSONValue(window []byte, pos int, depth int) (int, bool, error) {
	if depth > maxRunXrayJSONDepth {
		return pos, false, errJSONNestingDepthExceeded
	}
	if pos >= len(window) {
		return pos, true, io.ErrUnexpectedEOF
	}
	switch window[pos] {
	case '{':
		if depth >= maxRunXrayJSONDepth {
			return pos, false, errJSONNestingDepthExceeded
		}
		pos = skipJSONWS(window, pos+1)
		if pos >= len(window) {
			return pos, true, io.ErrUnexpectedEOF
		}
		if window[pos] == '}' {
			return pos + 1, false, nil
		}
		for {
			if window[pos] != '"' {
				return pos, false, errInvalidRunXrayPayload
			}
			var (
				truncated bool
				err       error
			)
			pos, truncated, err = scanJSONString(window, pos)
			if err != nil {
				return pos, truncated, err
			}
			pos = skipJSONWS(window, pos)
			if pos >= len(window) {
				return pos, true, io.ErrUnexpectedEOF
			}
			if window[pos] != ':' {
				return pos, false, errInvalidRunXrayPayload
			}
			pos = skipJSONWS(window, pos+1)
			pos, truncated, err = scanJSONValue(window, pos, depth+1)
			if err != nil {
				return pos, truncated, err
			}
			pos = skipJSONWS(window, pos)
			if pos >= len(window) {
				return pos, true, io.ErrUnexpectedEOF
			}
			if window[pos] == ',' {
				pos = skipJSONWS(window, pos+1)
				if pos >= len(window) {
					return pos, true, io.ErrUnexpectedEOF
				}
				continue
			}
			if window[pos] == '}' {
				return pos + 1, false, nil
			}
			return pos, false, errInvalidRunXrayPayload
		}
	case '[':
		if depth >= maxRunXrayJSONDepth {
			return pos, false, errJSONNestingDepthExceeded
		}
		pos = skipJSONWS(window, pos+1)
		if pos >= len(window) {
			return pos, true, io.ErrUnexpectedEOF
		}
		if window[pos] == ']' {
			return pos + 1, false, nil
		}
		for {
			var (
				truncated bool
				err       error
			)
			pos, truncated, err = scanJSONValue(window, pos, depth+1)
			if err != nil {
				return pos, truncated, err
			}
			pos = skipJSONWS(window, pos)
			if pos >= len(window) {
				return pos, true, io.ErrUnexpectedEOF
			}
			if window[pos] == ',' {
				pos = skipJSONWS(window, pos+1)
				if pos >= len(window) {
					return pos, true, io.ErrUnexpectedEOF
				}
				continue
			}
			if window[pos] == ']' {
				return pos + 1, false, nil
			}
			return pos, false, errInvalidRunXrayPayload
		}
	case '"':
		return scanJSONString(window, pos)
	case 't':
		return scanJSONLiteral(window, pos, "true")
	case 'f':
		return scanJSONLiteral(window, pos, "false")
	case 'n':
		return scanJSONLiteral(window, pos, "null")
	default:
		if window[pos] == '-' || (window[pos] >= '0' && window[pos] <= '9') {
			return scanJSONNumber(window, pos)
		}
		return pos, false, errInvalidRunXrayPayload
	}
}

func scanJSONString(window []byte, pos int) (int, bool, error) {
	if pos >= len(window) || window[pos] != '"' {
		return pos, pos >= len(window), errInvalidRunXrayPayload
	}
	pos++
	for pos < len(window) {
		c := window[pos]
		if c == '"' {
			return pos + 1, false, nil
		}
		if c < 0x20 {
			return pos, false, errInvalidRunXrayPayload
		}
		if c == '\\' {
			pos++
			if pos >= len(window) {
				return pos, true, io.ErrUnexpectedEOF
			}
			switch window[pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				pos++
			case 'u':
				for i := 1; i <= 4; i++ {
					if pos+i >= len(window) {
						return pos + i, true, io.ErrUnexpectedEOF
					}
					if !isASCIIHex(window[pos+i]) {
						return pos + i, false, errInvalidRunXrayPayload
					}
				}
				pos += 5
			default:
				return pos, false, errInvalidRunXrayPayload
			}
			continue
		}
		pos++
	}
	return pos, true, io.ErrUnexpectedEOF
}

func scanJSONLiteral(window []byte, pos int, lit string) (int, bool, error) {
	for i := 0; i < len(lit); i++ {
		if pos+i >= len(window) {
			return pos + i, true, io.ErrUnexpectedEOF
		}
		if window[pos+i] != lit[i] {
			return pos + i, false, errInvalidRunXrayPayload
		}
	}
	return pos + len(lit), false, nil
}

func scanJSONNumber(window []byte, pos int) (int, bool, error) {
	if pos < len(window) && window[pos] == '-' {
		pos++
		if pos >= len(window) {
			return pos, true, io.ErrUnexpectedEOF
		}
	}
	if window[pos] == '0' {
		pos++
	} else if window[pos] >= '1' && window[pos] <= '9' {
		pos++
		for pos < len(window) && window[pos] >= '0' && window[pos] <= '9' {
			pos++
		}
	} else {
		return pos, false, errInvalidRunXrayPayload
	}
	if pos < len(window) && window[pos] == '.' {
		pos++
		if pos >= len(window) {
			return pos, true, io.ErrUnexpectedEOF
		}
		if window[pos] < '0' || window[pos] > '9' {
			return pos, false, errInvalidRunXrayPayload
		}
		for pos < len(window) && window[pos] >= '0' && window[pos] <= '9' {
			pos++
		}
	}
	if pos < len(window) && (window[pos] == 'e' || window[pos] == 'E') {
		pos++
		if pos >= len(window) {
			return pos, true, io.ErrUnexpectedEOF
		}
		if window[pos] == '+' || window[pos] == '-' {
			pos++
			if pos >= len(window) {
				return pos, true, io.ErrUnexpectedEOF
			}
		}
		if window[pos] < '0' || window[pos] > '9' {
			return pos, false, errInvalidRunXrayPayload
		}
		for pos < len(window) && window[pos] >= '0' && window[pos] <= '9' {
			pos++
		}
	}
	return pos, false, nil
}

func isASCIIHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func validateEmptyPolicyPayload(payload json.RawMessage, method string) error {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if len(trimmed) > 1024 {
		return fmt.Errorf("%w: %s accepts no payload fields", xray.ErrPolicyInvalid, method)
	}
	val, err := share.DecodeStrictJSONNumbers(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid JSON payload", xray.ErrPolicyInvalid)
	}
	obj, ok := val.(map[string]any)
	if !ok || len(obj) != 0 {
		return fmt.Errorf("%w: %s accepts no payload fields", xray.ErrPolicyInvalid, method)
	}
	return nil
}

func invokePolicyCapabilities(payload json.RawMessage) string {
	if err := validateEmptyPolicyPayload(payload, string(LibXrayMethodPolicyCapabilities)); err != nil {
		return encodeInvokeResponse(nil, err)
	}
	caps := CurrentReleasePolicyCapabilities()
	return encodeInvokeResponse(&caps, nil)
}

func invokeReadPolicyGroups(payload json.RawMessage) string {
	if err := validateEmptyPolicyPayload(payload, string(LibXrayMethodReadPolicyGroups)); err != nil {
		return encodeInvokeResponse(nil, err)
	}
	snap, err := xray.ReadPolicyGroups()
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&snap, nil)
}

func invokeSelectPolicyMember(payload json.RawMessage) string {
	if CurrentReleasePolicyCapabilities().Selection < 1 {
		return encodeInvokeResponse(nil, fmt.Errorf("%w: policy group selection disabled in this release stage", xray.ErrPolicyRuntimeUnsupported))
	}
	req, err := xray.DecodePolicySelectRequest(payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	snap, err := xray.SelectPolicyMember(req)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&snap, nil)
}

func invokeReloadRoutingWithPolicy(payload json.RawMessage) string {
	req, err := decodeReloadRoutingWithPolicyPayload(payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	snap, err := xray.ReloadRoutingWithPolicy(req.ConfigJSON, req.PolicyManifest, req.Session, req.ExpectedRevision)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&snap, nil)
}

func invokeReserveProbeStart(payload json.RawMessage) string {
	req, err := xray.DecodeProbeReserveRequest(payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	res, err := xray.ReserveProbeStart(context.Background(), req)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&res, nil)
}

func invokeReleaseProbeStart(payload json.RawMessage) string {
	req, err := xray.DecodeProbeReleaseRequest(payload)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	res, err := xray.ReleaseProbeStart(req)
	if err != nil {
		return encodeInvokeResponse(nil, err)
	}
	return encodeInvokeResponse(&res, nil)
}

func sanitizeBackupInvokeErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, share.ErrInvalidBackupPassword):
		return share.ErrInvalidBackupPassword
	case errors.Is(err, share.ErrUnsupportedPolicyGroupImport):
		return share.ErrUnsupportedPolicyGroupImport
	case errors.Is(err, share.ErrInvalidElarniGroups):
		return share.ErrInvalidElarniGroups
	case err.Error() == "backup_failed":
		return errors.New("backup_failed")
	default:
		return share.ErrInvalidBackup
	}
}

func invokeCatalogBackupV2(method LibXrayMethod, payload json.RawMessage) string {
	trimmed := bytes.TrimSpace(payload)
	var (
		catalogSpan                  json.RawMessage
		text, password               string
		hasCatalog, hasText, hasPass bool
		remapIDs                     bool
		opts                         share.BackupOptions
	)
	scanString := func(pos, limit int, dst *string) (int, error) {
		if trimmed[pos] != '"' {
			return pos, share.ErrInvalidBackup
		}
		s, e, exceeded, err := scanJSONValueSpan(trimmed, pos, limit)
		if err != nil || exceeded || json.Unmarshal(trimmed[s:e], dst) != nil {
			return pos, share.ErrInvalidBackup
		}
		return e, nil
	}
	scanBool := func(pos int, dst *bool) (int, error) {
		s, e, _, err := scanJSONValueSpan(trimmed, pos, 8)
		if err != nil || (string(trimmed[s:e]) != "true" && string(trimmed[s:e]) != "false") {
			return pos, share.ErrInvalidBackup
		}
		*dst = trimmed[s] == 't'
		return e, nil
	}
	err := scanStrictJSONObject(trimmed, string(method), share.ErrInvalidBackup, share.ErrInvalidBackup,
		func(key string, pos int) (int, error) {
			switch key {
			case "catalog":
				if method == LibXrayMethodOpenCatalogBackupV2 || trimmed[pos] != '{' {
					return pos, share.ErrInvalidBackup
				}
				s, e, exceeded, err := scanJSONValueSpan(trimmed, pos, 8*1024*1024)
				if err != nil || exceeded {
					return pos, share.ErrInvalidBackup
				}
				catalogSpan, hasCatalog = trimmed[s:e], true
				return e, nil
			case "text":
				if method != LibXrayMethodOpenCatalogBackupV2 {
					return pos, share.ErrInvalidBackup
				}
				hasText = true
				return scanString(pos, 13*1024*1024, &text)
			case "password":
				if method != LibXrayMethodSealCatalogBackupV2 && method != LibXrayMethodOpenCatalogBackupV2 {
					return pos, share.ErrInvalidBackup
				}
				hasPass = true
				return scanString(pos, 8192, &password)
			case "remapIds":
				if method != LibXrayMethodOpenCatalogBackupV2 && method != LibXrayMethodValidateCatalogBackupV2 {
					return pos, share.ErrInvalidBackup
				}
				return scanBool(pos, &remapIDs)
			case "policyGroupImportVersion":
				s, e, exceeded, err := scanJSONValueSpan(trimmed, pos, 32)
				if err != nil || exceeded {
					return pos, share.ErrInvalidBackup
				}
				ver, ok := parseStrictIntToken(string(trimmed[s:e]))
				if !ok {
					return pos, share.ErrInvalidBackup
				}
				if ver != share.PolicyGroupImportDisabled && ver != share.PolicyGroupImportV1 {
					return pos, fmt.Errorf("%w: %d", share.ErrUnsupportedPolicyGroupImport, ver)
				}
				opts.PolicyGroupImportVersion = int(ver)
				return e, nil
			default:
				return pos, share.ErrInvalidBackup
			}
		})
	if err != nil {
		return encodeInvokeResponse(nil, sanitizeBackupInvokeErr(err))
	}
	if opts.PolicyGroupImportVersion > 0 && CurrentReleasePolicyCapabilities().ClashGroupImport < 1 {
		return encodeInvokeResponse(nil, share.ErrUnsupportedPolicyGroupImport)
	}
	replyV2 := func(cat *share.CatalogBackupV2) string {
		if !remapIDs {
			return encodeInvokeResponseNoEscape(map[string]any{"version": 2, "catalog": cat}, nil)
		}
		restored, err := share.RemapCatalogBackupV2(cat, opts, nil)
		if err != nil {
			return encodeInvokeResponseNoEscape(nil, sanitizeBackupInvokeErr(err))
		}
		return encodeInvokeResponseNoEscape(map[string]any{"version": 2, "catalog": restored.Catalog, "remap": restored.Remap, "repair": restored.Repair}, nil)
	}
	switch method {
	case LibXrayMethodSanitizeCatalogBackupV2:
		if !hasCatalog {
			return encodeInvokeResponseNoEscape(nil, share.ErrInvalidBackup)
		}
		res, err := share.SanitizeCatalogBackupV2(catalogSpan, opts)
		if err != nil {
			return encodeInvokeResponseNoEscape(nil, sanitizeBackupInvokeErr(err))
		}
		return encodeInvokeResponseNoEscape(map[string]any{"version": 2, "catalog": res.Catalog, "excluded": res.Excluded}, nil)
	case LibXrayMethodSealCatalogBackupV2:
		if !hasCatalog || !hasPass {
			return encodeInvokeResponseNoEscape(nil, share.ErrInvalidBackup)
		}
		res, err := share.ExportCatalogBackupV2(catalogSpan, password, opts)
		if err != nil {
			return encodeInvokeResponseNoEscape(nil, sanitizeBackupInvokeErr(err))
		}
		return encodeInvokeResponseNoEscape(res, nil)
	case LibXrayMethodOpenCatalogBackupV2:
		if !hasText || !hasPass {
			return encodeInvokeResponse(nil, share.ErrInvalidBackup)
		}
		opened, err := share.OpenCatalogBackupAny(text, password, opts)
		if err != nil {
			return encodeInvokeResponse(nil, sanitizeBackupInvokeErr(err))
		}
		if opened.Version == 1 {
			if remapIDs {
				return encodeInvokeResponse(nil, share.ErrInvalidBackup)
			}
			return encodeInvokeResponse(map[string]any{"version": 1, "catalog": opened.V1}, nil)
		}
		return replyV2(opened.V2)
	case LibXrayMethodValidateCatalogBackupV2:
		if !hasCatalog {
			return encodeInvokeResponse(nil, share.ErrInvalidBackup)
		}
		validated, err := share.ValidateCatalogBackupV2(catalogSpan, opts)
		if err != nil {
			return encodeInvokeResponse(nil, sanitizeBackupInvokeErr(err))
		}
		return replyV2(validated)
	default:
		return encodeInvokeResponse(nil, share.ErrInvalidBackup)
	}
}

// decodeReloadRoutingWithPolicyPayload strictly decodes reloadRoutingWithPolicy's closed payload
// using the zero-copy JSON scanner to enforce MaxPolicyManifestBytes before copying or decoding.
func decodeReloadRoutingWithPolicyPayload(payload json.RawMessage) (ReloadRoutingWithPolicyRequest, error) {
	var request ReloadRoutingWithPolicyRequest
	trimmed := bytes.TrimSpace(payload)
	var (
		hasConfig, hasManifest, hasSession, hasRevision bool
		configSpan, sessionSpan, revisionSpan           []byte
	)
	err := scanStrictJSONObject(trimmed, "reloadRoutingWithPolicy", errInvalidReloadPolicyPayload, errTrailingReloadPolicyPayload,
		func(key string, pos int) (int, error) {
			switch key {
			case "configJSON":
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil || valStart >= valEnd || trimmed[valStart] != '"' {
					return pos, fmt.Errorf("%w: configJSON must be a string", xray.ErrPolicyInvalid)
				}
				configSpan = trimmed[valStart:valEnd]
				hasConfig = true
				return valEnd, nil
			case "policyManifest":
				if trimmed[pos] != '{' {
					return pos, fmt.Errorf("%w: policyManifest must be a JSON object", xray.ErrPolicyInvalid)
				}
				valStart, valEnd, exceeded, err := scanJSONValueSpan(trimmed, pos, xray.MaxPolicyManifestBytes)
				if exceeded {
					return pos, fmt.Errorf("%w: %w: manifest exceeds %d bytes",
						xray.ErrPolicyInvalid, xray.ErrPolicyManifestOversized, xray.MaxPolicyManifestBytes)
				}
				if err != nil {
					return pos, fmt.Errorf("%w: invalid policyManifest", xray.ErrPolicyInvalid)
				}
				request.PolicyManifest = trimmed[valStart:valEnd]
				hasManifest = true
				return valEnd, nil
			case "session":
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil || valStart >= valEnd || trimmed[valStart] != '"' {
					return pos, fmt.Errorf("%w: session must be a string", xray.ErrPolicyInvalid)
				}
				sessionSpan = trimmed[valStart:valEnd]
				hasSession = true
				return valEnd, nil
			case "expectedRevision":
				valStart, valEnd, _, err := scanJSONValueSpan(trimmed, pos, 0)
				if err != nil {
					return pos, fmt.Errorf("%w: invalid expectedRevision", xray.ErrPolicyInvalid)
				}
				revisionSpan = trimmed[valStart:valEnd]
				hasRevision = true
				return valEnd, nil
			default:
				return pos, fmt.Errorf("%w: unknown reloadRoutingWithPolicy field", xray.ErrPolicyInvalid)
			}
		})
	if err != nil {
		return request, err
	}
	if !hasConfig || !hasManifest || !hasSession || !hasRevision {
		return request, fmt.Errorf("%w: reloadRoutingWithPolicy payload missing required fields", xray.ErrPolicyInvalid)
	}
	rev, err := parseStrictUint64Bytes(revisionSpan)
	if err != nil {
		return request, fmt.Errorf("%w: expectedRevision must be an unsigned integer", xray.ErrPolicyInvalid)
	}
	request.ExpectedRevision = rev
	if err := json.Unmarshal(sessionSpan, &request.Session); err != nil || request.Session == "" {
		return request, fmt.Errorf("%w: session must be a non-empty string", xray.ErrPolicyInvalid)
	}
	if err := json.Unmarshal(configSpan, &request.ConfigJSON); err != nil || request.ConfigJSON == "" {
		return request, fmt.Errorf("%w: configJSON must be a non-empty string", xray.ErrPolicyInvalid)
	}
	return request, nil
}

func parseStrictUint64Bytes(raw []byte) (uint64, error) {
	if len(raw) == 0 {
		return 0, errors.New("empty")
	}
	if len(raw) > 1 && raw[0] == '0' {
		return 0, errors.New("leading zero")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, errors.New("not unsigned integer")
		}
	}
	return strconv.ParseUint(string(raw), 10, 64)
}
