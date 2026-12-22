// libXray is an Xray wrapper focusing on improving the experience of Xray-core mobile development.
package libXray

import (
	"encoding/json"
	"github.com/xtls/libxray/nodep"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

type LibXrayMethod string

const (
	LibXrayMethodGetFreePorts                LibXrayMethod = "getFreePorts"
	LibXrayMethodCheckProcessRules           LibXrayMethod = "checkProcessRules"
	LibXrayMethodConvertShareLinksToXrayJson LibXrayMethod = "convertShareLinksToXrayJson"
	LibXrayMethodImportClientProfiles        LibXrayMethod = "importClientProfiles"
	LibXrayMethodNormalizeClientInput        LibXrayMethod = "normalizeClientInput"
	LibXrayMethodComposeServer               LibXrayMethod = "composeServer"
	LibXrayMethodClientQR                    LibXrayMethod = "clientQR"
	LibXrayMethodProfileHostMappings         LibXrayMethod = "profileHostMappings"
	LibXrayMethodConvertXrayJsonToShareLinks LibXrayMethod = "convertXrayJsonToShareLinks"
	LibXrayMethodCountGeoData                LibXrayMethod = "countGeoData"
	LibXrayMethodPing                        LibXrayMethod = "ping"
	LibXrayMethodPrepareProbe                LibXrayMethod = "prepareProbe"
	LibXrayMethodCancelProbe                 LibXrayMethod = "cancelProbe"
	LibXrayMethodReleaseProbe                LibXrayMethod = "releaseProbe"
	LibXrayMethodFetchSubscription           LibXrayMethod = "fetchSubscription"
	LibXrayMethodFetchResource               LibXrayMethod = "fetchResource"
	LibXrayMethodSubscriptionAccountInfo     LibXrayMethod = "subscriptionAccountInfo"
	LibXrayMethodCheckUpdate                 LibXrayMethod = "checkUpdate"
	LibXrayMethodDownloadUpdate              LibXrayMethod = "downloadUpdate"
	LibXrayMethodPrepareRoutingAssets        LibXrayMethod = "prepareRoutingAssets"
	LibXrayMethodRetireRoutingAssets         LibXrayMethod = "retireRoutingAssets"
	LibXrayMethodPrepareFetch                LibXrayMethod = "prepareFetch"
	LibXrayMethodCancelFetch                 LibXrayMethod = "cancelFetch"
	LibXrayMethodReleaseFetch                LibXrayMethod = "releaseFetch"
	LibXrayMethodRunXrayFromJson             LibXrayMethod = "runXrayFromJson"
	LibXrayMethodStopXray                    LibXrayMethod = "stopXray"
	LibXrayMethodXrayVersion                 LibXrayMethod = "xrayVersion"
	LibXrayMethodGetXrayState                LibXrayMethod = "getXrayState"
	LibXrayMethodSetMemoryLimit              LibXrayMethod = "setMemoryLimit"
	LibXrayMethodGetRuntimeMetrics           LibXrayMethod = "getRuntimeMetrics"
	LibXrayMethodSetLogLevel                 LibXrayMethod = "setLogLevel"
	LibXrayMethodReadLogs                    LibXrayMethod = "readLogs"
	LibXrayMethodReadConnections             LibXrayMethod = "readConnections"
	LibXrayMethodMoveOpenedConnections       LibXrayMethod = "moveOpenedConnections"
	LibXrayMethodSocketPathChanged           LibXrayMethod = "socketPathChanged"
	LibXrayMethodReadFailover                LibXrayMethod = "readFailover"
	LibXrayMethodRestoreFailover             LibXrayMethod = "restoreFailover"
	LibXrayMethodPolicyCapabilities          LibXrayMethod = "policyCapabilities"
	LibXrayMethodReadPolicyGroups            LibXrayMethod = "readPolicyGroups"
	LibXrayMethodSelectPolicyMember          LibXrayMethod = "selectPolicyMember"
	LibXrayMethodCheckPolicyGroup            LibXrayMethod = "checkPolicyGroup"
	LibXrayMethodReloadRoutingWithPolicy     LibXrayMethod = "reloadRoutingWithPolicy"
	LibXrayMethodReserveProbeStart           LibXrayMethod = "reserveProbeStart"
	LibXrayMethodReleaseProbeStart           LibXrayMethod = "releaseProbeStart"
)

type LibXrayInvokeRequest struct {
	APIVersion int             `json:"apiVersion,omitempty"`
	Method     LibXrayMethod   `json:"method,omitempty"`
	Payload    json.RawMessage `json:"payload,omitempty"`
}

// ComposeServerRequest is New server's form (Fields) or, without it, its advanced Text.
type ComposeServerRequest struct {
	Fields *share.ServerFields `json:"fields,omitempty"`
	Text   string              `json:"text,omitempty"`
}

type SetMemoryLimitRequest struct {
	Bytes int64 `json:"bytes"`
}

type SetLogLevelRequest struct {
	Level string `json:"level"`
}

type ReadLogsRequest struct {
	After int64 `json:"after"`
}

// ReadConnectionsRequest names the list a reader holds: its epoch and newest seq.
type ReadConnectionsRequest struct {
	Epoch int64  `json:"epoch"`
	After uint64 `json:"after"`
}

// MoveOpenedConnectionsRequest names the tunnel's own address ranges, such as "192.0.2.0/30".
type MoveOpenedConnectionsRequest struct {
	Tunnel []string `json:"tunnel"`
}

type MoveOpenedConnectionsResponse struct {
	Reset int `json:"reset"`
	Kept  int `json:"kept"`
}

type SetMemoryLimitResponse struct {
	PreviousBytes int64 `json:"previousBytes"`
}

type GetFreePortsRequest struct {
	Count int `json:"count,omitempty"`
}

type GetFreePortsResponse struct {
	Ports []int `json:"ports,omitempty"`
}

type ConvertShareLinksToXrayJsonRequest struct {
	Text string `json:"text,omitempty"`
}

type ClientImportRequest struct {
	Text             string            `json:"text"`
	SourceURL        string            `json:"sourceURL,omitempty"`
	MigrationHeaders map[string]string `json:"migrationHeaders,omitempty"`
	// Headers are the feed's headers as fetchSubscription returned them; the reply then reads what
	// the provider said (provider) and takes the move hints from them when migrationHeaders is absent.
	Headers map[string]string `json:"headers,omitempty"`
	// PolicyGroupImportVersion is the trusted host capability for importing supported automatic
	// Clash policy groups (0 = select-only default, 1 = parse fallback/url-test into provider-local
	// DTOs). Must never be populated from untrusted YAML, JSON, headers, or provider directives.
	PolicyGroupImportVersion int `json:"policyGroupImportVersion,omitempty"`
	// AllowBuiltinProbeSubstitution records explicit caller consent to substitute Elarni's approved
	// built-in checks when a Clash fallback/url-test group specifies a custom probe URL.
	AllowBuiltinProbeSubstitution bool `json:"allowBuiltinProbeSubstitution,omitempty"`
}

type ConvertXrayJsonToShareLinksRequest struct {
	XrayJson string `json:"xrayJson,omitempty"`
}

type ConvertXrayJsonToShareLinksResponse struct {
	Links string `json:"links,omitempty"`
}

type CountGeoDataRequest struct {
	Name    string `json:"name,omitempty"`
	GeoType string `json:"geoType,omitempty"`
	DatDir  string `json:"datDir,omitempty"`
}

type PingRequest struct {
	AndroidAssetDirectory *string `json:"androidAssetDirectory,omitempty"`
	OperationID           string  `json:"operationId,omitempty"`
	ConfigJSON            string  `json:"configJSON,omitempty"`
	Timeout               int     `json:"timeout,omitempty"`
	URL                   string  `json:"url,omitempty"`
	Proxy                 string  `json:"proxy,omitempty"`
	Method                string  `json:"method,omitempty"`
	Mode                  string  `json:"mode,omitempty"`
	DiagnosticVariant     string  `json:"diagnosticVariant,omitempty"`
	ExpectedStatus        int     `json:"expectedStatus,omitempty"`
	ExpectedBody          *string `json:"expectedBody,omitempty"`
	PacketPath            bool    `json:"packetPath,omitempty"`
	RunningCore           bool    `json:"runningCore,omitempty"`
	// OutboundTag, for a running-core probe or transfer check only, is the outbound it goes
	// through whatever the routing rules say; a core with an XDNS outbound takes no check without it.
	OutboundTag string `json:"outboundTag,omitempty"`
	// Trace reads Cloudflare's /cdn-cgi/trace at URL to name the server's exit.
	Trace bool `json:"trace,omitempty"`
	// Transfer runs a transfer check instead of a latency probe: a GET of a large body at URL over one
	// connection. Timeout is then its total limit; TransferIdleMs (default 4,000) how long the body may
	// send nothing once the answer started.
	Transfer       bool `json:"transfer,omitempty"`
	TransferIdleMs int  `json:"transferIdleMs,omitempty"`
	// Samples, from 1 to 5, times that many requests over one connection after a warm-up
	// request instead of measuring as Mode does: one handshake to the server for them all.
	Samples int `json:"samples,omitempty"`
}

type PingResponse struct {
	Delay       int64                  `json:"delay"`
	Diagnostics *xray.ProbeDiagnostics `json:"diagnostics,omitempty"`
	Exit        *nodep.Exit            `json:"exit,omitempty"`
	// A transfer check's verdict (ok, stalled or inconclusive) and the body bytes it received.
	Verdict       string `json:"verdict,omitempty"`
	TransferBytes int64  `json:"transferBytes,omitempty"`
	// Delays are the samples available on the one connection; Delay is their median.
	Delays []int64 `json:"delays,omitempty"`
}

type RunXrayFromJSONRequest struct {
	ConfigJSON string `json:"configJSON,omitempty"`
	// The servers the core changes between by itself (xray/failover.go); none without it.
	Failover *xray.FailoverSpec `json:"failover,omitempty"`
	// PolicyManifest is the trusted compiled policy manifest to validate and install
	// strictly before opening listeners (xray/policy.go). Omit when no policy is active.
	PolicyManifest json.RawMessage `json:"policyManifest,omitempty"`
	// PolicyFallback configures probe targets and optional 96,000-byte transfer URLs for
	// installed PolicyStrategyFallback groups (xray/policy_fallback.go).
	PolicyFallback *xray.PolicyFallbackSpec `json:"policyFallback,omitempty"`
	// PolicyLatency configures probe targets and optional 96,000-byte transfer URLs for
	// installed PolicyStrategyURLTest groups (xray/policy_latency.go).
	PolicyLatency *xray.PolicyLatencySpec `json:"policyLatency,omitempty"`
}

// ReloadRoutingWithPolicyRequest carries a compiled config, its paired PolicyManifest, and the
// expected active policy session and revision for an atomic live routing reload.
type ReloadRoutingWithPolicyRequest struct {
	ConfigJSON       string          `json:"configJSON"`
	PolicyManifest   json.RawMessage `json:"policyManifest"`
	Session          string          `json:"session"`
	ExpectedRevision *uint64         `json:"expectedRevision"`
}

// RestoreFailoverRequest is the outbounds of missing servers (xray.RestoreFailover), under the
// restoreToken of the failover status the host's lookups were made for.
type RestoreFailoverRequest struct {
	RestoreToken string            `json:"restoreToken"`
	Outbounds    []json.RawMessage `json:"outbounds"`
}

// ReadFailoverResponse is the selector of the running core; Running is false without one.
type ReadFailoverResponse struct {
	Running bool                 `json:"running"`
	Status  *xray.FailoverStatus `json:"status,omitempty"`
}

type XrayVersionResponse struct {
	Version string `json:"version,omitempty"`
}

type GetXrayStateResponse struct {
	Running             bool `json:"running"`
	SupportsOutboundTag bool `json:"supportsOutboundTag,omitempty"`
}
