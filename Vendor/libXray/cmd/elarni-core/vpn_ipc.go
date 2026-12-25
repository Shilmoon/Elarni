package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

// vpnRequest is the broker's JSON payload for starting or reloading a privileged desktop VPN tunnel.
type vpnRequest struct {
	Config            string                    `json:"configJSON"`
	AssetRevision     string                    `json:"assetRevision"`
	MemoryLimitMB     int                       `json:"memoryLimitMB"`
	StreamMetrics     bool                      `json:"streamMetrics"`
	LogLevel          string                    `json:"logLevel"`
	ReuseSession      bool                      `json:"reuseSession"`
	TCPMaxConnections int                       `json:"tcpMaxConnections"`
	UDPMaxConnections int                       `json:"udpMaxConnections"`
	RoutePolicy       *share.WindowsRoutePolicy `json:"routePolicy"`
	RecordDiagnostics bool                      `json:"recordDiagnostics"`
	// The servers the core changes between by itself (failover.go); none without it.
	Failover *xray.FailoverSpec `json:"failover,omitempty"`
	// A reload's: the failover status's restoreToken its missing servers were looked up under.
	RestoreToken     string                   `json:"restoreToken,omitempty"`
	PolicyManifest   json.RawMessage          `json:"policyManifest,omitempty"`
	PolicyFallback   *xray.PolicyFallbackSpec `json:"policyFallback,omitempty"`
	PolicyLatency    *xray.PolicyLatencySpec  `json:"policyLatency,omitempty"`
	PolicySession    string                   `json:"policySession,omitempty"`
	ExpectedRevision uint64                   `json:"expectedRevision,omitempty"`
}

// vpnReplyBase holds the reply and event fields shared by the privileged Linux and Windows VPN
// helpers. Platform replies embed it anonymously so the wire JSON stays flat.
type vpnReplyBase struct {
	Ready   bool                 `json:"ready"`
	Error   string               `json:"error,omitempty"`
	Adapter string               `json:"adapter,omitempty"`
	Metrics *xray.RuntimeMetrics `json:"metrics,omitempty"`
	Logs    []xray.LogEntry      `json:"logs,omitempty"`
	// The connections view's entries that changed since the last frame.
	Connections *xray.ConnectionsResult `json:"connections,omitempty"`
	// The failover's status, when it changed.
	Failover *xray.FailoverStatus `json:"failover,omitempty"`
	Lost     bool                 `json:"lost,omitempty"` // the tunnel ended without a stop; its elevated owner waits
	// The tunnel's path generation (SocketPathChanged calls), sent when it changed and first by each tunnel.
	PathGeneration *uint64 `json:"pathGeneration,omitempty"`
	// Policy runtime identity, snapshot updates, and in-session control replies.
	Session string                     `json:"session,omitempty"`
	Policy  *xray.PolicyGroupsSnapshot `json:"policy,omitempty"`
	Data    json.RawMessage            `json:"data,omitempty"`
	// The reply of a switch that took place: the core of another server runs the tunnel (switch.go).
	Switched bool `json:"switched,omitempty"`
}

// vpnReplyError is the error of a refused request. Typed stage and policy codes from the
// elevated helper never carry config or paths; any other text stays here.
func vpnReplyError(text string) error {
	if code := policyErrorFromText(text); code != "" {
		return errors.New(code)
	}
	if text == "invalid_vpn_config" || strings.HasPrefix(text, "vpn_") && len(text) < 96 {
		return errors.New(text)
	}
	return errors.New("vpn_failed")
}

// vpnStartResult is the app's answer to a start that worked.
func vpnStartResult(reply vpnReplyBase, pid any) map[string]any {
	result := map[string]any{"adapter": reply.Adapter, "helperPid": pid}
	if reply.Session != "" {
		result["session"] = reply.Session
	}
	if reply.Policy != nil {
		relayPolicy(reply.Policy)
		result["policy"] = reply.Policy
	}
	return result
}

// controlWait is how long a control command's answer may take. A broker's margin is longer than
// the supervisor's, which answers it.
func controlWait(method string, margin time.Duration) time.Duration {
	switch method {
	case "reserveProbeStart":
		return xray.MaxExternalQueueWait + margin
	case "checkPolicyGroup":
		return reloadWait
	}
	return 3*time.Second + margin
}

// errInvalidIPCFrame marks an empty, oversized, unmarshalable, or strictly undecodable IPC frame
// so each platform wrapper can map it to its own wire error code without losing I/O errors.
var errInvalidIPCFrame = errors.New("invalid_ipc_frame")

// decodeStrictJSON decodes one JSON value from data, rejecting unknown fields and trailing tokens.
func decodeStrictJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errInvalidIPCFrame
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errInvalidIPCFrame
	}
	return nil
}

// readIPCFrame reads one little-endian uint32 length-prefixed JSON frame and decodes it strictly.
// The body is read incrementally via io.LimitReader so a declared size alone never reserves memory.
func readIPCFrame(reader io.Reader, target any) error {
	var length uint32
	if err := binary.Read(reader, binary.LittleEndian, &length); err != nil {
		return err
	}
	if length == 0 || length > maxMessage {
		return errInvalidIPCFrame
	}
	// Grows with the bytes that arrive, so a declared size alone reserves no memory.
	data, err := io.ReadAll(io.LimitReader(reader, int64(length)))
	if err != nil {
		return err
	}
	if len(data) != int(length) {
		return io.ErrUnexpectedEOF
	}
	return decodeStrictJSON(data, target)
}

// writeIPCFrame marshals value as JSON and writes one little-endian uint32 length-prefixed frame.
// Marshal failures or payloads larger than maxMessage return errInvalidIPCFrame without writing.
func writeIPCFrame(writer io.Writer, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data) == 0 || len(data) > maxMessage {
		return errInvalidIPCFrame
	}
	var buffer bytes.Buffer
	buffer.Grow(4 + len(data))
	if err := binary.Write(&buffer, binary.LittleEndian, uint32(len(data))); err != nil {
		return err
	}
	buffer.Write(data)
	_, err = io.Copy(writer, &buffer)
	return err
}

// validVPNConnectionLimits reports whether memory and session caps stay within allowed bounds.
func validVPNConnectionLimits(memoryLimitMB, tcpMaxConnections, udpMaxConnections int) bool {
	return memoryLimitMB >= 0 && memoryLimitMB <= 4096 &&
		tcpMaxConnections >= 0 && tcpMaxConnections <= 4096 &&
		udpMaxConnections >= 0 && udpMaxConnections <= 4096
}

// validateVPNRequestLimits checks what building the platform tunnel config does not.
func validateVPNRequestLimits(request vpnRequest) error {
	if !validVPNConnectionLimits(request.MemoryLimitMB, request.TCPMaxConnections, request.UDPMaxConnections) ||
		request.LogLevel != "" && xray.SetLogLevel(request.LogLevel) != nil {
		return errors.New("invalid_vpn_request")
	}
	return nil
}

// decodeVPNRequest strictly decodes and bounds-checks a start or reload VPN request payload.
func decodeVPNRequest(payload json.RawMessage) (vpnRequest, error) {
	var request vpnRequest
	if decodeStrictJSON(payload, &request) != nil {
		return request, errors.New("invalid_vpn_request")
	}
	if err := validateVPNRequestLimits(request); err != nil {
		return request, err
	}
	return request, nil
}
