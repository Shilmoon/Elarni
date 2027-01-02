//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/update"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/flightrecorder"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const vpnPipePrefix = `\\.\pipe\Elarni-VPN-`

var vpnBroker struct {
	sync.Mutex
	writing sync.Mutex // held for one whole command (writeVPNCommand)
	quit    bool       // under writing: a quit asked for the release, and no command may follow it
	pipe    *os.File
	process windows.Handle
	closed  bool
	up      bool   // the child's tunnel started and was neither stopped nor lost, in pipe order
	assets  string // the revision of the child's last started tunnel, whose files it may still hold
	metrics *xray.RuntimeMetrics
	path    *uint64 // the child's path generation, once its running tunnel reported it
	// Why System DNS is unavailable on the running tunnel ("" when it is available), once it said.
	systemDNS *string
	replies   chan vpnReply
}

type vpnHandshake struct {
	Version           int                       `json:"version"`
	Action            string                    `json:"action,omitempty"`
	Method            string                    `json:"method,omitempty"`
	Payload           json.RawMessage           `json:"payload,omitempty"`
	Hold              bool                      `json:"hold,omitempty"`    // a stop the app follows with another start
	Release           bool                      `json:"release,omitempty"` // a stop after which the user wants no VPN
	Config            string                    `json:"config"`
	Assets            map[string]int            `json:"assets"`
	AssetRevision     string                    `json:"assetRevision,omitempty"`
	ReuseAssets       bool                      `json:"reuseAssets,omitempty"` // no files follow; the child uses the ones it holds
	MemoryLimitMB     int                       `json:"memoryLimitMB"`
	LogLevel          string                    `json:"logLevel,omitempty"`
	StreamMetrics     bool                      `json:"streamMetrics,omitempty"`
	TCPMaxConnections int                       `json:"tcpMaxConnections"`
	UDPMaxConnections int                       `json:"udpMaxConnections"`
	RoutePolicy       *share.WindowsRoutePolicy `json:"routePolicy"`
	RecordDiagnostics bool                      `json:"recordDiagnostics"`
	Failover          *xray.FailoverSpec        `json:"failover,omitempty"`
	RestoreToken      string                    `json:"restoreToken,omitempty"`
	PolicyManifest    json.RawMessage           `json:"policyManifest,omitempty"`
	PolicyFallback    *xray.PolicyFallbackSpec  `json:"policyFallback,omitempty"`
	PolicyLatency     *xray.PolicyLatencySpec   `json:"policyLatency,omitempty"`
	PolicySession     string                    `json:"policySession,omitempty"`
	ExpectedRevision  uint64                    `json:"expectedRevision,omitempty"`
}

type vpnReply struct {
	vpnReplyBase
	// Why System DNS is unavailable on this tunnel ("" when it is available; windows_system_dns.go),
	// sent when it changed and first by each tunnel.
	SystemDNS *string `json:"systemDNS,omitempty"`
}

// SHELLEXECUTEINFOW is pointer-aligned by Go on the supported Windows x64 build.
type shellExecuteInfo struct {
	Size                              uint32
	Mask                              uint32
	Window                            windows.Handle
	Verb, File, Parameters, Directory *uint16
	Show                              int32
	Instance                          windows.Handle
	IDList                            uintptr
	Class                             *uint16
	ClassKey                          windows.Handle
	HotKey                            uint32
	Icon                              windows.Handle
	Process                           windows.Handle
}

func elevateWith(
	pipe string,
	ask func(serviceRequest) (serviceReply, error),
	installHelper func() error,
	runAs func(string) (windows.Handle, error),
) (windows.Handle, error) {
	// The VPN service, where an administrator allowed this account, starts the
	// same helper without a prompt; busy is propagated so the broker cannot
	// bypass the service's child cap via UAC.
	start := serviceRequest{Action: "start", Pipe: pipe}
	reply, err := ask(start)
	if err != nil && err.Error() == "vpn_service_outdated" {
		// It runs another build's helper. Pointing it at this one takes the prompt
		// this connect asks for anyway, and later connects ask none.
		if err := installHelper(); err != nil {
			return 0, err
		}
		reply, err = ask(start)
	}
	if err == nil {
		return windows.Handle(reply.Handle), nil
	}
	if err.Error() == "vpn_service_busy" {
		return 0, err
	}
	return runAs(pipe)
}

func elevate(pipe string) (windows.Handle, error) {
	helper, err := windowsHelper()
	if err != nil {
		return 0, err
	}
	return elevateWith(pipe, askVPNService, func() error {
		return runElevated(helper, "--install-helper")
	}, func(pipe string) (windows.Handle, error) {
		// Only process identity crosses the command line; configuration uses the pipe.
		return shellRunAs(helper, "--vpn-child "+pipe+" "+strconv.Itoa(os.Getpid()))
	})
}

func writeFrame(writer io.Writer, value any) error {
	err := writeIPCFrame(writer, value)
	if errors.Is(err, errInvalidIPCFrame) {
		return errors.New("invalid_vpn_request")
	}
	return err
}
func readFrame(reader io.Reader, value any) error {
	if readIPCFrame(reader, value) != nil {
		return errors.New("invalid_vpn_request")
	}
	return nil
}

func runVPN(payload json.RawMessage) (any, error) {
	// The broker lives for the whole session; its geodata copies are garbage now.
	defer debug.FreeOSMemory()
	return startVPN(payload)
}

// readVPNRequest reads a tunnel request for a start or a reload. The elevated process checks it
// again and ends on one it refuses, so nothing it would refuse is sent to it.
func readVPNRequest(payload json.RawMessage) (vpnRequest, error) {
	request, err := decodeVPNRequest(payload)
	if err != nil {
		return request, err
	}
	// Validate before consent and again inside the elevated process.
	if err := xray.ValidatePolicySpecs(request.PolicyManifest, request.PolicyFallback, request.PolicyLatency); err != nil {
		return request, errors.New(tunnelConfigErrorCode(err))
	}
	if _, _, err := prepareTunnelConfigWithPolicy(request.Config, request.PolicyManifest, func(raw []byte) ([]byte, error) {
		return share.WindowsTunnelConfig(raw, "elarni-validation", request.RoutePolicy)
	}); err != nil {
		return request, errors.New(tunnelConfigErrorCode(err))
	}
	return request, nil
}

func startVPN(payload json.RawMessage) (any, error) {
	request, err := readVPNRequest(payload)
	if err != nil {
		return nil, err
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return nil, errors.New("assets_unavailable")
	}
	root = filepath.Join(root, "Elarni", "assets")
	// Revisions are immutable, so the live child's files from the last tunnel are this
	// revision's: nothing is read, sent or checked again.
	vpnBroker.Lock()
	reuse := request.AssetRevision != "" && request.AssetRevision == vpnBroker.assets
	vpnBroker.Unlock()
	reuse = reuse && platformRunning()
	var assets map[string][]byte
	if !reuse {
		if assets, err = readAssets(root, request.AssetRevision); err != nil {
			return nil, err
		}
	}
	if !platformRunning() {
		if err := connectVPN(); err != nil {
			return nil, err
		}
	}
	vpnBroker.Lock()
	pipe, process, replies := vpnBroker.pipe, vpnBroker.process, vpnBroker.replies
	vpnBroker.metrics = nil
	vpnBroker.path = nil
	vpnBroker.systemDNS = nil
	vpnBroker.assets = "" // until the child confirms this start
	vpnBroker.Unlock()
	if pipe == nil {
		return nil, errors.New("cancelled")
	}
	// The last tunnel's selector went with it.
	relayFailover(nil)
	relayPolicy(nil)
	handshake := request.handshake("")
	handshake.ReuseAssets = reuse
	reply, ok, err := sendVPNStart(pipe, replies, handshake, assets)
	if err == nil && ok && reuse && reply.Error == errAssetsReleased.Error() {
		// The child gave them back after its idle hold.
		if assets, err = readAssets(root, request.AssetRevision); err != nil {
			return nil, err
		}
		handshake.ReuseAssets = false
		reply, ok, err = sendVPNStart(pipe, replies, handshake, assets)
	}
	if err != nil {
		platformStop()
		return nil, errors.New("vpn_failed")
	}
	if !ok || !reply.Ready {
		// A live child failed only this tunnel and waits for the next connect.
		if !ok || !platformRunning() {
			platformStop()
		}
		return nil, vpnReplyError(reply.Error)
	}
	expected, err := windows.GetProcessId(process)
	if err != nil {
		return nil, errors.New("vpn_failed")
	}
	vpnBroker.Lock()
	if vpnBroker.pipe == pipe {
		vpnBroker.assets = request.AssetRevision
	}
	vpnBroker.Unlock()
	return vpnStartResult(reply.vpnReplyBase, expected), nil
}

var (
	vpnStartWriteWait = 15 * time.Second
	// Exceeds worst-case child startup (asset install, route binding, Wintun load,
	// 30 s core start, fallback routes, DNS protection) while staying below Dart's
	// 120 s runVPN timeout (15 s write + 95 s reply = 110 s, matching Linux).
	vpnStartWait = 95 * time.Second
	// A start with a reserve policy also waits for the selector's first verdict
	// (xray.FailoverVerdictBudget) after the 30 s core start: 15 s + 102 s stays below 120 s.
	vpnPolicyStartWait = 102 * time.Second
)

// writeVPNCommand sends the child one whole command, the handshake and the geofiles it names: a quit's
// stop in between would be read as part of a file.
func writeVPNCommand(pipe io.Writer, handshake vpnHandshake, assets map[string][]byte) error {
	vpnBroker.writing.Lock()
	defer vpnBroker.writing.Unlock()
	if vpnBroker.quit {
		return errors.New("cancelled")
	}
	if err := writeFrame(pipe, handshake); err != nil {
		return err
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if data := assets[name]; data != nil {
			if _, err := io.Copy(pipe, bytes.NewReader(data)); err != nil {
				return err
			}
		}
	}
	return nil
}

// sendVPNStart writes a start and the geofiles that follow it, then waits for the child's answer.
func sendVPNStart(pipe io.Writer, replies <-chan vpnReply, handshake vpnHandshake, assets map[string][]byte) (vpnReply, bool, error) {
	handshake.Assets = map[string]int{}
	for name, data := range assets {
		handshake.Assets[name] = len(data)
	}
	deadliner, hasDeadline := pipe.(interface{ SetWriteDeadline(time.Time) error })
	sent := make(chan error, 1)
	go func() { sent <- writeVPNCommand(pipe, handshake, assets) }()
	select {
	case err := <-sent:
		if err != nil {
			return vpnReply{}, false, err
		}
	case <-awakeAfter(vpnStartWriteWait):
		if hasDeadline {
			_ = deadliner.SetWriteDeadline(time.Now())
		}
		return vpnReply{}, false, errors.New("vpn_timeout")
	}
	wait := vpnStartWait
	if handshake.Failover != nil && len(handshake.Failover.Reserve) != 0 {
		wait = vpnPolicyStartWait
	}
	select {
	case reply, ok := <-replies:
		return reply, ok, nil
	case <-awakeAfter(wait):
		return vpnReply{}, false, errors.New("vpn_timeout")
	}
}

// handshake is what the child is told of a request: for a start, and for a reload, which the
// child compares with the start it runs. One list of fields, so that the two cannot differ.
func (request vpnRequest) handshake(action string) vpnHandshake {
	return vpnHandshake{Version: 1, Action: action, Config: request.Config, AssetRevision: request.AssetRevision, MemoryLimitMB: request.MemoryLimitMB,
		LogLevel: request.LogLevel, StreamMetrics: request.StreamMetrics, TCPMaxConnections: request.TCPMaxConnections, UDPMaxConnections: request.UDPMaxConnections,
		RoutePolicy: request.RoutePolicy, RecordDiagnostics: request.RecordDiagnostics, Failover: request.Failover,
		RestoreToken:   request.RestoreToken,
		PolicyManifest: request.PolicyManifest, PolicyFallback: request.PolicyFallback, PolicyLatency: request.PolicyLatency,
		PolicySession: request.PolicySession, ExpectedRevision: request.ExpectedRevision}
}

// reloadVPN hands the running tunnel another configuration. vpn_reload_restart says the tunnel
// cannot take it as it runs; it then runs as before and the app restarts it.
func reloadVPN(payload json.RawMessage) (any, error) {
	request, err := readVPNRequest(payload)
	if err != nil {
		return nil, err
	}
	vpnBroker.Lock()
	pipe, replies, up, assets := vpnBroker.pipe, vpnBroker.replies, vpnBroker.up, vpnBroker.assets
	vpnBroker.Unlock()
	// Other geofiles would have to be sent, which only a start does.
	if pipe == nil || !up || request.AssetRevision != assets {
		return nil, errors.New(reloadCode(xray.ErrRestartNeeded))
	}
	if writeVPNCommand(pipe, request.handshake("reload"), nil) != nil {
		return nil, errors.New("vpn_failed")
	}
	select {
	case reply, ok := <-replies:
		if ok && reply.Ready && reply.Error == "" {
			if reply.Policy != nil {
				relayPolicy(reply.Policy)
				return reply.Policy, nil
			}
			return map[string]any{}, nil
		}
		if ok && reply.Error != "" {
			if code := policyErrorFromText(reply.Error); code != "" {
				return nil, errors.New(code)
			}
			if strings.HasPrefix(reply.Error, "vpn_reload_") {
				return nil, errors.New(reply.Error)
			}
		}
	case <-awakeAfter(reloadWait):
	}
	// No answer, or one out of turn: the next reply could not be told from this one.
	platformStop()
	return nil, errors.New("vpn_failed")
}

// controlVPN runs one allowlisted in-session policy, probe-scheduler, or read command on the
// active elevated tunnel without recreating the Wintun adapter or dropping the session.
func controlVPN(method string, payload json.RawMessage) (any, error) {
	if !slices.Contains(vpnControlMethods, method) || len(payload) > maxControlPayloadBytes {
		return nil, errors.New("policy_invalid")
	}
	vpnBroker.Lock()
	pipe, replies, up := vpnBroker.pipe, vpnBroker.replies, vpnBroker.up
	vpnBroker.Unlock()
	if pipe == nil || !up {
		return nil, errors.New("policy_session_changed")
	}
	if writeVPNCommand(pipe, vpnHandshake{Version: 1, Action: "control", Method: method, Payload: payload}, nil) != nil {
		return nil, errors.New("vpn_failed")
	}
	select {
	case reply, ok := <-replies:
		if ok && reply.Ready && reply.Error == "" {
			if len(reply.Data) == 0 {
				return map[string]any{}, nil
			}
			return reply.Data, nil
		}
		if ok && reply.Error != "" {
			if code := policyErrorFromText(reply.Error); code != "" {
				return nil, errors.New(code)
			}
			if reply.Ready {
				return nil, errors.New("policy_invalid")
			}
		}
	case <-awakeAfter(controlWait(method, 5*time.Second)):
	}
	platformStop()
	return nil, errors.New("vpn_failed")
}

// switchVPN hands the running tunnel the configuration of another server (switch.go).
func switchVPN(payload json.RawMessage) (any, error) {
	request, err := readVPNRequest(payload)
	vpnBroker.Lock()
	pipe, replies, up, assets := vpnBroker.pipe, vpnBroker.replies, vpnBroker.up, vpnBroker.assets
	vpnBroker.Unlock()
	if err != nil || pipe == nil || !up || request.AssetRevision != assets {
		return nil, errors.New(reloadCode(xray.ErrRestartNeeded))
	}
	// Written and answered within a start's waits; no geofiles follow.
	reply, ok, err := sendVPNStart(pipe, replies, request.handshake("switch"), nil)
	switch {
	case err != nil:
	case ok && reply.Switched:
		return map[string]any{"adapter": reply.Adapter, "session": reply.Session}, nil
	case ok && reply.Ready && strings.HasPrefix(reply.Error, "vpn_reload_"):
		// Refused: the tunnel runs on.
		return nil, errors.New(reply.Error)
	case ok && !reply.Ready && strings.HasPrefix(reply.Error, "vpn_") && len(reply.Error) < 96:
		// Ended as a failed start: the child waits for the next connect.
		return nil, errors.New(reply.Error)
	}
	// Not written, no answer, or one out of turn: the next reply could not be told from this one.
	platformStop()
	return nil, errors.New("vpn_failed")
}

func stopVPN(payload json.RawMessage) (any, error) {
	var request struct {
		Hold    bool `json:"hold"`
		Release bool `json:"release"`
	}
	_ = json.Unmarshal(payload, &request)
	vpnBroker.Lock()
	pipe, replies := vpnBroker.pipe, vpnBroker.replies
	vpnBroker.metrics = nil
	vpnBroker.path = nil
	vpnBroker.systemDNS = nil
	vpnBroker.Unlock()
	if pipe == nil {
		return nil, errors.New("vpn_failed")
	}
	if writeVPNCommand(pipe, vpnHandshake{Version: 1, Action: "stop", Hold: request.Hold, Release: request.Release}, nil) != nil {
		return nil, errors.New("vpn_failed")
	}
	select {
	case reply, ok := <-replies:
		if ok && reply.Ready && reply.Error != "" {
			// Disconnected, but DNS stays blocked: the child retries the release each second.
			return map[string]any{"warning": reply.Error}, nil
		}
		if ok && reply.Ready {
			return map[string]any{}, nil
		}
	case <-awakeAfter(8 * time.Second):
	}
	platformStop()
	return nil, errors.New("vpn_failed")
}

func connectVPN() error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return errors.New("vpn_peer_rejected")
	}
	security, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;" + user.User.Sid.String() + ")(A;;GA;;;BA)(A;;GA;;;SY)")
	if err != nil {
		return errors.New("vpn_peer_rejected")
	}
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errors.New("vpn_failed")
	}
	name := vpnPipePrefix + hex.EncodeToString(random[:])
	pipeName, _ := windows.UTF16PtrFromString(name)
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: security}
	handle, err := windows.CreateNamedPipe(pipeName, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_FIRST_PIPE_INSTANCE|windows.FILE_FLAG_OVERLAPPED,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS, 1, 65536, 65536, 0, &sa)
	if err != nil {
		return errors.New("vpn_failed")
	}
	pipe := os.NewFile(uintptr(handle), "elarni-vpn-pipe")
	vpnBroker.Lock()
	if vpnBroker.closed {
		vpnBroker.Unlock()
		pipe.Close()
		return errors.New("cancelled")
	}
	vpnBroker.pipe = pipe
	vpnBroker.up = false
	vpnBroker.assets = ""
	vpnBroker.metrics = nil
	vpnBroker.path = nil
	vpnBroker.systemDNS = nil
	vpnBroker.Unlock()
	connected := make(chan error, 1)
	go func() {
		event, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			connected <- err
			return
		}
		defer windows.CloseHandle(event)
		// This connect uses its own event, not Go's pipe I/O completion queue.
		// The kernel keeps this pointer while I/O is pending; pinning moves it off the
		// goroutine stack, which may be copied when it grows.
		overlap := &windows.Overlapped{HEvent: event | 1}
		var pin runtime.Pinner
		pin.Pin(overlap)
		defer pin.Unpin()
		err = windows.ConnectNamedPipe(handle, overlap)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			var transferred uint32
			err = windows.GetOverlappedResult(handle, overlap, &transferred, true)
		}
		if errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			err = nil
		}
		connected <- err
	}()
	process, err := elevate(name)
	if err != nil {
		platformStop()
		return err
	}
	vpnBroker.Lock()
	closed := vpnBroker.closed
	if !closed {
		vpnBroker.process = process
	}
	vpnBroker.Unlock()
	if closed {
		windows.TerminateProcess(process, 1)
		windows.CloseHandle(process)
		return errors.New("cancelled")
	}
	select {
	case err = <-connected:
	case <-awakeAfter(15 * time.Second):
		err = errors.New("vpn_peer_rejected")
	}
	if err != nil {
		platformStop()
		return errors.New("vpn_peer_rejected")
	}
	var peer uint32
	expected, err := windows.GetProcessId(process)
	if err != nil || windows.GetNamedPipeClientProcessId(handle, &peer) != nil || peer != expected {
		platformStop()
		return errors.New("vpn_peer_rejected")
	}
	replies := make(chan vpnReply, 1)
	vpnBroker.Lock()
	vpnBroker.replies = replies
	vpnBroker.Unlock()
	go readVPNReplies(pipe, replies)
	return nil
}

// readVPNReplies reads what the child writes until its pipe ends: the answers to commands go to
// replies, and what the child says by itself is kept for the app's session.
func readVPNReplies(pipe *os.File, replies chan<- vpnReply) {
	defer close(replies)
	for {
		var reply vpnReply
		if readFrame(pipe, &reply) != nil {
			return
		}
		// Metrics, log lines, connections, the failover's status, policy updates, the path generation,
		// System DNS's state and a tunnel loss are events, not replies.
		policyPush := reply.Policy != nil && !reply.Ready && reply.Error == "" && len(reply.Data) == 0
		event := reply.Metrics != nil || len(reply.Logs) > 0 || reply.Connections != nil || reply.Failover != nil || reply.Lost || reply.PathGeneration != nil || reply.SystemDNS != nil || policyPush
		vpnBroker.Lock()
		if vpnBroker.pipe == pipe && !vpnBroker.closed {
			if reply.Metrics != nil || reply.Lost {
				vpnBroker.metrics = reply.Metrics
			}
			if reply.PathGeneration != nil {
				vpnBroker.path = reply.PathGeneration
			} else if reply.Lost {
				vpnBroker.path = nil
			}
			if reply.SystemDNS != nil {
				vpnBroker.systemDNS = reply.SystemDNS
			} else if reply.Lost {
				vpnBroker.systemDNS = nil
			}
			xray.AppendLogs(reply.Logs)
			relayedConnections.add(reply.Connections)
			if reply.Failover != nil || reply.Lost {
				relayFailover(reply.Failover)
			}
			if reply.Policy != nil || reply.Lost {
				relayPolicy(reply.Policy)
			}
			if reply.Switched {
				// Before the next frame, which may be the new core's first event (switch.go).
				vpnBroker.metrics = nil
				forgetReplacedCore()
			}
			if reply.Lost {
				vpnBroker.up = false
			} else if !event {
				vpnBroker.up = reply.Ready && reply.Adapter != ""
			}
		}
		vpnBroker.Unlock()
		if !event {
			select {
			case replies <- reply:
			default:
				return
			}
		}
	}
}

func platformMetrics() (xray.RuntimeMetrics, error) {
	vpnBroker.Lock()
	defer vpnBroker.Unlock()
	if vpnBroker.closed || vpnBroker.metrics == nil {
		return xray.RuntimeMetrics{}, errors.New("not_running")
	}
	return *vpnBroker.metrics, nil
}

func platformPathGeneration() (uint64, bool) {
	vpnBroker.Lock()
	defer vpnBroker.Unlock()
	if vpnBroker.closed || vpnBroker.path == nil {
		return 0, false
	}
	return *vpnBroker.path, true
}

func platformSystemDNS() (string, bool) {
	vpnBroker.Lock()
	defer vpnBroker.Unlock()
	if vpnBroker.closed || vpnBroker.systemDNS == nil {
		return "", false
	}
	return *vpnBroker.systemDNS, true
}

func platformTunnelUp() bool {
	vpnBroker.Lock()
	defer vpnBroker.Unlock()
	return !vpnBroker.closed && vpnBroker.up
}

func platformRunning() bool {
	vpnBroker.Lock()
	process := vpnBroker.process
	closed := vpnBroker.closed
	vpnBroker.Unlock()
	if closed || process == 0 {
		return false
	}
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == uint32(windows.WAIT_TIMEOUT)
}

// platformRelease tells the child, before its pipe ends, that the user wants no VPN: without it the
// end keeps the kill switch, as a lost app's does. A start behind it would bring that back.
func platformRelease() {
	vpnBroker.Lock()
	pipe := vpnBroker.pipe
	vpnBroker.Unlock()
	if pipe == nil {
		return
	}
	vpnBroker.writing.Lock()
	defer vpnBroker.writing.Unlock()
	vpnBroker.quit = true
	if writeFrame(pipe, vpnHandshake{Version: 1, Action: "stop", Release: true}) == nil {
		// Disconnecting the pipe, as a start refused from now on does, discards what the child has not read.
		_ = windows.FlushFileBuffers(windows.Handle(pipe.Fd()))
	}
}

func platformStop() error {
	vpnBroker.Lock()
	if vpnBroker.closed {
		vpnBroker.Unlock()
		return nil
	}
	vpnBroker.closed = true
	pipe, process := vpnBroker.pipe, vpnBroker.process
	vpnBroker.pipe = nil
	vpnBroker.process = 0
	vpnBroker.up = false
	vpnBroker.metrics = nil
	vpnBroker.path = nil
	vpnBroker.systemDNS = nil
	vpnBroker.Unlock()
	relayFailover(nil)
	relayPolicy(nil)
	if pipe != nil {
		windows.CancelIoEx(windows.Handle(pipe.Fd()), nil)
		windows.DisconnectNamedPipe(windows.Handle(pipe.Fd()))
		pipe.Close()
	}
	if process != 0 {
		defer windows.CloseHandle(process)
		state, _ := windows.WaitForSingleObject(process, 5000)
		if state == uint32(windows.WAIT_TIMEOUT) {
			windows.TerminateProcess(process, 1)
			windows.WaitForSingleObject(process, 2000)
		}
	}
	return nil
}

func platformMain() (bool, int) {
	if len(os.Args) == 2 && (os.Args[1] == "--install-helper" || os.Args[1] == "--clear-guard" || os.Args[1] == "--uninstall-helper") {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return true, 1
		}
		operation := installWindowsHelper
		if os.Args[1] == "--clear-guard" {
			operation = func() error { return clearStaleGuard(releaseGuard) }
		} else if os.Args[1] == "--uninstall-helper" {
			operation = uninstallWindowsHelper
		}
		if operation() != nil {
			return true, 1
		}
		return true, 0
	}
	if len(os.Args) == 4 && os.Args[1] == "--install-update" {
		if !windows.GetCurrentProcessToken().IsElevated() {
			return true, 1
		}
		pid, err := strconv.ParseUint(os.Args[3], 10, 32)
		if err != nil || pid == 0 {
			return true, 1
		}
		return true, updateExit(installStagedUpdate(os.Args[2], uint32(pid)))
	}
	if len(os.Args) == 5 && os.Args[1] == "--apply-update" {
		app, err := strconv.ParseUint(os.Args[3], 10, 32)
		if err != nil || !update.ValidLocalDirectory(os.Args[2]) {
			return true, 1
		}
		return true, applyUpdate(os.Args[2], uint32(app), os.Args[4] == "true")
	}
	if len(os.Args) == 3 && os.Args[1] == "--service" {
		return true, runVPNService(os.Args[2])
	}
	if len(os.Args) == 3 && os.Args[1] == "--boot-block" {
		if os.Args[2] == "service" {
			return true, runBootBlockService()
		}
		if !windows.GetCurrentProcessToken().IsElevated() || changeBootBlock(os.Args[2]) != nil {
			return true, 1
		}
		return true, 0
	}
	if len(os.Args) == 4 && os.Args[1] == "--vpn-service" && (os.Args[2] == "add" || os.Args[2] == "remove") {
		if !windows.GetCurrentProcessToken().IsElevated() || changeVPNService(os.Args[2] == "add", os.Args[3]) != nil {
			return true, 1
		}
		return true, 0
	}
	// At a logoff Windows ends this helper after the app (windows/runner/main.cpp), whose disconnect needs it.
	_, _, _ = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetProcessShutdownParameters").Call(0x1ff, 0)
	if len(os.Args) < 2 || os.Args[1] != "--vpn-child" {
		return false, 0
	}
	if len(os.Args) != 4 || !windows.GetCurrentProcessToken().IsElevated() {
		return true, 1
	}
	pid, err := strconv.ParseUint(os.Args[3], 10, 32)
	if err != nil || !strings.HasPrefix(os.Args[2], vpnPipePrefix) || !assetRevision.MatchString(strings.TrimPrefix(os.Args[2], vpnPipePrefix)) {
		return true, 1
	}
	// Where Windows asks for no consent (User Account Control is off), this process has the standard handles of the
	// core that started it: a log line on stdout would come among the answers that the app reads there.
	os.Stdout = os.Stderr
	return true, vpnChild(os.Args[2], uint32(pid))
}

func vpnChild(name string, brokerPID uint32) int {
	parent, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, brokerPID)
	if err != nil {
		return 1
	}
	defer windows.CloseHandle(parent)
	buffer := make([]uint16, 32768)
	length := uint32(len(buffer))
	executable, err := os.Executable()
	if err != nil || windows.QueryFullProcessImageName(parent, 0, &buffer[0], &length) != nil {
		return 1
	}
	// The broker runs this same build from its bundle; this is its protected copy.
	if !sameProgram(executable, windows.UTF16ToString(buffer[:length])) {
		return 1
	}
	pipeName, _ := windows.UTF16PtrFromString(name)
	// Anonymous SQOS prevents the unelevated pipe server impersonating this token.
	// Overlapped I/O lets the EOF watcher read while startup writes readiness.
	handle, err := windows.CreateFile(pipeName, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		return 1
	}
	pipe := os.NewFile(uintptr(handle), "elarni-vpn-child")
	defer pipe.Close()
	var peer uint32
	if windows.GetNamedPipeServerProcessId(handle, &peer) != nil || peer != brokerPID {
		return 1
	}
	commands := make(chan vpnCommand, 1)
	closed := make(chan struct{})
	var released atomic.Bool
	go readVPNCommands(pipe, commands, closed, &released)
	var guard childGuard
	defer func() { guard.finish(released.Load()) }()
	var held heldAssets
	var heldUntil time.Time
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-closed:
			return 0
		case <-ticker.C:
			state, err := windows.WaitForSingleObject(parent, 0)
			if err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				return 1
			}
			guard.settle()
			if held.files != nil && time.Now().After(heldUntil) {
				// No reconnect came: give the files back, as the core's stop did its buffers.
				held, filesystem.NewAssetReader = heldAssets{}, nil
				debug.FreeOSMemory()
			}
		case command := <-commands:
			// This elevated child outlives a tunnel that failed or ended by itself, so
			// the broker's next connect needs no new consent.
			reply, fatal := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true}}, false
			if command.ReuseAssets && !held.holds(command.AssetRevision) {
				// Given back after the hold, or never here: the broker sends the files.
				if writeFrame(pipe, vpnReply{vpnReplyBase: vpnReplyBase{Error: errAssetsReleased.Error()}}) != nil {
					return 1
				}
				continue
			}
			if command.Action == "reload" || command.Action == "switch" {
				// No tunnel runs here: the app starts one.
				if writeFrame(pipe, vpnReply{vpnReplyBase: vpnReplyBase{Error: reloadCode(xray.ErrRestartNeeded)}}) != nil {
					return 1
				}
				continue
			}
			if command.Action == "control" {
				if !slices.Contains(vpnControlMethods, command.Method) {
					return 1
				}
				if writeFrame(pipe, vpnReply{vpnReplyBase: vpnReplyBase{Error: "policy_session_changed"}}) != nil {
					return 1
				}
				continue
			}
			if command.Action != "stop" {
				var code int
				var ready bool
				code, ready, fatal = runVPNTunnel(pipe, parent, command, commands, closed, &guard, &held)
				heldUntil = time.Now().Add(childAssetHold)
				guard.ended(code, command.RoutePolicy != nil && command.RoutePolicy.BlockWithoutVPN && !released.Load())
				guard.settle()
				switch {
				case code == 0: // A requested stop is answered even when this child cannot be reused.
				case ready && !fatal:
					reply = vpnReply{vpnReplyBase: vpnReplyBase{Lost: true}}
				case fatal:
					return 1
				default:
					continue // The failed start was answered.
				}
			} else {
				guard.idleStop(command.Hold, command.Release)
				guard.settle()
			}
			if reply.Ready && guard.failed {
				reply.Error = "vpn_dns_release_failed"
			}
			if writeFrame(pipe, reply) != nil || fatal {
				return 1
			}
		}
	}
}

// childGuard is this child's claim on the machine-wide DNS guard (claimGuard) and
// the state of its guard. The claim is held while the guard stays in place, so the
// broker's next connect sees a live owner instead of a stale guard to clear elevated.
type childGuard struct {
	owner     windows.Handle
	installed bool // this child's guard is in place
	keep      bool // Block traffic without VPN keeps it after a tunnel that ended by itself or for a restart
	held      bool // kept by the app's restart stop: unlike a lost tunnel's, a plain stop lifts it
	hold      bool // the stop that ended the tunnel announced another start
	failed    bool // the last release failed; each settle retries it

	release func() error // releaseGuard unless a test replaces it
}

// ended decides what stays after a tunnel; code 0 is a requested stop. With Block traffic
// without VPN only a plain requested stop lifts the guard. After a tunnel that ended by
// itself, or a stop the app follows with another start, it blocks traffic, still claimed
// by this child, until the next tunnel replaces it, a stop that releases it (the user's
// Disconnect or quit), Repair VPN setup or a restart.
func (g *childGuard) ended(code int, block bool) {
	g.keep = (code != 0 || g.hold) && block
	g.held = g.keep && code == 0
	g.hold = false
}

// idleStop follows a stop without a tunnel. A disconnect during a restart lifts the guard
// the restart kept; a lost tunnel's stays, unless the stop releases it: the user wants no
// VPN. A restart's stop keeps either.
func (g *childGuard) idleStop(hold, release bool) {
	if !hold && (g.held || release) {
		g.keep, g.held = false, false
	}
}

// finish is the child's end. A quit's stop can still be unread behind the closed pipe: released says it came.
func (g *childGuard) finish(released bool) {
	if released {
		g.idleStop(false, true)
	}
	g.settle()
}

func (g *childGuard) claim() error {
	if g.owner != 0 {
		return nil
	}
	owner, err := claimGuard()
	if err == nil {
		g.owner = owner
	}
	return err
}

// settle lifts a guard that is not kept and gives up the claim once none is left.
func (g *childGuard) settle() {
	if g.installed && !g.keep {
		release := g.release
		if release == nil {
			release = releaseGuard
		}
		g.failed = release() != nil // On failure the marker also stays, for Repair.
		g.installed = g.failed
	}
	if !g.installed && g.owner != 0 {
		windows.CloseHandle(g.owner)
		g.owner = 0
		// Another helper, Repair or the service may change the fallback routes from now on.
		helperFallbackRoutes.forget()
	}
}

type vpnCommand struct {
	vpnHandshake
	assets map[string][]byte
}

// childAssetHold covers a reconnect's stop, config build and endpoint lookups; after a
// disconnect the files go back once it passes.
const childAssetHold = 30 * time.Second

var errAssetsReleased = errors.New("vpn_assets_released")

// heldAssets are the geodata of this child's last tunnel, verified when they came.
type heldAssets struct {
	revision string
	files    map[string][]byte
}

func (held *heldAssets) holds(revision string) bool {
	return held.files != nil && held.revision == revision
}

// load serves a start's geodata: sent files only once verified, and with ReuseAssets
// the held files, never files the broker sends or names without this child's check.
func (held *heldAssets) load(command vpnCommand) error {
	if command.ReuseAssets {
		if !held.holds(command.AssetRevision) {
			return errAssetsReleased
		}
		useAssets(held.files)
		return nil
	}
	*held = heldAssets{}
	if err := installAssets(command.assets); err != nil {
		return err
	}
	if command.AssetRevision != "" {
		*held = heldAssets{revision: command.AssetRevision, files: command.assets}
	}
	return nil
}

// readVPNCommands passes the broker's commands on until its pipe ends, which closes closed. released
// says the last one asked to lift the kill switch (hold wins): a quit sends that stop and closes the pipe
// while a start or a command still runs, which then ends on closed.
func readVPNCommands(pipe io.Reader, commands chan<- vpnCommand, closed chan<- struct{}, released *atomic.Bool) {
	defer close(closed)
	for {
		command, err := readVPNCommand(pipe)
		if err != nil {
			return
		}
		released.Store(command.Action == "stop" && command.Release && !command.Hold)
		select {
		case commands <- command:
		default:
			return
		}
	}
}

func readVPNCommand(pipe io.Reader) (vpnCommand, error) {
	request := vpnCommand{assets: map[string][]byte{}}
	if readFrame(pipe, &request.vpnHandshake) != nil || request.Version != 1 || (request.Action != "" && request.Action != "stop" && request.Action != "reload" && request.Action != "switch" && request.Action != "control") ||
		len(request.Assets) > 2 || request.AssetRevision != "" && !assetRevision.MatchString(request.AssetRevision) ||
		request.ReuseAssets && (request.AssetRevision == "" || len(request.Assets) > 0) ||
		!validVPNConnectionLimits(request.MemoryLimitMB, request.TCPMaxConnections, request.UDPMaxConnections) {
		return request, errors.New("invalid_vpn_request")
	}
	if request.Action == "control" {
		if !slices.Contains(vpnControlMethods, request.Method) || len(request.Payload) > maxControlPayloadBytes ||
			len(request.Assets) > 0 || request.ReuseAssets || request.Config != "" || len(bytes.TrimSpace(request.PolicyManifest)) > 0 {
			return request, errors.New("invalid_vpn_request")
		}
		return request, nil
	}
	if request.Method != "" || len(request.Payload) > 0 {
		return request, errors.New("invalid_vpn_request")
	}
	for name, size := range request.Assets {
		if name != "geoip.dat" && name != "geosite.dat" || size <= 0 || size > geo.MaxFileBytes {
			return request, errors.New("invalid_vpn_request")
		}
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if size := request.Assets[name]; size > 0 {
			data := make([]byte, size)
			if _, err := io.ReadFull(pipe, data); err != nil {
				return request, err
			}
			request.assets[name] = data
		}
	}
	return request, nil
}

// tunnelAdapter is deterministic because Windows NLA keeps a network profile for
// every adapter GUID it sees. It is per Windows session because a Wintun adapter
// lives until its helper closes it or exits, so another user's helper needs its own GUID.
func tunnelAdapter(session uint32) string {
	return "elarni-tun-" + strconv.FormatUint(uint64(session), 10)
}

// tunnelInterface finds the adapter by its requested GUID. On a name clash
// Wintun renames one interface, so the name may belong to another one.
func tunnelInterface(guid *windows.GUID) (*winipcfg.MibIfRow2, error) {
	luid, err := winipcfg.LUIDFromGUID(guid)
	if err != nil {
		return nil, err
	}
	return luid.Interface()
}

// reloadVPNTunnel gives the running tunnel the next configuration's routing. Everything else the
// tunnel was started with must be the same: its adapter, routes and limits stay as they are.
func reloadVPNTunnel(running *vpnCommand, next vpnCommand, adapter string) (*xray.PolicyGroupsSnapshot, error) {
	strip := func(handshake *vpnHandshake) {
		handshake.Action, handshake.Config, handshake.Assets, handshake.ReuseAssets, handshake.RestoreToken = "", "", nil, false, ""
		handshake.PolicyManifest, handshake.PolicySession, handshake.ExpectedRevision = nil, "", 0
	}
	if !sameSession(running.vpnHandshake, next.vpnHandshake, strip) {
		return nil, xray.ErrRestartNeeded
	}
	if xray.HasPolicyManifest(next.PolicyManifest) {
		if xray.ActivePolicySession() == nil {
			return nil, xray.ErrRestartNeeded
		}
		config, reboundManifest, err := prepareTunnelConfigWithPolicy(next.Config, next.PolicyManifest, func(raw []byte) ([]byte, error) {
			return share.WindowsTunnelConfig(raw, adapter, next.RoutePolicy)
		})
		if err != nil {
			return nil, err
		}
		snap, err := xray.ReloadRoutingWithPolicyRestoring(string(config), reboundManifest, next.PolicySession, next.ExpectedRevision, next.RestoreToken)
		if err != nil {
			return nil, err
		}
		running.Config = next.Config
		running.PolicyManifest = next.PolicyManifest
		recordRuntimeConfig(next.Config, next.MemoryLimitMB, next.TCPMaxConnections, next.UDPMaxConnections, true)
		return &snap, nil
	}
	// Config-only VPN reload applies strictly to legacy (non-policy) sessions.
	if xray.ActivePolicySession() != nil {
		return nil, xray.ErrPolicyManifestRequired
	}
	if marked, err := xray.HasPolicyMarker(next.Config); err == nil && marked {
		return nil, xray.ErrPolicyManifestRequired
	}
	config, err := share.WindowsTunnelConfig([]byte(next.Config), adapter, next.RoutePolicy)
	if err != nil {
		return nil, err
	}
	if err := xray.ReloadRoutingRestoring(string(config), next.RestoreToken); err != nil {
		return nil, err
	}
	running.Config = next.Config
	recordRuntimeConfig(next.Config, next.MemoryLimitMB, next.TCPMaxConnections, next.UDPMaxConnections, true)
	return nil, nil
}

// switchVPNTunnel runs another server's core over the running tunnel's adapter (switch.go). stopMoves ends
// the mover's pass first, in the switch's goroutine, so that a switch that hangs leaves no mover to wait for.
func switchVPNTunnel(running *vpnCommand, next vpnCommand, adapter string, closed <-chan struct{}, stopMoves func()) switchOutcome {
	strip := func(handshake *vpnHandshake) {
		handshake.Action, handshake.Config, handshake.Assets, handshake.ReuseAssets, handshake.RestoreToken, handshake.Failover = "", "", nil, false, "", nil
	}
	config, err := share.WindowsTunnelConfig([]byte(next.Config), adapter, next.RoutePolicy)
	if err != nil || !switchable(running.vpnHandshake, next.vpnHandshake, strip, next.RoutePolicy, next.Failover) {
		return switchRefused
	}
	outcome := runSwitch(context.Background(), closed, func() error {
		stopMoves()
		return switchCore(string(config), func() { startFailoverUntil(context.Background(), closed, next.Failover) })
	})
	if outcome == switched {
		running.Config, running.Failover = next.Config, next.Failover
		recordRuntimeConfig(next.Config, next.MemoryLimitMB, next.TCPMaxConnections, next.UDPMaxConnections, true)
	}
	return outcome
}

// vpnFailureCode is a failed start's reply error, vpn_<stage>_failed, with the Windows
// error number err carries; native is that number, 0 without one.
func vpnFailureCode(stage string, err error) (code string, native syscall.Errno) {
	code = "vpn_" + stage + "_failed"
	if errors.As(err, &native) {
		code += "_" + strconv.FormatUint(uint64(native), 10)
	}
	return code, native
}

// coreStage is the stage a core that did not start reports. The TUN creates its Wintun
// adapter inside the core's start: a refused adapter is Wintun's failure, as a DLL that
// did not load is, so the app names the driver and does not fail over to another server.
func coreStage(err error) string {
	if errors.Is(err, tun.ErrAdapter) {
		return "wintun"
	}
	return "core"
}

// startFailure reports a protectDNS error from the pre-start hook as "dns" instead of "core".
func startFailure(err, dnsErr error) (string, error) {
	if dnsErr != nil {
		return "dns", dnsErr
	}
	return coreStage(err), err
}

// preStartGuard installs the WFP DNS/protected-routes guard from WindowsTun.Start's pre-start
// hook before any Wintun routes, DNS settings, or DNS cache flush take effect.
type preStartGuard struct {
	mu                              sync.Mutex
	guard                           *childGuard
	protected, named                []netip.Prefix
	protect                         func(luid uint64, others []uint64, protected, named []netip.Prefix) error
	installed, committed, abandoned bool
	dnsErr                          error
}

func (p *preStartGuard) beforeStart(luid uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.abandoned {
		return errors.New("vpn_start_cancelled")
	}
	setActiveTunnelLUID(winipcfg.LUID(luid))
	physicalNetwork.invalidate()
	if err := p.protect(luid, nil, p.protected, p.named); err != nil {
		p.dnsErr = err
		return err
	}
	p.installed = true
	return nil
}

func (p *preStartGuard) finish() (installed bool, dnsErr error) {
	p.mu.Lock()
	p.abandoned = true
	installed, dnsErr = p.installed, p.dnsErr
	commit := installed && !p.committed
	p.committed = p.committed || commit
	p.mu.Unlock()
	if commit {
		// It also replaced any guard a lost tunnel kept.
		p.guard.installed, p.guard.keep, p.guard.failed = true, false, false
	}
	return installed, dnsErr
}

// Tests replace these: they have no Wintun.
var (
	loadTunnelWintun = loadPinnedWintun
	prepareAdapter   = tun.PrepareAdapter
)

// runVPNTunnel runs one tunnel. code 0 is a requested stop; ready says the tunnel
// was up; fatal says this process cannot run another one.
func runVPNTunnel(pipe io.Writer, parent windows.Handle, request vpnCommand, commands <-chan vpnCommand, closed <-chan struct{}, guard *childGuard, held *heldAssets) (code int, ready, fatal bool) {
	if request.RecordDiagnostics {
		defer startRecording(true, vpnRecordingDirectory(parent), 0)()
	}
	recordRuntimeConfig(request.Config, request.MemoryLimitMB, request.TCPMaxConnections, request.UDPMaxConnections, true)
	if flightrecorder.Enabled() {
		version := windows.RtlGetVersion()
		flightrecorder.Record(flightrecorder.Event{Name: "windows_vpn_start", Values: map[string]int64{"parent_pid": int64(os.Getppid()), "windows_major": int64(version.MajorVersion), "windows_minor": int64(version.MinorVersion), "windows_build": int64(version.BuildNumber)}})
		defer func() {
			stop := map[string]int64{"exit_code": int64(code)}
			if fatal {
				stop["fatal"] = 1
			}
			flightrecorder.Record(flightrecorder.Event{Name: "windows_vpn_stop", Values: stop})
		}()
	}
	fail := func(stage string, err error) (int, bool, bool) {
		code, native := vpnFailureCode(stage, err)
		if flightrecorder.Enabled() {
			flightrecorder.Record(flightrecorder.Event{Name: "windows_vpn_failure", Code: code, Values: map[string]int64{"native_error": int64(native)}})
		}
		writeFrame(pipe, map[string]any{"ready": false, "error": code})
		return 1, false, false
	}
	// The broker's session: a runas child shares it, the service's child runs in session 0.
	var session uint32
	broker, err := windows.GetProcessId(parent)
	if err == nil {
		err = windows.ProcessIdToSessionId(broker, &session)
	}
	if err != nil {
		return fail("adapter", err)
	}
	adapter := tunnelAdapter(session)
	// Claimed before any route or adapter exists, so another user's live helper
	// keeps the machine untouched; held until the guard has been released.
	err = guard.claim()
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		writeFrame(pipe, map[string]any{"ready": false, "error": "vpn_guard_busy"})
		return 1, false, false
	}
	if err != nil {
		return fail("dns", err)
	}
	if err := renewBootBlock(); err != nil {
		return fail("boot_block", err)
	}
	wintun, err := bundledWintun()
	if err == nil {
		err = loadTunnelWintun(wintun)
	}
	if err != nil {
		return fail("wintun", err)
	}
	// Creating the adapter is the longest step of a first start and needs none of the work below.
	takeBack := prepareAdapter(adapter, share.WindowsAdapterDescription)
	// A start that fails before its core takes the adapter leaves none. This runs after the core's stop
	// and before the caller gives up the guard, whose claim covers every change to the machine, however long
	// Wintun takes: it bounds its own waits, and the failed start is answered already. After a fatal end the
	// process goes, and its adapter with it.
	defer func() {
		if !fatal {
			takeBack()
		}
	}()
	if held.load(request) != nil {
		return fail("assets", nil)
	}
	filesystem.NewFileReader = func(string) (io.ReadCloser, error) { return nil, errors.New("file_access_denied") }
	if err := xray.ValidatePolicySpecs(request.PolicyManifest, request.PolicyFallback, request.PolicyLatency); err != nil {
		writeFrame(pipe, map[string]any{"ready": false, "error": tunnelConfigErrorCode(err)})
		return 1, false, false
	}
	config, reboundManifest, err := prepareTunnelConfigWithPolicy(request.Config, request.PolicyManifest, func(raw []byte) ([]byte, error) {
		return share.WindowsTunnelConfig(raw, adapter, request.RoutePolicy)
	})
	if err != nil {
		writeFrame(pipe, map[string]any{"ready": false, "error": tunnelConfigErrorCode(err)})
		return 1, false, false
	}
	if err = bindPhysicalRoutes(); err != nil {
		return fail("routes", err)
	}
	if request.LogLevel != "" && xray.SetLogLevel(request.LogLevel) != nil {
		writeFrame(pipe, map[string]any{"ready": false, "error": "invalid_vpn_config"})
		return 1, false, false
	}
	// With Block traffic without VPN every prefix the tunnel takes also leads into the loopback
	// interface, before the core adds the tunnel's own routes (see fallbackRoutes). They stay as
	// long as the guard, which releaseGuard ends; another tunnel's that this one has not go here.
	tunnelRoutes, err := share.WindowsRoutes(request.RoutePolicy)
	if err != nil {
		return fail("routes", err)
	}
	protected, err := share.WindowsProtectedRoutes(request.RoutePolicy)
	if err != nil {
		return fail("routes", err)
	}
	// System DNS asks for the names the profile lists for it on the physical network, as long as
	// the tunnel runs (windows_system_dns.go).
	dnsGuard := &tunnelDNSGuard{install: protectDNS, luid: adapterLUID, open: openDNSClient}
	// After the core's stop, before the caller releases the guard or keeps it.
	defer dnsGuard.end()
	systemDNS := newWindowsSystemDNS(protected, dnsGuard)
	defer systemDNS.start()()
	fallback := fallbackRoutes(tunnelRoutes, request.RoutePolicy != nil && request.RoutePolicy.BlockWithoutVPN)
	// Taken before the routes are placed, so the app gets a warning about them with the tunnel's first lines.
	logCursor := xray.LastLogSeq()
	placement, err := placeFallbackRoutes(helperFallbackRoutes, currentGuardMarker(), fallback)
	if !guard.installed {
		// Until protectDNS puts this child's guard in place, a start that fails takes back only the
		// fallback routes it added. A guard a crashed helper left stays, with its routes and marker:
		// with Block traffic without VPN the app keeps it until a tunnel replaces it. Deferred
		// before the core's stop, so it runs after the tunnel's routes are gone. Routes it cannot
		// remove stay named in the marker, for a later start, a stop and Repair.
		defer func() {
			if !guard.installed {
				_ = undoFallbackRoutes(helperFallbackRoutes, currentGuardMarker(), placement)
			}
		}()
	}
	if err != nil {
		return fail("block_routes", err)
	}
	if placement.left != nil {
		log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
			Content: "Block traffic without VPN is off, but some of its earlier routes could not be removed; the VPN tries again when it disconnects: " + placement.left.Error()})
	}
	started := make(chan error, 1)
	tun.SetSessionLimits(request.TCPMaxConnections, request.UDPMaxConnections)
	if request.MemoryLimitMB > 0 {
		xray.SetMemoryLimit(int64(request.MemoryLimitMB) * 1024 * 1024)
	} else {
		xray.SetMemoryLimit(math.MaxInt64)
	}
	// Clear after StopXray closes the Wintun adapter so shutdown refreshes still exclude it by LUID.
	defer setActiveTunnelLUID(0)
	preStart := &preStartGuard{guard: guard, protected: protected, named: placement.named, protect: dnsGuard.protect}
	tun.SetBeforeStart(preStart.beforeStart)
	// The caller lifts the DNS guard after this returns, so DNS stays blocked until
	// the tunnel is gone. Clear the pre-start hook only after RunXrayFromJSON exits so
	// an abandoned start still sees the registered callback and aborts before Wintun setup.
	go func() {
		var err error
		if len(reboundManifest) > 0 {
			err = xray.RunXrayFromJSONWithPolicy(string(config), reboundManifest)
		} else {
			err = xray.RunXrayFromJSON(string(config))
		}
		tun.SetBeforeStart(nil)
		started <- err
	}()
	// A switch that did not end holds the core (switch.go): neither StopXray nor its wait, and this
	// process is not used again.
	var hung bool
	defer func() {
		if hung {
			fatal = true
			return
		}
		done := make(chan error, 1)
		go func() { done <- xray.StopXray() }()
		select {
		case err := <-done:
			if err != nil {
				fatal = true
			} else {
				// The elevated owner survives disconnect; only heldAssets keeps the raw geodata.
				filesystem.NewAssetReader = nil
			}
		// Below the broker's 8 s stop wait. Hundreds of flows and the Wintun close can
		// pass 2 s, which then ended the elevated owner on a server switch.
		case <-awakeAfter(6 * time.Second):
			fatal = true // Never reuse globals while a previous runtime is stopping.
		}
	}()
	defer preStart.finish()
	select {
	case err = <-started:
	case <-closed:
		return 1, false, true
	case <-awakeAfter(30 * time.Second):
		if flightrecorder.Enabled() {
			flightrecorder.Record(flightrecorder.Event{Name: "windows_vpn_failure", Code: "startup_timeout"})
		}
		return 1, false, true
	}
	guardInstalled, dnsErr := preStart.finish()
	if err != nil {
		if code := policyErrorCode(err); code != "" {
			writeFrame(pipe, map[string]any{"ready": false, "error": code})
			return 1, false, false
		}
		stage, cause := startFailure(err, dnsErr)
		return fail(stage, cause)
	}
	iface, err := tunnelInterface(tun.AdapterGUID(adapter))
	if err != nil {
		return fail("adapter", err)
	}
	if !guardInstalled {
		setActiveTunnelLUID(iface.InterfaceLUID)
		physicalNetwork.invalidate()
	}
	// Without protected routes the DNS servers of other VPNs' adapters stay reachable; the loop
	// below follows those adapters as they come, go and change their routes.
	var others *otherVPNWatch
	if len(protected) == 0 {
		others = newOtherVPNWatch(uint64(iface.InterfaceLUID), func(adapters []uint64) error {
			return dnsGuard.protect(uint64(iface.InterfaceLUID), adapters, nil, placement.named)
		})
		others.start(time.Now())
	}
	if !guardInstalled {
		if err := dnsGuard.protect(uint64(iface.InterfaceLUID), nil, protected, placement.named); err != nil {
			return fail("dns", err)
		}
		// It also replaced any guard a lost tunnel kept.
		guard.installed, guard.keep, guard.failed = true, false, false
	}
	if flightrecorder.Enabled() {
		flightrecorder.Record(flightrecorder.Event{Name: "windows_vpn_ready", Values: map[string]int64{"interface_index": int64(iface.InterfaceIndex)}})
	}
	// Its probes leave by the servers' outbounds, whose sockets are bound to the physical network as
	// the tunnel's are. It stops with the core. A provider's reserve policy that finds no server
	// that works fails the start, as a core that does not start does; closing the broker pipe
	// cancels the wait immediately so deferred Xray stop and DNS guard cleanup still run.
	if ok, cancelled := startFailoverUntil(context.Background(), closed, request.Failover); !ok {
		if cancelled {
			return 1, false, true
		}
		return fail("core", nil)
	}
	if err := xray.StartPolicyControllers(request.PolicyFallback, request.PolicyLatency, request.Failover); err != nil {
		writeFrame(pipe, map[string]any{"ready": false, "error": policyErrorCode(err)})
		return 1, false, false
	}
	// Last, when the tunnel works: what the block held back goes into it, or meets the kill switch.
	if err := liftBootBlock(); err != nil {
		return fail("boot_block", err)
	}
	readyReply := vpnReply{
		vpnReplyBase: vpnReplyBase{
			Ready:   true,
			Adapter: iface.Alias(),
			Session: xray.ActiveCoreSessionID(),
		},
	}
	if snap, err := xray.ReadPolicyGroups(); err == nil {
		readyReply.Policy = &snap
	}
	if writeFrame(pipe, readyReply) != nil {
		return 1, true, true
	}
	// Windows keeps a connection on the network it was opened on: one opened before this tunnel
	// would run outside it for as long as it lives, and a listed app that was already running
	// would skip per-app routing until it reconnects.
	tunnelCtx, cancelTunnel := context.WithCancel(context.Background())
	var moveWG sync.WaitGroup
	defer func() {
		cancelTunnel()
		moveWG.Wait()
	}()
	startMove := func(since *xray.PerAppGate) {
		moveWG.Add(1)
		go func() {
			defer moveWG.Done()
			moveOpenedConnections(tunnelCtx, routedInto(iface.InterfaceLUID), nil, nil, since)
		}()
	}
	startMove(nil)
	sleep := newResumeClock(windowsSuspended)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var gate metricsGate
	var connections connectionsCursor
	var failover failoverCursor
	var policy policyCursor
	// The path generation last sent to the broker, which passes it on to the app.
	var pathSent bool
	var pathLast uint64
	// What was last sent of System DNS's availability.
	var systemDNSSent bool
	var systemDNSLast string
	for {
		select {
		case <-closed:
			return 1, true, true
		case command := <-commands:
			if command.Action == "control" {
				if !slices.Contains(vpnControlMethods, command.Method) {
					return 1, true, true
				}
				reply := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: iface.Alias()}}
				data, err, _ := handleLocalSessionControl(command.Method, command.Payload)
				if err != nil {
					reply.Error = controlErrorCode(command.Method, err)
				} else if encoded, merr := json.Marshal(data); merr != nil {
					reply.Error = "policy_invalid"
				} else {
					reply.Data = encoded
				}
				if writeFrame(pipe, reply) != nil {
					return 1, true, true
				}
				continue
			}
			if command.Action == "reload" {
				// Answered as a running tunnel either way: a refused reload changed nothing.
				reply := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: iface.Alias()}}
				if snap, err := reloadVPNTunnel(&request, command, adapter); err != nil {
					reply.Error = reloadPolicyErrorCode(err)
				} else {
					reply.Policy = snap
					// As at the start, for the apps the change put into the tunnel: they have
					// connections outside it. The other apps' are left as they are.
					startMove(xray.ReplacedPerAppGate())
				}
				if writeFrame(pipe, reply) != nil {
					return 1, true, true
				}
				continue
			}
			if command.Action == "switch" {
				// Its routes, guard and path stay. It ends as a start's core start does.
				reply := vpnReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: iface.Alias(), Error: reloadCode(xray.ErrRestartNeeded)}}
				stopped := false
				switch switchVPNTunnel(&request, command, adapter, closed, func() { stopped = true; cancelTunnel(); moveWG.Wait() }) {
				case switchCut:
					hung = true
					return 1, true, true
				case switchFailed:
					return fail("core", nil)
				case switched:
					gate, connections, failover = metricsGate{}, connectionsCursor{}, failoverCursor{}
					reply.Error, reply.Switched, reply.Session = "", true, xray.ActiveCoreSessionID()
				}
				if stopped {
					// As at the start; a refused switch had its pass cut short. The deferred stop cancels it.
					moveCtx, cancelMove := context.WithCancel(context.Background())
					tunnelCtx, cancelTunnel = moveCtx, cancelMove
					startMove(nil)
				}
				if writeFrame(pipe, reply) != nil {
					return 1, true, true
				}
				// The new core's first status follows the reply.
				ticker.Reset(time.Second)
				continue
			}
			if command.Action != "stop" {
				return 1, true, true
			}
			guard.hold = command.Hold
			return 0, true, false
		case now := <-ticker.C:
			if state, err := windows.WaitForSingleObject(parent, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
				return 1, true, true
			}
			// The tunnel ends when its core stopped or lost its TUN, or when its adapter is gone; the
			// lines that say why go out first.
			lastLogs := func() {
				if logs := xray.ReadLogs(logCursor).Entries; len(logs) > 0 {
					_ = writeFrame(pipe, vpnReply{vpnReplyBase: vpnReplyBase{Logs: logs}})
				}
			}
			if !xray.GetXrayState() {
				lastLogs()
				return 1, true, false
			}
			// A disabled or removed adapter carries nothing while the core keeps running.
			if current, err := iface.InterfaceLUID.Interface(); err != nil || current.OperStatus != winipcfg.IfOperStatusUp {
				lastLogs()
				return 1, true, false
			}
			if sleep.resumed() {
				physicalNetwork.resume()
			}
			if others != nil {
				others.tick(now)
			}
			var reply vpnReply
			if logs := xray.ReadLogs(logCursor).Entries; len(logs) > 0 {
				logCursor = logs[len(logs)-1].Seq
				reply.Logs = logs
			}
			if request.StreamMetrics {
				if metrics, err := xray.GetRuntimeMetrics(); err == nil && gate.due(metrics, reply.Logs != nil, now) {
					reply.Metrics = &metrics
				}
				reply.Connections = connections.read()
			}
			reply.Failover = failover.read()
			reply.Policy = policy.read()
			if generation := internet.PathGeneration(); !pathSent || generation != pathLast {
				if pathSent {
					// Another physical network: its servers and settings.
					systemDNS.refresh()
				}
				reply.PathGeneration, pathSent, pathLast = &generation, true, generation
			}
			// A DNS settings change has no notification: read again at most every 30 s here, and on
			// a lookup when older than 5 s.
			if reason := systemDNS.unavailable(30 * time.Second); !systemDNSSent || reason != systemDNSLast {
				reply.SystemDNS, systemDNSSent, systemDNSLast = &reason, true, reason
			}
			if (reply.Metrics != nil || reply.Logs != nil || reply.Connections != nil || reply.Failover != nil || reply.Policy != nil || reply.PathGeneration != nil || reply.SystemDNS != nil) && writeFrame(pipe, reply) != nil {
				return 1, true, true
			}
		}
	}
}
