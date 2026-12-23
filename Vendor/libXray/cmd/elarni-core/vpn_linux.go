//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	libdns "github.com/xtls/libxray/dns"
	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/xray"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// linuxWorkerStartWait bounds a worker's start, and linuxWorkerPolicyStartWait one with a reserve
// policy, which also waits for the selector's first verdict (xray.FailoverVerdictBudget) after
// the core's 30 s start; both stay below linuxStartWait, which the broker waits for the supervisor.
const (
	linuxWorkerStartWait       = 40 * time.Second
	linuxWorkerPolicyStartWait = 100 * time.Second
	linuxStartWait             = 110 * time.Second
)

type linuxCommand struct {
	// start, stop, reload, switch and control come from the broker; pause goes only from the supervisor to its
	// worker, whose firewall keeper then stops, before the supervisor removes the firewall.
	Action  string          `json:"action"`
	Method  string          `json:"method,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	// Hold marks a stop the app follows with another start: with Block traffic without
	// VPN the kill switch stays in place between the two tunnels.
	Hold bool `json:"hold,omitempty"`
	// Release marks a stop after which the user wants no VPN (Disconnect, quitting): it
	// also lifts the kill switch a lost tunnel kept. Hold wins; the app sends one at most.
	Release    bool           `json:"release,omitempty"`
	Request    vpnRequest     `json:"request"`
	Network    linuxNetwork   `json:"network"`
	Owner      int            `json:"owner"` // Set by the supervisor: the user the worker records for.
	AssetSizes map[string]int `json:"assets"`
	assets     map[string][]byte
}

const linuxRecordingRoot = "/var/log/elarni"

func linuxRecordingDirectory(uid int) string {
	return filepath.Join(linuxRecordingRoot, strconv.Itoa(uid))
}

// prepareLinuxRecording gives the user their own directory under a root-owned parent,
// so they can read and mark the recording but cannot swap the directory for a link.
func prepareLinuxRecording(uid int) string {
	if err := os.Mkdir(linuxRecordingRoot, 0755); err != nil && !errors.Is(err, os.ErrExist) {
		return ""
	}
	info, err := os.Lstat(linuxRecordingRoot)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 || os.Chmod(linuxRecordingRoot, 0755) != nil {
		return ""
	}
	directory := linuxRecordingDirectory(uid)
	if err := os.Mkdir(directory, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return ""
	}
	if info, err := os.Lstat(directory); err != nil || !info.IsDir() || os.Lchown(directory, uid, -1) != nil {
		return ""
	}
	return directory
}

type linuxReply struct {
	vpnReplyBase
	PID int `json:"helperPid,omitempty"`
	// "ready" is the VPN service's first frame on a connection it admitted (service_linux.go).
	Service string `json:"service,omitempty"`
}

func (r linuxReply) MarshalJSON() ([]byte, error) {
	return r.vpnReplyBase.marshalLinux(r.PID, r.Service)
}

// linuxChild is a root supervisor: a pkexec process, or a connection to one the VPN service started.
type linuxChild struct {
	command    *exec.Cmd     // nil for a service connection
	connection *net.UnixConn // nil for a process
	input      io.WriteCloser
	writing    sync.Mutex // held for one whole command (write)
	quit       bool       // under writing: a quit asked for the release, and no command may follow it
	replies    chan linuxReply
	done       chan struct{}
	err        error       // published by closing done
	up         atomic.Bool // a started tunnel that was neither stopped nor lost, in pipe order
	// A switch's reply that read is forwarding is its request's answer, however long the forward
	// takes; a request that gave up has none forwarded after it (giveUp).
	mu                 sync.Mutex
	forwarding, gaveUp bool
}

var linuxBroker struct {
	sync.Mutex
	child   *linuxChild
	closed  bool
	metrics *xray.RuntimeMetrics
	path    *uint64 // the worker's path generation, once its running tunnel reported it
	// Set with child: this process then ends with its input and not with SIGTERM (outliveStop), until platformStop.
	giveBack func()
}

func linuxReadFrame(reader io.Reader, target any) error {
	err := readIPCFrame(reader, target)
	if errors.Is(err, errInvalidIPCFrame) {
		return errors.New("invalid_request")
	}
	return err
}
func linuxWriteFrame(writer io.Writer, value any) error {
	err := writeIPCFrame(writer, value)
	if errors.Is(err, errInvalidIPCFrame) {
		return errors.New("invalid_request")
	}
	return err
}
func linuxReadCommand(reader io.Reader) (linuxCommand, error) {
	var command linuxCommand
	if linuxReadFrame(reader, &command) != nil || (command.Action != "start" && command.Action != "stop" && command.Action != "reload" && command.Action != "switch" && command.Action != "pause" && command.Action != "control") || len(command.AssetSizes) > 2 {
		return command, errors.New("invalid_request")
	}
	if command.Action == "control" {
		if !slices.Contains(vpnControlMethods, command.Method) || len(command.Payload) > maxControlPayloadBytes ||
			len(command.AssetSizes) > 0 || command.Request.Config != "" || len(bytes.TrimSpace(command.Request.PolicyManifest)) > 0 {
			return command, errors.New("invalid_request")
		}
		command.assets = map[string][]byte{}
		return command, nil
	}
	if command.Method != "" || len(command.Payload) > 0 {
		return command, errors.New("invalid_request")
	}
	command.assets = map[string][]byte{}
	for name, size := range command.AssetSizes {
		if (name != "geoip.dat" && name != "geosite.dat") || size <= 0 || size > geo.MaxFileBytes {
			return command, errors.New("invalid_assets")
		}
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if size := command.AssetSizes[name]; size > 0 {
			data := make([]byte, size)
			if _, err := io.ReadFull(reader, data); err != nil {
				return command, err
			}
			command.assets[name] = data
		}
	}
	return command, nil
}
func linuxWriteCommand(writer io.Writer, command linuxCommand) error {
	command.AssetSizes = map[string]int{}
	for name, data := range command.assets {
		command.AssetSizes[name] = len(data)
	}
	if err := linuxWriteFrame(writer, command); err != nil {
		return err
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if data := command.assets[name]; len(data) != 0 {
			if _, err := io.Copy(writer, bytes.NewReader(data)); err != nil {
				return err
			}
		}
	}
	return nil
}
func validLinuxRequest(request vpnRequest) error {
	if err := validateVPNRequestLimits(request); err != nil {
		return err
	}
	if err := xray.ValidatePolicySpecs(request.PolicyManifest, request.PolicyFallback, request.PolicyLatency); err != nil {
		return errors.New(tunnelConfigErrorCode(err))
	}
	_, _, err := prepareTunnelConfigWithPolicy(request.Config, request.PolicyManifest, func(raw []byte) ([]byte, error) {
		return linuxTunnelConfig(raw, linuxNetwork{Name: "rvvalidate", DNSPort: 5353}, request.RoutePolicy)
	})
	if err != nil {
		return errors.New(tunnelConfigErrorCode(err))
	}
	return nil
}

func readLinuxVPNRequest(payload json.RawMessage) (vpnRequest, error) {
	request, err := decodeVPNRequest(payload)
	if err != nil {
		return request, err
	}
	if _, err := linuxTunnelConfig([]byte(request.Config), linuxNetwork{Name: "rvvalidate", DNSPort: 5353}, request.RoutePolicy); err != nil {
		return request, err
	}
	return request, nil
}

func startLinuxChild(command *exec.Cmd, events func(linuxReply)) (*linuxChild, error) {
	input, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	output, err := command.StdoutPipe()
	if err != nil {
		input.Close()
		return nil, err
	}
	// Diagnostics from a privileged process never expose config or credentials.
	command.Stderr = io.Discard
	if err := command.Start(); err != nil {
		input.Close()
		output.Close()
		return nil, err
	}
	child := &linuxChild{command: command, input: input, replies: make(chan linuxReply, 1), done: make(chan struct{})}
	go child.read(output, func() {
		input.Close()
		output.Close()
	}, command.Wait, events)
	return child, nil
}

// linuxWriteHalf ends only what the app sends on a service connection: the supervisor reads the
// end of its input and still answers, as through a pkexec child's closed stdin.
type linuxWriteHalf struct{ *net.UnixConn }

func (half linuxWriteHalf) Close() error { return half.CloseWrite() }

// startLinuxSocketChild serves a connection the VPN service admitted (after its hello).
func startLinuxSocketChild(connection *net.UnixConn, events func(linuxReply)) *linuxChild {
	child := &linuxChild{connection: connection, input: linuxWriteHalf{connection}, replies: make(chan linuxReply, 1), done: make(chan struct{})}
	go child.read(connection, func() { connection.Close() }, func() error { return nil }, events)
	return child
}

// read passes the supervisor's frames to requests and events until its output ends; then shut
// closes both directions and finish says how the supervisor ended.
func (child *linuxChild) read(output io.Reader, shut func(), finish func() error, events func(linuxReply)) {
	defer func() {
		shut()
		child.err = finish()
		close(child.done)
		close(child.replies)
	}()
	for {
		var reply linuxReply
		if linuxReadFrame(output, &reply) != nil {
			break
		}
		// Metrics, log lines, connections, the failover's status, policy updates, the path generation
		// and a tunnel loss are events, not replies.
		policyPush := reply.Policy != nil && !reply.Ready && reply.Error == "" && len(reply.Data) == 0
		if reply.Metrics != nil || len(reply.Logs) > 0 || reply.Connections != nil || reply.Failover != nil || reply.Lost || reply.PathGeneration != nil || policyPush {
			if reply.Lost {
				child.up.Store(false)
			}
			if events != nil {
				events(reply)
			}
			continue
		}
		child.up.Store(reply.Ready && reply.Adapter != "")
		// The new core's first event follows a switch's reply at once, and events are not queued: the reply
		// goes to events here, in order, before the next frame is read (switch.go).
		if reply.Switched && events != nil {
			child.mu.Lock()
			forward := !child.gaveUp
			child.forwarding = forward
			child.mu.Unlock()
			if forward {
				events(reply)
			}
		}
		select {
		case child.replies <- reply:
		default:
			shut()
			return
		}
	}
}
func (child *linuxChild) exitedWith(exit **exec.ExitError) bool {
	select {
	case <-child.done:
		return errors.As(child.err, exit)
	default:
		return false
	}
}
func (child *linuxChild) stop() error {
	child.input.Close()
	select {
	case <-child.done:
		if child.err != nil {
			return errors.New("vpn_cleanup_failed")
		}
		return nil
	case <-time.After(5 * time.Second):
		if child.command == nil {
			// No process here: the root supervisor read the end of its input and cleans up by
			// itself. Closing the connection ends the reader.
			child.connection.Close()
			select {
			case <-child.done:
			case <-time.After(3 * time.Second):
			}
			return errors.New("vpn_cleanup_failed")
		}
		// Only the root supervisor can kill its root worker. An unelevated launcher
		// closes both ownership pipes; the supervisor then reaps the worker itself.
		_ = child.command.Process.Kill()
		select {
		case <-child.done:
			return errors.New("vpn_cleanup_failed")
		case <-time.After(3 * time.Second):
			return errors.New("vpn_cleanup_failed")
		}
	}
}

// giveUp ends a request's wait, unless read is forwarding a switch's reply, which is then its answer.
func (child *linuxChild) giveUp() bool {
	child.mu.Lock()
	defer child.mu.Unlock()
	child.gaveUp = !child.forwarding
	return child.gaveUp
}

// write sends one whole command: a quit's stop between a start and its geodata would be read as geodata.
func (child *linuxChild) write(command linuxCommand) error {
	child.writing.Lock()
	defer child.writing.Unlock()
	if child.quit {
		return errors.New("cancelled")
	}
	return linuxWriteCommand(child.input, command)
}
func (child *linuxChild) request(command linuxCommand, timeout time.Duration) (linuxReply, error) {
	// One request at a time: the last one had its reply, or gave up and closed the input.
	child.mu.Lock()
	child.forwarding = false
	child.mu.Unlock()
	sent := make(chan error, 1)
	go func() { sent <- child.write(command) }()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	expired := timer.C
	select {
	case err := <-sent:
		if err != nil {
			return linuxReply{}, errors.New("vpn_failed")
		}
	case <-child.done:
		return linuxReply{}, errors.New("vpn_failed")
	case <-expired:
		if child.giveUp() {
			child.input.Close()
			return linuxReply{}, errors.New("vpn_timeout")
		}
		expired = nil
	}
	for {
		select {
		case reply, ok := <-child.replies:
			if !ok {
				return linuxReply{}, errors.New("vpn_failed")
			}
			if !reply.Ready {
				// Typed stage and policy codes from the root helper never carry config or paths.
				if code := policyErrorFromText(reply.Error); code != "" {
					return reply, errors.New(code)
				}
				if reply.Error == "invalid_vpn_config" {
					return reply, errors.New(reply.Error)
				}
				if strings.HasPrefix(reply.Error, "vpn_") && len(reply.Error) < 96 {
					return reply, errors.New(reply.Error)
				}
				return reply, errors.New("vpn_failed")
			}
			return reply, nil
		case <-expired:
			if child.giveUp() {
				child.input.Close()
				return linuxReply{}, errors.New("vpn_timeout")
			}
			expired = nil
		}
	}
}
func runVPN(payload json.RawMessage) (any, error) {
	// The broker lives for the whole session; its geodata copies are garbage now.
	defer debug.FreeOSMemory()
	return startVPN(payload)
}

// chooseLinuxSupervisor returns a connection to the supervisor the VPN service starts when an
// administrator let this account use it, otherwise the pkexec command for this build's helper.
func chooseLinuxSupervisor(executable string, connect func(executable string) *net.UnixConn, helper func(executable string) (string, bool, error)) (*net.UnixConn, *exec.Cmd, error) {
	if service := connect(executable); service != nil {
		return service, nil, nil
	}
	path, installed, err := helper(executable)
	if err != nil {
		return nil, nil, err
	}
	// The install may have pointed the service at this build's helper; without one, nothing changed.
	if installed {
		if service := connect(executable); service != nil {
			return service, nil, nil
		}
	}
	return nil, exec.Command(linuxTool("pkexec", "/usr/bin", "/run/wrappers/bin"), path, "--linux-supervisor"), nil
}

func startVPN(payload json.RawMessage) (any, error) {
	request, err := readLinuxVPNRequest(payload)
	if err != nil {
		return nil, err
	}
	root, err := linuxAssetRoot()
	if err != nil {
		return nil, err
	}
	assets, err := readAssets(root, request.AssetRevision)
	if err != nil {
		return nil, err
	}
	linuxBroker.Lock()
	idle := linuxBroker.child == nil
	linuxBroker.Unlock()
	var command *exec.Cmd
	var service *net.UnixConn
	if idle {
		executable, err := os.Executable()
		if err != nil {
			return nil, errors.New("native_unavailable")
		}
		command = exec.Command(executable, "--linux-supervisor")
		if os.Geteuid() != 0 {
			// Installing the helper waits for authentication; keep the broker unlocked.
			service, command, err = chooseLinuxSupervisor(executable, linuxServiceConnection, installedLinuxHelper)
			if err != nil {
				return nil, err
			}
		}
	}
	events := linuxBrokerEvent
	linuxBroker.Lock()
	child := linuxBroker.child
	if linuxBroker.closed {
		linuxBroker.Unlock()
		if service != nil {
			service.Close()
		}
		return nil, errors.New("cancelled")
	}
	// Only a stop clears the child, and it closes the broker too: a child seen above is still here.
	if child == nil && service != nil {
		child = startLinuxSocketChild(service, events)
		linuxBroker.child = child
	} else if child == nil {
		child, err = startLinuxChild(command, events)
		if err != nil {
			linuxBroker.Unlock()
			return nil, errors.New("elevation_failed")
		}
		linuxBroker.child = child
	} else if service != nil {
		// Another start won the race: its supervisor serves this one too.
		service.Close()
	}
	if linuxBroker.giveBack == nil {
		linuxBroker.giveBack = outliveStop(func() { os.Exit(1) })
	}
	linuxBroker.metrics = nil
	linuxBroker.path = nil
	linuxBroker.Unlock()
	// The last tunnel's selector went with it.
	relayFailover(nil)
	relayPolicy(nil)
	reply, err := child.request(linuxCommand{Action: "start", Request: request, assets: assets}, linuxStartWait)
	if err != nil {
		// A supervisor that answered failed only this tunnel and waits for the next connect.
		if reply.Error != "" && platformRunning() {
			return nil, err
		}
		_ = platformStop()
		var exit *exec.ExitError
		if !platformRunning() && child.exitedWith(&exit) && (exit.ExitCode() == 126 || exit.ExitCode() == 127) {
			return nil, errors.New("elevation_denied")
		}
		return nil, err
	}
	if reply.Policy != nil {
		relayPolicy(reply.Policy)
	}
	result := map[string]any{"adapter": reply.Adapter, "helperPid": reply.PID}
	if reply.Session != "" {
		result["session"] = reply.Session
	}
	if reply.Policy != nil {
		result["policy"] = reply.Policy
	}
	return result, nil
}

// linuxBrokerEvent keeps what the supervisor says by itself for the app's session, and forgets the old core's
// part at the reply of a switch that took place.
func linuxBrokerEvent(reply linuxReply) {
	linuxBroker.Lock()
	defer linuxBroker.Unlock()
	if linuxBroker.child != nil && !linuxBroker.closed {
		if reply.Metrics != nil || reply.Lost || reply.Switched {
			linuxBroker.metrics = reply.Metrics
		}
		if reply.PathGeneration != nil {
			linuxBroker.path = reply.PathGeneration
		} else if reply.Lost {
			linuxBroker.path = nil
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
			forgetReplacedCore()
		}
	}
}

// switchVPN hands the running tunnel the configuration of another server (switch.go).
func switchVPN(payload json.RawMessage) (any, error) {
	request, err := readLinuxVPNRequest(payload)
	linuxBroker.Lock()
	child := linuxBroker.child
	linuxBroker.Unlock()
	if err != nil || child == nil || !child.up.Load() {
		return nil, errors.New(reloadCode(xray.ErrRestartNeeded))
	}
	reply, err := child.request(linuxCommand{Action: "switch", Request: request}, linuxStartWait)
	if err == nil && reply.Error != "" {
		// Refused: the tunnel runs on.
		return nil, errors.New(reply.Error)
	}
	if err != nil {
		if reply.Error == "" {
			// No answer, or one out of turn: the next reply could not be told from this one.
			_ = platformStop()
		}
		// A supervisor that answered ended only this tunnel and waits for the next connect.
		return nil, err
	}
	return map[string]any{"adapter": reply.Adapter, "session": reply.Session}, nil
}

// reloadVPN hands the running tunnel another configuration. vpn_reload_restart says the tunnel
// cannot take it as it runs; it then runs as before and the app restarts it.
func reloadVPN(payload json.RawMessage) (any, error) {
	request, err := readLinuxVPNRequest(payload)
	if err != nil {
		return nil, err
	}
	linuxBroker.Lock()
	child := linuxBroker.child
	linuxBroker.Unlock()
	if child == nil || !child.up.Load() {
		return nil, errors.New(reloadCode(xray.ErrRestartNeeded))
	}
	reply, err := child.request(linuxCommand{Action: "reload", Request: request}, reloadWait+10*time.Second)
	if err != nil && (strings.HasPrefix(err.Error(), "vpn_reload_") || policyErrorFromText(err.Error()) != "") {
		// The supervisor answered, with no tunnel to reload: it lives on for the next start.
		return nil, err
	}
	if err != nil {
		// No answer, or one out of turn: the next reply could not be told from this one.
		_ = platformStop()
		return nil, errors.New("vpn_failed")
	}
	if reply.Error != "" {
		if code := policyErrorFromText(reply.Error); code != "" {
			return nil, errors.New(code)
		}
		return nil, errors.New(reply.Error)
	}
	if reply.Policy != nil {
		relayPolicy(reply.Policy)
		return reply.Policy, nil
	}
	return map[string]any{}, nil
}

// controlVPN runs one allowlisted in-session policy, probe-scheduler, or read command through
// the supervisor to the active root worker without recreating the TUN or policy routing.
func controlVPN(method string, payload json.RawMessage) (any, error) {
	if !slices.Contains(vpnControlMethods, method) || len(payload) > maxControlPayloadBytes {
		return nil, errors.New("policy_invalid")
	}
	linuxBroker.Lock()
	child := linuxBroker.child
	linuxBroker.Unlock()
	if child == nil || !child.up.Load() {
		return nil, errors.New("policy_session_changed")
	}
	wait := 8 * time.Second
	switch method {
	case "reserveProbeStart":
		wait = xray.MaxExternalQueueWait + 5*time.Second
	case "checkPolicyGroup":
		wait = reloadWait
	}
	reply, err := child.request(linuxCommand{Action: "control", Method: method, Payload: payload}, wait)
	if err != nil {
		if code := policyErrorFromText(err.Error()); code != "" {
			return nil, errors.New(code)
		}
		_ = platformStop()
		return nil, errors.New("vpn_failed")
	}
	if reply.Error != "" {
		if code := policyErrorFromText(reply.Error); code != "" {
			return nil, errors.New(code)
		}
		return nil, errors.New("policy_invalid")
	}
	if len(reply.Data) == 0 {
		return map[string]any{}, nil
	}
	return reply.Data, nil
}

func stopVPN(payload json.RawMessage) (any, error) {
	var request struct {
		Hold    bool `json:"hold"`
		Release bool `json:"release"`
	}
	_ = json.Unmarshal(payload, &request)
	linuxBroker.Lock()
	child := linuxBroker.child
	linuxBroker.metrics = nil
	linuxBroker.path = nil
	linuxBroker.Unlock()
	if child == nil {
		return map[string]any{}, nil
	}
	_, err := child.request(linuxCommand{Action: "stop", Hold: request.Hold, Release: request.Release}, 10*time.Second)
	if err != nil {
		_ = platformStop()
	}
	return map[string]any{}, err
}

// guardOwnerEnds reports whether a quit may still have a guard to clear: a supervisor that ends
// owns it, and only root, as the root service, clears it without an approval.
func guardOwnerEnds() bool {
	return os.Geteuid() == 0 && linuxSupervisorRunning()
}

// clearVPNGuard backs Repair and the first connect after a helper crash, and asks
// for consent only when a guard may remain (unless nonInteractive is requested,
// as during app quit, which avoids popping a doomed polkit prompt under a quit deadline).
func clearVPNGuard(payload json.RawMessage) (any, error) {
	if !linuxGuardLeft() {
		return map[string]any{}, nil
	}
	if os.Geteuid() == 0 {
		reapLinuxNetworks(linuxNetworkRecords, linuxNetwork.cleanup)
		return map[string]any{}, nil
	}
	var options struct {
		NonInteractive bool `json:"nonInteractive"`
	}
	_ = json.Unmarshal(payload, &options)
	if options.NonInteractive {
		return nil, errors.New("elevation_denied")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("native_unavailable")
	}
	helper, err := linuxHelper(executable)
	if err != nil {
		return nil, err
	}
	err = exec.Command(linuxTool("pkexec", "/usr/bin", "/run/wrappers/bin"), helper, "--clear-guard").Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) && (exit.ExitCode() == 126 || exit.ExitCode() == 127) {
		return nil, errors.New("elevation_denied")
	}
	if err != nil {
		return nil, errors.New("vpn_cleanup_failed")
	}
	return map[string]any{}, nil
}
func platformRunning() bool {
	linuxBroker.Lock()
	defer linuxBroker.Unlock()
	if linuxBroker.closed || linuxBroker.child == nil {
		return false
	}
	select {
	case <-linuxBroker.child.done:
		return false
	default:
		return true
	}
}
func platformTunnelUp() bool {
	linuxBroker.Lock()
	defer linuxBroker.Unlock()
	return !linuxBroker.closed && linuxBroker.child != nil && linuxBroker.child.up.Load()
}

// platformRelease tells the supervisor, before its input ends, that the user wants no VPN: without it
// the end keeps the kill switch, as a lost app's does. A start behind it would bring that back.
func platformRelease() {
	linuxBroker.Lock()
	child := linuxBroker.child
	linuxBroker.Unlock()
	if child != nil {
		child.writing.Lock()
		defer child.writing.Unlock()
		child.quit = true
		_ = linuxWriteCommand(child.input, linuxCommand{Action: "stop", Release: true})
	}
}

func platformStop() error {
	linuxBroker.Lock()
	child := linuxBroker.child
	giveBack := linuxBroker.giveBack
	linuxBroker.child, linuxBroker.giveBack = nil, nil
	linuxBroker.closed = true
	linuxBroker.metrics = nil
	linuxBroker.path = nil
	linuxBroker.Unlock()
	if giveBack != nil {
		giveBack()
	}
	relayFailover(nil)
	relayPolicy(nil)
	if child != nil {
		return child.stop()
	}
	return nil
}

// The Linux tunnel's worker asks System DNS through the host's resolver and has no
// state to report.
func platformSystemDNS() (string, bool) { return "", false }

func platformPathGeneration() (uint64, bool) {
	linuxBroker.Lock()
	defer linuxBroker.Unlock()
	if linuxBroker.closed || linuxBroker.path == nil {
		return 0, false
	}
	return *linuxBroker.path, true
}

func platformMetrics() (xray.RuntimeMetrics, error) {
	linuxBroker.Lock()
	defer linuxBroker.Unlock()
	if linuxBroker.metrics == nil {
		return xray.RuntimeMetrics{}, errors.New("not_running")
	}
	return *linuxBroker.metrics, nil
}

func platformMain() (bool, int) {
	if len(os.Args) == 3 && os.Args[1] == "--install-update" {
		if os.Geteuid() != 0 || installStagedUpdate(os.Args[2]) != nil {
			return true, 1
		}
		return true, 0
	}
	// Through pkexec: lists or unlists the approving account in the VPN service.
	if len(os.Args) == 3 && os.Args[1] == "--vpn-service" {
		if os.Geteuid() != 0 || changeLinuxVPNService(os.Args[2]) != nil {
			return true, 1
		}
		return true, 0
	}
	// From the VPN service's socket, one connection on stdin and stdout; the accounts it may serve.
	if len(os.Args) == 3 && os.Args[1] == "--linux-broker" {
		if os.Geteuid() != 0 {
			return true, 1
		}
		keepLinuxServiceSocket()
		executable, err := os.Executable()
		trusted := err == nil && linuxTrusted(executable)
		current := func(users []int) bool { return err == nil && linuxServiceSystem.current(executable, users) }
		output := os.Stdout
		os.Stdout = os.Stderr
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		defer cancel()
		return true, linuxServiceBroker(ctx, os.Stdin, output, os.Args[2], trusted, current, linuxSupervisor)
	}
	if len(os.Args) != 2 {
		return false, 0
	}
	mode := os.Args[1]
	if mode != "--linux-supervisor" && mode != "--linux-worker" && mode != "--linux-probe" && mode != "--install-helper" && mode != "--clear-guard" {
		return false, 0
	}
	if os.Geteuid() != 0 {
		return true, 1
	}
	if mode == "--clear-guard" {
		// Only records whose supervisor died are released; a live tunnel keeps its guard.
		reapLinuxNetworks(linuxNetworkRecords, linuxNetwork.cleanup)
		return true, 0
	}
	if mode == "--install-helper" {
		if _, err := installLinuxHelper(); err != nil {
			return true, 1
		}
		return true, 0
	}
	output := os.Stdout
	os.Stdout = os.Stderr
	ctx, cancel := linuxHelperContext()
	defer cancel()
	if mode == "--linux-probe" {
		return true, linuxProbeChild(ctx, os.Stdin, output)
	}
	if mode == "--linux-worker" {
		return true, linuxWorker(ctx, os.Stdin, output)
	}
	// pkexec names the account that approved the supervisor.
	owner := os.Getuid()
	if value := os.Getenv("PKEXEC_UID"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 0 {
			return true, 1
		}
		owner = parsed
	}
	// pkexec becomes the supervisor, so the core that ran it is this process's parent.
	return true, linuxSupervisor(ctx, os.Stdin, output, owner, os.Getppid())
}

// linuxStopWait is how long SIGTERM leaves a tunnel's processes for the stop their owner sends. It is below the 30 s
// elarni.service has to end, after which systemd kills what is left.
var linuxStopWait = 20 * time.Second

// outliveStop puts off the end that SIGTERM asks for. A service manager, a logout and a shutdown signal the daemon, its
// core and their helpers at once, and the daemon's stop, which lifts the kill switch, must still find them: they end
// with their input. late runs when none came within linuxStopWait. The returned function gives the signal back.
func outliveStop(late func()) func() {
	taken, over := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(taken, syscall.SIGTERM)
	go func() {
		select {
		case <-taken:
		case <-over:
			return
		}
		select {
		case <-time.After(linuxStopWait):
			late()
		case <-over:
		}
	}()
	return sync.OnceFunc(func() {
		signal.Stop(taken)
		close(over)
	})
}

// linuxHelperContext ends when a stop of the system finds no owner that ends the helper (outliveStop). The terminal of
// the daemon that started it does not end it.
func linuxHelperContext() (context.Context, context.CancelFunc) {
	outliveTerminal()
	ctx, cancel := context.WithCancel(context.Background())
	giveBack := outliveStop(cancel)
	return ctx, func() { giveBack(); cancel() }
}

func linuxCommands(ctx context.Context, input io.Reader) (<-chan linuxCommand, <-chan struct{}) {
	// The end of the input shows also behind a command nobody took yet: a quit's stop during a start.
	commands := make(chan linuxCommand, 1)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		reader := bufio.NewReader(input)
		for {
			command, err := linuxReadCommand(reader)
			if err != nil {
				return
			}
			select {
			case commands <- command:
			case <-ctx.Done():
				return
			}
		}
	}()
	return commands, closed
}

// pinnedLinuxExecutable keeps open the binary pkexec approved, so a user who can
// write its path (portable bundle in $HOME) cannot swap what root runs next.
func pinnedLinuxExecutable() (*os.File, string, error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, "", err
	}
	return file, "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(int(file.Fd())), nil
}

// linuxTunnelHost is what the supervisor does to the machine; tests replace it.
type linuxTunnelHost struct {
	lock func() (*os.File, error)
	// adopt makes a dead supervisor's kill switch this supervisor's, whose sockets then pass its
	// guard; the zero network when there is none to take over. Tests may leave it out.
	adopt   func() linuxNetwork
	reserve func() (linuxNetwork, error) // reaps dead supervisors' networks and records the new one
	cleanup func(linuxNetwork) error
	forget  func(linuxNetwork)
	worker  func(events func(linuxReply)) (*linuxChild, error)
	// quitWait bounds the wait for the end of the input after a write that found no reader.
	quitWait time.Duration
}

// linuxSupervisor serves one app session for uid, the account that started it, through core, the
// app's process that did.
func linuxSupervisor(ctx context.Context, input io.Reader, output io.Writer, uid, core int) int {
	commands, closed := linuxCommands(ctx, input)
	var stableMark atomic.Uint32
	var writer sync.Mutex
	send := func(reply linuxReply) error {
		writer.Lock()
		defer writer.Unlock()
		return linuxWriteFrame(output, reply)
	}
	self, executable, err := pinnedLinuxExecutable()
	if err != nil {
		return 1
	}
	defer self.Close()
	probeServer, err := startLinuxProbeServer(ctx, uid, linuxProbeAppOf(core), executable, func() uint32 { return stableMark.Load() })
	if err != nil {
		return 1
	}
	defer probeServer()
	return superviseLinuxTunnels(ctx, commands, closed, send, uid, linuxTunnelHost{
		lock: func() (*os.File, error) { return acquireLinuxVPNLock(linuxVPNLock) },
		adopt: func() linuxNetwork {
			// Its guard lets one mark through. A supervisor that ran a tunnel has its own.
			if stableMark.Load() != 0 {
				return linuxNetwork{}
			}
			// Recorded as this supervisor's, or reserve reaps it.
			left, found := deadLinuxNetwork(linuxNetworkRecords)
			if !found || left.record(linuxNetworkRecords) != nil {
				return linuxNetwork{}
			}
			stableMark.Store(left.Mark)
			return left
		},
		reserve: func() (linuxNetwork, error) {
			reapLinuxNetworks(linuxNetworkRecords, linuxNetwork.cleanup)
			network, err := reserveLinuxNetwork()
			if err != nil {
				return network, err
			}
			if stableMark.Load() == 0 {
				stableMark.Store(network.Mark)
			} else {
				network.Mark = stableMark.Load()
			}
			// Without a record only a reboot reaps the table if both processes are killed.
			// It is written with the mark the policy rules use, or reaping misses them.
			_ = network.record(linuxNetworkRecords)
			return network, nil
		},
		cleanup: linuxNetwork.cleanup,
		forget:  func(network linuxNetwork) { network.forget(linuxNetworkRecords) },
		worker: func(events func(linuxReply)) (*linuxChild, error) {
			return startLinuxChild(exec.Command(executable, "--linux-worker"), events)
		},
		quitWait: time.Second,
	})
}

// outliveReader makes a write to an app, or to a supervisor, that is gone return an error. Go otherwise ends a
// process whose write to file descriptor 1 or 2 finds no reader, by SIGPIPE and without its deferred cleanup: the
// firewall stayed. The signal is taken, not ignored: the programs started from here would inherit that.
func outliveReader() { signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE) }

// linuxPauseWait bounds the worker's answer to a pause: a tick that is checking and putting back
// its firewall takes at most two nft runs of 5 seconds.
const linuxPauseWait = 10 * time.Second

// superviseLinuxTunnels runs one tunnel at a time for the broker. A tunnel that fails
// to start or ends by itself is reported and this root process waits for the next
// connect, which then needs no new consent. It exits on a stop it cannot clean up,
// on a protocol violation and when its owner goes.
func superviseLinuxTunnels(ctx context.Context, commands <-chan linuxCommand, inputEnd <-chan struct{}, write func(linuxReply) error, owner int, host linuxTunnelHost) (code int) {
	outliveReader()
	// The owner is gone at the end of its input or with the first write that fails: an event's too, and one while a
	// start or a switch runs.
	owned, gone := context.WithCancel(ctx)
	defer gone()
	go func() {
		select {
		case <-inputEnd:
			gone()
		case <-owned.Done():
		}
	}()
	closed := owned.Done()
	var unheard atomic.Bool
	send := func(reply linuxReply) error {
		err := write(reply)
		if err != nil {
			unheard.Store(true)
			gone()
		}
		return err
	}
	var worker *linuxChild
	var network linuxNetwork
	var previous linuxNetwork
	var active *os.File
	// With Block traffic without VPN, only a requested stop removes the network. After
	// any other end it stays, with the tunnel lock, and blocks traffic until the next
	// tunnel replaces it or the next connect after this process exits reaps it.
	var block bool
	// held says the app's restart stop kept the network: unlike a lost tunnel's, a plain
	// stop then removes it, so a disconnect during a restart leaves nothing blocked.
	var held bool
	// starting is true while a worker has been sent "start" and has not yet answered:
	// it is not in its command loop, so cleanup stops it directly without sending "pause".
	var starting bool
	releaseNetwork := func(target *linuxNetwork) error {
		if target.Name == "" {
			return nil
		}
		if err := host.cleanup(*target); err != nil {
			return err
		}
		host.forget(*target)
		*target = linuxNetwork{}
		return nil
	}
	// release removes interception before the worker's DNS listener and tunnel, then the
	// rest. A failure keeps the network recorded for another attempt. A worker that had to
	// be killed leaves no state in this process.
	release := func() error {
		if worker != nil {
			if network.Name != "" && !starting {
				// Its firewall keeper would put back what this removes. A worker that does not
				// answer has its input closed by the request; the cleanup after its stop removes
				// whatever it put back.
				_, _ = worker.request(linuxCommand{Action: "pause"}, linuxPauseWait)
				_ = host.cleanup(network)
			}
			_ = worker.stop()
			worker = nil
		}
		starting = false
		return releaseNetwork(&network)
	}
	// ended follows a tunnel that ended without a requested stop.
	ended := func() error {
		if previous.Name != "" {
			// A replacement start ended before replacing previous (cancel/EOF while
			// waiting on the worker, or an earlier cleanup failure):
			// - When release is intended (!block), clean up both network and previous
			//   so an old host-wide kill switch is never stranded.
			// - When block is true, clean up the half-started replacement and keep
			//   only previous so deadLinuxNetwork() still sees a single record. If
			//   cleanup of the replacement fails, both records deliberately remain
			//   on disk so Repair reaps the half-cleaned replacement instead of
			//   orphaning its kernel rules, and deadLinuxNetwork() refuses
			//   single-mark adoption until Repair clears them.
			errNet := release()
			if !block {
				errPrev := releaseNetwork(&previous)
				if errNet != nil {
					return errNet
				}
				return errPrev
			}
			if errNet != nil {
				return errNet
			}
			network, previous = previous, linuxNetwork{}
			return nil
		}
		if !block || network.Name == "" {
			return release()
		}
		if worker != nil {
			_ = worker.stop()
			worker = nil
		}
		starting = false
		return nil
	}
	unlock := func() {
		if active != nil && network.Name == "" && previous.Name == "" {
			active.Close()
			active = nil
		}
	}
	defer func() {
		// A quit's stop can still be unread behind the closed input, which ended a start or a switch. A write that
		// failed can also be ahead of the input's reader, which queues that stop before it shows the end.
		unread := func(next linuxCommand) {
			if next.Action == "stop" && next.Release && !next.Hold {
				block = false
			}
		}
		limit := time.After(host.quitWait)
		for waiting := unheard.Load(); waiting; {
			select {
			case next := <-commands:
				unread(next)
			case <-inputEnd:
				waiting = false
			case <-limit:
				waiting = false
			}
		}
		select {
		case next := <-commands:
			unread(next)
		default:
		}
		if ended() != nil {
			code = 1
		}
		if active != nil {
			active.Close()
		}
	}()
	workerDone := func() <-chan struct{} {
		if worker == nil {
			return nil
		}
		return worker.done
	}
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-closed:
			return 0
		case <-workerDone():
			// Its core stopped or it was killed. A cleanup failure exits, so the next
			// connect sees the leftover guard and offers to clear it.
			if ended() != nil {
				return 1
			}
			unlock()
			if send(linuxReply{vpnReplyBase: vpnReplyBase{Lost: true}}) != nil {
				return 1
			}
		case command := <-commands:
			if command.Action == "stop" {
				// An idle stop keeps a lost tunnel's kill switch, like the Windows helper:
				// only the next tunnel, a stop that releases it (the user's Disconnect or
				// quit), Repair or a reboot lifts it.
				switch {
				case worker != nil && command.Hold && block && network.Name != "":
					// The app starts another tunnel next: the kill switch covers the gap.
					_ = worker.stop()
					worker, held = nil, true
				case worker != nil || (held || command.Release) && !command.Hold:
					block, held = false, false
					if release() != nil {
						return 1
					}
					unlock()
				}
				if send(linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}, PID: os.Getpid()}) != nil {
					return 1
				}
				continue
			}
			if command.Action == "control" {
				if !slices.Contains(vpnControlMethods, command.Method) || len(command.Payload) > maxControlPayloadBytes {
					_ = send(linuxReply{vpnReplyBase: vpnReplyBase{Error: "invalid_vpn_request"}})
					return 1
				}
				reply := linuxReply{vpnReplyBase: vpnReplyBase{Error: "policy_session_changed"}}
				if worker != nil {
					reply = linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: network.Name}, PID: os.Getpid()}
					wait := 6 * time.Second
					switch command.Method {
					case "reserveProbeStart":
						wait = xray.MaxExternalQueueWait + 3*time.Second
					case "checkPolicyGroup":
						wait = reloadWait
					}
					if answer, err := worker.request(linuxCommand{Action: "control", Method: command.Method, Payload: command.Payload}, wait); err != nil {
						if code := policyErrorFromText(err.Error()); code != "" {
							reply.Error = code
						} else {
							reply.Error = "policy_session_changed"
						}
					} else {
						reply.Data = answer.Data
						reply.Error = answer.Error
					}
				}
				if send(reply) != nil {
					return 1
				}
				continue
			}
			if command.Action == "reload" {
				// Answered as a running tunnel when one runs: a refused reload changed nothing.
				// Without one there is nothing to reload, and the app starts a tunnel.
				reply := linuxReply{vpnReplyBase: vpnReplyBase{Error: reloadCode(xray.ErrRestartNeeded)}}
				if worker != nil {
					reply = linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: network.Name}, PID: os.Getpid()}
					if err := validLinuxRequest(command.Request); err != nil {
						reply.Error = reloadPolicyErrorCode(err)
					} else if answer, err := worker.request(linuxCommand{Action: "reload", Request: command.Request, Network: network}, reloadWait); err != nil {
						// A worker that does not answer is stopped by the request, and reported lost.
						reply.Error = reloadPolicyErrorCode(err)
					} else {
						reply.Error = answer.Error
						reply.Policy = answer.Policy
					}
				}
				if send(reply) != nil {
					return 1
				}
				continue
			}
			if command.Action == "switch" {
				// Refused as a reload is without a tunnel or with one. The worker runs it as a start
				// (starting, so no pause goes to it): its reader sent the reply of one that took place.
				reply := linuxReply{vpnReplyBase: vpnReplyBase{Error: reloadCode(xray.ErrRestartNeeded)}}
				if worker != nil {
					reply = linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: network.Name, Error: reply.Error}, PID: os.Getpid()}
				}
				if worker != nil && validLinuxRequest(command.Request) == nil {
					starting = true
					answered := make(chan linuxReply, 1)
					go func(child *linuxChild, command linuxCommand) {
						answer, err := child.request(command, linuxWorkerStartWait)
						if err != nil {
							answer = linuxReply{}
						}
						answered <- answer
					}(worker, linuxCommand{Action: "switch", Request: command.Request, Network: network})
					var answer linuxReply
					select {
					case <-ctx.Done():
						return 0
					case <-closed:
						return 0
					case answer = <-answered:
						starting = false
					}
					if answer.Switched {
						continue
					}
					reply.Error = answer.Error
					if !answer.Ready {
						// The worker ended, or did not answer and was stopped: as after a failed start.
						if ended() != nil {
							return 1
						}
						unlock()
						reply = linuxReply{vpnReplyBase: vpnReplyBase{Error: "vpn_start_failed"}}
					}
				}
				if send(reply) != nil {
					return 1
				}
				continue
			}
			if worker != nil || command.Action != "start" || validLinuxRequest(command.Request) != nil {
				_ = send(linuxReply{vpnReplyBase: vpnReplyBase{Error: "invalid_vpn_request"}})
				return 1
			}
			// A kill switch kept from the last tunnel stays until this one has its own:
			// removed first, traffic left outside while the tunnel started. Its tunnel is
			// gone, so its table is empty and its rules route nothing; its guard rejects
			// this tunnel's traffic for the moment both exist.
			previous = network
			network, held = linuxNetwork{}, false
			wantBlock := command.Request.RoutePolicy != nil && command.Request.RoutePolicy.BlockWithoutVPN
			block = wantBlock
			reply := linuxReply{vpnReplyBase: vpnReplyBase{Error: "vpn_start_failed"}}
			var err error
			if active == nil {
				active, err = host.lock()
			}
			if err == nil && previous.Name == "" && host.adopt != nil && wantBlock {
				// A supervisor that died (its app was killed, or quit for an update) left its
				// kill switch. Reaped before this tunnel started, traffic left outside for as
				// long as the start took: it is kept like one of this supervisor's own.
				previous = host.adopt()
			}
			if err != nil {
				reply.Error = err.Error()
			} else if network, err = host.reserve(); err != nil {
				network = linuxNetwork{}
				reply.Error = "vpn_resources_failed"
				if errors.Is(err, errLinuxFirewallUnavailable) {
					reply.Error = err.Error()
				}
			} else {
				command.Network = network
				command.Owner = owner
				if worker, err = host.worker(func(reply linuxReply) { _ = send(reply) }); err != nil {
					worker = nil
					reply.Error = "vpn_worker_failed"
				} else {
					starting = true
					type workerStartResult struct {
						reply linuxReply
						err   error
					}
					started := make(chan workerStartResult, 1)
					wait := linuxWorkerStartWait
					if command.Request.Failover != nil && len(command.Request.Failover.Reserve) != 0 {
						wait = linuxWorkerPolicyStartWait
					}
					go func(child *linuxChild, command linuxCommand) {
						answer, err := child.request(command, wait)
						started <- workerStartResult{reply: answer, err: err}
					}(worker, command)
					select {
					case <-ctx.Done():
						return 0
					case <-closed:
						return 0
					case result := <-started:
						starting = false
						if result.err == nil {
							reply = linuxReply{
								vpnReplyBase: vpnReplyBase{
									Ready:   true,
									Adapter: network.Name,
									Session: result.reply.Session,
									Policy:  result.reply.Policy,
								},
								PID: os.Getpid(),
							}
						} else if code := policyErrorFromText(result.err.Error()); code != "" {
							reply.Error = code
						}
					}
				}
			}
			// This long-lived root process's copy of the geodata is garbage now.
			command.assets = nil
			debug.FreeOSMemory()
			if previous.Name != "" {
				kept := !reply.Ready && wantBlock
				if kept {
					// What the failed start installed may be partial; the previous kill
					// switch is whole. Without the block setting nothing may stay blocked.
					if release() != nil {
						return 1
					}
					network, previous, block = previous, linuxNetwork{}, true
				} else if releaseNetwork(&previous) != nil {
					// Its guard would reject the new tunnel's traffic: leave previous
					// recorded on disk so the next connect sees the leftover and offers
					// to clear it, but drop the in-memory reference so deferred ended()
					// keeps the healthy new network as the kill switch instead of tearing
					// it down and reverting to the half-cleaned previous network.
					previous = linuxNetwork{}
					return 1
				}
			}
			if !reply.Ready {
				if ended() != nil {
					return 1
				}
				unlock()
			}
			if send(reply) != nil {
				return 1
			}
		}
	}
}

// switchLinuxTunnel runs another server's core over the running tunnel's device (switch.go).
func switchLinuxTunnel(ctx context.Context, closed <-chan struct{}, running *linuxCommand, next linuxCommand) switchOutcome {
	strip := func(request *vpnRequest) {
		request.Config, request.ReuseSession, request.RestoreToken, request.Failover = "", false, "", nil
	}
	config, err := linuxTunnelConfig([]byte(next.Request.Config), running.Network, next.Request.RoutePolicy)
	if err != nil || next.Network != running.Network || !switchable(running.Request, next.Request, strip, next.Request.RoutePolicy, next.Request.Failover) {
		return switchRefused
	}
	outcome := runSwitch(ctx, closed, func() error {
		return switchCore(string(config), func() { startFailoverUntil(ctx, closed, next.Request.Failover) })
	})
	if outcome == switched {
		running.Request = next.Request
		if running.Request.RecordDiagnostics && running.Owner >= 0 {
			recordRuntimeConfig(next.Request.Config, next.Request.MemoryLimitMB, next.Request.TCPMaxConnections, next.Request.UDPMaxConnections, true)
		}
	}
	return outcome
}

// reloadLinuxTunnel gives the running tunnel the next configuration's routing. Everything else the
// tunnel was started with must be the same: its network, routes and limits stay as they are.
func reloadLinuxTunnel(running *linuxCommand, next linuxCommand) (*xray.PolicyGroupsSnapshot, error) {
	strip := func(request *vpnRequest) {
		request.Config, request.ReuseSession, request.RestoreToken = "", false, ""
		request.PolicyManifest, request.PolicySession, request.ExpectedRevision = nil, "", 0
	}
	if next.Network != running.Network || !sameSession(running.Request, next.Request, strip) {
		return nil, xray.ErrRestartNeeded
	}
	if xray.HasPolicyManifest(next.Request.PolicyManifest) {
		if xray.ActivePolicySession() == nil {
			return nil, xray.ErrRestartNeeded
		}
		config, reboundManifest, err := prepareTunnelConfigWithPolicy(next.Request.Config, next.Request.PolicyManifest, func(raw []byte) ([]byte, error) {
			return linuxTunnelConfig(raw, running.Network, next.Request.RoutePolicy)
		})
		if err != nil {
			return nil, err
		}
		snap, err := xray.ReloadRoutingWithPolicyRestoring(string(config), reboundManifest, next.Request.PolicySession, next.Request.ExpectedRevision, next.Request.RestoreToken)
		if err != nil {
			return nil, err
		}
		running.Request.Config = next.Request.Config
		running.Request.PolicyManifest = next.Request.PolicyManifest
		if running.Request.RecordDiagnostics && running.Owner >= 0 {
			recordRuntimeConfig(next.Request.Config, next.Request.MemoryLimitMB, next.Request.TCPMaxConnections, next.Request.UDPMaxConnections, true)
		}
		return &snap, nil
	}
	// Config-only VPN reload applies strictly to legacy (non-policy) sessions.
	if xray.ActivePolicySession() != nil {
		return nil, xray.ErrPolicyManifestRequired
	}
	if marked, err := xray.HasPolicyMarker(next.Request.Config); err == nil && marked {
		return nil, xray.ErrPolicyManifestRequired
	}
	config, err := linuxTunnelConfig([]byte(next.Request.Config), running.Network, next.Request.RoutePolicy)
	if err != nil {
		return nil, err
	}
	if err := xray.ReloadRoutingRestoring(string(config), next.Request.RestoreToken); err != nil {
		return nil, err
	}
	running.Request.Config = next.Request.Config
	if running.Request.RecordDiagnostics && running.Owner >= 0 {
		recordRuntimeConfig(next.Request.Config, next.Request.MemoryLimitMB, next.Request.TCPMaxConnections, next.Request.UDPMaxConnections, true)
	}
	return nil, nil
}

func linuxWorker(ctx context.Context, input io.Reader, output io.Writer) (code int) {
	outliveReader()
	commands, closed := linuxCommands(ctx, input)
	var command linuxCommand
	select {
	case <-ctx.Done():
		return 1
	case <-closed:
		return 1
	case command = <-commands:
	}
	network := command.Network
	// Only the root supervisor can supply a resource identity.
	if command.Action != "start" || !network.valid() {
		return 1
	}
	// Under Block traffic without VPN only the supervisor removes the network, on a requested stop.
	block := command.Request.RoutePolicy != nil && command.Request.RoutePolicy.BlockWithoutVPN
	if command.Request.RecordDiagnostics && command.Owner >= 0 {
		defer startRecording(true, prepareLinuxRecording(command.Owner), command.Owner)()
		recordRuntimeConfig(command.Request.Config, command.Request.MemoryLimitMB, command.Request.TCPMaxConnections, command.Request.UDPMaxConnections, true)
	}
	defer func() {
		if !block && network.cleanup() != nil {
			code = 1
		}
		stopped := make(chan error, 1)
		go func() { stopped <- xray.StopXray() }()
		select {
		case err := <-stopped:
			if err != nil {
				code = 1
			}
		case <-time.After(2 * time.Second):
			code = 1
		}
	}()
	// The config is built for this network below, which checks it as well.
	if validateVPNRequestLimits(command.Request) != nil || installAssets(command.assets) != nil {
		return 1
	}
	filesystem.NewFileReader = func(string) (io.ReadCloser, error) { return nil, errors.New("file_access_denied") }
	internet.RequiredSocketController = linuxMarkControl(network.Mark)
	dns := linuxDNS{throughResolved: linuxResolvedPlain()}
	plain := dns.throughResolved
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: linuxResolverDial(network.Mark, func() bool { return plain })}
	xnet.DefaultResolver = net.DefaultResolver
	// Ask only the current uplink. The bootstrap resolver's stub fallback
	// would send a scoped lookup back into the tunnel.
	scoped := &uplinkLookups{
		directScopes: linuxDirectScopes, now: time.Now,
		dial: (&net.Dialer{Control: linuxMarkControl(network.Mark)}).DialContext,
	}
	defer libdns.UseNetResolverForSystemDNS(&net.Resolver{PreferGo: true, Dial: scoped.dialer()})()
	// Without protected routes the lookups that leave through another VPN's device are left to
	// that VPN; the loop below follows those devices.
	protected, err := linuxGuardedRoutes(network, command.Request.RoutePolicy)
	if err != nil {
		return 1
	}
	followOthers := len(protected) == 0
	if links, read := readLinuxLinks(); followOthers && read {
		dns.others = linuxOtherVPNLinks(links, network.Name)
	}
	if err := xray.ValidatePolicySpecs(command.Request.PolicyManifest, command.Request.PolicyFallback, command.Request.PolicyLatency); err != nil {
		_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: tunnelConfigErrorCode(err)}})
		return 1
	}
	config, reboundManifest, err := prepareTunnelConfigWithPolicy(command.Request.Config, command.Request.PolicyManifest, func(raw []byte) ([]byte, error) {
		return linuxTunnelConfig(raw, network, command.Request.RoutePolicy)
	})
	if err != nil {
		_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: tunnelConfigErrorCode(err)}})
		return 1
	}
	tun.SetSessionLimits(command.Request.TCPMaxConnections, command.Request.UDPMaxConnections)
	limit := int64(math.MaxInt64)
	if command.Request.MemoryLimitMB > 0 {
		limit = int64(command.Request.MemoryLimitMB) * 1024 * 1024
	}
	xray.SetMemoryLimit(limit)
	logCursor := xray.LastLogSeq()
	// Before the core gives the tunnel its addresses.
	hidesARP := network.hideAddresses()
	started := make(chan error, 1)
	go func() {
		if len(reboundManifest) > 0 {
			started <- xray.RunXrayFromJSONWithPolicy(string(config), reboundManifest)
			return
		}
		started <- xray.RunXrayFromJSON(string(config))
	}()
	select {
	case <-ctx.Done():
		return 1
	case <-closed:
		return 1
	case err := <-started:
		if err != nil {
			if code := policyErrorCode(err); code != "" {
				_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: code}})
			}
			return 1
		}
	case <-time.After(30 * time.Second):
		return 1
	}
	// Marked sockets follow the kernel's physical route without re-binding, but pooled
	// connections must learn that it moved, was lost meanwhile, or that the system slept, and
	// verify themselves. The observer starts before the selector: a reserve policy's start waits
	// for a first verdict, which a change meanwhile must void (xray/failover.go).
	// A link that comes or goes changes routes; while a subscription is down the links are read every second.
	var routeChanges atomic.Uint64
	physical := func() [2]linuxRoute { return linuxPhysicalPath(network.Mark) }
	path, stopPath, working := observeThenStart(func() (*pathEvents, func()) {
		return startPathObserver(pathSource[[2]linuxRoute]{read: physical, scope: linuxPathScope,
			subscriptions: linuxPathSubscriptions(func() { routeChanges.Add(1) }), suspended: linuxSuspended}, defaultPathTiming, internet.SocketPathChanged)
	}, func() bool {
		// Its probes leave by the servers' outbounds, whose sockets carry the mark as the tunnel's
		// do. A provider's reserve policy that finds no server that works fails the start, and
		// cancelling the worker context or closing the control pipe aborts qualification promptly.
		ok, _ := startFailoverUntil(ctx, closed, command.Request.Failover)
		return ok
	})
	defer stopPath()
	if !working {
		return 1
	}
	// With a per-app gate the connections opened before the tunnel that the mover leaves outside it
	// keep their network, as on Windows, and the mover resets those of the programs the tunnel
	// takes. Where it cannot reset them, a listed app's would go on outside the tunnel, so they all go
	// into it, as without a gate; so they do where a strict reverse-path filter would drop the kept
	// ones' replies. This holds for the whole tunnel: a reload keeps the firewall. command.Network
	// stays as the supervisor sent it, which a reload's network is compared with.
	network.KeepOlder = xray.HasPerAppGate(string(config)) && !linuxStrictReversePath(os.ReadFile, linuxKeptInterfaces(network.Mark, network.Name, network.Table)) &&
		linuxResetsConnections()
	if network.KeepOlder {
		// Before the firewall goes in: those it keeps from the start.
		network.older = &linuxOlder{connections: xray.OpenedOutside(tunnelPrefixes())}
	}
	network.noZone = new(bool)
	if err := network.install(command.Request.RoutePolicy, dns); err != nil {
		return 1
	}
	if dns.throughResolved {
		// What it kept came from the network's resolver; from here on it asks the tunnel's.
		linuxFlushResolved()
	}
	log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: linuxDNSLine(dns)})
	var linksSeen uint64
	var linksRead time.Time
	var linksUnread bool
	// The path generation last sent to the supervisor, which passes it on to the app.
	var pathSent bool
	var pathLast uint64
	if err := xray.StartPolicyControllers(command.Request.PolicyFallback, command.Request.PolicyLatency, command.Request.Failover); err != nil {
		_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Ready: false, Error: policyErrorCode(err)}})
		return 1
	}
	readyReply := linuxReply{
		vpnReplyBase: vpnReplyBase{
			Ready:   true,
			Session: xray.ActiveCoreSessionID(),
		},
	}
	if snap, err := xray.ReadPolicyGroups(); err == nil {
		readyReply.Policy = &snap
	}
	if linuxWriteFrame(output, readyReply) != nil {
		return 1
	}
	// A listed app's connections opened before the tunnel are not routed per app. With KeepOlder
	// the ones the mover leaves outside the tunnel stay there, so, as on Windows, those of each
	// program the tunnel takes are reset where the system now routes their destination into it, and
	// the firewall keeps what each pass leaves outside. Without it the firewall moves every one into
	// the tunnel, which cuts those the core could not reset.
	routed := linuxRoutedInto(network.Name)
	cut := routed
	var keep func([]xnet.TCPConnection)
	if network.KeepOlder {
		keep = func(outside []xnet.TCPConnection) {
			if err := network.keepOlder(outside); err != nil {
				log.Record(&log.GeneralMessage{Severity: log.Severity_Warning,
					Content: "The connections open before the VPN that stay outside it could not be updated: " + err.Error()})
			}
		}
	} else {
		routed = nil
	}
	moveCtx, cancelMove := context.WithCancel(ctx)
	defer cancelMove()
	go moveOpenedConnections(moveCtx, routed, cut, keep, nil)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var gate metricsGate
	var connections connectionsCursor
	var failover failoverCursor
	var policy policyCursor
	// A reload keeps the route policy (sameSession), so the firewall it put back is the same.
	firewall := firewallKeeper{check: network.firewallCheck(command.Request.RoutePolicy),
		restore: func() error { return network.restoreFirewall(command.Request.RoutePolicy, dns) },
		whole:   network.hidingKeeper(hidesARP),
		changes: watchFirewallChanges()}
	if network.KeepOlder {
		// A connection opened while the table was missing got no tag, and looks older than the
		// firewall once it is back: a mover pass runs, as at the start, and hands the firewall what
		// it leaves outside the tunnel.
		firewall.afterRestore = func() { go moveOpenedConnections(moveCtx, routed, cut, keep, nil) }
	}
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-closed:
			return 0
		case next := <-commands:
			if next.Action == "pause" {
				// The supervisor removes the firewall next, before it stops this worker: it stays
				// removed. The answer says no tick puts it back any more.
				firewall.paused = true
				if linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}) != nil {
					return 1
				}
				continue
			}
			if next.Action == "control" {
				if !slices.Contains(vpnControlMethods, next.Method) {
					return 1
				}
				reply := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
				data, err, _ := handleLocalSessionControl(next.Method, next.Payload)
				if err != nil {
					reply.Error = controlErrorCode(next.Method, err)
				} else if encoded, merr := json.Marshal(data); merr != nil {
					reply.Error = "policy_invalid"
				} else {
					reply.Data = encoded
				}
				if linuxWriteFrame(output, reply) != nil {
					return 1
				}
				continue
			}
			if next.Action == "switch" {
				// Its network, firewall and path stay. A switch that ended the core ends this worker, as a
				// failed start does.
				reply := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: network.Name, Error: reloadCode(xray.ErrRestartNeeded)}}
				switch switchLinuxTunnel(ctx, closed, &command, next) {
				case switchFailed, switchCut:
					return 1
				case switched:
					if dns.throughResolved {
						linuxFlushResolved()
					}
					go moveOpenedConnections(moveCtx, routed, cut, keep, nil)
					gate, connections, failover = metricsGate{}, connectionsCursor{}, failoverCursor{}
					reply.Error, reply.Switched, reply.Session = "", true, xray.ActiveCoreSessionID()
				}
				if linuxWriteFrame(output, reply) != nil {
					return 1
				}
				// The new core's first status follows the reply.
				ticker.Reset(time.Second)
				continue
			}
			if next.Action != "reload" {
				return 0
			}
			reply := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
			if snap, err := reloadLinuxTunnel(&command, next); err != nil {
				reply.Error = reloadPolicyErrorCode(err)
			} else {
				reply.Policy = snap
				// As at the start, for the apps the change put into the tunnel: they have
				// connections outside it. The other apps' are left as they are.
				go moveOpenedConnections(moveCtx, routed, cut, keep, xray.ReplacedPerAppGate())
			}
			if linuxWriteFrame(output, reply) != nil {
				return 1
			}
		case now := <-ticker.C:
			// The tunnel ends when its core stopped or lost its TUN, or when the firewall cannot be put
			// back; the lines that say why go out first.
			lastLogs := func() {
				if logs := xray.ReadLogs(logCursor).Entries; len(logs) > 0 {
					_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Logs: logs}})
				}
			}
			if !xray.GetXrayState() {
				lastLogs()
				return 1
			}
			if firewall.keep(now) != nil {
				lastLogs()
				return 1
			}
			if changes := routeChanges.Load(); followOthers && (path.down.Load() > 0 || linksUnread || changes != linksSeen || now.Sub(linksRead) >= 10*time.Second) {
				linksSeen, linksRead = changes, now
				// Links that cannot be read leave no device exempt, and are read again with the next tick.
				var others []string
				links, read := readLinuxLinks()
				if linksUnread = !read; read {
					others = linuxOtherVPNLinks(links, network.Name)
				}
				// A set that is not there fails this; the keeper puts the firewall back with the
				// devices known so far, and the next tick tries again.
				if !slices.Equal(others, dns.others) && nft(network.otherVPNUpdate(others)) == nil {
					dns.others = others
					log.Record(&log.GeneralMessage{Severity: log.Severity_Info, Content: linuxDNSLine(dns)})
					// A lookup that left through a device no VPN's any more kept that path.
					network.forgetDNSFlowsOrWarn(true, dns)
				}
			}
			var reply linuxReply
			if logs := xray.ReadLogs(logCursor).Entries; len(logs) > 0 {
				logCursor = logs[len(logs)-1].Seq
				reply.Logs = logs
			}
			if command.Request.StreamMetrics {
				if metrics, err := xray.GetRuntimeMetrics(); err == nil && gate.due(metrics, reply.Logs != nil, now) {
					reply.Metrics = &metrics
				}
				reply.Connections = connections.read()
			}
			reply.Failover = failover.read()
			reply.Policy = policy.read()
			if generation := internet.PathGeneration(); !pathSent || generation != pathLast {
				reply.PathGeneration, pathSent, pathLast = &generation, true, generation
			}
			if (reply.Metrics != nil || reply.Logs != nil || reply.Connections != nil || reply.Failover != nil || reply.Policy != nil || reply.PathGeneration != nil) && linuxWriteFrame(output, reply) != nil {
				return 1
			}
		}
	}
}

type linuxRoute struct {
	link            int
	gateway, source string
	table           int // the routing table the lookup answered from
}

// linuxPhysicalPath is the route the kernel picks for marked sockets, per family. The
// lookup (ip route get ... mark) sends nothing; documentation addresses follow the default.
func linuxPhysicalPath(mark uint32) (path [2]linuxRoute) {
	families := [2]int{netlink.FAMILY_V4, netlink.FAMILY_V6}
	for i, destination := range []string{"192.0.2.1", "2001:db8::1"} {
		routes, err := netlink.RouteGetWithOptions(net.ParseIP(destination), &netlink.RouteGetOptions{Mark: mark})
		if err == nil && len(routes) > 0 && routes[0].Type == unix.RTN_UNICAST {
			source := linuxStableLinkAddresses(routes[0].LinkIndex, families[i], routes[0].Src)
			path[i] = linuxRoute{routes[0].LinkIndex, routes[0].Gw.String(), source, routes[0].Table}
			continue
		}
		// Elarni: a route that filters the documentation prefix (unreachable, prohibit, blackhole or
		// throw 192.0.2.0/24) answers every lookup alike, which would hide a change of the default
		// route: read that route itself.
		path[i] = linuxMainDefault(families[i])
	}
	return path
}

// linuxMainDefault is the family's default route in the main table that the kernel ranks first
// (the lowest priority), as a path sample; none gives the empty one.
func linuxMainDefault(family int) linuxRoute {
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN, Type: unix.RTN_UNICAST},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_TYPE)
	if err != nil {
		return linuxRoute{}
	}
	var first *netlink.Route
	for i := range routes {
		route := &routes[i]
		if route.Dst != nil {
			if ones, _ := route.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if first == nil || route.Priority < first.Priority {
			first = route
		}
	}
	if first == nil {
		return linuxRoute{}
	}
	link, gateway := first.LinkIndex, first.Gw
	if link == 0 && len(first.MultiPath) > 0 && first.MultiPath[0] != nil {
		link, gateway = first.MultiPath[0].LinkIndex, first.MultiPath[0].Gw
	}
	return linuxRoute{link, gateway.String(), linuxStableLinkAddresses(link, family, first.Src), first.Table}
}

// linuxStrictReversePath reports whether the IPv4 reverse-path filter is strict (1) on any of the
// interfaces kept IPv4 connections use: the kernel takes the higher of the values for all interfaces
// and for the one a packet arrives on. A kept IPv4 connection's replies then fail the check, whose
// route points into the tunnel, and are dropped: the connection hangs instead of reconnecting. With
// no IPv4 interface (for example an IPv6-only host) there are no kept IPv4 connections, so IPv4
// rp_filter cannot drop anything and this returns false. A link whose per-interface file is absent
// (removed concurrently or without IPv4 setup) is skipped; any other unreadable value or invalid
// name fails closed as strict. read is os.ReadFile, which a test replaces.
func linuxStrictReversePath(read func(string) ([]byte, error), ifaces []string) bool {
	if len(ifaces) == 0 {
		return false
	}
	value := func(name string) (int, error) {
		text, err := read("/proc/sys/net/ipv4/conf/" + name + "/rp_filter")
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(text)))
	}
	all, err := value("all")
	if err != nil {
		return true
	}
	for _, iface := range ifaces {
		// No interface name is empty, "." or "..", or holds a slash; a VLAN's holds a dot.
		if iface == "" || iface == "." || iface == ".." || strings.Contains(iface, "/") {
			return true
		}
		mode, err := value(iface)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || max(all, mode) == 1 {
			return true
		}
	}
	return false
}

// linuxKeptInterfaces names every up, non-loopback, non-tunnel interface that an IPv4 route uses
// (in any table except local and the tunnel's own table), including the default marked IPv4 uplink
// as well as interfaces with more specific routes. On an IPv6-only host with no IPv4 routes this
// returns an empty slice; on a netlink error it returns a sentinel empty name so the caller fails
// closed.
func linuxKeptInterfaces(mark uint32, tunnel string, table int) []string {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return []string{""}
	}
	names := []string{}
	if physical := linuxPhysicalName(mark); physical != "" && physical != tunnel {
		names = append(names, physical)
	}
	add := func(index int) {
		link, err := netlink.LinkByIndex(index)
		if err != nil {
			return
		}
		attributes := link.Attrs()
		if attributes.Flags&net.FlagUp != 0 && attributes.Flags&net.FlagLoopback == 0 && attributes.Name != tunnel && !slices.Contains(names, attributes.Name) {
			names = append(names, attributes.Name)
		}
	}
	for _, route := range routes {
		if route.Table == unix.RT_TABLE_LOCAL || route.Table == table {
			continue
		}
		if route.LinkIndex > 0 {
			add(route.LinkIndex)
		}
		for _, hop := range route.MultiPath {
			add(hop.LinkIndex)
		}
	}
	return names
}

// linuxPhysicalName is the name of the interface the kernel sends marked IPv4 sockets out of, or ""
// when it has none.
func linuxPhysicalName(mark uint32) string {
	index := linuxPhysicalPath(mark)[0].link
	if index == 0 {
		return ""
	}
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		return ""
	}
	return link.Attrs().Name
}

// linuxResetsConnections reports whether this kernel lets the core reset another program's TCP
// connection (SOCK_DESTROY, which needs CAP_NET_ADMIN and CONFIG_INET_DIAG_DESTROY): it resets
// one of its own on loopback.
func linuxResetsConnections() bool {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return false
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		return false
	}
	defer client.Close()
	return xnet.ResetTCPConnection(xnet.TCPConnection{Local: client.LocalAddr().(*net.TCPAddr).AddrPort(),
		Remote: client.RemoteAddr().(*net.TCPAddr).AddrPort()}) == nil
}

// linuxRoutedInto tells whether the kernel now sends a new connection to an address into the link:
// the route of an unmarked socket, which leaves out an excluded route and a longer physical one (a
// local network).
func linuxRoutedInto(name string) func(netip.Addr) bool {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return func(netip.Addr) bool { return false }
	}
	index := link.Attrs().Index
	return func(address netip.Addr) bool {
		routes, err := netlink.RouteGet(net.IP(address.Unmap().AsSlice()))
		return err == nil && len(routes) > 0 && routes[0].LinkIndex == index
	}
}

// linuxSuspended is the time this boot spent suspended: CLOCK_MONOTONIC stops then,
// CLOCK_BOOTTIME does not.
func linuxSuspended() time.Duration {
	var boot, monotonic unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil || unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic) != nil {
		return 0
	}
	return time.Duration(boot.Nano() - monotonic.Nano())
}
