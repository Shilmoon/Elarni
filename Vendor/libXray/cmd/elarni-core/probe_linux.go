//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	libxray "github.com/xtls/libxray"
	"github.com/xtls/libxray/geo"
	"github.com/xtls/libxray/share"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"
)

type linuxProbeRequest struct {
	Method  string          `json:"method"`
	Payload json.RawMessage `json:"payload"`
	Mark    uint32          `json:"mark"`
	Sizes   map[string]int  `json:"assets"`
	assets  map[string][]byte
}
type linuxProbeReply struct {
	Data  json.RawMessage `json:"data"`
	Error string          `json:"error,omitempty"`
}

// The headless system service owns /run/elarni with mode 0700. Its
// private state must not block ordinary desktop users' physical probes.
var linuxProbeRoot = "/run/elarni-probes"

func linuxProbePath(uid int) string {
	return filepath.Join(linuxProbeRoot, strconv.Itoa(uid), "probe.sock")
}

// Root memory that same-user probe requests may pin with declared assets. Each
// request also holds a copy in its probe child.
const linuxProbeAssetBudget = 256 << 20

// Root probe cores that run at once; other admitted requests wait within their
// deadline. Each is a full core process with its own geodata copy, so 32 at once
// spiked RAM and CPU. 8 leaves room above the app's bulk test width plus a health check.
const linuxProbeRuns = 8

func readLinuxProbe(reader io.Reader) (linuxProbeRequest, error) {
	return readLinuxProbeAdmitted(reader, nil)
}

// admit reserves the declared asset bytes before any of them is read.
func readLinuxProbeAdmitted(reader io.Reader, admit func(int64) error) (linuxProbeRequest, error) {
	var request linuxProbeRequest
	if linuxReadFrame(reader, &request) != nil || (request.Method != "ping" && request.Method != "pingEndpoint") || len(request.Sizes) > 2 {
		return request, errors.New("invalid_request")
	}
	total := int64(0)
	for name, size := range request.Sizes {
		if (name != "geoip.dat" && name != "geosite.dat") || size <= 0 || size > geo.MaxFileBytes {
			return request, errors.New("invalid_assets")
		}
		total += int64(size)
	}
	if admit != nil && total > 0 {
		if err := admit(total); err != nil {
			return request, err
		}
	}
	request.assets = map[string][]byte{}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if size := request.Sizes[name]; size > 0 {
			// Grow with the bytes actually sent; a declared size alone must not reserve root memory.
			data, err := io.ReadAll(io.LimitReader(reader, int64(size)))
			if err != nil {
				return request, err
			}
			if len(data) != size {
				return request, io.ErrUnexpectedEOF
			}
			request.assets[name] = data
		}
	}
	return request, nil
}
func writeLinuxProbe(writer io.Writer, request linuxProbeRequest) error {
	request.Sizes = map[string]int{}
	for name, data := range request.assets {
		request.Sizes[name] = len(data)
	}
	if err := linuxWriteFrame(writer, request); err != nil {
		return err
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if data := request.assets[name]; len(data) > 0 {
			if _, err := io.Copy(writer, bytes.NewReader(data)); err != nil {
				return err
			}
		}
	}
	return nil
}
func callLinuxProbe(ctx context.Context, method string, payload json.RawMessage, assets map[string][]byte) (any, error, bool) {
	conn, err := net.DialTimeout("unix", linuxProbePath(os.Getuid()), time.Second)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, nil, false
		}
		return nil, errors.New("ping_failed"), true
	}
	defer conn.Close()
	// A closed connection ends the probe in the service too.
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	socket, _, _ := linuxProbeDeadlines(payload)
	_ = conn.SetDeadline(time.Now().Add(socket))
	// A service that denies the probe answers without reading it, so the write can fail then.
	sent := writeLinuxProbe(conn, linuxProbeRequest{Method: method, Payload: payload, assets: assets})
	var socketError *net.OpError
	if sent != nil && !errors.As(sent, &socketError) {
		// Too large for a frame: nothing went out, so no answer comes.
		return nil, errors.New("ping_failed"), true
	}
	var reply linuxProbeReply
	if linuxReadFrame(conn, &reply) != nil {
		return nil, errors.New("ping_failed"), true
	}
	if reply.Error == linuxProbeDenied {
		// Another app's tunnel: this one's probes take the way its traffic takes.
		return nil, nil, false
	}
	if sent != nil {
		return nil, errors.New("ping_failed"), true
	}
	var data any
	if len(reply.Data) > 0 && json.Unmarshal(reply.Data, &data) != nil {
		return nil, errors.New("ping_failed"), true
	}
	if reply.Error != "" {
		return data, errors.New("ping_failed"), true
	}
	return data, nil, true
}
func linuxPhysicalProbe(ctx context.Context, payload json.RawMessage, assets map[string][]byte) (any, error, bool) {
	return callLinuxProbe(ctx, "ping", payload, assets)
}
func linuxPingEndpoint(payload json.RawMessage) (any, error) {
	if data, err, handled := callLinuxProbe(context.Background(), "pingEndpoint", payload, nil); handled {
		return data, err
	}
	return linuxTCPProbe(context.Background(), payload, 0)
}
func linuxTCPProbe(ctx context.Context, payload json.RawMessage, mark uint32) (any, error) {
	request, err := parsePingEndpointRequest(payload)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: request.timeout}
	if mark != 0 {
		dialer.Control = linuxMarkControl(mark)
	}
	started := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(request.address.String(), strconv.Itoa(request.port)))
	if err != nil {
		return nil, errors.New("ping_failed")
	}
	conn.Close()
	return map[string]any{"delay": time.Since(started).Milliseconds()}, nil
}

var pingTime = regexp.MustCompile(`time[=<]([0-9]+(?:\.[0-9]+)?) ms`)

func linuxICMP(payload json.RawMessage) (any, error) {
	var request struct {
		Address string `json:"address"`
		Timeout int    `json:"timeout"`
	}
	if decodeStrictJSON(payload, &request) != nil || request.Timeout < 1 || request.Timeout > 15 {
		return nil, errors.New("invalid_request")
	}
	address, err := netip.ParseAddr(request.Address)
	if err != nil || address.IsUnspecified() || address.IsMulticast() {
		return nil, errors.New("invalid_request")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(request.Timeout+2)*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, linuxTool("ping", "/usr/bin", "/bin", "/run/wrappers/bin", "/run/current-system/sw/bin"), "-n", "-c", "1", "-W", strconv.Itoa(request.Timeout), "--", address.String())
	command.Env = []string{"LANG=C", "LC_ALL=C"}
	output, err := command.Output()
	if err != nil || len(output) > 8192 {
		return nil, errors.New("ping_failed")
	}
	match := pingTime.FindSubmatch(output)
	if len(match) != 2 {
		return nil, errors.New("ping_failed")
	}
	delay, err := strconv.ParseFloat(string(match[1]), 64)
	if err != nil {
		return nil, errors.New("ping_failed")
	}
	return map[string]any{"milliseconds": int64(delay + 0.5)}, nil
}

// linuxProbeDenied is the probe service's answer to a program it does not serve.
const linuxProbeDenied = "probe_denied"

// linuxProbeApp is the app a supervisor serves, known by the core that started the supervisor: that
// core's parent process, with its start time as a program can wait for a dead app's process ID, and
// the core's program. The app starts a core of its own for each probe.
type linuxProbeApp struct {
	process int
	started uint64
	core    string
}

// linuxProbeAppOf reads the app of a running core; without one, the app serves no process. An app that
// ended before leaves its core to a reaper, which is then taken for the app.
func linuxProbeAppOf(core int) linuxProbeApp {
	program, err := os.Readlink("/proc/" + strconv.Itoa(core) + "/exe")
	if err != nil {
		return linuxProbeApp{}
	}
	process, started, ok := xnet.ParentStart(core)
	if !ok {
		return linuxProbeApp{}
	}
	// An update replaces the program of a running core at the same path.
	return linuxProbeApp{process: process, started: started, core: strings.TrimSuffix(program, " (deleted)")}
}

// serves reports whether process is one of the app's cores. A program of the same account that is
// not gets no probe: a probe leaves past the tunnel and its kill switch, to an address, and for a
// ping through a server, that its caller names.
func (app linuxProbeApp) serves(process int) bool {
	return app.core != "" && linuxProbeAppOf(process) == app
}

func rootProbeDirectory(uid int) (string, error) {
	parent := filepath.Dir(filepath.Dir(linuxProbePath(uid)))
	directory := filepath.Dir(linuxProbePath(uid))
	for _, path := range []string{parent, directory} {
		if err := os.Mkdir(path, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return "", errors.New("vpn_probe_failed")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return "", errors.New("vpn_probe_failed")
		}
		// A root headless launcher uses umask 0077. The broker directories
		// must remain traversable; each socket and lock has its own 0600 ACL.
		if err := os.Chmod(path, 0755); err != nil {
			return "", err
		}
	}
	return directory, nil
}

// startLinuxProbeServer serves the probes of one account's app until the returned function is called.
func startLinuxProbeServer(parent context.Context, uid int, app linuxProbeApp, executable string, mark func() uint32) (func(), error) {
	directory, err := rootProbeDirectory(uid)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(filepath.Join(directory, "owner.lock"), unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "owner.lock")
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		lock.Close()
		return nil, errors.New("vpn_resources_busy")
	}
	path := linuxProbePath(uid)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			lock.Close()
			return nil, errors.New("vpn_probe_failed")
		}
		if err := os.Remove(path); err != nil {
			lock.Close()
			return nil, err
		}
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		lock.Close()
		return nil, err
	}
	if os.Chown(path, uid, -1) != nil || os.Chmod(path, 0600) != nil {
		listener.Close()
		lock.Close()
		return nil, errors.New("vpn_probe_failed")
	}
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	// Match the shared desktop's bounded bulk-ping concurrency.
	slots := make(chan struct{}, 32)
	runs := semaphore.NewWeighted(linuxProbeRuns)
	assetBudget := semaphore.NewWeighted(linuxProbeAssetBudget)
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			raw, err := conn.SyscallConn()
			var peer *unix.Ucred
			if err == nil {
				err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
			}
			if err != nil || peer == nil || int(peer.Uid) != uid {
				conn.Close()
				continue
			}
			if !app.serves(int(peer.Pid)) {
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				_ = linuxWriteFrame(conn, linuxProbeReply{Error: linuxProbeDenied})
				conn.Close()
				continue
			}
			select {
			case slots <- struct{}{}:
			default:
				conn.Close()
				continue
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				stopClose := context.AfterFunc(ctx, func() { conn.Close() })
				defer stopClose()
				defer func() { <-slots }()
				defer conn.Close()
				// Until the request is read its samples are unknown: the fixed deadline bounds the read.
				accepted := time.Now()
				deadline := accepted.Add(25 * time.Second)
				_ = conn.SetDeadline(deadline)
				var reserved int64
				defer func() {
					if reserved > 0 {
						assetBudget.Release(reserved)
					}
				}()
				request, err := readLinuxProbeAdmitted(conn, func(size int64) error {
					admission, cancel := context.WithDeadline(ctx, deadline)
					defer cancel()
					if err := assetBudget.Acquire(admission, size); err != nil {
						return err
					}
					reserved = size
					return nil
				})
				if err != nil {
					return
				}
				_, service, childLimit := linuxProbeDeadlines(request.Payload)
				deadline = accepted.Add(service)
				_ = conn.SetDeadline(deadline)
				admission, cancel := context.WithDeadline(ctx, deadline)
				err = runs.Acquire(admission, 1)
				cancel()
				if err != nil {
					return
				}
				defer runs.Release(1)
				request.Mark = mark()
				childCtx, childCancel := context.WithTimeout(ctx, childLimit)
				defer childCancel()
				command := exec.CommandContext(childCtx, executable, "--linux-probe")
				input, err := command.StdinPipe()
				if err != nil {
					return
				}
				output, err := command.StdoutPipe()
				if err != nil {
					input.Close()
					return
				}
				command.Stderr = io.Discard
				if command.Start() != nil {
					input.Close()
					output.Close()
					return
				}
				go func() { var byte [1]byte; _, _ = conn.Read(byte[:]); childCancel() }()
				if writeLinuxProbe(input, request) != nil {
					childCancel()
				}
				var reply linuxProbeReply
				if linuxReadFrame(output, &reply) == nil {
					_ = linuxWriteFrame(conn, reply)
				}
				input.Close()
				output.Close()
				childCancel()
				_ = command.Wait()
			}()
		}
	}()
	return func() { cancel(); listener.Close(); workers.Wait(); _ = os.Remove(path); lock.Close() }, nil
}

// linuxProbeProxyProtocols are the remote proxy protocols allowed as the primary outbound
// of a root-marked Linux probe. Local direct-exit and sink protocols ("freedom", "blackhole",
// "dns", "loopback") cannot be the primary outbound of a server probe.
var linuxProbeProxyProtocols = map[string]bool{
	"vless": true, "vmess": true, "shadowsocks": true, "trojan": true,
	"socks": true, "http": true, "hysteria": true, "tuic": true,
	"shadowquic": true, "wireguard": true, "amneziawg": true,
}

func lookupFoldedMap(object map[string]any, name string) (map[string]any, bool) {
	for key, value := range object {
		if strings.EqualFold(key, name) {
			nested, ok := value.(map[string]any)
			return nested, ok
		}
	}
	return nil, false
}

func lookupFoldedString(object map[string]any, name string) string {
	for key, value := range object {
		if strings.EqualFold(key, name) {
			text, _ := value.(string)
			return text
		}
	}
	return ""
}

// pruneProbeOutbounds retains only outbounds[0] (the validated primary proxy) and any
// secondary outbounds transitively referenced by streamSettings.sockopt.dialerProxy or
// proxySettings.tag so unreferenced direct/freedom outbounds cannot exist in a probe core.
func pruneProbeOutbounds(outbounds []any) []any {
	byTag := map[string]int{}
	for index, item := range outbounds {
		outbound, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if tag := lookupFoldedString(outbound, "tag"); tag != "" {
			if _, exists := byTag[tag]; !exists {
				byTag[tag] = index
			}
		}
	}
	keep := map[int]bool{0: true}
	queue := []int{0}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		outbound, ok := outbounds[current].(map[string]any)
		if !ok {
			continue
		}
		var refs []string
		if stream, ok := lookupFoldedMap(outbound, "streamSettings"); ok {
			if sockopt, ok := lookupFoldedMap(stream, "sockopt"); ok {
				if dialer := lookupFoldedString(sockopt, "dialerProxy"); dialer != "" {
					refs = append(refs, dialer)
				}
			}
		}
		if proxySettings, ok := lookupFoldedMap(outbound, "proxySettings"); ok {
			if tag := lookupFoldedString(proxySettings, "tag"); tag != "" {
				refs = append(refs, tag)
			}
		}
		for _, ref := range refs {
			if idx, ok := byTag[ref]; ok && !keep[idx] {
				keep[idx] = true
				queue = append(queue, idx)
			}
		}
	}
	pruned := make([]any, 0, len(keep))
	for index, item := range outbounds {
		if keep[index] {
			pruned = append(pruned, item)
		}
	}
	return pruned
}

// probeServer is the index of the outbound a test goes to: the one that the compiler's leading rule for the
// listener inbound names, for a balancer its first member, else the first. -1 when that one does not exist.
func probeServer(routing map[string]any, outbounds []any, inbound string) int {
	conditionless := map[string]bool{"type": true, "network": true, "inboundTag": true, "outboundTag": true, "balancerTag": true}
	rules, _ := routing["rules"].([]any)
	for _, item := range rules {
		rule, _ := item.(map[string]any)
		inbounds, _ := rule["inboundTag"].([]any)
		if inbound == "" || !slices.Contains(inbounds, any(inbound)) {
			continue
		}
		conditions := false
		for key := range rule {
			conditions = conditions || !conditionless[key]
		}
		if conditions {
			continue
		}
		tag, _ := rule["outboundTag"].(string)
		if tag == "" {
			balancers, _ := routing["balancers"].([]any)
			for _, item := range balancers {
				balancer, _ := item.(map[string]any)
				if selectors, _ := balancer["selector"].([]any); balancer["tag"] == rule["balancerTag"] && len(selectors) > 0 {
					first, _ := selectors[0].(string)
					tag = strings.TrimPrefix(first, linuxExactSelectorPrefix)
					break
				}
			}
		}
		return slices.IndexFunc(outbounds, func(item any) bool {
			outbound, _ := item.(map[string]any)
			return tag != "" && outbound["tag"] == tag
		})
	}
	return 0
}

func linuxProbeConfig(raw, proxyURL string) (string, string, error) {
	if len(raw) > 8*1024*1024 {
		return "", "", errors.New("invalid_configuration")
	}
	parsedProxy, err := url.Parse(proxyURL)
	if err != nil || proxyURL == "" || parsedProxy.Opaque != "" || parsedProxy.Path != "" || parsedProxy.RawQuery != "" || parsedProxy.Fragment != "" {
		return "", "", errors.New("invalid_configuration")
	}
	scheme := strings.ToLower(parsedProxy.Scheme)
	var wantProtocol string
	switch scheme {
	case "socks5", "socks5h":
		wantProtocol = "socks"
	case "http":
		wantProtocol = "http"
	default:
		return "", "", errors.New("invalid_configuration")
	}
	proxyHost, proxyPortText, err := net.SplitHostPort(parsedProxy.Host)
	if err != nil || proxyHost != "127.0.0.1" {
		return "", "", errors.New("invalid_configuration")
	}
	proxyPort, err := strconv.Atoi(proxyPortText)
	if err != nil || proxyPort < 1024 || proxyPort > 65535 {
		return "", "", errors.New("invalid_configuration")
	}
	var config map[string]any
	if json.Unmarshal([]byte(raw), &config) != nil {
		return "", "", errors.New("invalid_configuration")
	}
	outbounds, ok := config["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return "", "", errors.New("invalid_configuration")
	}
	inbounds, ok := config["inbounds"].([]any)
	if !ok || len(inbounds) < 1 || len(inbounds) > 2 {
		return "", "", errors.New("invalid_configuration")
	}
	hasSOCKS := false
	matchedProxy := false
	listener := ""
	for _, entry := range inbounds {
		inbound, ok := entry.(map[string]any)
		if !ok || inbound["listen"] != "127.0.0.1" || (inbound["protocol"] != "socks" && inbound["protocol"] != "http") {
			return "", "", errors.New("invalid_configuration")
		}
		port, ok := inbound["port"].(float64)
		if !ok || port != float64(int(port)) || port < 1024 || port > 65535 {
			return "", "", errors.New("invalid_configuration")
		}
		if inbound["protocol"] == wantProtocol && int(port) == proxyPort {
			matchedProxy = true
			listener, _ = inbound["tag"].(string)
		}
		hasSOCKS = hasSOCKS || inbound["protocol"] == "socks"
	}
	if !matchedProxy {
		return "", "", errors.New("invalid_configuration")
	}
	// The server under test comes first: what follows makes the first outbound the primary one.
	routing, _ := config["routing"].(map[string]any)
	server := probeServer(routing, outbounds, listener)
	if server < 0 {
		return "", "", errors.New("invalid_configuration")
	}
	primary, ok := outbounds[server].(map[string]any)
	if !ok {
		return "", "", errors.New("invalid_configuration")
	}
	primaryProtocol, _ := primary["protocol"].(string)
	if !linuxProbeProxyProtocols[primaryProtocol] {
		return "", "", errors.New("invalid_configuration")
	}
	copy(outbounds[1:server+1], outbounds[:server])
	outbounds[0] = primary
	// The shared VPN validator requires SOCKS. Supply a validation-only inlet
	// for an HTTP-only probe and remove it before starting the probe runtime.
	if !hasSOCKS {
		port := 1024
		if inbounds[0].(map[string]any)["port"] == float64(port) {
			port++
		}
		inbounds = append(inbounds, map[string]any{"protocol": "socks", "listen": "127.0.0.1", "port": port})
	}
	// Single-server probes never run observatory or burstObservatory; strip them before
	// tunnel validation while keeping case-/Unicode-folded duplicates subject to rejection.
	delete(config, "observatory")
	delete(config, "burstObservatory")
	config["inbounds"] = append(inbounds, map[string]any{"protocol": "tun", "tag": "elarni-tun", "port": 0, "settings": map[string]any{}})
	source, _ := json.Marshal(config)
	validated, err := share.WindowsTunnelConfig(source, "rvprobe", nil)
	if err != nil {
		return "", "", err
	}
	if json.Unmarshal(validated, &config) != nil {
		return "", "", errors.New("invalid_configuration")
	}
	user, pass := rand.Text(), rand.Text()
	owned := config["inbounds"].([]any)
	kept := []any{}
	for _, entry := range owned[1:] {
		inbound := entry.(map[string]any)
		port, _ := inbound["port"].(float64)
		if inbound["protocol"] != wantProtocol || int(port) != proxyPort {
			continue
		}
		// Helper-generated per-request credentials keep the marked probe listener
		// private to this child process so same-UID callers cannot hijack it.
		settings, _ := inbound["settings"].(map[string]any)
		if settings == nil {
			settings = map[string]any{}
			inbound["settings"] = settings
		}
		settings["accounts"] = []any{map[string]any{"user": user, "pass": pass}}
		if inbound["protocol"] == "socks" {
			settings["auth"] = "password"
			settings["udp"] = true
		}
		kept = append(kept, inbound)
	}
	if len(kept) != 1 {
		return "", "", errors.New("invalid_configuration")
	}
	config["inbounds"] = kept
	// No TUN or global DNS interception exists in a probe process: strip both
	// outbounds appended by WindowsTunnelConfig (elarni-windows-dns-forward and
	// elarni-windows-dns) and any failover rule sets.
	outbounds = config["outbounds"].([]any)
	if len(outbounds) < 3 {
		return "", "", errors.New("invalid_configuration")
	}
	outbounds = outbounds[:len(outbounds)-2]
	// Strip sections that can dial outbounds directly outside routing (observatory,
	// burstObservatory) or are unused in a single-probe core.
	for _, section := range []string{"elarniRuleSets", "observatory", "burstObservatory", "fakeDns", "fakedns", "stats"} {
		delete(config, section)
	}

	// Force all probe inbound traffic unconditionally to the validated primary
	// proxy outbound so secondary direct/freedom outbounds (e.g. for dialerProxy
	// fragmentation) can never be reached via caller routing rules or balancers.
	primary = outbounds[0].(map[string]any)
	primaryTag, _ := primary["tag"].(string)
	if primaryTag == "" {
		used := map[string]bool{}
		for _, item := range outbounds[1:] {
			if outbound, ok := item.(map[string]any); ok {
				if tag, _ := outbound["tag"].(string); tag != "" {
					used[tag] = true
				}
			}
		}
		primaryTag = "elarni-probe-proxy"
		for used[primaryTag] {
			primaryTag += "-"
		}
		primary["tag"] = primaryTag
	} else {
		for _, item := range outbounds[1:] {
			if outbound, ok := item.(map[string]any); ok && outbound["tag"] == primaryTag {
				return "", "", errors.New("invalid_configuration")
			}
		}
	}
	// Drop any secondary outbound not transitively required by primary's dialer chain.
	outbounds = pruneProbeOutbounds(outbounds)
	config["outbounds"] = outbounds
	keptTag, _ := kept[0].(map[string]any)["tag"].(string)
	probeRouting := map[string]any{
		"rules": []any{
			map[string]any{
				"type":        "field",
				"inboundTag":  []string{keptTag},
				"outboundTag": primaryTag,
			},
		},
	}
	if routing, ok := config["routing"].(map[string]any); ok {
		if strategy, ok := routing["domainStrategy"].(string); ok && strategy != "" {
			probeRouting["domainStrategy"] = strategy
		}
	}
	config["routing"] = probeRouting
	result, err := json.Marshal(config)
	if err != nil {
		return "", "", err
	}
	rewrittenProxy := fmt.Sprintf("%s://%s:%s@127.0.0.1:%d", scheme, user, pass, proxyPort)
	return string(result), rewrittenProxy, nil
}
func linuxProbeChild(ctx context.Context, input io.Reader, output io.Writer) int {
	request, err := readLinuxProbe(input)
	if err != nil {
		return 1
	}
	var data any
	if request.Method == "pingEndpoint" {
		data, err = linuxTCPProbe(ctx, request.Payload, request.Mark)
	} else {
		var payload struct {
			libxray.PingRequest
			AssetRevision string `json:"assetRevision"`
		}
		if decodeStrictJSON(request.Payload, &payload) != nil || payload.PacketPath || payload.OperationID != "" {
			return 1
		}
		payload.ConfigJSON, payload.Proxy, err = linuxProbeConfig(payload.ConfigJSON, payload.Proxy)
		if err != nil {
			return 1
		}
		if installAssets(request.assets) != nil {
			return 1
		}
		filesystem.NewFileReader = func(string) (io.ReadCloser, error) { return nil, errors.New("file_access_denied") }
		internet.RequiredSocketController = linuxMarkControl(request.Mark)
		// Asked only when a server has a name and the resolver is systemd-resolved's stub. The
		// tunnel's worker decided the same at its start; if the two differ, the lookup passes
		// through the tunnel, which works while the tunnel does.
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: linuxResolverDial(request.Mark, sync.OnceValue(linuxResolvedPlain))}
		xnet.DefaultResolver = net.DefaultResolver
		encoded, _ := json.Marshal(map[string]any{"apiVersion": 1, "method": "ping", "payload": payload.PingRequest})
		var response struct {
			Success bool
			Data    *libxray.PingResponse
		}
		if json.Unmarshal([]byte(libxray.Invoke(string(encoded))), &response) != nil {
			return 1
		}
		data = response.Data
		if !response.Success {
			err = errors.New("ping_failed")
		}
	}
	encoded, _ := json.Marshal(data)
	reply := linuxProbeReply{Data: encoded}
	if err != nil {
		reply.Error = "ping_failed"
	}
	if linuxWriteFrame(output, reply) != nil {
		return 1
	}
	return 0
}
