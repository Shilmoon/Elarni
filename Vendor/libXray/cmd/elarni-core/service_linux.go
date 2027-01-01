//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The VPN service lets the accounts an administrator listed start the root supervisor without a
// prompt, as the Windows service does: systemd starts one broker per connection to its socket,
// and the broker admits the connection's account only when the unit's ExecStart line lists it.
const (
	linuxServiceUnits      = "/etc/systemd/system"
	linuxServiceSocketPath = "/run/elarni-vpn.sock"
	linuxServiceSocketUnit = "elarni-vpn.socket"
	linuxServiceLock       = "/run/elarni-vpn-service.lock" // not linuxVPNLock: a running tunnel holds that one
	linuxServiceUnit       = "elarni-vpn@.service"
	linuxServiceMaxUsers   = 32
)

const linuxServiceSocketText = `[Unit]
Description=Elarni VPN helper socket

[Socket]
ListenStream=` + linuxServiceSocketPath + `
SocketMode=0666
Accept=yes
MaxConnections=16

[Install]
WantedBy=sockets.target
`

// linuxService is what the service unit holds: the helper root starts and the accounts it admits.
type linuxService struct {
	helper string
	users  []int
}

func (service linuxService) serviceUnit() string {
	users := make([]string, len(service.users))
	for index, uid := range service.users {
		users[index] = strconv.Itoa(uid)
	}
	return fmt.Sprintf(`[Unit]
Description=Elarni VPN helper
CollectMode=inactive-or-failed

[Service]
ExecStart=%s --linux-broker %s
StandardInput=socket
StandardOutput=socket
StandardError=null
KillMode=mixed
`, service.helper, strings.Join(users, ","))
}

// parseLinuxService accepts only the exact text serviceUnit writes.
func parseLinuxService(text string) (linuxService, error) {
	for line := range strings.SplitSeq(text, "\n") {
		command, found := strings.CutPrefix(line, "ExecStart=")
		if !found {
			continue
		}
		helper, list, found := strings.Cut(command, " --linux-broker ")
		users, err := parseLinuxServiceUsers(list)
		service := linuxService{helper: helper, users: users}
		if !found || err != nil || !validLinuxServiceHelper(helper) || service.serviceUnit() != text {
			break
		}
		return service, nil
	}
	return linuxService{}, errors.New("vpn_service_invalid")
}

// parseLinuxServiceUsers reads the broker's account list: distinct uids other than root, in decimal.
func parseLinuxServiceUsers(list string) ([]int, error) {
	fields := strings.Split(list, ",")
	if len(fields) > linuxServiceMaxUsers {
		return nil, errors.New("vpn_service_invalid")
	}
	users := make([]int, 0, len(fields))
	for _, field := range fields {
		uid, err := strconv.ParseUint(field, 10, 32)
		if err != nil || uid == 0 || uid == math.MaxUint32 || strconv.FormatUint(uid, 10) != field || slices.Contains(users, int(uid)) {
			return nil, errors.New("vpn_service_invalid")
		}
		users = append(users, int(uid))
	}
	return users, nil
}

// validLinuxServiceHelper reports whether path is the package's core or a protected helper copy;
// such a path needs no quoting on an ExecStart line.
func validLinuxServiceHelper(path string) bool {
	if path == debCore {
		return true
	}
	directory, found := strings.CutPrefix(path, linuxHelperRoot+"/")
	digest, named := strings.CutSuffix(directory, "/elarni-core")
	return found && named && len(digest) == 16 && strings.Trim(digest, "0123456789abcdef") == ""
}

// linuxServiceHost is where the units live and how systemd is told; tests replace it.
type linuxServiceHost struct {
	units     string
	lock      string // serializes the changes of root processes
	systemctl func(arguments ...string) error
	trusted   func(helper string) bool
}

var linuxServiceSystem = linuxServiceHost{
	units: linuxServiceUnits,
	lock:  linuxServiceLock,
	systemctl: func(arguments ...string) error {
		tool := linuxTool("systemctl")
		if tool == "" {
			return errors.New("vpn_service_failed")
		}
		return exec.Command(tool, arguments...).Run()
	},
	trusted: linuxHelperTrusted,
}

// linuxServiceBooted reports whether systemd runs this machine (sd_booted) and its tool is there.
func linuxServiceBooted() bool {
	info, err := os.Lstat("/run/systemd/system")
	return err == nil && info.IsDir() && linuxTool("systemctl") != ""
}

// read returns the service unit's contents; false when it is missing or not Elarni's.
func (host linuxServiceHost) read() (linuxService, bool) {
	return readLinuxService(filepath.Join(host.units, linuxServiceUnit))
}

func readLinuxService(path string) (linuxService, bool) {
	text, err := readLinuxUnit(path)
	if err != nil {
		return linuxService{}, false
	}
	service, err := parseLinuxService(text)
	return service, err == nil
}

// readLinuxUnit returns up to 16 KiB of a unit file, more than any unit Elarni writes.
func readLinuxUnit(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	text, err := io.ReadAll(io.LimitReader(file, 16*1024))
	return string(text), err
}

// current reports whether the units on disk are the ones a broker started from helper for users
// runs under: systemd may still start brokers from a definition the files no longer hold.
func (host linuxServiceHost) current(helper string, users []int) bool {
	socket, err := readLinuxUnit(filepath.Join(host.units, linuxServiceSocketUnit))
	service, found := host.read()
	return err == nil && socket == linuxServiceSocketText && found && service.helper == helper && slices.Equal(service.users, users)
}

// acquire waits for the other root processes changing the units; closing the file lets them go on.
func (host linuxServiceHost) acquire() (*os.File, error) {
	file, err := os.OpenFile(host.lock, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = unix.Flock(int(file.Fd()), unix.LOCK_EX)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// write replaces a unit file in one step, readable by all and writable only by its owner (root).
func (host linuxServiceHost) write(name, text string) error {
	file, err := os.CreateTemp(host.units, ".elarni-vpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.WriteString(text)
	modeErr := file.Chmod(0o644)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, modeErr, syncErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(host.units, name))
}

// change lists or unlists uid. Adding points the unit at helper, the caller's own executable;
// removing keeps the helper the unit had, and removes the service with its last account.
func (host linuxServiceHost) change(add bool, uid int, helper string) error {
	lock, err := host.acquire()
	if err != nil {
		return err
	}
	defer lock.Close()
	if uid <= 0 || uint64(uid) >= math.MaxUint32 {
		return errors.New("vpn_service_failed")
	}
	service, _ := host.read()
	if add {
		if !validLinuxServiceHelper(helper) || !host.trusted(helper) {
			return errors.New("vpn_service_unsupported")
		}
		service.helper = helper
		if !slices.Contains(service.users, uid) {
			service.users = append(service.users, uid)
		}
		if len(service.users) > linuxServiceMaxUsers {
			return errors.New("vpn_service_failed")
		}
		if err := host.write(linuxServiceSocketUnit, linuxServiceSocketText); err != nil {
			return err
		}
		if err := host.write(linuxServiceUnit, service.serviceUnit()); err != nil {
			return err
		}
		if err := host.systemctl("daemon-reload"); err != nil {
			return err
		}
		return host.systemctl("enable", "--now", linuxServiceSocketUnit)
	}
	service.users = slices.DeleteFunc(service.users, func(listed int) bool { return listed == uid })
	if len(service.users) > 0 {
		if err := host.write(linuxServiceUnit, service.serviceUnit()); err != nil {
			return err
		}
		return host.systemctl("daemon-reload")
	}
	// Connections already served keep their supervisor until they end.
	_ = host.systemctl("disable", "--now", linuxServiceSocketUnit)
	for _, name := range []string{linuxServiceUnit, linuxServiceSocketUnit} {
		if err := os.Remove(filepath.Join(host.units, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return host.systemctl("daemon-reload")
}

// repoint moves an existing unit to helper, a newly installed build, for the same accounts.
func (host linuxServiceHost) repoint(helper string) error {
	lock, err := host.acquire()
	if err != nil {
		return err
	}
	defer lock.Close()
	service, found := host.read()
	if !found || service.helper == helper {
		return nil
	}
	if !validLinuxServiceHelper(helper) || !host.trusted(helper) {
		return errors.New("vpn_service_unsupported")
	}
	service.helper = helper
	if err := host.write(linuxServiceUnit, service.serviceUnit()); err != nil {
		return err
	}
	return host.systemctl("daemon-reload")
}

// changeLinuxVPNService is the root side of setVPNService, run through pkexec.
func changeLinuxVPNService(change string) error {
	uid, err := strconv.Atoi(os.Getenv("PKEXEC_UID"))
	if err != nil || uid <= 0 || change != "add" && change != "remove" || !linuxServiceBooted() {
		return errors.New("vpn_service_failed")
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	// A portable build's installer, approved by the same prompt: the unit names the helper it installs.
	if !linuxTrusted(executable) {
		if executable, err = installLinuxHelper(); err != nil {
			return err
		}
	}
	return linuxServiceSystem.change(change == "add", uid, executable)
}

// linuxServiceBroker is the root process systemd starts for one connection (input, and output to
// the same socket). It serves the connection's account when the unit lists it, as the supervisor
// pkexec would start for it; any other account gets one refusal and nothing it sent is read.
func linuxServiceBroker(ctx context.Context, input *os.File, output io.Writer, list string, trusted bool, current func(users []int) bool, supervise func(ctx context.Context, input io.Reader, output io.Writer, uid, core int) int) int {
	raw, err := input.SyscallConn()
	var peer *unix.Ucred
	peerErr := errors.New("vpn_service_denied")
	if err == nil {
		err = raw.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	}
	// Not a unix socket: no account to serve, and no one to answer.
	if err != nil || peerErr != nil || peer == nil {
		return 1
	}
	users, err := parseLinuxServiceUsers(list)
	// The units on disk must still be the ones this broker was started from.
	if err != nil || !trusted || peer.Uid == 0 || !slices.Contains(users, int(peer.Uid)) || !current(users) {
		_ = linuxWriteFrame(output, linuxReply{vpnReplyBase: vpnReplyBase{Error: "vpn_service_denied"}})
		return 1
	}
	if linuxWriteFrame(output, linuxReply{Service: "ready"}) != nil {
		return 1
	}
	return supervise(ctx, input, output, int(peer.Uid), int(peer.Pid))
}

// keepLinuxServiceSocket stops the processes this root process starts from inheriting the copy of
// its connection systemd also passes (LISTEN_FDS): only stdin and stdout carry it.
func keepLinuxServiceSocket() {
	count, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || count < 0 || count > 64 {
		return
	}
	for fd := 3; fd < 3+count; fd++ {
		syscall.CloseOnExec(fd)
	}
}

// linuxServiceClient chooses between the VPN service and the pkexec path; tests replace its parts.
type linuxServiceClient struct {
	unit, socketUnit, socket string
	helper                   func() string // this build's root-owned helper, "" when it has none
	trusted                  func(helper string) bool
	wait                     time.Duration
}

// linuxServiceConnection returns a connection to a root supervisor when the service admits this
// account with this build's helper, or nil: the app then asks pkexec as before.
func linuxServiceConnection(executable string) *net.UnixConn {
	return linuxServiceClient{
		unit:       filepath.Join(linuxServiceUnits, linuxServiceUnit),
		socketUnit: filepath.Join(linuxServiceUnits, linuxServiceSocketUnit),
		socket:     linuxServiceSocketPath,
		helper: func() string {
			if linuxTrusted(executable) {
				return executable
			}
			digest, err := fileDigest(executable)
			if err != nil {
				return ""
			}
			return filepath.Join(helperDirectory(linuxHelperRoot, digest), "elarni-core")
		},
		trusted: linuxHelperTrusted,
		wait:    5 * time.Second,
	}.connect(os.Getuid())
}

func (client linuxServiceClient) connect(uid int) *net.UnixConn {
	service, found := readLinuxService(client.unit)
	if !found || !slices.Contains(service.users, uid) {
		return nil
	}
	if helper := client.helper(); helper == "" || helper != service.helper || !client.trusted(helper) {
		return nil
	}
	if socket, err := readLinuxUnit(client.socketUnit); err != nil || socket != linuxServiceSocketText {
		return nil
	}
	deadline := time.Now().Add(client.wait)
	dialer := net.Dialer{Deadline: deadline}
	connection, err := dialer.Dial("unix", client.socket)
	if err != nil {
		return nil
	}
	unixConnection := connection.(*net.UnixConn)
	var hello linuxReply
	if unixConnection.SetDeadline(deadline) != nil || linuxReadFrame(unixConnection, &hello) != nil ||
		hello.Service != "ready" || unixConnection.SetDeadline(time.Time{}) != nil {
		unixConnection.Close()
		return nil
	}
	return unixConnection
}

// vpnServiceStatus reports whether this account is listed, and whether this machine and build can
// have the service: a booted systemd, and a helper path the unit may name.
func vpnServiceStatus() any {
	service, found := linuxServiceSystem.read()
	_, err := os.Lstat(filepath.Join(linuxServiceUnits, linuxBootBlockUnit))
	return map[string]any{"enabled": found && slices.Contains(service.users, os.Getuid()), "supported": linuxServiceSupported(),
		"bootBlock": err == nil, "bootBlockSupported": linuxServiceBooted()}
}

func linuxServiceSupported() bool {
	executable, err := os.Executable()
	// A copy root owns elsewhere is its own helper and cannot be named; any other build's helper can.
	return err == nil && linuxServiceBooted() && (!linuxTrusted(executable) || validLinuxServiceHelper(executable))
}

// setVPNService lists or unlists this account behind one pkexec prompt.
func setVPNService(payload json.RawMessage) (any, error) {
	var request struct {
		Enabled bool `json:"enabled"`
	}
	if decodeStrictJSON(payload, &request) != nil {
		return nil, errors.New("invalid_vpn_request")
	}
	if !linuxServiceSupported() {
		return nil, errors.New("vpn_service_unsupported")
	}
	executable, err := os.Executable()
	if err != nil {
		return nil, errors.New("native_unavailable")
	}
	change := "remove"
	if request.Enabled {
		change = "add"
	}
	if err := elevateLinuxChange(executable, "--vpn-service", change, linuxHelperTrusted); err != nil {
		return nil, err
	}
	return vpnServiceStatus(), nil
}

// elevateLinuxChange runs the root side of setVPNService or setBootBlock behind one prompt: as this
// build's root-owned helper, or as its installer, which installs the helper first if that needs it.
func elevateLinuxChange(executable, setting, change string, helperTrusted func(string) bool) error {
	program := executable
	if !linuxTrusted(executable) {
		digest, err := fileDigest(executable)
		if err != nil {
			return errors.New("native_unavailable")
		}
		program = filepath.Join(helperDirectory(linuxHelperRoot, digest), "elarni-core")
		if !helperTrusted(program) {
			installer, cleanup, err := linuxInstaller(executable, digest)
			if err != nil {
				return errors.New("native_unavailable")
			}
			defer cleanup()
			program = installer
		}
	}
	err := linuxElevate(linuxTool("pkexec", "/usr/bin", "/run/wrappers/bin"), program, setting, change)
	var exit *exec.ExitError
	if errors.As(err, &exit) && (exit.ExitCode() == 126 || exit.ExitCode() == 127) {
		return errors.New("elevation_denied")
	}
	if err != nil {
		return errors.New("vpn_service_failed")
	}
	return nil
}
