//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/xtls/libxray/update"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The ElarniVPN service stands in for the consent prompt, for the accounts an
// administrator allowed: it starts this build's helper as SYSTEM for their
// broker. It runs from the protected helper copy and serves only brokers of
// the same build, so what the helper trusts is unchanged.
const (
	vpnServiceName    = "ElarniVPN"
	vpnServicePipe    = `\\.\pipe\Elarni-VPN-Service`
	maxServiceWorkers = 8
	vpnChildAccess    = windows.SYNCHRONIZE | windows.PROCESS_TERMINATE | windows.PROCESS_QUERY_LIMITED_INFORMATION
	updateChildAccess = windows.SYNCHRONIZE | windows.PROCESS_QUERY_LIMITED_INFORMATION
)

var errVPNServiceUnavailable = errors.New("vpn_service_unavailable")

type serviceRequest struct {
	Action string `json:"action"`
	Pipe   string `json:"pipe,omitempty"`
	// The broker's download of a release, for "update" (update_windows.go).
	Directory string `json:"directory,omitempty"`
}

type serviceReply struct {
	Handle uint64 `json:"handle,omitempty"` // the helper process, in the broker's own handle table
	Error  string `json:"error,omitempty"`
}

type vpnServiceHooks struct {
	own    func() (string, error) // this build's digest, once it is known
	start  func(pipe string, broker uint32) (windows.Handle, error)
	clear  func() error
	lift   func() error // clear, and the lift of Block internet until connected
	update func(directory string, caller uint32) (windows.Handle, error)
}

// replyWithChild gives the broker a handle to the helper the service started for it.
func replyWithChild(client, child windows.Handle, access uint32) (serviceReply, windows.Handle) {
	var target windows.Handle
	if err := windows.DuplicateHandle(windows.CurrentProcess(), child, client, &target, access, false, 0); err != nil {
		windows.TerminateProcess(child, 1)
		windows.CloseHandle(child)
		return serviceReply{Error: "vpn_service_failed"}, 0
	}
	return serviceReply{Handle: uint64(target)}, child
}

type serviceChildSlot struct {
	token   uint64
	pending bool
	handle  windows.Handle
}

// serviceVPNExitWait bounds how long reserveVPN waits for a previous VPN helper
// of the same SID that is still tearing down WFP filters/routes on reconnect.
var serviceVPNExitWait = 2500 * time.Millisecond

// serviceLimiter enforces per-SID active VPN child and global active update child caps.
type serviceLimiter struct {
	mu          sync.Mutex
	vpn         map[string]*serviceChildSlot
	update      serviceChildSlot
	vpnExitWait time.Duration
}

func newServiceLimiter() *serviceLimiter {
	return &serviceLimiter{
		vpn:         map[string]*serviceChildSlot{},
		vpnExitWait: serviceVPNExitWait,
	}
}

func (l *serviceLimiter) reserveVPN(sid string) (func(windows.Handle) error, func(), bool) {
	l.mu.Lock()
	slot := l.vpn[sid]
	if slot == nil {
		slot = &serviceChildSlot{}
		l.vpn[sid] = slot
	}
	wait := l.vpnExitWait
	l.mu.Unlock()
	return l.reserve(slot, wait)
}

func (l *serviceLimiter) reserveUpdate() (func(windows.Handle) error, func(), bool) {
	return l.reserve(&l.update, 0)
}

func (l *serviceLimiter) reserve(slot *serviceChildSlot, exitWait time.Duration) (func(windows.Handle) error, func(), bool) {
	l.mu.Lock()
	if slot.pending {
		l.mu.Unlock()
		return nil, nil, false
	}
	if slot.handle != 0 {
		state, err := windows.WaitForSingleObject(slot.handle, 0)
		if err == nil && state == uint32(windows.WAIT_TIMEOUT) {
			if exitWait <= 0 {
				l.mu.Unlock()
				return nil, nil, false
			}
			var watch windows.Handle
			dupErr := windows.DuplicateHandle(windows.CurrentProcess(), slot.handle, windows.CurrentProcess(), &watch, windows.SYNCHRONIZE, false, 0)
			l.mu.Unlock()
			if dupErr != nil {
				return nil, nil, false
			}
			waitMs := uint32(exitWait.Milliseconds())
			_, _ = windows.WaitForSingleObject(watch, waitMs)
			windows.CloseHandle(watch)
			l.mu.Lock()
			if slot.pending {
				l.mu.Unlock()
				return nil, nil, false
			}
			if slot.handle != 0 {
				state, err = windows.WaitForSingleObject(slot.handle, 0)
				if err == nil && state == uint32(windows.WAIT_TIMEOUT) {
					l.mu.Unlock()
					return nil, nil, false
				}
				windows.CloseHandle(slot.handle)
				slot.handle = 0
			}
		} else {
			windows.CloseHandle(slot.handle)
			slot.handle = 0
		}
	}
	slot.token++
	token := slot.token
	slot.pending = true
	l.mu.Unlock()
	commit := func(child windows.Handle) error {
		var watch windows.Handle
		if err := windows.DuplicateHandle(windows.CurrentProcess(), child, windows.CurrentProcess(), &watch, windows.SYNCHRONIZE, false, 0); err != nil {
			return err
		}
		l.mu.Lock()
		if slot.token != token || !slot.pending {
			l.mu.Unlock()
			windows.CloseHandle(watch)
			return errors.New("vpn_service_failed")
		}
		slot.pending = false
		slot.handle = watch
		l.mu.Unlock()
		return nil
	}
	release := func() {
		l.mu.Lock()
		if slot.token == token {
			slot.pending = false
			if slot.handle != 0 {
				windows.CloseHandle(slot.handle)
				slot.handle = 0
			}
		}
		l.mu.Unlock()
	}
	return commit, release, true
}

func (l *serviceLimiter) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, slot := range l.vpn {
		if slot.handle != 0 {
			windows.CloseHandle(slot.handle)
			slot.handle = 0
		}
	}
	if l.update.handle != 0 {
		windows.CloseHandle(l.update.handle)
		l.update.handle = 0
	}
}

// canonicalUserSID admits only account SIDs (local, domain and Entra ID ones);
// a group or well-known SID such as Everyone would let every account in.
func canonicalUserSID(text string) (string, error) {
	sid, err := windows.StringToSid(text)
	if err != nil || sid.String() != text || !strings.HasPrefix(text, "S-1-5-21-") && !strings.HasPrefix(text, "S-1-12-1-") {
		return "", errors.New("invalid_account")
	}
	return text, nil
}

// serviceCommandUsers reads the allowed accounts from the service's command
// line, which only administrators can change and every user can read.
func serviceCommandUsers(line string) []string {
	arguments, err := windows.DecomposeCommandLine(line)
	if err != nil || len(arguments) != 3 || arguments[1] != "--service" {
		return nil
	}
	var users []string
	for _, user := range strings.Split(arguments[2], ",") {
		if _, err := canonicalUserSID(user); err == nil {
			users = append(users, user)
		}
	}
	return users
}

func changeServiceUsers(users []string, add bool, user string) ([]string, error) {
	user, err := canonicalUserSID(user)
	if err != nil {
		return nil, err
	}
	changed := slices.DeleteFunc(slices.Clone(users), func(existing string) bool { return existing == user })
	if add {
		changed = append(changed, user)
	}
	slices.Sort(changed)
	return changed, nil
}

func vpnServicePipeSDDL(users []string) string {
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	for _, user := range users {
		sddl += "(A;;GRGW;;;" + user + ")"
	}
	return sddl
}

// vpnServiceSDDL is the default service DACL plus start rights for the allowed accounts.
func vpnServiceSDDL(users []string) string {
	sddl := "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	for _, user := range users {
		sddl += "(A;;CCLCSWRPLOCRRC;;;" + user + ")"
	}
	return sddl
}

// serveVPNService answers brokers on name until stop is set. ready runs once
// the first instance exists, so the service reports Running only when brokers
// can reach it.
func serveVPNService(name string, users []string, hooks vpnServiceHooks, stop windows.Handle, ready func()) error {
	descriptor, err := windows.SecurityDescriptorFromString(vpnServicePipeSDDL(users))
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	create := func(flags uint32) (windows.Handle, error) {
		return windows.CreateNamedPipe(path, windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, &attributes)
	}
	// The first instance claims the name, and one stays open from then on, so
	// no other program can take the name over.
	handle, err := create(windows.FILE_FLAG_FIRST_PIPE_INSTANCE)
	if err != nil {
		return err
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		return err
	}
	defer windows.CloseHandle(event)
	limiter := newServiceLimiter()
	defer limiter.close()
	workers := make(chan struct{}, maxServiceWorkers)
	busyReplies := make(chan struct{}, maxServiceWorkers)
	var wg sync.WaitGroup
	var pipesMu sync.Mutex
	activePipes := map[*os.File]struct{}{}
	stopping := false
	trackPipe := func(pipe *os.File) (func(), bool) {
		pipesMu.Lock()
		defer pipesMu.Unlock()
		if stopping {
			return nil, false
		}
		activePipes[pipe] = struct{}{}
		return func() {
			pipesMu.Lock()
			delete(activePipes, pipe)
			pipesMu.Unlock()
		}, true
	}
	shutdownWorkers := func() {
		pipesMu.Lock()
		stopping = true
		for pipe := range activePipes {
			windows.CancelIoEx(windows.Handle(pipe.Fd()), nil)
			windows.DisconnectNamedPipe(windows.Handle(pipe.Fd()))
			_ = pipe.Close()
		}
		pipesMu.Unlock()
		wg.Wait()
	}
	ready()
	for {
		connected, err := awaitServiceClient(handle, event, stop)
		if !connected {
			windows.CloseHandle(handle)
			shutdownWorkers()
			return err
		}
		next, err := create(0)
		if err != nil {
			windows.CloseHandle(handle)
			shutdownWorkers()
			return err
		}
		select {
		case workers <- struct{}{}:
			wg.Add(1)
			go func(clientHandle windows.Handle) {
				defer func() {
					<-workers
					wg.Done()
				}()
				answerServiceClient(clientHandle, users, hooks, limiter, trackPipe)
			}(handle)
		default:
			select {
			case busyReplies <- struct{}{}:
				wg.Add(1)
				go func(clientHandle windows.Handle) {
					defer func() {
						<-busyReplies
						wg.Done()
					}()
					rejectBusyServiceClient(clientHandle, trackPipe)
				}(handle)
			default:
				windows.CloseHandle(handle)
			}
		}
		handle = next
	}
}

// awaitServiceClient reports false once stop is set.
func awaitServiceClient(handle, event, stop windows.Handle) (bool, error) {
	// The kernel keeps this pointer while the connect is pending.
	overlap := &windows.Overlapped{HEvent: event}
	var pin runtime.Pinner
	pin.Pin(overlap)
	defer pin.Unpin()
	windows.ResetEvent(event)
	switch err := windows.ConnectNamedPipe(handle, overlap); {
	// A client that already left fails its read.
	case err == nil, errors.Is(err, windows.ERROR_PIPE_CONNECTED), errors.Is(err, windows.ERROR_NO_DATA):
		return true, nil
	case !errors.Is(err, windows.ERROR_IO_PENDING):
		return false, err
	}
	state, err := windows.WaitForMultipleObjects([]windows.Handle{event, stop}, false, windows.INFINITE)
	if err == nil && state == windows.WAIT_OBJECT_0 {
		return true, nil
	}
	var transferred uint32
	windows.CancelIoEx(handle, overlap)
	windows.GetOverlappedResult(handle, overlap, &transferred, true)
	return false, err
}

func rejectBusyServiceClient(handle windows.Handle, track func(*os.File) (func(), bool)) {
	pipe := os.NewFile(uintptr(handle), "elarni-vpn-service")
	defer pipe.Close()
	untrack, ok := track(pipe)
	if !ok {
		return
	}
	defer untrack()
	if pipe.SetDeadline(time.Now().Add(500*time.Millisecond)) != nil {
		return
	}
	if writeFrame(pipe, serviceReply{Error: "vpn_service_busy"}) != nil {
		return
	}
	// Drain any small client request frame and wait briefly for client close so
	// the broker reads vpn_service_busy instead of hitting broken-pipe UAC fallback.
	var scratch [256]byte
	for total := 0; total < 4096; {
		n, err := pipe.Read(scratch[:])
		total += n
		if err != nil {
			break
		}
	}
}

// serviceClientWait bounds each side of the talk with a broker, not the work in between.
var serviceClientWait = 5 * time.Second

func answerServiceClient(handle windows.Handle, users []string, hooks vpnServiceHooks, limiter *serviceLimiter, track func(*os.File) (func(), bool)) {
	pipe := os.NewFile(uintptr(handle), "elarni-vpn-service")
	defer pipe.Close()
	untrack, ok := track(pipe)
	if !ok {
		return
	}
	defer untrack()
	// A stalled broker holds up its worker slot only briefly.
	if pipe.SetDeadline(time.Now().Add(serviceClientWait)) != nil {
		return
	}
	var request serviceRequest
	if readFrame(pipe, &request) != nil {
		return
	}
	reply, child, rollback := answerServiceRequest(handle, users, hooks, limiter, request)
	if child != 0 {
		defer windows.CloseHandle(child)
	}
	// On a slow disk the digests alone can take the first wait; the broker waits 15 s.
	if pipe.SetDeadline(time.Now().Add(serviceClientWait)) != nil || writeFrame(pipe, reply) != nil {
		if child != 0 {
			windows.TerminateProcess(child, 1)
		}
		if rollback != nil {
			rollback()
		}
		return
	}
	// The broker closes its end once it has read the reply.
	pipe.Read(make([]byte, 1))
}

// answerServiceRequest also returns the started helper and a rollback hook, which the
// caller invokes if the reply cannot be delivered.
func answerServiceRequest(handle windows.Handle, users []string, hooks vpnServiceHooks, limiter *serviceLimiter, request serviceRequest) (serviceReply, windows.Handle, func()) {
	rejected := serviceReply{Error: "vpn_service_rejected"}
	var pid uint32
	if windows.GetNamedPipeClientProcessId(handle, &pid) != nil {
		return rejected, 0, nil
	}
	client, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return rejected, 0, nil
	}
	defer windows.CloseHandle(client)
	var token windows.Token
	if windows.OpenProcessToken(client, windows.TOKEN_QUERY, &token) != nil {
		return rejected, 0, nil
	}
	user, err := token.GetTokenUser()
	token.Close()
	if err != nil {
		return rejected, 0, nil
	}
	sid := user.User.Sid.String()
	if !slices.Contains(users, sid) {
		return rejected, 0, nil
	}
	image := make([]uint16, 32768)
	length := uint32(len(image))
	if windows.QueryFullProcessImageName(client, 0, &image[0], &length) != nil {
		return rejected, 0, nil
	}
	digest, err := fileDigest(windows.UTF16ToString(image[:length]))
	if err != nil {
		return rejected, 0, nil
	}
	own, err := hooks.own()
	if err != nil {
		return serviceReply{Error: "vpn_service_failed"}, 0, nil
	}
	// Another build's broker asks for consent; its helper install re-points the service.
	if digest != own {
		return serviceReply{Error: "vpn_service_outdated"}, 0, nil
	}
	switch request.Action {
	case "clearGuard":
		if hooks.clear() != nil {
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		return serviceReply{}, 0, nil
	case "liftBootBlock":
		if hooks.lift() != nil {
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		return serviceReply{}, 0, nil
	case "start":
		// The helper's arguments are only this pipe name and the broker's PID.
		if !strings.HasPrefix(request.Pipe, vpnPipePrefix) || !assetRevision.MatchString(strings.TrimPrefix(request.Pipe, vpnPipePrefix)) {
			return rejected, 0, nil
		}
		commit, release, ok := limiter.reserveVPN(sid)
		if !ok {
			return serviceReply{Error: "vpn_service_busy"}, 0, nil
		}
		child, err := hooks.start(request.Pipe, pid)
		if err != nil {
			release()
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		reply, child := replyWithChild(client, child, vpnChildAccess)
		if child == 0 {
			release()
			return reply, 0, nil
		}
		if err := commit(child); err != nil {
			windows.TerminateProcess(child, 1)
			windows.CloseHandle(child)
			release()
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		return reply, child, release
	case "update":
		// The helper trusts nothing in the directory but the release key's signature.
		if hooks.update == nil || !update.ValidLocalDirectory(request.Directory) {
			return rejected, 0, nil
		}
		commit, release, ok := limiter.reserveUpdate()
		if !ok {
			return serviceReply{Error: "vpn_service_busy"}, 0, nil
		}
		child, err := hooks.update(request.Directory, pid)
		if err != nil {
			release()
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		reply, child := replyWithChild(client, child, updateChildAccess)
		if child == 0 {
			release()
			return reply, 0, nil
		}
		if err := commit(child); err != nil {
			windows.TerminateProcess(child, 1)
			windows.CloseHandle(child)
			release()
			return serviceReply{Error: "vpn_service_failed"}, 0, nil
		}
		return reply, child, release
	}
	return rejected, 0, nil
}

// startVPNChild runs this helper for the broker, as the elevated prompt would.
func startVPNChild(pipe string, broker uint32) (windows.Handle, error) {
	return startHelperChild("--vpn-child", pipe, strconv.FormatUint(uint64(broker), 10))
}

func startHelperChild(arguments ...string) (windows.Handle, error) {
	executable, err := os.Executable()
	if err != nil {
		return 0, err
	}
	application, _ := windows.UTF16PtrFromString(executable)
	line, _ := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{executable}, arguments...)))
	directory, _ := windows.UTF16PtrFromString(filepath.Dir(executable))
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	var process windows.ProcessInformation
	if err := windows.CreateProcess(application, line, nil, nil, false, windows.CREATE_NO_WINDOW, nil, directory, &startup, &process); err != nil {
		return 0, err
	}
	windows.CloseHandle(process.Thread)
	return process.Process, nil
}

type vpnService struct{ users []string }

func (service vpnService) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	executable, err := os.Executable()
	if err != nil {
		return false, 1
	}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, 1
	}
	defer windows.CloseHandle(stop)
	// Hashing its own program takes longer than the rest of the start. A broker is let in meanwhile, so
	// that its program is hashed at the same time; it is served once both are known and the same.
	own := sync.OnceValues(func() (string, error) { return fileDigest(executable) })
	go func() {
		if _, err := own(); err != nil {
			windows.SetEvent(stop)
		}
	}()
	hooks := vpnServiceHooks{own: own, start: startVPNChild, clear: func() error { return clearStaleGuard(releaseGuard) },
		lift: func() error { return changeBootBlock("lift") }, update: startUpdateChild}
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serveVPNService(vpnServicePipe, service.users, hooks, stop, func() { close(ready) }) }()
	select {
	case <-ready:
	case <-done:
		return false, 1
	}
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case <-done:
			return false, 1
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				windows.SetEvent(stop)
				<-done
				return false, 0
			}
		}
	}
}

func runVPNService(list string) int {
	if service, err := svc.IsWindowsService(); err != nil || !service {
		return 1
	}
	users := strings.Split(list, ",")
	for _, user := range users {
		if _, err := canonicalUserSID(user); err != nil {
			return 1
		}
	}
	if svc.Run(vpnServiceName, vpnService{users}) != nil {
		return 1
	}
	return 0
}

// openVPNService opens the service with only the rights an unelevated account
// may hold; mgr's own Connect asks for full control of the service manager.
func openVPNService(name string, access uint32) (*mgr.Service, func(), error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, errVPNServiceUnavailable
	}
	path, _ := windows.UTF16PtrFromString(name)
	handle, err := windows.OpenService(manager, path, access)
	if err != nil {
		windows.CloseServiceHandle(manager)
		return nil, nil, errVPNServiceUnavailable
	}
	return &mgr.Service{Name: name, Handle: handle}, func() {
		windows.CloseServiceHandle(handle)
		windows.CloseServiceHandle(manager)
	}, nil
}

// vpnServiceProcess starts the service when it is stopped and returns its PID.
// Without the service, or for an account it does not allow, it fails at once.
func vpnServiceProcess(name string) (uint32, error) {
	service, closeService, err := openVPNService(name, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer closeService()
	return awaitVPNService(service.Query, func() error { return service.Start() }, time.Sleep)
}

// servicePoll is how often a connect looks whether the service it started runs. A look takes well under
// a millisecond, and the first connect after a boot waits for it.
const servicePoll = 5 * time.Millisecond

func awaitVPNService(query func() (svc.Status, error), start func() error, pause func(time.Duration)) (uint32, error) {
	started := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); pause(servicePoll) {
		status, err := query()
		if err != nil {
			return 0, errVPNServiceUnavailable
		}
		switch status.State {
		case svc.Running:
			return status.ProcessId, nil
		case svc.Stopped:
			if started {
				return 0, errVPNServiceUnavailable
			}
			if err := start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
				return 0, errVPNServiceUnavailable
			}
			started = true
		}
	}
	return 0, errVPNServiceUnavailable
}

func askServicePipe(name string, server uint32, request serviceRequest) (serviceReply, error) {
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return serviceReply{}, errVPNServiceUnavailable
	}
	var handle windows.Handle
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		// Anonymous SQOS: whoever serves this name cannot act as this account.
		handle, err = windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
		if err == nil {
			break
		}
		// Busy while it answers another broker.
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) && !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || time.Now().After(deadline) {
			return serviceReply{}, errVPNServiceUnavailable
		}
	}
	pipe := os.NewFile(uintptr(handle), "elarni-vpn-service-client")
	defer pipe.Close()
	// An allowed account's program may serve the name too; only the service is asked.
	var peer uint32
	if windows.GetNamedPipeServerProcessId(handle, &peer) != nil || peer != server {
		return serviceReply{}, errors.New("vpn_service_rejected")
	}
	var reply serviceReply
	if pipe.SetDeadline(time.Now().Add(15*time.Second)) != nil || writeFrame(pipe, request) != nil || readFrame(pipe, &reply) != nil {
		return serviceReply{}, errVPNServiceUnavailable
	}
	if reply.Error != "" {
		return serviceReply{}, errors.New(reply.Error)
	}
	return reply, nil
}

// askVPNService sends request to the running service, starting it first.
func askVPNService(request serviceRequest) (serviceReply, error) {
	server, err := vpnServiceProcess(vpnServiceName)
	if err != nil {
		return serviceReply{}, err
	}
	return askServicePipe(vpnServicePipe, server, request)
}

func currentAccount() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

func vpnServiceStatus() any {
	bootBlock, _ := bootBlockState()
	return map[string]any{"enabled": vpnServiceEnabled(), "bootBlock": bootBlock, "bootBlockSupported": true}
}

func vpnServiceEnabled() bool {
	enabled := false
	if account, err := currentAccount(); err == nil {
		if service, closeService, err := openVPNService(vpnServiceName, windows.SERVICE_QUERY_CONFIG); err == nil {
			if config, err := service.Config(); err == nil {
				enabled = slices.Contains(serviceCommandUsers(config.BinaryPathName), account)
			}
			closeService()
		}
	}
	return enabled
}

// setVPNService allows or stops allowing this account behind one consent prompt.
func setVPNService(payload json.RawMessage) (any, error) {
	var request struct {
		Enabled bool `json:"enabled"`
	}
	if decodeStrictJSON(payload, &request) != nil {
		return nil, errors.New("invalid_vpn_request")
	}
	account, err := currentAccount()
	if err != nil {
		return nil, errors.New("vpn_service_failed")
	}
	helper, err := windowsHelper()
	if err != nil {
		return nil, err
	}
	change := "remove"
	if request.Enabled {
		change = "add"
	}
	if err := runElevated(helper, "--vpn-service "+change+" "+account); err != nil {
		return nil, err
	}
	return vpnServiceStatus(), nil
}

// changeVPNService runs elevated, from this build's helper or the MSI's copy of it.
func changeVPNService(add bool, account string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	root, err := windowsHelperRoot()
	if err != nil {
		return err
	}
	digest, err := fileDigest(executable)
	if err != nil {
		return err
	}
	directory := helperDirectory(root, digest)
	helper := filepath.Join(directory, "elarni-core.exe")
	if add && !windowsHelperInstalled(directory) {
		return errors.New("helper_missing")
	}
	manager, service, line, release, err := installedVPNService()
	if err != nil {
		return err
	}
	defer release()
	// Removing an account leaves the others on the build they had.
	if arguments, err := windows.DecomposeCommandLine(line); !add && err == nil && len(arguments) > 0 {
		helper = arguments[0]
	}
	users, err := changeServiceUsers(serviceCommandUsers(line), add, account)
	if err != nil {
		return err
	}
	return pointVPNService(manager, service, helper, users)
}

// installedVPNService opens the service with full control while elevated, with
// its command line; service is nil when there is none.
func installedVPNService() (*mgr.Mgr, *mgr.Service, string, func(), error) {
	manager, err := mgr.Connect()
	if err != nil {
		return nil, nil, "", nil, err
	}
	service, err := manager.OpenService(vpnServiceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return manager, nil, "", func() { manager.Disconnect() }, nil
	}
	if err != nil {
		manager.Disconnect()
		return nil, nil, "", nil, err
	}
	config, err := service.Config()
	if err != nil {
		service.Close()
		manager.Disconnect()
		return nil, nil, "", nil, err
	}
	return manager, service, config.BinaryPathName, func() { service.Close(); manager.Disconnect() }, nil
}

func removeVPNService() error {
	manager, service, _, release, err := installedVPNService()
	if err != nil {
		return err
	}
	defer release()
	return pointVPNService(manager, service, "", nil)
}

// pointVPNService stops the service and points it at helper for users; with no
// users left it is deleted.
func pointVPNService(manager *mgr.Mgr, service *mgr.Service, helper string, users []string) error {
	if service != nil {
		stopVPNService(service)
	}
	if len(users) == 0 {
		if service == nil {
			return nil
		}
		return service.Delete()
	}
	if service == nil {
		created, err := manager.CreateService(vpnServiceName, helper, mgr.Config{DisplayName: "Elarni VPN",
			Description: "Connects Elarni's system-wide VPN without a consent prompt, for the accounts an administrator allowed."},
			"--service", strings.Join(users, ","))
		if err != nil {
			return err
		}
		defer created.Close()
		service = created
	} else {
		config, err := service.Config()
		if err != nil {
			return err
		}
		config.BinaryPathName = windows.ComposeCommandLine([]string{helper, "--service", strings.Join(users, ",")})
		config.StartType = mgr.StartManual
		if err := service.UpdateConfig(config); err != nil {
			return err
		}
	}
	descriptor, err := windows.SecurityDescriptorFromString(vpnServiceSDDL(users))
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(service.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func stopVPNService(service *mgr.Service) {
	status, err := service.Control(svc.Stop)
	for deadline := time.Now().Add(10 * time.Second); err == nil && status.State != svc.Stopped && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		status, err = service.Query()
	}
}
