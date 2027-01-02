//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// serviceFixture serves a private pipe name the way the ElarniVPN service serves
// its own, with a starter that runs a harmless process instead of the helper.
type serviceFixture struct {
	mu      sync.Mutex
	name    string
	starts  []string
	updates []string
	cleared int
	lifted  int
}

func startServiceFixture(t *testing.T, users []string, own string) *serviceFixture {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return startServiceFixtureWith(t, users, own, func() (windows.Handle, error) {
		command := exec.Command(self, "-test.run=^$")
		if err := command.Start(); err != nil {
			return 0, err
		}
		t.Cleanup(func() { _ = command.Wait() })
		return windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(command.Process.Pid))
	})
}

func startServiceFixtureWith(t *testing.T, users []string, own string, spawnChild func() (windows.Handle, error)) *serviceFixture {
	t.Helper()
	return startServiceFixtureHashing(t, users, func() (string, error) { return own, nil }, spawnChild)
}

func startServiceFixtureHashing(t *testing.T, users []string, own func() (string, error), spawnChild func() (windows.Handle, error)) *serviceFixture {
	t.Helper()
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	fixture := &serviceFixture{name: `\\.\pipe\Elarni-VPN-Service-test-` + hex.EncodeToString(random[:])}
	stop, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	hooks := vpnServiceHooks{
		own: own,
		start: func(pipe string, broker uint32) (windows.Handle, error) {
			fixture.mu.Lock()
			fixture.starts = append(fixture.starts, pipe)
			fixture.mu.Unlock()
			if broker != windows.GetCurrentProcessId() {
				t.Errorf("the helper was started for process %d", broker)
			}
			return spawnChild()
		},
		clear: func() error {
			fixture.mu.Lock()
			fixture.cleared++
			fixture.mu.Unlock()
			return nil
		},
		lift: func() error {
			fixture.mu.Lock()
			fixture.lifted++
			fixture.mu.Unlock()
			return nil
		},
		update: func(directory string, caller uint32) (windows.Handle, error) {
			fixture.mu.Lock()
			fixture.updates = append(fixture.updates, directory)
			fixture.mu.Unlock()
			if caller != windows.GetCurrentProcessId() {
				t.Errorf("the updater was started for process %d", caller)
			}
			return spawnChild()
		},
	}
	ready := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- serveVPNService(fixture.name, users, hooks, stop, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal("the service pipe was not served:", err)
	}
	t.Cleanup(func() {
		windows.SetEvent(stop)
		select {
		case err := <-done:
			if err != nil {
				t.Error("serving stopped with", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the service pipe kept serving after stop")
		}
		windows.CloseHandle(stop)
	})
	return fixture
}

func currentUserSID(t *testing.T) string {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return user.User.Sid.String()
}

func ownDigest(t *testing.T) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := fileDigest(self)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

var testVPNPipe = vpnPipePrefix + strings.Repeat("ab", 32)

// An allowed account running this build gets the started helper's handle in its
// own process, and the helper learns which broker to serve.
func TestVPNServiceStartsTheHelperForAnAllowedAccount(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	reply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err != nil {
		t.Fatal(err)
	}
	process := windows.Handle(reply.Handle)
	defer windows.CloseHandle(process)
	if _, err := windows.GetProcessId(process); err != nil {
		t.Fatal("the reply is no process handle of this process:", err)
	}
	if strings.Join(fixture.starts, ",") != testVPNPipe {
		t.Fatalf("started %q", fixture.starts)
	}
	// The broker waits on and ends its helper.
	if state, err := windows.WaitForSingleObject(process, 10_000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatal("the helper handle cannot be waited on:", state, err)
	}
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "clearGuard"}); err != nil || fixture.cleared != 1 {
		t.Fatal("Repair's guard clear was not served:", err, fixture.cleared)
	}
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "liftBootBlock"}); err != nil || fixture.lifted != 1 || fixture.cleared != 1 {
		t.Fatal("the lift of Block internet until connected was not served:", err, fixture.lifted, fixture.cleared)
	}
}

// Only the accounts an administrator allowed may ask; others are refused before
// anything starts, whether the pipe's DACL or the account check stops them.
func TestVPNServiceRefusesOtherAccounts(t *testing.T) {
	fixture := startServiceFixture(t, []string{"S-1-5-32-546"}, ownDigest(t))
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe}); err == nil {
		t.Fatal("an account that is not allowed started the helper")
	}
	if len(fixture.starts) != 0 {
		t.Fatal("the helper started for an account that is not allowed")
	}
}

// Another build's broker gets service_outdated, which sends it to the consent
// prompt; that prompt's helper install points the service at the new build.
func TestVPNServiceSendsAnotherBuildToConsent(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, strings.Repeat("0", 64))
	_, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err == nil || err.Error() != "vpn_service_outdated" || len(fixture.starts) != 0 {
		t.Fatal("another build was served:", err, fixture.starts)
	}
}

// The service lets a broker in while it still hashes itself, and starts nothing before it knows that
// both are the same build.
func TestVPNServiceStartsNothingBeforeItKnowsItsOwnBuild(t *testing.T) {
	for name, test := range map[string]struct {
		own     string
		failure error
		refusal string
	}{
		"the same build": {own: ownDigest(t)},
		"another build":  {own: strings.Repeat("0", 64), refusal: "vpn_service_outdated"},
		"unknown build":  {failure: errors.New("unreadable"), refusal: "vpn_service_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			asked, known := make(chan struct{}, 1), make(chan struct{})
			started := make(chan struct{}, 1)
			fixture := startServiceFixtureHashing(t, []string{currentUserSID(t)}, func() (string, error) {
				asked <- struct{}{}
				<-known
				return test.own, test.failure
			}, func() (windows.Handle, error) {
				started <- struct{}{}
				return windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentProcessId())
			})
			answered := make(chan error, 1)
			go func() {
				reply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
				if err == nil {
					windows.CloseHandle(windows.Handle(reply.Handle))
				}
				answered <- err
			}()
			select {
			case <-asked:
			case <-time.After(5 * time.Second):
				t.Fatal("the service never compared the builds")
			}
			select {
			case <-started:
				t.Fatal("the helper started before the service knew its own build")
			case err := <-answered:
				t.Fatal("the broker was answered before the service knew its own build:", err)
			case <-time.After(50 * time.Millisecond):
			}
			close(known)
			err := <-answered
			if test.refusal == "" && (err != nil || len(started) != 1) {
				t.Fatal("the same build was not served:", err)
			}
			if test.refusal != "" && (err == nil || err.Error() != test.refusal || len(started) != 0) {
				t.Fatalf("got %v and %d starts, want %s and none", err, len(started), test.refusal)
			}
		})
	}
}

// On a slow disk the service hashes itself for longer than it waits for a silent broker. The answer
// still arrives: without it the broker would ask for consent.
func TestVPNServiceAnswersAfterASlowDigest(t *testing.T) {
	previous := serviceClientWait
	t.Cleanup(func() { serviceClientWait = previous })
	serviceClientWait = 300 * time.Millisecond
	digest := ownDigest(t)
	fixture := startServiceFixtureHashing(t, []string{currentUserSID(t)}, func() (string, error) {
		time.Sleep(3 * serviceClientWait)
		return digest, nil
	}, func() (windows.Handle, error) {
		return windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, windows.GetCurrentProcessId())
	})
	reply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err != nil {
		t.Fatal("the answer was lost:", err)
	}
	windows.CloseHandle(windows.Handle(reply.Handle))
}

// The helper's arguments come only from a pipe name of the broker's own form.
func TestVPNServiceRejectsOtherPipeNames(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	for _, pipe := range []string{`\\.\pipe\other`, vpnPipePrefix + "x", testVPNPipe + " --install-helper", ""} {
		if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: pipe}); err == nil {
			t.Fatalf("pipe %q was accepted", pipe)
		}
	}
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "install"}); err == nil {
		t.Fatal("an unknown action was accepted")
	}
	if len(fixture.starts) != 0 {
		t.Fatal("the helper started for a rejected request:", fixture.starts)
	}
}

// An allowed account's broker hands over its download; the installer it gets a handle to
// verifies the download itself, so the service passes on only a plain directory.
func TestVPNServiceStartsTheUpdateInstallerForAnAllowedAccount(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	directory := t.TempDir()
	reply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: directory})
	if err != nil {
		t.Fatal(err)
	}
	process := windows.Handle(reply.Handle)
	defer windows.CloseHandle(process)
	if state, err := windows.WaitForSingleObject(process, 10_000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatal("the installer handle cannot be waited on:", state, err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		t.Fatal("the installer's exit code cannot be read:", err)
	}
	if strings.Join(fixture.updates, ",") != directory {
		t.Fatalf("installed from %q", fixture.updates)
	}
	for _, refused := range []string{
		"",
		"relative",
		directory + `" /qn`,
		directory + "\n",
		`\\attacker\share\update`,
		`\\.\pipe\Elarni`,
		`\\?\` + directory,
		`\??\` + directory,
		directory + `\..\other`,
	} {
		if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: refused}); err == nil {
			t.Fatalf("directory %q was accepted", refused)
		}
	}
	if len(fixture.updates) != 1 || len(fixture.starts) != 0 {
		t.Fatal("a rejected request started something:", fixture.updates, fixture.starts)
	}
}

func TestVPNServiceUpdateHandleDeniesTerminateAndCapsConcurrency(t *testing.T) {
	if os.Getenv("ELARNI_SERVICE_CHILD_WAIT") == "1" {
		_, _ = io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var stdins []io.WriteCloser
	var stdinsMu sync.Mutex
	spawnWaiting := func() (windows.Handle, error) {
		cmd := exec.Command(self, "-test.run=^TestVPNServiceUpdateHandleDeniesTerminateAndCapsConcurrency$")
		cmd.Env = append(os.Environ(), "ELARNI_SERVICE_CHILD_WAIT=1")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return 0, err
		}
		if err := cmd.Start(); err != nil {
			stdin.Close()
			return 0, err
		}
		stdinsMu.Lock()
		stdins = append(stdins, stdin)
		stdinsMu.Unlock()
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = cmd.Wait()
		})
		return windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	}
	fixture := startServiceFixtureWith(t, []string{currentUserSID(t)}, ownDigest(t), spawnWaiting)

	// 1. Update handle must NOT grant PROCESS_TERMINATE, and at most 1 global update child runs at once.
	dir := t.TempDir()
	reply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: dir})
	if err != nil {
		t.Fatal(err)
	}
	updHandle := windows.Handle(reply.Handle)
	defer windows.CloseHandle(updHandle)
	if termErr := windows.TerminateProcess(updHandle, 1); !errors.Is(termErr, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("update handle allowed TerminateProcess: %v", termErr)
	}
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: dir}); err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("concurrent update request was not capped: %v", err)
	}
	// Release the first update child and verify a subsequent update can run.
	stdinsMu.Lock()
	_ = stdins[0].Close()
	stdinsMu.Unlock()
	if state, err := windows.WaitForSingleObject(updHandle, 10_000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("update child did not exit: %v %v", state, err)
	}

	// 2. Per-SID VPN child cap: second start while first is alive returns vpn_service_busy.
	vpnReply, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err != nil {
		t.Fatal(err)
	}
	vpnHandle := windows.Handle(vpnReply.Handle)
	defer windows.CloseHandle(vpnHandle)
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe}); err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("second VPN child for same SID was not capped: %v", err)
	}
	stdinsMu.Lock()
	_ = stdins[1].Close()
	stdinsMu.Unlock()
	if state, err := windows.WaitForSingleObject(vpnHandle, 10_000); err != nil || state != windows.WAIT_OBJECT_0 {
		t.Fatalf("VPN child did not exit: %v %v", state, err)
	}
}

func TestVPNServiceAcceptLoopNotBlockedByStalledClient(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	path, err := windows.UTF16PtrFromString(fixture.name)
	if err != nil {
		t.Fatal(err)
	}
	// Connect a client that sends nothing (stalls on readFrame).
	stalled, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(stalled)

	started := time.Now()
	if _, err := askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "clearGuard"}); err != nil {
		t.Fatalf("legitimate request failed while another client stalled: %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("legitimate request was delayed %v by stalled client", elapsed)
	}
}

func TestVPNServiceInstallsNoUpdateForOtherAccountsOrBuilds(t *testing.T) {
	directory := t.TempDir()
	other := startServiceFixture(t, []string{"S-1-5-32-546"}, ownDigest(t))
	if _, err := askServicePipe(other.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: directory}); err == nil || len(other.updates) != 0 {
		t.Fatal("an account that is not allowed started the installer:", err)
	}
	outdated := startServiceFixture(t, []string{currentUserSID(t)}, strings.Repeat("0", 64))
	if _, err := askServicePipe(outdated.name, windows.GetCurrentProcessId(), serviceRequest{Action: "update", Directory: directory}); err == nil || err.Error() != "vpn_service_outdated" || len(outdated.updates) != 0 {
		t.Fatal("another build was served:", err)
	}
}

// A same-user program could create the service's pipe name before the service
// does; the broker sends nothing to a server that is not the service process.
func TestVPNServiceClientRefusesAnotherServer(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	_, err := askServicePipe(fixture.name, windows.GetCurrentProcessId()+1, serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err == nil || len(fixture.starts) != 0 {
		t.Fatal("the broker asked a server that is not the service:", err, fixture.starts)
	}
}

// The first connect after a boot waits for the service to start: not longer than it takes, and it is
// started once.
func TestVPNServiceIsUsedAsSoonAsItRuns(t *testing.T) {
	const runs = 130 * time.Millisecond
	var clock, startedAt time.Duration
	starts := 0
	pid, err := awaitVPNService(func() (svc.Status, error) {
		switch {
		case starts == 0:
			return svc.Status{State: svc.Stopped}, nil
		case clock-startedAt < runs:
			return svc.Status{State: svc.StartPending}, nil
		}
		return svc.Status{State: svc.Running, ProcessId: 42}, nil
	}, func() error { starts++; startedAt = clock; return nil }, func(pause time.Duration) { clock += pause })
	if err != nil || pid != 42 || starts != 1 {
		t.Fatal("the service was not used:", pid, err, starts)
	}
	if late := clock - startedAt - runs; late > 10*time.Millisecond {
		t.Fatalf("the service ran for %v before the broker noticed", late)
	}
	// One that ends instead of running is not started again.
	starts = 0
	if _, err := awaitVPNService(func() (svc.Status, error) { return svc.Status{State: svc.Stopped}, nil },
		func() error { starts++; return nil }, func(time.Duration) {}); !errors.Is(err, errVPNServiceUnavailable) || starts != 1 {
		t.Fatal("a service that ended:", err, starts)
	}
}

// Without the service, or for an account it does not allow, the broker learns
// so at once and asks for consent as before.
func TestVPNServiceAbsenceIsReportedAtOnce(t *testing.T) {
	started := time.Now()
	if _, err := vpnServiceProcess("ElarniVPN-test-missing"); !errors.Is(err, errVPNServiceUnavailable) {
		t.Fatal("a missing service reported", err)
	}
	if time.Since(started) > time.Second {
		t.Fatal("finding no service took", time.Since(started))
	}
}

// The allowed accounts live in the service's own command line, which only
// administrators can change and every user can read.
func TestVPNServiceUsersComeFromItsCommandLine(t *testing.T) {
	line := `"C:\Program Files\Elarni VPN Helper\0123456789abcdef\elarni-core.exe" --service S-1-5-21-1-2-3-1001,S-1-5-21-1-2-3-1002`
	if users := serviceCommandUsers(line); strings.Join(users, " ") != "S-1-5-21-1-2-3-1001 S-1-5-21-1-2-3-1002" {
		t.Fatalf("users %q", users)
	}
	if users := serviceCommandUsers(`"C:\Program Files\Elarni VPN Helper\0123456789abcdef\elarni-core.exe"`); users != nil {
		t.Fatalf("users %q", users)
	}
}

// Account changes arrive through a consent prompt from an unelevated caller;
// only well-formed SIDs reach the service's command line and DACL.
func TestVPNServiceUserChangesKeepCanonicalSIDs(t *testing.T) {
	users, err := changeServiceUsers([]string{"S-1-5-21-1-2-3-1002"}, true, "S-1-5-21-1-2-3-1001")
	if err != nil || strings.Join(users, " ") != "S-1-5-21-1-2-3-1001 S-1-5-21-1-2-3-1002" {
		t.Fatal(users, err)
	}
	if again, err := changeServiceUsers(users, true, "S-1-5-21-1-2-3-1001"); err != nil || len(again) != 2 {
		t.Fatal("adding an allowed account twice:", again, err)
	}
	if removed, err := changeServiceUsers(users, false, "S-1-5-21-1-2-3-1002"); err != nil || strings.Join(removed, " ") != "S-1-5-21-1-2-3-1001" {
		t.Fatal(removed, err)
	}
	// Group and well-known SIDs would let every account in.
	for _, bad := range []string{"", "S-1-x", "S-1-5-21-1)(A;;GA;;;WD", "S-1-5-21-1 --install-helper", "Everyone", "WD", "S-1-1-0", "S-1-5-11", "S-1-5-32-545"} {
		if _, err := changeServiceUsers(users, true, bad); err == nil {
			t.Fatalf("%q was accepted", bad)
		}
	}
	for _, sddl := range []string{vpnServicePipeSDDL(users), vpnServiceSDDL(users)} {
		if _, err := windows.SecurityDescriptorFromString(sddl); err != nil || !strings.Contains(sddl, "S-1-5-21-1-2-3-1001") {
			t.Fatalf("security descriptor %q: %v", sddl, err)
		}
	}
}

func TestServiceLimiterStaleRollbackDoesNotEraseReusedSlot(t *testing.T) {
	limiter := newServiceLimiter()
	defer limiter.close()

	// Unsignaled event simulates a running child (WaitForSingleObject == WAIT_TIMEOUT);
	// signaling it simulates child exit (WAIT_OBJECT_0).
	child1, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child1)
	child2, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child2)

	commit1, release1, ok := limiter.reserveUpdate()
	if !ok {
		t.Fatal("first reservation failed")
	}
	if err := commit1(child1); err != nil {
		t.Fatal(err)
	}
	// Child 1 exits before request 1 discovers writeFrame failed.
	if err := windows.SetEvent(child1); err != nil {
		t.Fatal(err)
	}

	// Request 2 reuses the slot for a live replacement child.
	commit2, release2, ok := limiter.reserveUpdate()
	if !ok {
		t.Fatal("second reservation failed after child1 exited")
	}
	if err := commit2(child2); err != nil {
		t.Fatal(err)
	}

	// Request 1's late rollback must NOT close child2's watch handle or clear the slot.
	release1()
	if _, _, ok := limiter.reserveUpdate(); ok {
		t.Fatal("stale rollback cleared an active replacement reservation")
	}

	// Once child2 exits (or release2 runs), the slot becomes available again.
	release2()
	_, release3, ok := limiter.reserveUpdate()
	if !ok {
		t.Fatal("slot remained stuck after replacement released")
	}
	release3()
}

func TestElevatePropagatesVPNServiceBusyWithoutUACFallback(t *testing.T) {
	runAsCalls := 0
	_, err := elevateWith(
		testVPNPipe,
		func(serviceRequest) (serviceReply, error) {
			return serviceReply{}, errors.New("vpn_service_busy")
		},
		func() error {
			t.Fatal("installHelper should not run on vpn_service_busy")
			return nil
		},
		func(string) (windows.Handle, error) {
			runAsCalls++
			return 1, nil
		},
	)
	if err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("got %v, want vpn_service_busy", err)
	}
	if runAsCalls != 0 {
		t.Fatalf("runAs called %d times on vpn_service_busy, want 0", runAsCalls)
	}

	// When the service is unavailable, broker falls back to UAC as expected.
	handle, err := elevateWith(
		testVPNPipe,
		func(serviceRequest) (serviceReply, error) {
			return serviceReply{}, errVPNServiceUnavailable
		},
		func() error { return nil },
		func(string) (windows.Handle, error) {
			runAsCalls++
			return 42, nil
		},
	)
	if err != nil || handle != 42 || runAsCalls != 1 {
		t.Fatalf("fallback failed: handle=%v err=%v runAsCalls=%d", handle, err, runAsCalls)
	}
}

func TestServiceLimiterWaitsBrieflyForExitingVPNChild(t *testing.T) {
	limiter := newServiceLimiter()
	limiter.vpnExitWait = 300 * time.Millisecond
	defer limiter.close()

	child1, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child1)
	child2, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(child2)

	const sid = "S-1-5-21-1-2-3-1001"
	commit1, release1, ok := limiter.reserveVPN(sid)
	if !ok {
		t.Fatal("first VPN reservation failed")
	}
	if err := commit1(child1); err != nil {
		release1()
		t.Fatal(err)
	}

	// Child 1 finishes teardown shortly after reconnect starts: reserveVPN must wait and succeed.
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = windows.SetEvent(child1)
	}()
	commit2, release2, ok := limiter.reserveVPN(sid)
	if !ok {
		t.Fatal("reserveVPN returned busy while previous child exited within grace window")
	}
	if err := commit2(child2); err != nil {
		release2()
		t.Fatal(err)
	}

	// Child 2 stays alive past the grace window: reserveVPN must reject with busy cleanly.
	started := time.Now()
	if _, _, ok := limiter.reserveVPN(sid); ok {
		t.Fatal("reserveVPN admitted a concurrent live VPN child")
	}
	if elapsed := time.Since(started); elapsed < 200*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("reserveVPN waited %v for live child, expected ~300ms", elapsed)
	}
	release2()
}

func TestVPNServiceWorkerPoolOverflowRepliesBusy(t *testing.T) {
	fixture := startServiceFixture(t, []string{currentUserSID(t)}, ownDigest(t))
	path, err := windows.UTF16PtrFromString(fixture.name)
	if err != nil {
		t.Fatal(err)
	}
	stalled := make([]windows.Handle, 0, maxServiceWorkers)
	defer func() {
		for _, h := range stalled {
			windows.CloseHandle(h)
		}
	}()
	for i := 0; i < maxServiceWorkers; i++ {
		var h windows.Handle
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			h, err = windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
				windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
			if err == nil {
				break
			}
			if !errors.Is(err, windows.ERROR_PIPE_BUSY) || time.Now().After(deadline) {
				t.Fatalf("stalled client %d failed to connect: %v", i, err)
			}
		}
		stalled = append(stalled, h)
	}
	// Allow the accept loop to dispatch all 8 stalled connections into workers.
	time.Sleep(50 * time.Millisecond)
	_, err = askServicePipe(fixture.name, windows.GetCurrentProcessId(), serviceRequest{Action: "start", Pipe: testVPNPipe})
	if err == nil || err.Error() != "vpn_service_busy" {
		t.Fatalf("overflow request returned %v, want vpn_service_busy", err)
	}
}
