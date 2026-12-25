//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

// The root supervisor must keep running the binary pkexec approved even when
// a same-user process replaces the file at its path (portable bundle in $HOME).
func TestPinnedExecutableSurvivesReplacement(t *testing.T) {
	run := "-test.run=^TestPinnedExecutableSurvivesReplacement$"
	switch os.Getenv("ELARNI_PIN_TEST") {
	case "print":
		fmt.Print("original")
		os.Exit(0)
	case "pin":
		file, path, err := pinnedLinuxExecutable()
		if err != nil {
			os.Exit(2)
		}
		defer file.Close()
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		command := exec.Command(path, run)
		command.Env = append(os.Environ(), "ELARNI_PIN_TEST=print")
		output, _ := command.Output()
		os.Stdout.Write(output)
		os.Exit(0)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "elarni-core")
	if err := os.WriteFile(path, binary, 0o755); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(path, run)
	child.Env = append(os.Environ(), "ELARNI_PIN_TEST=pin")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	child.Stdout = &output
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	replacement := path + ".new"
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\necho replaced\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	input.Write([]byte("\n"))
	input.Close()
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
	if output.String() != "original" {
		t.Fatalf("supervisor child ran %q, want the pinned original", output.String())
	}
}

// The root service and a desktop user's Connect must not run two tunnels: each
// tunnel's traffic matches the other's policy rule.
func TestLinuxVPNLockAdmitsOneTunnelPerMachine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "elarni-vpn.lock")
	first, err := acquireLinuxVPNLock(path)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := acquireLinuxVPNLock(path); err == nil || err.Error() != "vpn_guard_busy" {
		if second != nil {
			second.Close()
		}
		t.Fatalf("a second tunnel was admitted: %v", err)
	}
	first.Close()
	again, err := acquireLinuxVPNLock(path)
	if err != nil {
		t.Fatal("the lock outlived its tunnel", err)
	}
	again.Close()
}

// A worker for the supervisor and broker tests: this test binary in fixture mode.
func TestLinuxWorkerFixture(t *testing.T) {
	mode := os.Getenv("ELARNI_LINUX_WORKER_FIXTURE")
	if mode == "" {
		return
	}
	input := bufio.NewReader(os.Stdin)
	command, err := linuxReadCommand(input)
	if err != nil || command.Action != "start" || mode == "fail" {
		os.Exit(1)
	}
	if mode == "hang" {
		if path := os.Getenv("ELARNI_LINUX_WORKER_STARTED"); path != "" {
			_ = os.WriteFile(path, nil, 0o600)
		}
		for {
			if _, err := linuxReadCommand(input); err != nil {
				os.Exit(0)
			}
		}
	}
	if linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: command.Network.Name, Session: "fixture-session"}}) != nil {
		os.Exit(1)
	}
	if mode == "events" {
		_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Logs: []xray.LogEntry{{Seq: 1, Level: "info", Text: "fixture"}}}})
		_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Failover: &xray.FailoverStatus{Seq: 1, Active: "a"}}})
		_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Lost: true}})
	}
	// Until the owner closes the input. A reload is answered as the worker does: still running,
	// with a code when the tunnel cannot take it (here, a request that asks for 1 MB). A pause is
	// answered as well, and noted in the file ELARNI_LINUX_WORKER_PAUSED names.
	for {
		next, err := linuxReadCommand(input)
		if err == nil && next.Action == "pause" {
			if path := os.Getenv("ELARNI_LINUX_WORKER_PAUSED"); path != "" && os.WriteFile(path, nil, 0o600) != nil {
				os.Exit(1)
			}
			if linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}) != nil {
				os.Exit(1)
			}
			continue
		}
		if err == nil && next.Action == "control" {
			reply := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
			if next.Method == "readPolicyGroups" {
				reply.Data = json.RawMessage(`{"session":"fixture-session","revision":1,"groups":[]}`)
			} else if next.Method == "selectPolicyMember" {
				reply.Error = "policy_revision_conflict"
			}
			if linuxWriteFrame(os.Stdout, reply) != nil {
				os.Exit(1)
			}
			continue
		}
		if err == nil && next.Action == "switch" {
			// Refused, ended, not answered, or switched with the new core's first status right behind
			// the reply, by the request's memory limit.
			switch next.Request.MemoryLimitMB {
			case 1:
				_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: command.Network.Name, Error: "vpn_reload_restart"}})
			case 3:
				os.Exit(1)
			case 4:
				for {
					if _, err := linuxReadCommand(input); err != nil {
						os.Exit(1)
					}
				}
			default:
				_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: command.Network.Name, Session: "switched-session", Switched: true}})
				_ = linuxWriteFrame(os.Stdout, linuxReply{vpnReplyBase: vpnReplyBase{Failover: &xray.FailoverStatus{Seq: 1, Since: 2, Active: "b"}}})
			}
			continue
		}
		if err != nil || next.Action != "reload" {
			break
		}
		reply := linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
		if next.Request.MemoryLimitMB == 1 {
			reply.Error = "vpn_reload_restart"
		}
		// As the supervisor answers when no worker runs.
		if next.Request.MemoryLimitMB == 2 {
			reply = linuxReply{vpnReplyBase: vpnReplyBase{Error: "vpn_reload_restart"}}
		}
		if linuxWriteFrame(os.Stdout, reply) != nil {
			os.Exit(1)
		}
	}
	os.Exit(0)
}

func linuxWorkerFixture(mode string) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestLinuxWorkerFixture$")
	command.Env = append(os.Environ(), "ELARNI_LINUX_WORKER_FIXTURE="+mode)
	return command
}

// linuxSupervisorFixture runs superviseLinuxTunnels on a host that reserves the networks
// rv000000000001, rv000000000002, ..., starts workers in the given modes and records its calls.
// A test may replace the host's functions and send before start.
type linuxSupervisorFixture struct {
	t        *testing.T
	host     linuxTunnelHost
	lock     string
	env      []string // added to each worker's environment
	workers  chan *linuxChild
	mu       sync.Mutex
	calls    []string
	recorded map[string]bool // reserved and not forgotten
	commands chan linuxCommand
	closed   chan struct{}
	replies  chan linuxReply
	send     func(linuxReply) error // to replies
	done     chan int
}

func newLinuxSupervisorFixture(t *testing.T, modes ...string) *linuxSupervisorFixture {
	f := &linuxSupervisorFixture{t: t, lock: filepath.Join(t.TempDir(), "vpn.lock"), workers: make(chan *linuxChild, len(modes)),
		recorded: map[string]bool{}, commands: make(chan linuxCommand), closed: make(chan struct{}),
		replies: make(chan linuxReply, 4), done: make(chan int, 1)}
	f.send = func(reply linuxReply) error { f.replies <- reply; return nil }
	reserved := 0
	f.host = linuxTunnelHost{
		quitWait: time.Minute, // longer than exit waits
		lock:     func() (*os.File, error) { return acquireLinuxVPNLock(f.lock) },
		reserve: func() (linuxNetwork, error) {
			reserved++
			network := linuxNetwork{Name: fmt.Sprintf("rv%012d", reserved), Table: 12000 + reserved, Priority: 12000 + reserved, Mark: 0x52560000 | uint32(12000+reserved), DNSPort: 5353}
			f.mu.Lock()
			f.recorded[network.Name] = true
			f.mu.Unlock()
			f.call("reserve %s", network.Name)
			return network, nil
		},
		cleanup: func(network linuxNetwork) error { f.call("cleanup %s", network.Name); return nil },
		forget: func(network linuxNetwork) {
			f.mu.Lock()
			delete(f.recorded, network.Name)
			f.mu.Unlock()
			f.call("forget %s", network.Name)
		},
		worker: func(events func(linuxReply)) (*linuxChild, error) {
			command := linuxWorkerFixture(modes[0])
			modes = modes[1:]
			command.Env = append(command.Env, f.env...)
			child, err := startLinuxChild(command, events)
			f.workers <- child
			return child, err
		},
	}
	return f
}

func (f *linuxSupervisorFixture) start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	ended := make(chan struct{})
	// A failed test leaves no supervisor, worker or tunnel lock behind.
	f.t.Cleanup(func() {
		cancel()
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			f.t.Error("the supervisor did not stop")
		}
	})
	go func() {
		defer close(ended)
		f.done <- superviseLinuxTunnels(ctx, f.commands, f.closed, f.send, os.Getuid(), f.host)
	}()
}

func (f *linuxSupervisorFixture) call(format string, values ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fmt.Sprintf(format, values...))
}

// want checks the host calls since the last check.
func (f *linuxSupervisorFixture) want(stage string, expected ...string) {
	f.t.Helper()
	f.mu.Lock()
	got := f.calls
	f.calls = nil
	f.mu.Unlock()
	if fmt.Sprint(got) != fmt.Sprint(expected) {
		f.t.Fatalf("%s: host calls %v, want %v", stage, got, expected)
	}
}

// locked tells whether a tunnel or a kept kill switch holds the tunnel lock.
func (f *linuxSupervisorFixture) locked() bool {
	file, err := acquireLinuxVPNLock(f.lock)
	if err == nil {
		file.Close()
	}
	return err != nil
}

func (f *linuxSupervisorFixture) order(stage string, command linuxCommand) {
	f.t.Helper()
	select {
	case f.commands <- command:
	case code := <-f.done:
		f.t.Fatalf("%s: the supervisor exited with %d", stage, code)
	}
}

func (f *linuxSupervisorFixture) reply(stage string) linuxReply {
	f.t.Helper()
	select {
	case reply := <-f.replies:
		return reply
	case <-time.After(10 * time.Second):
		f.t.Fatalf("%s: the supervisor did not answer", stage)
		return linuxReply{}
	}
}

func (f *linuxSupervisorFixture) ask(stage string, command linuxCommand) linuxReply {
	f.t.Helper()
	f.order(stage, command)
	return f.reply(stage)
}

// step asks, and checks whether the command is answered ready and the host calls it makes.
func (f *linuxSupervisorFixture) step(stage string, command linuxCommand, ready bool, expected ...string) {
	f.t.Helper()
	if reply := f.ask(stage, command); reply.Ready != ready {
		f.t.Fatalf("%s answered %+v", stage, reply)
	}
	f.want(stage, expected...)
}

func (f *linuxSupervisorFixture) exit() int {
	f.t.Helper()
	select {
	case code := <-f.done:
		return code
	case <-time.After(10 * time.Second):
		f.t.Fatal("the supervisor did not exit")
		return 0
	}
}

// end closes the supervisor's input, as its owner does, and checks that it exits.
func (f *linuxSupervisorFixture) end() {
	f.t.Helper()
	close(f.closed)
	if code := f.exit(); code != 0 {
		f.t.Fatalf("exit %d", code)
	}
}

// Regression: a start failure or a worker that ended by itself (its core stopped)
// ended the root supervisor, so the next connect asked for polkit consent again.
func TestLinuxSupervisorOutlivesFailedAndLostTunnels(t *testing.T) {
	for _, block := range []bool{false, true} {
		t.Run(fmt.Sprint("blockWithoutVPN=", block), func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, "fail", "run", "run", "run")
			f.start(context.Background())
			request := vpnRequest{Config: linuxConfigFixture}
			if block {
				request.RoutePolicy = &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}
			}
			start := linuxCommand{Action: "start", Request: request}
			stop, release := linuxCommand{Action: "stop"}, linuxCommand{Action: "stop", Release: true}

			if got := f.ask("failed start", start); got.Ready || got.Error != "vpn_start_failed" {
				t.Fatalf("failed start answered %+v", got)
			}
			if block {
				// What the failed start installed stays as the kill switch.
				f.want("failed start", "reserve rv000000000001")
			} else {
				f.want("failed start", "reserve rv000000000001", "cleanup rv000000000001", "cleanup rv000000000001", "forget rv000000000001")
			}
			if f.locked() != block {
				t.Fatal("the tunnel lock does not follow the kept network")
			}
			<-f.workers

			if got := f.ask("second start", start); !got.Ready || got.Adapter != "rv000000000002" {
				t.Fatalf("the next start answered %+v", got)
			}
			if block {
				// The kept kill switch goes only once the next tunnel has its own.
				f.want("second start", "reserve rv000000000002", "cleanup rv000000000001", "forget rv000000000001")
			} else {
				f.want("second start", "reserve rv000000000002")
			}
			worker := <-f.workers
			_ = worker.command.Process.Kill() // its core stopped
			if got := f.reply("lost tunnel"); !got.Lost {
				t.Fatalf("a lost tunnel was reported as %+v", got)
			}
			if block {
				f.want("lost tunnel")
			} else {
				f.want("lost tunnel", "cleanup rv000000000002", "cleanup rv000000000002", "forget rv000000000002")
			}
			if f.locked() != block {
				t.Fatal("the tunnel lock does not follow the kept network")
			}

			// The app's cleanup stop after a loss keeps the kill switch.
			f.step("idle stop", stop, true)

			if got := f.ask("reconnect", start); !got.Ready || got.Adapter != "rv000000000003" {
				t.Fatalf("reconnect answered %+v", got)
			}
			if block {
				f.want("reconnect", "reserve rv000000000003", "cleanup rv000000000002", "forget rv000000000002")
			} else {
				f.want("reconnect", "reserve rv000000000003")
			}
			f.step("stop", stop, true, "cleanup rv000000000003", "cleanup rv000000000003", "forget rv000000000003")
			if f.locked() {
				t.Fatal("a stopped tunnel kept the lock")
			}

			// Regression: the user's Disconnect after a loss kept the kill switch too, and the
			// device offline with Elarni disconnected. A stop that releases lifts it.
			<-f.workers // the reconnect's
			if got := f.ask("last start", start); !got.Ready || got.Adapter != "rv000000000004" {
				t.Fatalf("the last start answered %+v", got)
			}
			f.want("last start", "reserve rv000000000004")
			worker = <-f.workers
			_ = worker.command.Process.Kill()
			if got := f.reply("second lost tunnel"); !got.Lost {
				t.Fatalf("a lost tunnel was reported as %+v", got)
			}
			if block {
				f.want("second lost tunnel")
			} else {
				f.want("second lost tunnel", "cleanup rv000000000004", "cleanup rv000000000004", "forget rv000000000004")
			}
			if block {
				f.step("releasing stop", release, true, "cleanup rv000000000004", "forget rv000000000004")
			} else {
				f.step("releasing stop", release, true)
			}
			if f.locked() {
				t.Fatal("a releasing stop kept the lock")
			}
			f.end()
		})
	}
}

// Regression: with Block traffic without VPN, each restart the app made (another server,
// a settings change, failover) removed the kill switch with the old tunnel, and a start
// removed a kept one before the new tunnel was up: traffic left outside for 60-120 ms
// on a change and about a second after a lost tunnel.
// A reload goes to the running tunnel's worker and is answered as a running tunnel, taken or
// refused; without a tunnel it is refused, and the supervisor stays for the next start.
// A reload that finds no tunnel (the worker ended a moment before) is refused, not lost: the
// broker used to take the refusal for a missing answer and stop its root supervisor, so the
// next connect asked for polkit consent again.
func TestLinuxBrokerKeepsItsSupervisorWhenNoTunnelTakesAReload(t *testing.T) {
	child, err := startLinuxChild(linuxWorkerFixture("run"), func(linuxReply) {})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.request(linuxCommand{Action: "start", Network: linuxNetwork{Name: "rv000000000002"}}, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	child.up.Store(true)
	linuxBroker.Lock()
	before, closed := linuxBroker.child, linuxBroker.closed
	linuxBroker.child, linuxBroker.closed = child, false
	linuxBroker.Unlock()
	t.Cleanup(func() {
		_ = child.stop()
		linuxBroker.Lock()
		linuxBroker.child, linuxBroker.closed = before, closed
		linuxBroker.Unlock()
	})
	payload, err := json.Marshal(vpnRequest{Config: linuxConfigFixture, MemoryLimitMB: 2, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloadVPN(payload); err == nil || err.Error() != "vpn_reload_restart" {
		t.Fatalf("the reload answered %v", err)
	}
	linuxBroker.Lock()
	kept := linuxBroker.child == child
	linuxBroker.Unlock()
	select {
	case <-child.done:
		kept = false
	default:
	}
	if !kept {
		t.Fatal("a refused reload stopped the supervisor")
	}
}

func TestLinuxSupervisorPassesAReloadToItsWorker(t *testing.T) {
	f := newLinuxSupervisorFixture(t, "run")
	f.start(context.Background())
	request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}}
	if reply := f.ask("reload without a tunnel", linuxCommand{Action: "reload", Request: request}); reply.Ready || reply.Error != "vpn_reload_restart" {
		t.Fatalf("reload without a tunnel answered %+v", reply)
	}
	if reply := f.ask("start", linuxCommand{Action: "start", Request: request}); !reply.Ready {
		t.Fatalf("start answered %+v", reply)
	}
	if reply := f.ask("reload", linuxCommand{Action: "reload", Request: request}); !reply.Ready || reply.Adapter != "rv000000000001" || reply.Error != "" {
		t.Fatalf("reload answered %+v", reply)
	}
	refused := request
	refused.MemoryLimitMB = 1
	if reply := f.ask("refused reload", linuxCommand{Action: "reload", Request: refused}); !reply.Ready || reply.Adapter != "rv000000000001" || reply.Error != "vpn_reload_restart" {
		t.Fatalf("refused reload answered %+v", reply)
	}
	// The tunnel runs on: it takes another reload and a stop.
	if reply := f.ask("reload after a refusal", linuxCommand{Action: "reload", Request: request}); !reply.Ready || reply.Error != "" {
		t.Fatalf("reload after a refusal answered %+v", reply)
	}
	if reply := f.ask("stop", linuxCommand{Action: "stop"}); !reply.Ready {
		t.Fatalf("stop answered %+v", reply)
	}
	f.end()
}

// Regression: a stop deleted the table while the worker still ran, and its firewall keeper put it
// back within the second, with a false warning and DNS sent to a listener about to exit. The worker
// is paused before the first cleanup.
func TestLinuxSupervisorPausesTheFirewallKeeperBeforeItsCleanup(t *testing.T) {
	for _, block := range []bool{false, true} {
		t.Run(fmt.Sprint("blockWithoutVPN=", block), func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, "run")
			paused := filepath.Join(t.TempDir(), "paused")
			f.env = []string{"ELARNI_LINUX_WORKER_PAUSED=" + paused}
			var cleanups []bool
			f.host.cleanup = func(linuxNetwork) error {
				_, err := os.Stat(paused)
				f.mu.Lock()
				defer f.mu.Unlock()
				cleanups = append(cleanups, err == nil)
				return nil
			}
			f.start(context.Background())
			request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: block}}
			if reply := f.ask("start", linuxCommand{Action: "start", Request: request}); !reply.Ready {
				t.Fatalf("start answered %+v", reply)
			}
			if reply := f.ask("stop", linuxCommand{Action: "stop", Release: true}); !reply.Ready {
				t.Fatalf("stop answered %+v", reply)
			}
			f.mu.Lock()
			got := fmt.Sprint(cleanups)
			f.mu.Unlock()
			// Both cleanups of the release, the one before the worker's stop and the one after it.
			if got != "[true true]" {
				t.Fatalf("cleanups after a paused keeper: %s, want [true true]", got)
			}
			f.end()
		})
	}
}

// A pause goes only from the supervisor to its worker: from the broker it is a protocol
// violation, not a start that carries a request.
func TestLinuxSupervisorTakesNoPauseFromTheBroker(t *testing.T) {
	f := newLinuxSupervisorFixture(t, "run")
	f.commands = make(chan linuxCommand, 1)
	f.commands <- linuxCommand{Action: "pause", Request: vpnRequest{Config: linuxConfigFixture}}
	f.start(context.Background())
	code := f.exit()
	if reply := f.reply("pause"); code != 1 || reply.Error != "invalid_vpn_request" || len(f.workers) != 0 {
		t.Fatalf("a pause from the broker: exit %d, %+v, %d workers started", code, reply, len(f.workers))
	}
}

func TestLinuxSupervisorKeepsTheKillSwitchAcrossARestart(t *testing.T) {
	f := newLinuxSupervisorFixture(t, "run", "run", "run", "fail", "run", "run")
	f.start(context.Background())
	blocking := linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture,
		RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}}
	open := linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture}}
	stop, hold := linuxCommand{Action: "stop"}, linuxCommand{Action: "stop", Hold: true}

	f.step("start", blocking, true, "reserve rv000000000001")
	f.step("restart stop", hold, true)
	if !f.locked() {
		t.Fatal("the kept kill switch gave up the tunnel lock")
	}
	f.step("restart start", blocking, true, "reserve rv000000000002", "cleanup rv000000000001", "forget rv000000000001")

	// The user disconnects during a restart: the kept kill switch goes.
	f.step("second restart stop", hold, true)
	f.step("repeated restart stop", hold, true)
	f.step("disconnect", stop, true, "cleanup rv000000000002", "forget rv000000000002")
	if f.locked() {
		t.Fatal("a disconnect during a restart kept the tunnel lock")
	}

	// The replacement fails to start: what it installed goes, the whole kill switch stays.
	f.step("third start", blocking, true, "reserve rv000000000003")
	f.step("third restart stop", hold, true)
	f.step("failed restart", blocking, false, "reserve rv000000000004", "cleanup rv000000000004", "cleanup rv000000000004", "forget rv000000000004")
	if !f.locked() {
		t.Fatal("a failed restart gave up the tunnel lock")
	}
	// A failed start is a lost tunnel: only the next tunnel or Repair lifts its kill switch.
	f.step("stop after the failure", stop, true)
	f.step("retry", blocking, true, "reserve rv000000000005", "cleanup rv000000000003", "forget rv000000000003")

	// Without Block traffic without VPN the replacement's failure must not block anything.
	f.step("turning the kill switch off", hold, true)
	f.step("open start", open, true, "reserve rv000000000006", "cleanup rv000000000005", "forget rv000000000005")
	f.step("open restart stop", hold, true, "cleanup rv000000000006", "cleanup rv000000000006", "forget rv000000000006")
	if f.locked() {
		t.Fatal("a tunnel without the kill switch kept the lock through a restart")
	}
	f.end()
}

// Regression: a supervisor that died with its kill switch in place (its app was killed, or quit
// for an update) had it reaped by the next supervisor before that one's tunnel was up, and
// traffic left outside for the seconds the start took.
func TestLinuxSupervisorTakesOverADeadSupervisorsKillSwitch(t *testing.T) {
	f := newLinuxSupervisorFixture(t, "run", "run", "fail", "run")
	leftover := linuxNetwork{Name: "rv00000000dead", Table: 12900, Priority: 12900, Mark: 0x52560000 | 12900, DNSPort: 5353}
	left := []linuxNetwork{leftover, leftover}
	f.host.adopt = func() linuxNetwork {
		f.call("adopt")
		if len(left) == 0 {
			return linuxNetwork{}
		}
		network := left[0]
		left = left[1:]
		return network
	}
	f.start(context.Background())
	blocking := linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture,
		RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}}
	open := linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture}}
	stop, release := linuxCommand{Action: "stop"}, linuxCommand{Action: "stop", Release: true}

	// A tunnel without the kill switch asks for none: reserve reaps what the dead supervisor left.
	f.step("open start", open, true, "reserve rv000000000001")
	f.step("open stop", stop, true, "cleanup rv000000000001", "cleanup rv000000000001", "forget rv000000000001")

	// The leftover goes only once this tunnel has its own kill switch.
	f.step("start", blocking, true, "adopt", "reserve rv000000000002", "cleanup rv00000000dead", "forget rv00000000dead")
	f.step("disconnect", release, true, "cleanup rv000000000002", "cleanup rv000000000002", "forget rv000000000002")

	// The tunnel fails to start: what it installed goes, the leftover stays as this supervisor's.
	f.step("failed start", blocking, false, "adopt", "reserve rv000000000003", "cleanup rv000000000003", "cleanup rv000000000003", "forget rv000000000003")
	if !f.locked() {
		t.Fatal("a failed start gave up the tunnel lock under the kill switch it took over")
	}
	// It is kept like one of its own: the next tunnel replaces it without asking the host again.
	f.step("retry", blocking, true, "reserve rv000000000004", "cleanup rv00000000dead", "forget rv00000000dead")
	f.step("last disconnect", release, true, "cleanup rv000000000004", "cleanup rv000000000004", "forget rv000000000004")
	if f.locked() {
		t.Fatal("a disconnect kept the tunnel lock")
	}
	f.end()
}

// Regression: a frame with only log lines (metrics off) or a tunnel loss was taken
// for the reply to the next command.
func TestLinuxBrokerTellsEventsFromReplies(t *testing.T) {
	events := make(chan linuxReply, 4)
	child, err := startLinuxChild(linuxWorkerFixture("events"), func(reply linuxReply) { events <- reply })
	if err != nil {
		t.Fatal(err)
	}
	defer child.stop()
	reply, err := child.request(linuxCommand{Action: "start", Network: linuxNetwork{Name: "rv000000000001"}}, 10*time.Second)
	if err != nil || !reply.Ready {
		t.Fatal("start failed", err)
	}
	for _, want := range []string{"logs", "failover", "lost"} {
		select {
		case event := <-events:
			if want == "logs" && len(event.Logs) != 1 || want == "lost" && !event.Lost ||
				want == "failover" && (event.Failover == nil || event.Failover.Active != "a") {
				t.Fatalf("event %+v, want %s", event, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s event", want)
		}
	}
	if child.up.Load() {
		t.Fatal("a lost tunnel still reads as up")
	}
	select {
	case <-child.done:
		t.Fatal("events ended the child")
	default:
	}
}

// Regression (4.4): cancelling or closing the broker while a replacement tunnel is
// starting used to skip cleanup of the loop-local previous kill-switch network.
// When the replacement has block==false, both networks must be cleaned up so no old
// kill switch is stranded; when block==true, only the half-started replacement is
// cleaned up and previous stays as the sole recorded kill switch, unless a stop that
// releases it came first: the user quit while the tunnel started.
func TestLinuxSupervisorReconcilesPreviousNetworkOnExitDuringRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		nextBlock bool
		viaCancel bool
		quit      *linuxCommand
	}{
		{name: "release_ctx_cancel", nextBlock: false, viaCancel: true},
		{name: "release_broker_eof", nextBlock: false, viaCancel: false},
		{name: "keep_ctx_cancel", nextBlock: true, viaCancel: true},
		{name: "keep_broker_eof", nextBlock: true, viaCancel: false},
		{name: "release_quit", nextBlock: true, quit: &linuxCommand{Action: "stop", Release: true}},
		{name: "keep_held_quit", nextBlock: true, quit: &linuxCommand{Action: "stop", Hold: true, Release: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, "run", "hang")
			f.commands = make(chan linuxCommand, 1) // As linuxCommands: a quit's stop waits there.
			// Only the hanging worker notes its start.
			startedMarker := filepath.Join(t.TempDir(), "worker-started")
			f.env = []string{"ELARNI_LINUX_WORKER_STARTED=" + startedMarker}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.start(ctx)
			blocking := linuxCommand{Action: "start", Request: vpnRequest{
				Config:      linuxConfigFixture,
				RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true},
			}}
			open := linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture}}
			hold := linuxCommand{Action: "stop", Hold: true}

			f.step("initial blocking start", blocking, true, "reserve rv000000000001")
			f.step("restart hold stop", hold, true)

			next := open
			if tc.nextBlock {
				next = blocking
			}
			f.order("replacement start", next)
			deadline := time.Now().Add(10 * time.Second)
			for {
				if _, err := os.Stat(startedMarker); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("replacement worker did not receive start")
				}
				time.Sleep(10 * time.Millisecond)
			}

			if tc.quit != nil {
				f.order("quit", *tc.quit)
			}
			if tc.viaCancel {
				cancel()
			} else {
				close(f.closed)
			}
			if code := f.exit(); code != 0 {
				t.Fatalf("supervisor exit = %d, want 0", code)
			}

			f.mu.Lock()
			left := make([]string, 0, len(f.recorded))
			for name := range f.recorded {
				left = append(left, name)
			}
			f.mu.Unlock()
			if tc.nextBlock && tc.name != "release_quit" {
				f.want("exit during restart", "reserve rv000000000002", "cleanup rv000000000002", "forget rv000000000002")
				if fmt.Sprint(left) != "[rv000000000001]" {
					t.Fatalf("recorded networks left = %v, want only [rv000000000001]", left)
				}
			} else {
				f.want("exit during restart", "reserve rv000000000002",
					"cleanup rv000000000002", "forget rv000000000002",
					"cleanup rv000000000001", "forget rv000000000001")
				if len(left) != 0 {
					t.Fatalf("recorded networks left = %v, want none", left)
				}
			}
		})
	}
}

// A quit does not wait for a switch either, or for its stop to be read while the supervisor is idle with a lost
// tunnel's kill switch, and lifts it. A lost app keeps it, also with another command unread.
func TestLinuxSupervisorReleasesOnAnUnreadQuit(t *testing.T) {
	blocking := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}
	hangs := blocking
	hangs.MemoryLimitMB = 4 // The worker does not answer its switch.
	quit, held := linuxCommand{Action: "stop", Release: true}, linuxCommand{Action: "stop", Hold: true, Release: true}
	for name, test := range map[string]struct {
		switching bool
		unread    linuxCommand
		calls     []string
	}{
		"quit during a switch":     {true, quit, []string{"cleanup rv000000000001", "forget rv000000000001"}},
		"held":                     {true, held, nil},
		"lost app during a switch": {true, linuxCommand{Action: "control", Method: "readConnections"}, nil},
		"quit":                     {false, quit, []string{"cleanup rv000000000001", "forget rv000000000001"}},
		"lost app":                 {false, linuxCommand{Action: "control", Method: "readConnections"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, "run")
			f.commands = make(chan linuxCommand, 1)
			f.start(context.Background())
			f.step("start", linuxCommand{Action: "start", Request: blocking}, true, "reserve rv000000000001")
			if test.switching {
				f.order("switch", linuxCommand{Action: "switch", Request: hangs})
				f.order("unread", test.unread) // Fits once the switch was taken.
			} else {
				_ = (<-f.workers).stop()
				if reply := f.reply("lost tunnel"); !reply.Lost {
					t.Fatalf("lost tunnel: %+v", reply)
				}
				f.order("unread", test.unread)
			}
			f.end()
			f.want("end", test.calls...)
		})
	}
}

// The end of the input shows behind a stop that is still unread.
func TestLinuxCommandsShowTheEndBehindAnUnreadStop(t *testing.T) {
	var input bytes.Buffer
	if err := linuxWriteCommand(&input, linuxCommand{Action: "stop", Release: true}); err != nil {
		t.Fatal(err)
	}
	commands, closed := linuxCommands(t.Context(), &input)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the end of the input did not show")
	}
	if command := <-commands; command.Action != "stop" || !command.Release {
		t.Fatalf("got %+v", command)
	}
}

// A quit's stop does not land between a start and its geodata, where the supervisor would read it as geodata.
func TestLinuxQuitLeavesAStartWhole(t *testing.T) {
	var stream bytes.Buffer
	input := newPausedWriter(&stream)
	child := &linuxChild{input: input, replies: make(chan linuxReply, 1), done: make(chan struct{})}
	linuxBroker.Lock()
	linuxBroker.child = child
	linuxBroker.Unlock()
	defer func() {
		linuxBroker.Lock()
		linuxBroker.child = nil
		linuxBroker.Unlock()
	}()
	start := linuxCommand{Action: "start", assets: map[string][]byte{"geoip.dat": bytes.Repeat([]byte{7}, 4096), "geosite.dat": {8, 9}}}
	child.replies <- linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
	answered := make(chan error, 1)
	go func() { _, err := child.request(start, time.Minute); answered <- err }()
	released := input.quitBetween()
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	<-released
	if got, err := linuxReadCommand(&stream); err != nil || got.Action != "start" || !reflect.DeepEqual(got.assets, start.assets) {
		t.Fatalf("the start came as %q with other geodata (%v)", got.Action, err)
	}
	if got, err := linuxReadCommand(&stream); err != nil || got.Action != "stop" || !got.Release {
		t.Fatalf("the quit came as %+v (%v)", got, err)
	}
	// Nor does a start follow it: the end of the input would keep that one's kill switch.
	child.replies <- linuxReply{vpnReplyBase: vpnReplyBase{Ready: true}}
	if _, err := child.request(start, time.Minute); err == nil || stream.Len() != 0 {
		t.Fatalf("a start after the quit: %v, %d bytes sent", err, stream.Len())
	}
}

// Regression: when a replacement tunnel comes up Ready with BlockWithoutVPN enabled
// and cleaning up the previous network fails, the supervisor must exit 1 without
// tearing down the healthy new network or reverting to the half-cleaned previous one.
func TestLinuxSupervisorKeepsHealthyNewKillSwitchWhenPreviousCleanupFails(t *testing.T) {
	f := newLinuxSupervisorFixture(t, "run", "run")
	cleanup := f.host.cleanup
	f.host.cleanup = func(network linuxNetwork) error {
		_ = cleanup(network)
		if network.Name == "rv000000000001" {
			return fmt.Errorf("nft error removing previous")
		}
		return nil
	}
	f.start(context.Background())
	blocking := linuxCommand{Action: "start", Request: vpnRequest{
		Config:      linuxConfigFixture,
		RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true},
	}}
	f.step("first start", blocking, true, "reserve rv000000000001")
	f.step("hold stop", linuxCommand{Action: "stop", Hold: true}, true)
	f.order("replacement start", blocking)
	if code := f.exit(); code != 1 {
		t.Fatalf("supervisor exit = %d, want 1", code)
	}
	// The healthy new network must stay intact.
	f.want("replacement start", "reserve rv000000000002", "cleanup rv000000000001")
	f.mu.Lock()
	hasNew := f.recorded["rv000000000002"]
	hasPrev := f.recorded["rv000000000001"]
	f.mu.Unlock()
	if !hasNew || !hasPrev {
		t.Fatalf("expected healthy new network and failed-cleanup previous record to remain for Repair; got new=%v prev=%v", hasNew, hasPrev)
	}
}

// XDNS stays unavailable on Linux: a root supervisor that gets an XDNS tunnel anyway (from a
// broker of another build) refuses it before it reserves a network or starts a worker, and leaves a
// kill switch a lost tunnel kept as it is, for the next supervisor to take over. A running tunnel
// refuses an XDNS reload itself, which its worker never sees, and runs on.
func TestLinuxSupervisorRefusesXDNSBeforeItTouchesTheHost(t *testing.T) {
	block := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}
	plain := vpnRequest{Config: linuxConfigFixture, RoutePolicy: block}
	xdns := vpnRequest{Config: linuxTunnelWith(t, linuxXDNSCandidates(t)["accept: example A"]), RoutePolicy: block}
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint("lostTunnel=", lost), func(t *testing.T) {
			lock := filepath.Join(t.TempDir(), "vpn.lock")
			var mu sync.Mutex
			var calls []string
			call := func(text string) { mu.Lock(); calls = append(calls, text); mu.Unlock() }
			took := func() []string { mu.Lock(); defer mu.Unlock(); taken := calls; calls = nil; return taken }
			workers := make(chan *linuxChild, 1)
			host := linuxTunnelHost{
				lock: func() (*os.File, error) { return acquireLinuxVPNLock(lock) },
				reserve: func() (linuxNetwork, error) {
					call("reserve")
					return linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52560000 | 12001, DNSPort: 5353}, nil
				},
				cleanup: func(network linuxNetwork) error { call("cleanup " + network.Name); return nil },
				forget:  func(network linuxNetwork) { call("forget " + network.Name) },
				worker: func(events func(linuxReply)) (*linuxChild, error) {
					call("worker")
					child, err := startLinuxChild(linuxWorkerFixture("run"), events)
					workers <- child
					return child, err
				},
			}
			commands, closed, replies := make(chan linuxCommand), make(chan struct{}), make(chan linuxReply, 4)
			defer close(closed)
			done := make(chan int, 1)
			go func() {
				done <- superviseLinuxTunnels(context.Background(), commands, closed, func(reply linuxReply) error { replies <- reply; return nil }, os.Getuid(), host)
			}()
			reply := func(stage string) linuxReply {
				t.Helper()
				select {
				case reply := <-replies:
					return reply
				case <-time.After(10 * time.Second):
					t.Fatalf("%s: the supervisor did not answer", stage)
				}
				return linuxReply{}
			}
			ask := func(stage string, command linuxCommand) linuxReply {
				t.Helper()
				select {
				case commands <- command:
				case code := <-done:
					t.Fatalf("%s: the supervisor exited with %d", stage, code)
				}
				return reply(stage)
			}
			if got := ask("start", linuxCommand{Action: "start", Request: plain}); !got.Ready || got.Adapter != "rv000000000001" {
				t.Fatalf("start answered %+v", got)
			}
			worker := <-workers
			took()
			if got := ask("XDNS reload", linuxCommand{Action: "reload", Request: xdns}); !got.Ready || got.Adapter != "rv000000000001" || got.Error != "vpn_reload_failed" {
				t.Fatalf("an XDNS reload answered %+v", got)
			}
			if got := ask("reload", linuxCommand{Action: "reload", Request: plain}); !got.Ready || got.Error != "" {
				t.Fatalf("the reload after it answered %+v", got)
			}
			if got := took(); len(got) != 0 {
				t.Fatalf("the reloads touched the host: %v", got)
			}
			if lost {
				// Under Block traffic without VPN the lost tunnel's network stays as the kill switch.
				_ = worker.command.Process.Kill()
				if got := reply("lost tunnel"); !got.Lost {
					t.Fatalf("a lost tunnel was reported as %+v", got)
				}
			} else if got := ask("stop", linuxCommand{Action: "stop"}); !got.Ready {
				t.Fatalf("stop answered %+v", got)
			}
			took()
			select {
			case commands <- linuxCommand{Action: "start", Request: xdns}:
			case code := <-done:
				t.Fatalf("the supervisor exited with %d before the XDNS start", code)
			}
			if got := reply("XDNS start"); got.Ready || got.Error != "invalid_vpn_request" {
				t.Fatalf("an XDNS start answered %+v", got)
			}
			select {
			case code := <-done:
				if code != 1 {
					t.Fatalf("the supervisor exited with %d after a request it refuses", code)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the supervisor went on after a request it refuses")
			}
			if got := took(); len(got) != 0 {
				t.Fatalf("the XDNS start touched the host: %v", got)
			}
		})
	}
}

// A reload that restores missing servers carries the failover status's restoreToken from the
// broker's request to the worker's tunnel, which takes it as the same session.
func TestLinuxReloadCarriesTheRestoreToken(t *testing.T) {
	var request vpnRequest
	if err := decodeStrictJSON([]byte(`{"configJSON":"{}","restoreToken":"token"}`), &request); err != nil || request.RestoreToken != "token" {
		t.Fatalf("decoded %+v: %v", request, err)
	}
	network := linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52560000 | 12001, DNSPort: 5353}
	policy := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}
	running := linuxCommand{Network: network, Request: vpnRequest{Config: linuxConfigFixture, RoutePolicy: policy}}
	next := linuxCommand{Network: network, Request: vpnRequest{Config: linuxConfigFixture, RoutePolicy: policy, RestoreToken: "token"}}
	if _, err := reloadLinuxTunnel(&running, next); errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("the token made another session: %v", err)
	}
}

// A worker's start with a reserve policy has room for the core's start and the selector's first
// verdict, below what the broker waits for the supervisor.
func TestLinuxPolicyStartWaitHoldsTheVerdict(t *testing.T) {
	if linuxWorkerPolicyStartWait < 30*time.Second+xray.FailoverVerdictBudget()+5*time.Second ||
		linuxWorkerPolicyStartWait >= linuxStartWait {
		t.Fatalf("worker wait %s, verdict budget %s", linuxWorkerPolicyStartWait, xray.FailoverVerdictBudget())
	}
}

func TestLinuxSupervisorForwardsControlCommandsAndRejectsDisallowedMethods(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "vpn.lock")
	host := linuxTunnelHost{
		lock: func() (*os.File, error) { return acquireLinuxVPNLock(lock) },
		reserve: func() (linuxNetwork, error) {
			return linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52560000 | 12001, DNSPort: 5353}, nil
		},
		cleanup: func(linuxNetwork) error { return nil },
		forget:  func(linuxNetwork) {},
		worker: func(events func(linuxReply)) (*linuxChild, error) {
			return startLinuxChild(linuxWorkerFixture("run"), events)
		},
	}
	commands, closed, replies := make(chan linuxCommand), make(chan struct{}), make(chan linuxReply, 4)
	done := make(chan int, 1)
	go func() {
		done <- superviseLinuxTunnels(context.Background(), commands, closed, func(reply linuxReply) error { replies <- reply; return nil }, os.Getuid(), host)
	}()
	// Without an active worker, control answers policy_session_changed and keeps supervisor alive.
	commands <- linuxCommand{Action: "control", Method: "readPolicyGroups", Payload: json.RawMessage(`{}`)}
	if r := <-replies; r.Ready || r.Error != "policy_session_changed" {
		t.Fatalf("idle control reply = %+v, want policy_session_changed", r)
	}
	req := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}}
	commands <- linuxCommand{Action: "start", Request: req}
	if r := <-replies; !r.Ready || r.Session != "fixture-session" {
		t.Fatalf("start reply = %+v, want Ready with Session", r)
	}
	// Active control forwards to worker and preserves Ready + Adapter so broker keeps child.up = true.
	commands <- linuxCommand{Action: "control", Method: "readPolicyGroups", Payload: json.RawMessage(`{}`)}
	if r := <-replies; !r.Ready || r.Adapter != "rv000000000001" || r.Error != "" || !bytes.Contains(r.Data, []byte(`"fixture-session"`)) {
		t.Fatalf("readPolicyGroups reply = %+v", r)
	}
	// Non-fatal policy error stays Ready + Adapter so tunnel keeps running.
	commands <- linuxCommand{Action: "control", Method: "selectPolicyMember", Payload: json.RawMessage(`{}`)}
	if r := <-replies; !r.Ready || r.Adapter != "rv000000000001" || r.Error != "policy_revision_conflict" {
		t.Fatalf("selectPolicyMember conflict reply = %+v", r)
	}
	// Disallowed control method fails closed and exits supervisor with 1.
	commands <- linuxCommand{Action: "control", Method: "importClientProfiles", Payload: json.RawMessage(`{}`)}
	if r := <-replies; r.Ready || r.Error != "invalid_vpn_request" {
		t.Fatalf("disallowed control reply = %+v, want invalid_vpn_request", r)
	}
	select {
	case code := <-done:
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("supervisor did not exit after disallowed control method")
	}
}

// A switch goes to the running tunnel's worker as a start does: while it runs the supervisor sends
// no pause, and a worker that ends in it ends the tunnel. The reply of a switch that took place
// reaches the broker before the new core's first event, which the worker wrote right behind it.
func TestLinuxSupervisorSwitchesInItsWorker(t *testing.T) {
	lock := filepath.Join(t.TempDir(), "vpn.lock")
	var calls []string
	var mu sync.Mutex
	took := func() []string {
		mu.Lock()
		defer mu.Unlock()
		taken := calls
		calls = nil
		return taken
	}
	reserved := 0
	host := linuxTunnelHost{
		lock: func() (*os.File, error) { return acquireLinuxVPNLock(lock) },
		reserve: func() (linuxNetwork, error) {
			reserved++
			return linuxNetwork{Name: fmt.Sprintf("rv%012d", reserved), Table: 12000 + reserved, Priority: 12000 + reserved, Mark: 0x52560000 | uint32(12000+reserved), DNSPort: 5353}, nil
		},
		cleanup: func(network linuxNetwork) error {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, "cleanup "+network.Name)
			return nil
		},
		forget: func(linuxNetwork) {},
		worker: func(events func(linuxReply)) (*linuxChild, error) {
			return startLinuxChild(linuxWorkerFixture("run"), events)
		},
	}
	commands, closed, replies := make(chan linuxCommand), make(chan struct{}), make(chan linuxReply, 8)
	done := make(chan int, 1)
	go func() {
		done <- superviseLinuxTunnels(context.Background(), commands, closed, func(reply linuxReply) error { replies <- reply; return nil }, os.Getuid(), host)
	}()
	next := func(stage string) linuxReply {
		t.Helper()
		select {
		case reply := <-replies:
			return reply
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the supervisor did not answer", stage)
		}
		return linuxReply{}
	}
	ask := func(stage string, command linuxCommand) linuxReply {
		t.Helper()
		select {
		case commands <- command:
		case code := <-done:
			t.Fatalf("%s: the supervisor exited with %d", stage, code)
		}
		return next(stage)
	}
	request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}}
	switchTo := func(memory int) linuxCommand {
		asked := request
		asked.MemoryLimitMB = memory
		return linuxCommand{Action: "switch", Request: asked}
	}
	if reply := ask("switch without a tunnel", switchTo(0)); reply.Ready || reply.Error != "vpn_reload_restart" {
		t.Fatalf("a switch without a tunnel answered %+v", reply)
	}
	if reply := ask("start", linuxCommand{Action: "start", Request: request}); !reply.Ready {
		t.Fatalf("start answered %+v", reply)
	}
	for round := range 20 {
		if reply := ask("switch", switchTo(0)); !reply.Ready || !reply.Switched || reply.Adapter != "rv000000000001" || reply.Session != "switched-session" || reply.Error != "" {
			t.Fatalf("round %d: the switch answered %+v", round, reply)
		}
		if event := next("the new core's status"); event.Failover == nil || event.Failover.Active != "b" {
			t.Fatalf("round %d: after the reply came %+v", round, event)
		}
	}
	if reply := ask("refused switch", switchTo(1)); !reply.Ready || reply.Switched || reply.Adapter != "rv000000000001" || reply.Error != "vpn_reload_restart" {
		t.Fatalf("a refused switch answered %+v", reply)
	}
	if got := took(); len(got) != 0 {
		t.Fatalf("the switches touched the network: %v", got)
	}
	// A worker that ends in the switch ends the tunnel, as a failed start does; the next start works.
	if reply := ask("ended switch", switchTo(3)); reply.Ready || reply.Error != "vpn_start_failed" {
		t.Fatalf("a switch whose worker ended answered %+v", reply)
	}
	// As after a failed start: the cleanup after the pause, then the network's own.
	if got := took(); fmt.Sprint(got) != "[cleanup rv000000000001 cleanup rv000000000001]" {
		t.Fatalf("after the ended switch: %v", got)
	}
	if reply := ask("start after the end", linuxCommand{Action: "start", Request: request}); !reply.Ready || reply.Adapter != "rv000000000002" {
		t.Fatalf("the next start answered %+v", reply)
	}
	// The app goes while a switch hangs: the supervisor does not wait for the worker's answer.
	select {
	case commands <- switchTo(4):
	case code := <-done:
		t.Fatalf("the supervisor exited with %d", code)
	}
	time.Sleep(100 * time.Millisecond)
	began := time.Now()
	close(closed)
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the supervisor waited for the hung switch")
	}
	if took := time.Since(began); took > 6*time.Second {
		t.Fatalf("the supervisor took %v to end", took)
	}
	if got := took(); fmt.Sprint(got) != "[cleanup rv000000000002]" {
		t.Fatalf("after the hung switch: %v", got)
	}
}

// The broker forgets the old core's metrics, selector status and connections when the reply of a
// switch arrives, before the new core's first event, which the worker wrote right behind it.
func TestLinuxBrokerSwitchKeepsTheNewCoresFirstStatus(t *testing.T) {
	child, err := startLinuxChild(linuxWorkerFixture("run"), linuxBrokerEvent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := child.request(linuxCommand{Action: "start", Network: linuxNetwork{Name: "rv000000000002"}}, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	linuxBroker.Lock()
	before, closed := linuxBroker.child, linuxBroker.closed
	linuxBroker.child, linuxBroker.closed = child, false
	linuxBroker.Unlock()
	t.Cleanup(func() {
		_ = child.stop()
		linuxBroker.Lock()
		linuxBroker.child, linuxBroker.closed, linuxBroker.metrics = before, closed, nil
		linuxBroker.Unlock()
		relayFailover(nil)
	})
	relayed := func() *xray.FailoverStatus {
		relayedFailover.Lock()
		defer relayedFailover.Unlock()
		return relayedFailover.status
	}
	payload, err := json.Marshal(vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}})
	if err != nil {
		t.Fatal(err)
	}
	for round := range 20 {
		relayFailover(&xray.FailoverStatus{Seq: 7, Since: 1, Active: "a"})
		linuxBroker.Lock()
		linuxBroker.metrics = &xray.RuntimeMetrics{UplinkBytes: 7}
		linuxBroker.Unlock()
		if data, err := switchVPN(payload); err != nil || data.(map[string]any)["session"] != "switched-session" {
			t.Fatalf("round %d: the switch answered %v, %v", round, data, err)
		}
		for limit := time.Now().Add(5 * time.Second); relayed() == nil || relayed().Active != "b"; time.Sleep(time.Millisecond) {
			if time.Now().After(limit) {
				t.Fatalf("round %d: the new core's status was dropped: %+v", round, relayed())
			}
		}
		time.Sleep(10 * time.Millisecond)
		if status := relayed(); status == nil || status.Active != "b" {
			t.Fatalf("round %d: the new core's status was forgotten: %+v", round, status)
		}
		if _, err := platformMetrics(); err == nil {
			t.Fatalf("round %d: the old core's metrics outlived the switch", round)
		}
	}
	refused, _ := json.Marshal(vpnRequest{Config: linuxConfigFixture, MemoryLimitMB: 1, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}})
	relayFailover(&xray.FailoverStatus{Seq: 7, Since: 1, Active: "a"})
	if _, err := switchVPN(refused); err == nil || err.Error() != "vpn_reload_restart" {
		t.Fatalf("a refused switch answered %v", err)
	}
	if status := relayed(); status == nil || status.Active != "a" || !child.up.Load() {
		t.Fatalf("a refused switch forgot the running tunnel: %+v up %v", status, child.up.Load())
	}
}

// A worker's switch runs the other server's core over the tunnel's network, and the running request
// becomes the new one, so that later reloads compare with it. Another network or a configuration the
// tunnel cannot take is refused before the core is touched; a refused or failed switch leaves the
// running request as it was.
func TestLinuxWorkerSwitchTakesTheNewServer(t *testing.T) {
	core := switchCore
	t.Cleanup(func() { switchCore = core })
	var configs []string
	var answer error
	switchCore = func(config string, started func()) error {
		configs = append(configs, config)
		if answer == nil {
			started()
		}
		return answer
	}
	network := linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52560000 | 12001, DNSPort: 5353}
	policy := &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}}
	running := linuxCommand{Network: network, Request: vpnRequest{Config: linuxConfigFixture, RoutePolicy: policy, Failover: testSwitchSpec()}}
	const other = `{"inbounds":[{"tag":"elarni-tun","protocol":"tun","settings":{"name":"foreign"}},{"tag":"elarni-socks","protocol":"socks","listen":"127.0.0.1","port":10890}],"outbounds":[{"tag":"proxy","protocol":"freedom"},{"tag":"direct","protocol":"freedom"}],"dns":{"servers":["localhost"]}}`
	next := linuxCommand{Network: network, Request: vpnRequest{Config: other, RoutePolicy: policy}}
	for name, asked := range map[string]linuxCommand{
		"another network":       {Network: linuxNetwork{Name: "rv000000000002"}, Request: next.Request},
		"invalid configuration": {Network: network, Request: vpnRequest{Config: `{}`, RoutePolicy: policy}},
	} {
		if got := switchLinuxTunnel(context.Background(), nil, &running, asked); got != switchRefused || len(configs) != 0 {
			t.Fatalf("%s: %v with %d core switches", name, got, len(configs))
		}
	}
	for _, test := range []struct {
		answer error
		want   switchOutcome
	}{
		{fmt.Errorf("%w: xray_config_invalid", xray.ErrRestartNeeded), switchRefused},
		{errors.New("xray_start_failed"), switchFailed},
	} {
		answer = test.answer
		if got := switchLinuxTunnel(context.Background(), nil, &running, next); got != test.want || running.Request.Config != linuxConfigFixture || running.Request.Failover == nil {
			t.Fatalf("%v: %v, running %+v", test.answer, got, running.Request)
		}
	}
	answer = nil
	if got := switchLinuxTunnel(context.Background(), nil, &running, next); got != switched || running.Request.Config != other || running.Request.Failover != nil {
		t.Fatalf("the switch: %v, running %+v", got, running.Request)
	}
	if len(configs) != 3 || !bytes.Contains([]byte(configs[2]), []byte(`"name":"rv000000000001"`)) {
		t.Fatalf("the core got %q", configs)
	}
	// A reload compares with the new server's request: its restore token is the same session, the old
	// server's failover servers another.
	reload := next
	reload.Request.RestoreToken = "token"
	if _, err := reloadLinuxTunnel(&running, reload); errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("a reload after the switch: %v", err)
	}
	reload.Request.Failover = testSwitchSpec()
	if _, err := reloadLinuxTunnel(&running, reload); !errors.Is(err, xray.ErrRestartNeeded) {
		t.Fatalf("a reload with the old server's failover: %v", err)
	}
}

// A switch's reply that the reader is still forwarding when the request's time runs out is the
// request's answer: the app has it, so the supervisor must not end the tunnel after it. A reply read
// after the request gave up is not forwarded.
func TestLinuxSwitchReplyAndTheRequestsDeadline(t *testing.T) {
	const deadline = 200 * time.Millisecond
	for name, late := range map[string]bool{"forwarded at the deadline": false, "read after it": true} {
		t.Run(name, func(t *testing.T) {
			output, frames := io.Pipe()
			drain, sink := io.Pipe()
			defer sink.Close()
			// The worker answers a switch it was asked for: the reply follows the request's command.
			asked := make(chan struct{})
			go func() {
				if _, err := drain.Read(make([]byte, 1)); err == nil {
					close(asked)
				}
				_, _ = io.Copy(io.Discard, drain)
			}()
			release := make(chan struct{})
			forwarded := make(chan linuxReply, 1)
			child := &linuxChild{input: sink, replies: make(chan linuxReply, 1), done: make(chan struct{})}
			go child.read(output, func() { output.Close() }, func() error { return nil }, func(reply linuxReply) {
				forwarded <- reply
				<-release
			})
			answered := make(chan error, 1)
			var answer linuxReply
			go func() {
				reply, err := child.request(linuxCommand{Action: "switch"}, deadline)
				answer = reply
				answered <- err
			}()
			<-asked
			if late {
				if err := <-answered; err == nil || err.Error() != "vpn_timeout" {
					t.Fatalf("a switch without a reply ended with %v", err)
				}
				close(release)
			}
			if err := linuxWriteFrame(frames, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: "rv000000000001", Switched: true}}); err != nil {
				t.Fatal(err)
			}
			if late {
				// The reader decided on it before it queued it.
				<-child.replies
				if len(forwarded) != 0 {
					t.Fatal("a reply read after the request gave up was forwarded")
				}
			} else {
				select {
				case <-forwarded:
				case err := <-answered:
					t.Fatalf("the request ended before its reply was forwarded: %v", err)
				}
				time.Sleep(2 * deadline)
				close(release)
				if err := <-answered; err != nil || !answer.Switched {
					t.Fatalf("a forwarded switch answered %+v (%v)", answer, err)
				}
			}
			frames.Close()
			<-child.done
		})
	}
}
