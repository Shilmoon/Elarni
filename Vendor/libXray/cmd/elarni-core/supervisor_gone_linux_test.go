//go:build linux

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/libxray/share"
	"github.com/xtls/libxray/xray"
)

// The supervisor as pkexec or the VPN service starts it, for the tests below: a process whose replies go out on
// file descriptor 1. It writes its host calls to descriptor 3, and each cleanup writes a line to stderr, as a log
// line would. When ELARNI_LINUX_SUPERVISOR_FIXTURE is "events", it writes one of the tunnel's events between the end
// of its input and what follows, and one more inside the first cleanup. In the mode "late", a stop of the system waits
// only a moment for the owner's.
func TestLinuxSupervisorProcess(t *testing.T) {
	mode := os.Getenv("ELARNI_LINUX_SUPERVISOR_FIXTURE")
	if mode == "" {
		return
	}
	calls := os.NewFile(3, "calls")
	syscall.CloseOnExec(3)
	if mode == "late" {
		linuxStopWait = 100 * time.Millisecond
	}
	var writes atomic.Int64
	event := func() {
		for before := writes.Load(); mode == "events" && writes.Load() == before; {
			time.Sleep(time.Millisecond)
		}
	}
	var first sync.Once
	f := newLinuxSupervisorFixture(t, mode)
	f.host.cleanup = func(network linuxNetwork) error {
		first.Do(event)
		fmt.Fprintln(os.Stderr, "cleaning up")
		fmt.Fprintln(calls, "cleanup", network.Name)
		return nil
	}
	f.host.forget = func(network linuxNetwork) { fmt.Fprintln(calls, "forget", network.Name) }
	f.host.worker = func(events func(linuxReply)) (*linuxChild, error) {
		return startLinuxChild(exec.Command(os.Args[0], "-test.run=^TestLinuxGoneWorker$"), events)
	}
	var writer sync.Mutex
	ctx, cancel := linuxHelperContext()
	defer cancel()
	commands, ended := linuxCommands(ctx, os.Stdin)
	closed := make(chan struct{})
	go func() { <-ended; event(); close(closed) }()
	os.Exit(superviseLinuxTunnels(ctx, commands, closed, func(reply linuxReply) error {
		writer.Lock()
		defer writer.Unlock()
		defer writes.Add(1)
		return linuxWriteFrame(os.Stdout, reply)
	}, os.Getuid(), f.host))
}

// Its worker, which answers each command and, in the mode "events", sends a log line every few milliseconds.
func TestLinuxGoneWorker(t *testing.T) {
	mode := os.Getenv("ELARNI_LINUX_SUPERVISOR_FIXTURE")
	if mode == "" {
		return
	}
	ctx, cancel := linuxHelperContext()
	defer cancel()
	context.AfterFunc(ctx, func() { os.Exit(1) })
	var writer sync.Mutex
	send := func(reply linuxReply) {
		writer.Lock()
		defer writer.Unlock()
		if linuxWriteFrame(os.Stdout, reply) != nil {
			os.Exit(1)
		}
	}
	for input := bufio.NewReader(os.Stdin); ; {
		command, err := linuxReadCommand(input)
		if err != nil {
			os.Exit(0)
		}
		send(linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: command.Network.Name}})
		if command.Action == "start" && mode == "events" {
			go func() {
				for ; ; time.Sleep(2 * time.Millisecond) {
					send(linuxReply{vpnReplyBase: vpnReplyBase{Logs: []xray.LogEntry{{Seq: 1, Level: "info", Text: "fixture"}}}})
				}
			}()
		}
	}
}

// goneApp starts this test binary as a root process of the tunnel, whose output and stderr nothing reads any more
// once gone is called.
func goneApp(t *testing.T, test, mode string) (command *exec.Cmd, input io.WriteCloser, output *os.File, calls *os.File, gone func()) {
	t.Helper()
	pipe := func() (*os.File, *os.File) {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { read.Close(); write.Close() })
		return read, write
	}
	output, stdout := pipe()
	diagnostics, stderr := pipe()
	calls, called := pipe()
	command = exec.Command(os.Args[0], "-test.run=^"+test+"$")
	// Its temporary folder is in this test's: it ends by os.Exit, without its own cleanup.
	command.Env = append(os.Environ(), "ELARNI_LINUX_SUPERVISOR_FIXTURE="+mode, "GOTMPDIR="+t.TempDir())
	command.Stdout, command.Stderr, command.ExtraFiles = stdout, stderr, []*os.File{called}
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // For the test that signals it with its worker.
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill() })
	stdout.Close()
	stderr.Close()
	called.Close()
	return command, input, output, calls, func() { output.Close(); diagnostics.Close() }
}

// Regression: a reply or an event for an app that was gone ended the root supervisor by SIGPIPE, before or inside
// its cleanup. After a quit during a reload that took longer than the app waits, the kill switch stayed; with the
// setting off, the DNS redirect did.
func TestLinuxSupervisorCleansUpForAGoneApp(t *testing.T) {
	const cleaned = "cleanup rv000000000001 cleanup rv000000000001 forget rv000000000001"
	for name, test := range map[string]struct {
		mode  string // of the fixture
		block bool
		quit  bool // the app quits during a reload; otherwise it dies
		calls string
	}{
		"quit during a reload":             {"run", true, true, cleaned},
		"quit during a reload, no block":   {"run", false, true, cleaned},
		"lost app during events":           {"events", true, false, ""},
		"lost app during events, no block": {"events", false, false, cleaned},
	} {
		t.Run(name, func(t *testing.T) {
			supervisor, input, output, calls, gone := goneApp(t, "TestLinuxSupervisorProcess", test.mode)
			request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: test.block}}
			write := func(command linuxCommand) {
				if err := linuxWriteCommand(input, command); err != nil {
					t.Fatal(err)
				}
			}
			write(linuxCommand{Action: "start", Request: request})
			var reply linuxReply
			for !reply.Ready {
				reply = linuxReply{}
				if err := linuxReadFrame(output, &reply); err != nil {
					t.Fatal(err)
				}
			}
			// The reply to a reload that outlasts the app finds no reader.
			gone()
			if test.quit {
				write(linuxCommand{Action: "reload", Request: request})
				write(linuxCommand{Action: "stop", Release: true})
			}
			input.Close()
			called, err := io.ReadAll(calls)
			if err != nil {
				t.Fatal(err)
			}
			if _ = supervisor.Wait(); !supervisor.ProcessState.Exited() {
				t.Errorf("the supervisor ended by %v", supervisor.ProcessState)
			}
			if got := strings.Join(strings.Fields(string(called)), " "); got != test.calls {
				t.Errorf("host calls %q, want %q", got, test.calls)
			}
		})
	}
}

// Regression: Ctrl+C in the terminal of a daemon, that terminal's end, and the SIGTERM of a service manager, a logout or
// a shutdown ended the helper before the daemon could ask it to lift the kill switch: the machine stayed without a
// network. A daemon that never asks is a lost one: the helper ends all the same, and the kill switch stays.
func TestLinuxSupervisorWaitsForItsDaemonsStop(t *testing.T) {
	for name, test := range map[string]struct {
		mode  string // of the fixture
		sent  []syscall.Signal
		asks  bool
		calls string
	}{
		"terminal":           {"run", []syscall.Signal{syscall.SIGINT, syscall.SIGHUP}, true, "cleanup rv000000000001 cleanup rv000000000001 forget rv000000000001"},
		"service or logout":  {"run", []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP}, true, "cleanup rv000000000001 cleanup rv000000000001 forget rv000000000001"},
		"daemon never comes": {"late", []syscall.Signal{syscall.SIGTERM}, false, ""},
	} {
		t.Run(name, func(t *testing.T) {
			supervisor, input, output, calls, _ := goneApp(t, "TestLinuxSupervisorProcess", test.mode)
			request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}
			ask := func(command linuxCommand) {
				t.Helper()
				if err := linuxWriteCommand(input, command); err != nil {
					t.Fatal(err)
				}
				for reply := (linuxReply{}); !reply.Ready; {
					if err := linuxReadFrame(output, &reply); err != nil {
						t.Fatal(command.Action, err)
					}
				}
			}
			ask(linuxCommand{Action: "start", Request: request})
			for _, sent := range test.sent {
				if err := syscall.Kill(-supervisor.Process.Pid, sent); err != nil {
					t.Fatal(err)
				}
			}
			if test.asks {
				ask(linuxCommand{Action: "reload", Request: request})
				if err := linuxWriteCommand(input, linuxCommand{Action: "stop", Release: true}); err != nil {
					t.Fatal(err)
				}
				input.Close()
			}
			called, err := io.ReadAll(calls)
			if err != nil {
				t.Fatal(err)
			}
			if _ = supervisor.Wait(); !supervisor.ProcessState.Exited() {
				t.Errorf("the supervisor ended by %v", supervisor.ProcessState)
			}
			if got := strings.Join(strings.Fields(string(called)), " "); got != test.calls {
				t.Errorf("host calls %q, want %q", got, test.calls)
			}
		})
	}
}

// The core with a tunnel waits for its daemon's stop as its helper does; one without a tunnel, or whose tunnel is
// stopped, ends with the signal.
func TestLinuxCoreOutlivesAStopOnlyWithATunnel(t *testing.T) {
	if step := os.Getenv("ELARNI_LINUX_STOP_FIXTURE"); step != "" {
		if step != "no tunnel" {
			linuxBroker.giveBack = outliveStop(func() { os.Exit(1) })
		}
		if step == "stopped tunnel" {
			_ = platformStop()
		}
		if step == "late daemon" {
			linuxStopWait = 100 * time.Millisecond
		}
		fmt.Println("up")
		_, _ = io.Copy(io.Discard, os.Stdin)
		fmt.Println("input ended")
		os.Exit(0)
	}
	for step, want := range map[string]string{
		"no tunnel":      "up, signal: terminated",
		"stopped tunnel": "up, signal: terminated",
		"tunnel":         "up input ended, exit status 0",
		"late daemon":    "up, exit status 1",
	} {
		t.Run(step, func(t *testing.T) {
			core := exec.Command(os.Args[0], "-test.run=^TestLinuxCoreOutlivesAStopOnlyWithATunnel$")
			core.Env = append(os.Environ(), "ELARNI_LINUX_STOP_FIXTURE="+step)
			input, err := core.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			output, err := core.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := core.Start(); err != nil {
				t.Fatal(err)
			}
			defer core.Process.Kill()
			lines := bufio.NewScanner(output)
			lines.Scan()
			said := lines.Text()
			if err := core.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if step == "tunnel" {
				input.Close()
			}
			for lines.Scan() {
				said += " " + lines.Text()
			}
			_ = core.Wait()
			if got := said + ", " + core.ProcessState.String(); got != want {
				t.Errorf("%q, want %q", got, want)
			}
		})
	}
}

// Regression: only a failed reply of the supervisor's own ended it. After an event, or the reply to a switch, that
// found no reader it kept the tunnel and the machine's tunnel lock for as long as its input stayed open.
func TestLinuxSupervisorEndsWithItsReader(t *testing.T) {
	for name, test := range map[string]struct {
		mode   string // of the worker
		unread func(linuxReply) bool
		order  []linuxCommand // after the start
	}{
		"event":  {"events", func(reply linuxReply) bool { return len(reply.Logs) > 0 }, nil},
		"switch": {"run", func(reply linuxReply) bool { return reply.Switched }, []linuxCommand{{Action: "switch", Request: vpnRequest{Config: linuxConfigFixture}}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, test.mode)
			f.host.quitWait = time.Millisecond // The input stays open.
			answer := f.send
			f.send = func(reply linuxReply) error {
				if test.unread(reply) {
					return syscall.EPIPE
				}
				return answer(reply)
			}
			f.start(context.Background())
			f.order("start", linuxCommand{Action: "start", Request: vpnRequest{Config: linuxConfigFixture}})
			for _, command := range test.order {
				f.order(command.Action, command)
			}
			f.exit()
			select {
			case <-(<-f.workers).done:
			default:
				t.Error("the worker was left running")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if len(f.recorded) != 0 || f.locked() {
				t.Errorf("networks left %v, tunnel lock held %v", f.recorded, f.locked())
			}
		})
	}
}

// Regression: a quit's stop that the supervisor had not read yet when its reply to the app failed was lost, and the
// kill switch stayed. Without that stop, the end of the input is an app that died: it stays.
func TestLinuxSupervisorReadsTheQuitBehindAFailedReply(t *testing.T) {
	quit, held := linuxCommand{Action: "stop", Release: true}, linuxCommand{Action: "stop", Hold: true, Release: true}
	lifted := []string{"cleanup rv000000000001", "cleanup rv000000000001", "forget rv000000000001"}
	for name, test := range map[string]struct {
		unread []linuxCommand
		calls  []string
	}{
		"quit":                        {[]linuxCommand{quit}, lifted},
		"quit behind another command": {[]linuxCommand{{Action: "control", Method: "readConnections"}, quit}, lifted},
		"held":                        {[]linuxCommand{held}, nil},
		"lost app":                    {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLinuxSupervisorFixture(t, "run")
			answer, failed := f.send, make(chan struct{})
			f.send = func(reply linuxReply) error {
				if reply.Error == "" {
					return answer(reply)
				}
				close(failed)
				return syscall.EPIPE
			}
			f.start(context.Background())
			request := vpnRequest{Config: linuxConfigFixture, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}
			f.step("start", linuxCommand{Action: "start", Request: request}, true, "reserve rv000000000001")
			request.MemoryLimitMB = 1 // Its reload is refused.
			f.order("reload", linuxCommand{Action: "reload", Request: request})
			<-failed
			select {
			case <-f.done:
				t.Fatal("the supervisor ended before its input did")
			case <-time.After(50 * time.Millisecond): // The input's reader is this much behind.
			}
			for _, command := range test.unread {
				f.order(command.Action, command)
			}
			close(f.closed)
			f.exit()
			f.want("end", test.calls...)
		})
	}
}

// The worker cleans up for a supervisor that is gone, so its reply to one must not end it either.
func TestLinuxWorkerOutlivesItsSupervisor(t *testing.T) {
	if os.Getenv("ELARNI_LINUX_SUPERVISOR_FIXTURE") != "" {
		os.Exit(linuxWorker(context.Background(), os.Stdin, os.Stdout))
	}
	worker, input, _, _, gone := goneApp(t, "TestLinuxWorkerOutlivesItsSupervisor", "worker")
	gone()
	// Group checks without a policy are refused with a reply. With Block traffic without VPN the worker leaves the network alone.
	if err := linuxWriteCommand(input, linuxCommand{Action: "start",
		Network: linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52562ee1, DNSPort: 35123},
		Request: vpnRequest{Config: linuxConfigFixture, PolicyFallback: &xray.PolicyFallbackSpec{}, RoutePolicy: &share.WindowsRoutePolicy{IncludedRoutes: []string{"0.0.0.0/0"}, BlockWithoutVPN: true}}}); err != nil {
		t.Fatal(err)
	}
	if _ = worker.Wait(); !worker.ProcessState.Exited() {
		t.Errorf("the worker ended by %v", worker.ProcessState)
	}
}
