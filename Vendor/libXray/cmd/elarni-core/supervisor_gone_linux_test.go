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
// of its input and what follows, and one more inside the first cleanup.
func TestLinuxSupervisorProcess(t *testing.T) {
	mode := os.Getenv("ELARNI_LINUX_SUPERVISOR_FIXTURE")
	if mode == "" {
		return
	}
	calls := os.NewFile(3, "calls")
	syscall.CloseOnExec(3)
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
	commands, ended := linuxCommands(context.Background(), os.Stdin)
	closed := make(chan struct{})
	go func() { <-ended; event(); close(closed) }()
	os.Exit(superviseLinuxTunnels(context.Background(), commands, closed, func(reply linuxReply) error {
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
	command.Env = append(os.Environ(), "ELARNI_LINUX_SUPERVISOR_FIXTURE="+mode)
	command.Stdout, command.Stderr, command.ExtraFiles = stdout, stderr, []*os.File{called}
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
