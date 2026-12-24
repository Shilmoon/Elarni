//go:build linux

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestLinuxProbeProcessFixture is one of the processes of the test below: the core that starts the
// supervisor, the supervisor's probe service, a probe child, and a core that asks for a probe.
func TestLinuxProbeProcessFixture(t *testing.T) {
	linuxProbeRoot = os.Getenv("ELARNI_PROBE_ROOT")
	switch os.Getenv("ELARNI_PROBE_ROLE") {
	case "core":
		supervisor := exec.Command(os.Args[0], os.Args[1:]...)
		supervisor.Env = append(os.Environ(), "ELARNI_PROBE_ROLE=supervisor")
		supervisor.Stdin, supervisor.Stdout, supervisor.Stderr = os.Stdin, os.Stdout, os.Stderr
		if supervisor.Run() != nil {
			os.Exit(1)
		}
	case "supervisor":
		var mark uint32
		fmt.Sscan(os.Getenv("ELARNI_PROBE_MARK"), &mark)
		stop, err := startLinuxProbeServer(context.Background(), 0, linuxProbeAppOf(os.Getppid()), os.Getenv("ELARNI_PROBE_CHILD"),
			func() uint32 { return mark })
		if err != nil {
			os.Exit(1)
		}
		fmt.Println("ready")
		_, _ = io.Copy(io.Discard, os.Stdin)
		stop()
	case "child":
		os.Exit(linuxProbeChild(context.Background(), os.Stdin, os.Stdout))
	case "ask":
		data, err := linuxPingEndpoint(json.RawMessage(os.Getenv("ELARNI_PROBE_PAYLOAD")))
		fmt.Println("answer", data, err)
	default:
		return
	}
	os.Exit(0)
}

// A stopped core keeps its supervisor after the app is killed, and another program can then get the
// app's process ID: the start time tells the two apart.
func TestLinuxProbeAppIsNotALaterProcessWithItsID(t *testing.T) {
	app := linuxProbeAppOf(os.Getpid())
	if app.process != os.Getppid() || app.started == 0 || !app.serves(os.Getpid()) {
		t.Fatalf("this process's own app: %+v", app)
	}
	app.started--
	if app.serves(os.Getpid()) {
		t.Fatal("a later process with the app's ID was taken for the app")
	}
}

// The probe service opens connections past the tunnel and its kill switch, so it serves the cores
// of the app that started the supervisor and no other program of the account. Another program gets
// what it can reach itself: here, nothing.
func TestLinuxProbesServeOnlyTheAppInANamespace(t *testing.T) {
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("a private network namespace needs root:", err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil || netlink.LinkSetUp(lo) != nil {
		t.Fatal("loopback:", err)
	}
	network, err := reserveLinuxNetwork()
	if errors.Is(err, errLinuxFirewallUnavailable) {
		t.Skip("nftables is not installed")
	} else if err != nil {
		t.Fatal(err)
	}
	defer network.cleanup()
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	open, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	// The kill switch, on loopback too: only the tunnel's mark reaches the server.
	if err := nft(fmt.Sprintf("add chain inet %s guard { type filter hook output priority 0; policy accept; }\n"+
		"add rule inet %s guard meta mark != %d tcp dport %d drop\n", network.Name, network.Name, network.Mark,
		netip.MustParseAddrPort(server.Addr().String()).Port())); err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	// The service starts its executable with --linux-probe, which a test binary does not know.
	child := filepath.Join(directory, "child")
	if err := os.WriteFile(child, []byte("#!/bin/sh\nELARNI_PROBE_ROLE=child exec '"+os.Args[0]+"' -test.run='^TestLinuxProbeProcessFixture$'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	port := netip.MustParseAddrPort(server.Addr().String()).Port()
	process := func(role string, command ...string) *exec.Cmd {
		arguments := append(command, os.Args[0], "-test.run=^TestLinuxProbeProcessFixture$")
		started := exec.Command(arguments[0], arguments[1:]...)
		started.Env = append(os.Environ(), "ELARNI_PROBE_ROLE="+role, "ELARNI_PROBE_ROOT="+filepath.Join(directory, "probes"),
			"ELARNI_PROBE_CHILD="+child, fmt.Sprintf("ELARNI_PROBE_MARK=%d", network.Mark))
		return started
	}
	// This test is the app.
	core := process("core")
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
	defer func() { input.Close(); _ = core.Wait() }()
	if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("the probe service did not start: %q, %v", line, err)
	}
	ask := func(port uint16, command ...string) string {
		asking := process("ask", command...)
		asking.Env = append(asking.Env, fmt.Sprintf(`ELARNI_PROBE_PAYLOAD={"address":"127.0.0.1","port":%d,"timeout":1}`, port))
		answer, err := asking.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(answer))
	}
	if answer := ask(port); !strings.HasPrefix(answer, "answer map[delay:") {
		t.Fatalf("the app's own probe: %q", answer)
	}
	// The same program, started by another one: it probes by itself.
	another := []string{"/bin/sh", "-c", `"$0" "$@"; exit $?`}
	if answer := ask(port, another...); answer != "answer <nil> ping_failed" {
		t.Fatalf("another program's probe went around the kill switch: %q", answer)
	}
	if answer := ask(netip.MustParseAddrPort(open.Addr().String()).Port(), another...); !strings.HasPrefix(answer, "answer map[delay:") {
		t.Fatalf("another program's probe of what it can reach: %q", answer)
	}
	if answer := ask(port); !strings.HasPrefix(answer, "answer map[delay:") {
		t.Fatalf("the app's probe after a refusal: %q", answer)
	}
}
