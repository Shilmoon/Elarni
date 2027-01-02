//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/libxray/xray"
	"golang.org/x/sys/unix"
)

const serviceHelperFixture = linuxHelperRoot + "/0123456789abcdef/elarni-core"

// Root starts what the unit's ExecStart line names for every listed account, so only the text
// Elarni writes may parse.
func TestLinuxServiceUnitAcceptsOnlyItsOwnText(t *testing.T) {
	for _, service := range []linuxService{
		{helper: debCore, users: []int{1000}},
		{helper: serviceHelperFixture, users: []int{1001, 1000, 4294967294}},
	} {
		parsed, err := parseLinuxService(service.serviceUnit())
		if err != nil || parsed.helper != service.helper || fmt.Sprint(parsed.users) != fmt.Sprint(service.users) {
			t.Fatalf("%+v came back as %+v (%v)", service, parsed, err)
		}
	}
	users := func(count int) string {
		list := make([]string, count)
		for index := range list {
			list[index] = strconv.Itoa(1000 + index)
		}
		return strings.Join(list, ",")
	}
	if _, err := parseLinuxService(linuxService{helper: debCore}.serviceUnit()); err == nil {
		t.Fatal("a unit without users parsed")
	}
	unit := linuxService{helper: serviceHelperFixture, users: []int{1000}}.serviceUnit()
	if parsed, err := parseLinuxService(strings.Replace(unit, " 1000\n", " "+users(32)+"\n", 1)); err != nil || len(parsed.users) != 32 {
		t.Fatalf("32 users were refused: %v", err)
	}
	execStart := "ExecStart=" + serviceHelperFixture + " --linux-broker 1000\n"
	for name, text := range map[string]string{
		"a helper in the user's home": strings.Replace(unit, serviceHelperFixture, "/home/user/elarni/elarni-core", 1),
		"an uppercase digest":         strings.Replace(unit, "0123456789abcdef", "0123456789ABCDEF", 1),
		"a short digest":              strings.Replace(unit, "0123456789abcdef", "0123", 1),
		"a nested helper":             strings.Replace(unit, "0123456789abcdef", "0123456789abcdef/x", 1),
		"another program":             strings.Replace(unit, "/elarni-core ", "/elarni-cli ", 1),
		"uid 0":                       strings.Replace(unit, " 1000\n", " 0\n", 1),
		"uid -1":                      strings.Replace(unit, " 1000\n", " 4294967295\n", 1),
		"a duplicate user":            strings.Replace(unit, " 1000\n", " 1000,1001,1000\n", 1),
		"33 users":                    strings.Replace(unit, " 1000\n", " "+users(33)+"\n", 1),
		"a leading zero":              strings.Replace(unit, " 1000\n", " 01000\n", 1),
		"a sign":                      strings.Replace(unit, " 1000\n", " +1000\n", 1),
		"an empty list":               strings.Replace(unit, " 1000\n", " \n", 1),
		"an empty entry":              strings.Replace(unit, " 1000\n", " 1000,\n", 1),
		"a user name":                 strings.Replace(unit, " 1000\n", " root\n", 1),
		"another argument":            strings.Replace(unit, " 1000\n", " 1000 --linux-supervisor\n", 1),
		"trailing garbage":            unit + "ExecStartPost=/bin/sh -c id\n",
		"another option":              strings.Replace(unit, "[Service]\n", "[Service]\nUser=nobody\n", 1),
		"a foreign ExecStart":         strings.Replace(unit, execStart, "ExecStart=/bin/sh -c id\n", 1),
		"no ExecStart":                strings.Replace(unit, execStart, "", 1),
		"a second ExecStart":          strings.Replace(unit, execStart, execStart+execStart, 1),
		"CRLF line ends":              strings.ReplaceAll(unit, "\n", "\r\n"),
		"nothing":                     "",
	} {
		if text == unit {
			t.Fatalf("%s: the fixture did not change the unit", name)
		}
		if parsed, err := parseLinuxService(text); err == nil {
			t.Fatalf("%s parsed as %+v", name, parsed)
		}
	}
}

func linuxSocketPair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	server, client := os.NewFile(uintptr(fds[0]), "service"), os.NewFile(uintptr(fds[1]), "client")
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

// The account a connection comes from is its principal: only a listed one reaches the supervisor,
// and a refused one gets an answer before anything it sent is read. The units on disk are what an
// administrator approved: a broker whose arguments or socket no longer match them refuses too.
func TestLinuxServiceBrokerAdmitsOnlyListedAccounts(t *testing.T) {
	uid := os.Getuid()
	host, _ := linuxServiceFixtureHost(t)
	listed := linuxService{serviceHelperFixture, []int{4242, uid}}
	for _, test := range []struct {
		name    string
		list    string
		trusted bool
		units   linuxService
		socket  string
		admit   bool
	}{
		{"listed", "4242," + strconv.Itoa(uid), true, listed, linuxServiceSocketText, uid != 0}, // root is never a listed account
		{"unlisted", strconv.Itoa(uid + 1), true, linuxService{serviceHelperFixture, []int{uid + 1}}, linuxServiceSocketText, false},
		{"from an untrusted executable", strconv.Itoa(uid), false, linuxService{serviceHelperFixture, []int{uid}}, linuxServiceSocketText, false},
		{"with a malformed list", strconv.Itoa(uid) + ",x", true, linuxService{serviceHelperFixture, []int{uid}}, linuxServiceSocketText, false},
		{"with a changed socket unit", "4242," + strconv.Itoa(uid), true, listed,
			strings.Replace(linuxServiceSocketText, "MaxConnections=16\n", "MaxConnections=17\n", 1), false},
		{"without a socket unit", "4242," + strconv.Itoa(uid), true, listed, "", false},
		{"with stale arguments", strconv.Itoa(uid), true, listed, linuxServiceSocketText, false},
		{"with arguments the unit no longer has", "4242," + strconv.Itoa(uid), true,
			linuxService{serviceHelperFixture, []int{4242}}, linuxServiceSocketText, false},
		{"for another helper", "4242," + strconv.Itoa(uid), true, linuxService{debCore, listed.users}, linuxServiceSocketText, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			socketUnit := filepath.Join(host.units, linuxServiceSocketUnit)
			_ = os.Remove(socketUnit)
			if test.socket != "" {
				if err := os.WriteFile(socketUnit, []byte(test.socket), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(host.units, linuxServiceUnit), []byte(test.units.serviceUnit()), 0o644); err != nil {
				t.Fatal(err)
			}
			server, client := linuxSocketPair(t)
			if _, err := client.Write([]byte("pending")); err != nil {
				t.Fatal(err)
			}
			owner, core := -1, -1
			current := func(users []int) bool { return host.current(serviceHelperFixture, users) }
			code := linuxServiceBroker(context.Background(), server, server, test.list, test.trusted, current,
				func(_ context.Context, input io.Reader, output io.Writer, uid, process int) int {
					owner, core = uid, process
					if input != io.Reader(server) || output != io.Writer(server) {
						t.Error("the supervisor does not serve the connection")
					}
					return 7
				})
			var reply linuxReply
			if err := linuxReadFrame(client, &reply); err != nil {
				t.Fatal("no frame:", err)
			}
			if test.admit {
				if code != 7 || owner != uid || core != os.Getpid() || reply.Service != "ready" || reply.Error != "" {
					t.Fatalf("exit %d, owner %d, core %d, hello %+v", code, owner, core, reply)
				}
				return
			}
			if code != 1 || owner != -1 || reply.Error != "vpn_service_denied" || reply.Service != "" {
				t.Fatalf("exit %d, owner %d, answer %+v", code, owner, reply)
			}
			pending := make([]byte, 7)
			if _, err := io.ReadFull(server, pending); err != nil || string(pending) != "pending" {
				t.Fatalf("a refused connection's input was read: %q (%v)", pending, err)
			}
		})
	}
	input, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	defer writer.Close()
	var output bytes.Buffer
	entered := false
	if code := linuxServiceBroker(context.Background(), input, &output, strconv.Itoa(uid), true, func([]int) bool { return true },
		func(context.Context, io.Reader, io.Writer, int, int) int { entered = true; return 0 }); code != 1 || entered || output.Len() != 0 {
		t.Fatalf("a pipe got exit %d, supervisor %v, output %q", code, entered, output.String())
	}
}

// What the VPN service answers when the app connects through it.
type serviceAnswer int

const (
	serviceHello serviceAnswer = iota
	serviceDenial
	serviceSilence
	serviceClose
)

func listenLinuxService(t *testing.T, answer serviceAnswer) (string, *atomic.Int32) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	accepted := new(atomic.Int32)
	var mu sync.Mutex
	var connections []net.Conn
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
		mu.Lock()
		for _, connection := range connections {
			connection.Close()
		}
		mu.Unlock()
	})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			switch answer {
			case serviceHello:
				_ = linuxWriteFrame(connection, linuxReply{Service: "ready"})
			case serviceDenial:
				_ = linuxWriteFrame(connection, linuxReply{vpnReplyBase: vpnReplyBase{Error: "vpn_service_denied"}})
			case serviceClose:
				connection.Close()
				continue
			}
			mu.Lock()
			connections = append(connections, connection)
			mu.Unlock()
		}
	}()
	return path, accepted
}

// The service is taken only when its units are Elarni's, admit this account with this build's
// helper and it says hello; everything else leaves the pkexec path as it was.
func TestLinuxServiceClientTakesTheServiceOnlyWhenItFits(t *testing.T) {
	units := t.TempDir()
	unit := filepath.Join(units, linuxServiceUnit)
	socketUnit := filepath.Join(units, linuxServiceSocketUnit)
	write := func(service linuxService) {
		t.Helper()
		if err := os.WriteFile(unit, []byte(service.serviceUnit()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(socketUnit, []byte(linuxServiceSocketText), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name     string
		service  *linuxService
		answer   serviceAnswer
		helper   string
		trusted  bool
		take     bool
		accepted int32
	}{
		{"listed with this build's helper", &linuxService{serviceHelperFixture, []int{4242, 1000}}, serviceHello, serviceHelperFixture, true, true, 1},
		{"with another build's helper", &linuxService{debCore, []int{1000}}, serviceHello, serviceHelperFixture, true, false, 0},
		{"when this build has no helper path", &linuxService{serviceHelperFixture, []int{1000}}, serviceHello, "", true, false, 0},
		{"without a unit", nil, serviceHello, serviceHelperFixture, true, false, 0},
		{"for an unlisted account", &linuxService{serviceHelperFixture, []int{1001}}, serviceHello, serviceHelperFixture, true, false, 0},
		{"with an untrusted helper", &linuxService{serviceHelperFixture, []int{1000}}, serviceHello, serviceHelperFixture, false, false, 0},
		{"when the service refuses", &linuxService{serviceHelperFixture, []int{1000}}, serviceDenial, serviceHelperFixture, true, false, 1},
		{"when the service closes", &linuxService{serviceHelperFixture, []int{1000}}, serviceClose, serviceHelperFixture, true, false, 1},
		{"when no hello comes", &linuxService{serviceHelperFixture, []int{1000}}, serviceSilence, serviceHelperFixture, true, false, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			_ = os.Remove(unit)
			if test.service != nil {
				write(*test.service)
			}
			socket, accepted := listenLinuxService(t, test.answer)
			client := linuxServiceClient{
				unit:       unit,
				socketUnit: socketUnit,
				socket:     socket,
				helper:     func() string { return test.helper },
				trusted:    func(helper string) bool { return test.trusted && helper == serviceHelperFixture },
				wait:       200 * time.Millisecond,
			}
			started := time.Now()
			connection := client.connect(1000)
			if connection != nil {
				connection.Close()
			}
			if (connection != nil) != test.take || accepted.Load() != test.accepted {
				t.Fatalf("took the service: %v, connections %d", connection != nil, accepted.Load())
			}
			if elapsed := time.Since(started); elapsed > 3*time.Second {
				t.Fatalf("the choice took %v", elapsed)
			}
		})
	}
	write(linuxService{serviceHelperFixture, []int{1000}})
	client := linuxServiceClient{unit: unit, socketUnit: socketUnit, socket: filepath.Join(units, "missing"), helper: func() string { return serviceHelperFixture },
		trusted: func(string) bool { return true }, wait: 200 * time.Millisecond}
	if connection := client.connect(1000); connection != nil {
		connection.Close()
		t.Fatal("a missing socket was taken")
	}
	// The socket unit is part of what an administrator approved: a changed one is not dialed.
	for name, text := range map[string]string{
		"without the socket unit":      "",
		"with a changed socket unit":   strings.Replace(linuxServiceSocketText, "MaxConnections=16\n", "MaxConnections=17\n", 1),
		"with a socket unit line more": linuxServiceSocketText + "ExecStartPre=/bin/true\n",
	} {
		_ = os.Remove(socketUnit)
		if text != "" {
			if err := os.WriteFile(socketUnit, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		socket, accepted := listenLinuxService(t, serviceHello)
		client.socket = socket
		connection := client.connect(1000)
		if connection != nil {
			connection.Close()
		}
		if connection != nil || accepted.Load() != 0 {
			t.Fatalf("%s: took the service: %v, connections %d", name, connection != nil, accepted.Load())
		}
	}
}

// A service connection is the supervisor's input and output: requests, replies and events pass as
// over a pkexec child's pipes, and a stop ends the input and waits for the supervisor to close.
func TestLinuxServiceChildCarriesRequestsAndEvents(t *testing.T) {
	server, client := linuxSocketPair(t)
	connection, err := net.FileConn(client)
	if err != nil {
		t.Fatal(err)
	}
	var cleaned atomic.Bool
	go func() {
		defer server.Close()
		command, err := linuxReadCommand(server)
		if err != nil || command.Action != "start" {
			return
		}
		_ = linuxWriteFrame(server, linuxReply{vpnReplyBase: vpnReplyBase{Logs: []xray.LogEntry{{Seq: 1, Level: "info", Text: "fixture"}}}})
		_ = linuxWriteFrame(server, linuxReply{vpnReplyBase: vpnReplyBase{Ready: true, Adapter: command.Network.Name}})
		for {
			if _, err := linuxReadCommand(server); err != nil {
				break
			}
		}
		// The supervisor's cleanup runs between the end of its input and its exit.
		time.Sleep(50 * time.Millisecond)
		cleaned.Store(true)
	}()
	events := make(chan linuxReply, 1)
	child := startLinuxSocketChild(connection.(*net.UnixConn), func(reply linuxReply) { events <- reply })
	reply, err := child.request(linuxCommand{Action: "start", Network: linuxNetwork{Name: "rv000000000001"}}, 10*time.Second)
	if err != nil || !reply.Ready || reply.Adapter != "rv000000000001" || !child.up.Load() {
		t.Fatalf("start answered %+v (%v)", reply, err)
	}
	select {
	case event := <-events:
		if len(event.Logs) != 1 {
			t.Fatalf("event %+v", event)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}
	if err := child.stop(); err != nil || !cleaned.Load() {
		t.Fatalf("stop returned %v before the supervisor closed: %v", err, !cleaned.Load())
	}
	var exit *exec.ExitError
	if child.command != nil || child.exitedWith(&exit) {
		t.Fatal("a service connection reads as a process")
	}
}

func linuxServiceFixtureHost(t *testing.T) (linuxServiceHost, func() []string) {
	t.Helper()
	var mutex sync.Mutex
	var calls []string
	return linuxServiceHost{
		units: t.TempDir(),
		lock:  filepath.Join(t.TempDir(), "lock"),
		systemctl: func(arguments ...string) error {
			mutex.Lock()
			defer mutex.Unlock()
			calls = append(calls, strings.Join(arguments, " "))
			return nil
		},
		trusted: func(string) bool { return true },
	}, func() []string {
		mutex.Lock()
		defer mutex.Unlock()
		taken := calls
		calls = nil
		return taken
	}
}

func readLinuxServiceUnits(t *testing.T, host linuxServiceHost) (string, *linuxService) {
	t.Helper()
	entries, err := os.ReadDir(host.units)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
		if info, err := entry.Info(); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("%s has mode %v (%v)", entry.Name(), info.Mode(), err)
		}
	}
	if len(names) == 0 {
		return "", nil
	}
	if fmt.Sprint(names) != fmt.Sprint([]string{linuxServiceSocketUnit, linuxServiceUnit}) {
		t.Fatalf("the unit directory holds %v", names)
	}
	socket, err := os.ReadFile(filepath.Join(host.units, linuxServiceSocketUnit))
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(filepath.Join(host.units, linuxServiceUnit))
	if err != nil {
		t.Fatal(err)
	}
	service, err := parseLinuxService(string(text))
	if err != nil {
		t.Fatalf("the written unit does not parse: %v\n%s", err, text)
	}
	return string(socket), &service
}

func TestLinuxServiceAddsAndRemovesAccounts(t *testing.T) {
	host, calls := linuxServiceFixtureHost(t)
	newer := linuxHelperRoot + "/fedcba9876543210/elarni-core"
	want := func(stage string, helper string, users []int, expected ...string) {
		t.Helper()
		socket, service := readLinuxServiceUnits(t, host)
		if got := calls(); fmt.Sprint(got) != fmt.Sprint(expected) {
			t.Fatalf("%s: systemctl %q, want %q", stage, got, expected)
		}
		if helper == "" {
			if service != nil {
				t.Fatalf("%s: units left: %+v", stage, service)
			}
			return
		}
		if service == nil || service.helper != helper || fmt.Sprint(service.users) != fmt.Sprint(users) {
			t.Fatalf("%s: unit %+v, want %s %v", stage, service, helper, users)
		}
		for _, line := range []string{"ListenStream=/run/elarni-vpn.sock\n", "SocketMode=0666\n", "Accept=yes\n", "MaxConnections=16\n", "WantedBy=sockets.target\n"} {
			if !strings.Contains(socket, line) {
				t.Fatalf("%s: the socket unit lacks %q:\n%s", stage, line, socket)
			}
		}
	}
	enable := []string{"daemon-reload", "enable --now " + linuxServiceSocketUnit}

	if err := host.change(true, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("add", serviceHelperFixture, []int{1000}, enable...)
	if err := host.change(true, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("add again", serviceHelperFixture, []int{1000}, enable...)
	if err := host.change(true, 1001, newer); err != nil {
		t.Fatal(err)
	}
	want("add from a newer build", newer, []int{1000, 1001}, enable...)
	if err := host.change(false, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("remove one", newer, []int{1001}, "daemon-reload")
	if err := host.change(false, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("remove an unlisted account", newer, []int{1001}, "daemon-reload")
	if err := host.change(false, 1001, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("remove the last", "", nil, "disable --now "+linuxServiceSocketUnit, "daemon-reload")

	for name, helper := range map[string]string{"a user's bundle": "/home/user/elarni/elarni-core", "a relative path": "elarni-core"} {
		if err := host.change(true, 1000, helper); err == nil || err.Error() != "vpn_service_unsupported" {
			t.Fatalf("%s was accepted: %v", name, err)
		}
		want(name, "", nil)
	}
	host.trusted = func(string) bool { return false }
	if err := host.change(true, 1000, serviceHelperFixture); err == nil || err.Error() != "vpn_service_unsupported" {
		t.Fatalf("an untrusted helper was accepted: %v", err)
	}
	want("an untrusted helper", "", nil)
	host.trusted = func(string) bool { return true }
	if err := host.change(true, 0, serviceHelperFixture); err == nil {
		t.Fatal("root was listed")
	}
	want("root", "", nil)

	// A unit that does not parse lists nobody: add replaces it, remove deletes it.
	garbage := []byte("[Service]\nExecStart=/bin/sh -c id\n")
	for _, name := range []string{linuxServiceSocketUnit, linuxServiceUnit} {
		if err := os.WriteFile(filepath.Join(host.units, name), garbage, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.change(true, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("replace a foreign unit", serviceHelperFixture, []int{1000}, enable...)
	if err := os.WriteFile(filepath.Join(host.units, linuxServiceUnit), garbage, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := host.change(false, 1000, serviceHelperFixture); err != nil {
		t.Fatal(err)
	}
	want("delete a foreign unit", "", nil, "disable --now "+linuxServiceSocketUnit, "daemon-reload")

	// The 33rd account is refused and the 32 keep their unit.
	for uid := 1000; uid < 1000+linuxServiceMaxUsers; uid++ {
		if err := host.change(true, uid, serviceHelperFixture); err != nil {
			t.Fatal(err)
		}
	}
	calls()
	if err := host.change(true, 2000, serviceHelperFixture); err == nil {
		t.Fatal("a 33rd account was listed")
	}
	if _, service := readLinuxServiceUnits(t, host); service == nil || len(service.users) != linuxServiceMaxUsers || slices.Contains(service.users, 2000) {
		t.Fatalf("the full unit changed: %+v", service)
	}
}

// A portable build's update installs a new helper and removes the old one: the unit follows it,
// so the next connect stays without a prompt.
func TestLinuxHelperInstallRepointsTheService(t *testing.T) {
	host, calls := linuxServiceFixtureHost(t)
	newer := linuxHelperRoot + "/fedcba9876543210/elarni-core"
	if err := host.repoint(newer); err != nil {
		t.Fatal(err)
	}
	if _, service := readLinuxServiceUnits(t, host); service != nil || len(calls()) != 0 {
		t.Fatal("a missing unit was written")
	}
	for _, uid := range []int{1000, 1001} {
		if err := host.change(true, uid, serviceHelperFixture); err != nil {
			t.Fatal(err)
		}
	}
	calls()
	if err := host.repoint(newer); err != nil {
		t.Fatal(err)
	}
	if _, service := readLinuxServiceUnits(t, host); service == nil || service.helper != newer || fmt.Sprint(service.users) != "[1000 1001]" {
		t.Fatalf("the unit was not re-pointed: %+v", service)
	}
	if got := calls(); fmt.Sprint(got) != "[daemon-reload]" {
		t.Fatalf("systemctl %q", got)
	}
	garbage := []byte("[Service]\nExecStart=/bin/sh -c id\n")
	path := filepath.Join(host.units, linuxServiceUnit)
	if err := os.WriteFile(path, garbage, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := host.repoint(newer); err != nil {
		t.Fatal(err)
	}
	if text, _ := os.ReadFile(path); !bytes.Equal(text, garbage) || len(calls()) != 0 {
		t.Fatalf("a foreign unit was rewritten:\n%s", text)
	}
}

// The supervisor the VPN service starts is a --linux-broker process. Its tunnel's record must be a
// live supervisor's: the next supervisor, or a guard clear, releases what a dead one left, and
// would take down a running tunnel's routes and kill switch.
func TestLinuxServiceSupervisorKeepsItsNetwork(t *testing.T) {
	live := exec.Command("sh", "-c", "sleep 30; true", "--linux-broker", "1000")
	if err := live.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { live.Process.Kill(); live.Wait() })
	// Start can return before the new program's arguments are in /proc.
	for deadline := time.Now().Add(5 * time.Second); !linuxSupervisorAlive(live.Process.Pid); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a service supervisor is not taken for a live supervisor")
		}
	}
	directory := t.TempDir()
	network := linuxNetwork{Name: "rv000000000001", Table: 12001, Priority: 12001, Mark: 0x52562ee1, DNSPort: 35123}
	data, err := json.Marshal(linuxNetworkRecord{network, live.Process.Pid})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, network.Name+".json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	reapLinuxNetworks(directory, func(network linuxNetwork) error {
		t.Errorf("released the network of a live service supervisor: %s", network.Name)
		return nil
	})
	if left, found := deadLinuxNetwork(directory); found {
		t.Errorf("a live service supervisor's network was taken for a dead one's: %s", left.Name)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 1 {
		t.Fatalf("remaining records: %v %v", entries, err)
	}
	if !linuxSupervisorRunning() {
		t.Error("no supervisor found while a service supervisor runs")
	}
	// A quit waits for that supervisor to end only as root, which can clear the guard without an approval.
	if got, root := guardOwnerEnds(), os.Geteuid() == 0; got != root {
		t.Fatalf("guardOwnerEnds() = %v, root %v", got, root)
	}
}

// Root processes change the units one at a time: a change or a helper update that starts while
// another holds the lock reads and writes nothing until it is released.
func TestLinuxServiceChangesWaitForTheLock(t *testing.T) {
	newer := linuxHelperRoot + "/fedcba9876543210/elarni-core"
	for _, test := range []struct {
		name   string
		run    func(linuxServiceHost) error
		helper string
		users  []int
		calls  []string
	}{
		{"add", func(host linuxServiceHost) error { return host.change(true, 1001, serviceHelperFixture) },
			serviceHelperFixture, []int{1000, 1001}, []string{"daemon-reload", "enable --now " + linuxServiceSocketUnit}},
		{"remove", func(host linuxServiceHost) error { return host.change(false, 1000, serviceHelperFixture) },
			"", nil, []string{"disable --now " + linuxServiceSocketUnit, "daemon-reload"}},
		{"repoint", func(host linuxServiceHost) error { return host.repoint(newer) },
			newer, []int{1000}, []string{"daemon-reload"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			host, calls := linuxServiceFixtureHost(t)
			if err := host.change(true, 1000, serviceHelperFixture); err != nil {
				t.Fatal(err)
			}
			calls()
			held, err := os.OpenFile(host.lock, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			if err := unix.Flock(int(held.Fd()), unix.LOCK_EX); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- test.run(host) }()
			select {
			case err := <-done:
				t.Fatalf("finished while another root process held the lock: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			if _, service := readLinuxServiceUnits(t, host); service == nil || service.helper != serviceHelperFixture ||
				fmt.Sprint(service.users) != "[1000]" || len(calls()) != 0 {
				t.Fatalf("the units changed under the lock: %+v", service)
			}
			held.Close()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("still waiting after the lock was released")
			}
			_, service := readLinuxServiceUnits(t, host)
			if test.helper == "" && service != nil || test.helper != "" && (service == nil || service.helper != test.helper ||
				fmt.Sprint(service.users) != fmt.Sprint(test.users)) {
				t.Fatalf("unit %+v, want %s %v", service, test.helper, test.users)
			}
			if got := calls(); fmt.Sprint(got) != fmt.Sprint(test.calls) {
				t.Fatalf("systemctl %q, want %q", got, test.calls)
			}
		})
	}
}

// Two listed accounts turning the setting off at once both end up unlisted: neither writes back a
// list it read before the other's removal.
func TestLinuxServiceConcurrentRemovalsUnlistBoth(t *testing.T) {
	for round := range 50 {
		host, _ := linuxServiceFixtureHost(t)
		for _, uid := range []int{1000, 1001} {
			if err := host.change(true, uid, serviceHelperFixture); err != nil {
				t.Fatal(err)
			}
		}
		host.systemctl = func(...string) error { time.Sleep(time.Millisecond); return nil }
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, uid := range []int{1000, 1001} {
			go func() { <-start; results <- host.change(false, uid, serviceHelperFixture) }()
		}
		close(start)
		for range 2 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		entries, err := os.ReadDir(host.units)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			service, _ := host.read()
			t.Fatalf("round %d: %d unit files left, listing %v", round, len(entries), service.users)
		}
	}
}

// Turning the setting on asks once: through this build's root-owned helper when it has one, and
// otherwise through the installer, which installs the helper as root behind the same prompt.
func TestLinuxServiceSettingAsksOnce(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "elarni-core")
	if err := os.WriteFile(executable, []byte("portable core fixture"), 0o755); err != nil {
		t.Fatal(err)
	}
	digest, err := fileDigest(executable)
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(helperDirectory(linuxHelperRoot, digest), "elarni-core")
	var elevations [][]string
	installed := false
	original := linuxElevate
	t.Cleanup(func() { linuxElevate = original })
	linuxElevate = func(_ string, arguments ...string) error {
		elevations = append(elevations, arguments)
		// Whatever pkexec ran as root installed this build's helper.
		installed = true
		return nil
	}
	helperTrusted := func(path string) bool { return installed && path == helper }
	for _, test := range []struct {
		name      string
		installed bool
		program   string
	}{
		{"from a fresh portable build", false, executable},
		{"with the helper installed", true, helper},
	} {
		elevations, installed = nil, test.installed
		if err := elevateLinuxChange(executable, "--vpn-service", "add", helperTrusted); err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if want := [][]string{{test.program, "--vpn-service", "add"}}; fmt.Sprint(elevations) != fmt.Sprint(want) {
			t.Fatalf("%s: elevations %q, want %q", test.name, elevations, want)
		}
	}
}

// Connect takes the VPN service when it admits this build, and asks pkexec otherwise. Installing
// the helper on the pkexec path may point the service at this build: it is then taken, not a
// second prompt for the supervisor.
// A running tunnel holds linuxVPNLock for as long as it runs; the service's changes must not wait for it.
func TestLinuxServiceLockIsNotTheTunnelLock(t *testing.T) {
	if linuxServiceLock == linuxVPNLock {
		t.Fatalf("the VPN service changes wait for the tunnel lock %s", linuxVPNLock)
	}
}

func TestLinuxSupervisorChoiceTakesTheServiceAfterAnInstall(t *testing.T) {
	_, client := linuxSocketPair(t)
	file, err := net.FileConn(client)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	connection := file.(*net.UnixConn)
	const executable = "/home/user/elarni/elarni-core"
	for _, test := range []struct {
		name            string
		before, after   bool // the service admits this build before, and after, the helper install
		fresh           bool // the helper is installed by this start
		service         bool
		dials, installs int
	}{
		{"listed", true, true, true, true, 1, 0},
		{"listed by the install", false, true, true, true, 2, 1},
		{"not listed", false, false, true, false, 2, 1},
		// Without an install nothing could have changed: no second try, no second wait.
		{"not listed, helper already installed", false, true, false, false, 1, 1},
	} {
		dials, installs := 0, 0
		connect := func(path string) *net.UnixConn {
			dials++
			if path != executable || !test.before && (installs == 0 || !test.after) {
				return nil
			}
			return connection
		}
		install := func(path string) (string, bool, error) {
			installs++
			return serviceHelperFixture, test.fresh, nil
		}
		service, command, err := chooseLinuxSupervisor(executable, connect, install)
		if err != nil || (service != nil) != test.service || (command != nil) == test.service || dials != test.dials || installs != test.installs {
			t.Fatalf("%s: service %v, command %v (%v), dials %d, installs %d", test.name, service != nil, command, err, dials, installs)
		}
		if command != nil && fmt.Sprint(command.Args[1:]) != fmt.Sprint([]string{serviceHelperFixture, "--linux-supervisor"}) {
			t.Fatalf("%s: pkexec runs %q", test.name, command.Args)
		}
	}
	failed := func(string) (string, bool, error) { return "", false, fmt.Errorf("elevation_denied") }
	if service, command, err := chooseLinuxSupervisor(executable, func(string) *net.UnixConn { return nil }, failed); err == nil ||
		err.Error() != "elevation_denied" || service != nil || command != nil {
		t.Fatalf("a refused install gave service %v, command %v, %v", service != nil, command, err)
	}
}
