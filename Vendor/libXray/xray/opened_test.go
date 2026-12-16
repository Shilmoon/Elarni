//go:build (darwin && !ios) || windows || (linux && !android)

package xray

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

// An opened-before test starts copies of the test binary, other programs, which hold a
// connection here: they print "ready <port>", then each byte they read, then why reading failed.
func TestHelperHoldsAConnection(t *testing.T) {
	address := os.Getenv("ELARNI_HOLD_CONNECTION")
	if address == "" {
		return
	}
	connection, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		fmt.Println("dial", err)
		return
	}
	fmt.Println("ready", connection.LocalAddr().(*net.TCPAddr).Port)
	_ = connection.SetReadDeadline(time.Now().Add(30 * time.Second))
	for buf := make([]byte, 1); ; {
		if _, err := connection.Read(buf); err != nil {
			fmt.Println("closed", err)
			return
		}
		fmt.Println("got", string(buf))
	}
}

type heldConnection struct {
	command *exec.Cmd
	lines   *bufio.Reader
	server  net.Conn // this test's end
	path    string
}

func holdConnection(t *testing.T, binary []byte, path string, listener net.Listener, accepted <-chan net.Conn) *heldConnection {
	t.Helper()
	if err := os.WriteFile(path, binary, 0o700); err != nil {
		t.Fatal(err)
	}
	return holdThrough(t, path, listener.Addr().String(), accepted)
}

// holdThrough starts the program at path, which holds a connection to address, and waits for
// the connection to arrive at the listener behind accepted: address is that listener, or an
// inbound of a core that routes to it.
func holdThrough(t *testing.T, path, address string, accepted <-chan net.Conn) *heldConnection {
	t.Helper()
	command := exec.Command(path, "-test.run=^TestHelperHoldsAConnection$")
	command.Env = append(os.Environ(), "ELARNI_HOLD_CONNECTION="+address)
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = command.Process.Kill(); _ = command.Wait() })
	held := &heldConnection{command: command, lines: bufio.NewReader(output), path: path}
	line, err := held.lines.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "ready ") {
		t.Fatalf("%s: %q %v", filepath.Base(path), line, err)
	}
	select {
	case held.server = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection")
	}
	t.Cleanup(func() { held.server.Close() })
	return held
}

// alive sends a byte through the connection and waits for the program to read it.
func (h *heldConnection) alive(t *testing.T) {
	t.Helper()
	if _, err := h.server.Write([]byte("k")); err != nil {
		t.Fatalf("%s: write: %v", filepath.Base(h.path), err)
	}
	if line, err := h.lines.ReadString('\n'); err != nil || line != "got k\n" {
		t.Fatalf("%s's connection does not work: %q %v", filepath.Base(h.path), line, err)
	}
}

func resolvedTempDir(t *testing.T) string {
	dir := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	return dir
}

// A listed app that was running before the tunnel started keeps connections that skip per-app
// routing. The core resets them where the system lets it, so the app reconnects through the
// tunnel, and the connections view lists them either way. A listed app whose target is Direct
// keeps its connections.
func TestMoveOpenedConnectionsResetsTheListedAppsConnections(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := resolvedTempDir(t)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	listed := holdConnection(t, binary, filepath.Join(dir, "listed"+suffix), listener, accepted)
	direct := holdConnection(t, binary, filepath.Join(dir, "direct"+suffix), listener, accepted)

	// The connections here run over loopback, which a real tunnel leaves alone.
	previous := outsideTunnel
	outsideTunnel = func(connection xnet.TCPConnection, _ []netip.Prefix, _ bool) bool {
		return connection.Remote == netip.MustParseAddrPort(listener.Addr().String())
	}
	t.Cleanup(func() { outsideTunnel = previous })

	config := map[string]any{
		"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9}}},
		"outbounds": []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
			map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{listed.path},
				"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-listed-0"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{direct.path},
				"outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-listed-1"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-other"},
		}},
	}
	raw, _ := json.Marshal(config)
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	defer StopXray()

	reset, kept := MoveOpenedConnections(nil, nil)
	result, err := ReadConnections(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if reset+kept != 1 || len(result.Connections) != 1 {
		t.Fatalf("reset %d, kept %d, entries %+v", reset, kept, result.Connections)
	}
	entry := result.Connections[0]
	samePath := entry.Path == filepath.ToSlash(listed.path) ||
		runtime.GOOS == "windows" && strings.EqualFold(filepath.FromSlash(entry.Path), listed.path)
	if entry.Owner != "found" || entry.PID != listed.command.Process.Pid || !samePath || entry.Network != "tcp" ||
		entry.Host != "127.0.0.1" || strconv.Itoa(int(entry.Port)) != strings.Split(listener.Addr().String(), ":")[1] {
		t.Fatalf("entry %+v, want %s's connection", entry, listed.path)
	}
	switch {
	case entry.Before == "reset" && reset == 1:
		if runtime.GOOS == "darwin" {
			t.Fatal("macOS reset a connection")
		}
		if line, err := listed.lines.ReadString('\n'); err != nil || !strings.HasPrefix(line, "closed ") {
			t.Fatalf("the reset connection still works: %q %v", line, err)
		}
	case entry.Before == "kept" && kept == 1:
		listed.alive(t)
	default:
		t.Fatalf("entry %+v, reset %d, kept %d", entry, reset, kept)
	}
	t.Logf("the listed app's connection was %s", entry.Before)
	direct.alive(t)
}

// After a reload only the apps it put into the tunnel are looked at: a connection another listed
// app has outside the tunnel is one it opened that way since the start, and a change of the
// rules for one app must not cut it.
func TestAReloadMovesOnlyTheConnectionsOfTheAppsItPutIntoTheTunnel(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := resolvedTempDir(t)
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	listed := holdConnection(t, binary, filepath.Join(dir, "listed"+suffix), listener, accepted)
	added := holdConnection(t, binary, filepath.Join(dir, "added"+suffix), listener, accepted)

	previous := outsideTunnel
	outsideTunnel = func(connection xnet.TCPConnection, _ []netip.Prefix, _ bool) bool {
		return connection.Remote == netip.MustParseAddrPort(listener.Addr().String())
	}
	t.Cleanup(func() { outsideTunnel = previous })

	config := func(processes ...string) string {
		rules := []any{}
		for i, process := range processes {
			rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{process},
				"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-listed-" + strconv.Itoa(i)})
		}
		rules = append(rules, map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-other"})
		raw, _ := json.Marshal(map[string]any{
			"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
				"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9}}},
			"outbounds": []any{
				map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
				map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
			},
			"routing": map[string]any{"rules": rules},
		})
		return string(raw)
	}
	if err := RunXrayFromJSON(config(listed.path)); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	if ReplacedPerAppGate() != nil {
		t.Fatal("a gate was replaced before any reload")
	}
	if err := ReloadRouting(config(listed.path, added.path)); err != nil {
		t.Fatal(err)
	}

	reset, kept, _ := MoveOpenedConnectionsSince(nil, nil, nil, ReplacedPerAppGate())
	result, err := ReadConnections(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if reset+kept != 1 || len(result.Connections) != 1 || result.Connections[0].PID != added.command.Process.Pid {
		t.Fatalf("reset %d, kept %d, entries %+v, want the added app's connection alone", reset, kept, result.Connections)
	}
	listed.alive(t)
	// The same pass without the replaced gate takes the other app's connection: it was there to take.
	if reset, kept := MoveOpenedConnections(nil, nil); reset+kept != 1 {
		t.Fatalf("the listed app's connection: reset %d, kept %d", reset, kept)
	}
}

// 200.1 and 200.5: on Linux the firewall keeps outside the tunnel only the older connections the
// mover lists as outside: those of a program the per-app gate sends direct, this program's other
// processes', and the sessions this host accepted. One whose program it cannot find, or that it
// could not reset, is not listed: the firewall moves it into the tunnel, which cuts it, so the
// pass counts and lists it as reset (cut), never as kept. Before the firewall goes in,
// OpenedOutside gives the same list and touches nothing. A later pass lists again what it kept.
func TestTheMoverListsOutsideOnlyWhatItLeavesThere(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	dir := resolvedTempDir(t)
	if err := os.Mkdir(filepath.Join(dir, "own"), 0o700); err != nil {
		t.Fatal(err)
	}
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	listed := holdConnection(t, binary, filepath.Join(dir, "listed"+suffix), listener, accepted)
	direct := holdConnection(t, binary, filepath.Join(dir, "direct"+suffix), listener, accepted)
	lost := holdConnection(t, binary, filepath.Join(dir, "lost"+suffix), listener, accepted)
	server := holdConnection(t, binary, filepath.Join(dir, "server"+suffix), listener, accepted)
	var own *heldConnection
	if runtime.GOOS == "linux" {
		own = holdThrough(t, self, listener.Addr().String(), accepted)
	} else {
		own = holdConnection(t, binary, filepath.Join(dir, "own", filepath.Base(self)), listener, accepted)
	}
	// The program's end of each held connection.
	end := func(held *heldConnection) xnet.TCPConnection {
		return xnet.TCPConnection{Local: held.server.RemoteAddr().(*net.TCPAddr).AddrPort(), Remote: held.server.LocalAddr().(*net.TCPAddr).AddrPort()}
	}

	target := netip.MustParseAddrPort(listener.Addr().String())
	previousOutside, previousListening, previousEphemeral, previousProcesses := outsideTunnel, listeningHere, ephemeralPorts, listProcesses
	t.Cleanup(func() {
		outsideTunnel, listeningHere, ephemeralPorts, listProcesses = previousOutside, previousListening, previousEphemeral, previousProcesses
	})
	outsideTunnel = func(connection xnet.TCPConnection, _ []netip.Prefix, _ bool) bool { return connection.Remote == target }
	// server's connection is on a port a socket of this host listens on, as one it accepted.
	listeningHere = func() (map[netip.AddrPort]struct{}, error) {
		return map[netip.AddrPort]struct{}{netip.AddrPortFrom(netip.IPv4Unspecified(), end(server).Local.Port()): {}}, nil
	}
	ephemeralPorts = nil
	// lost's program is not found, as an in-kernel socket's (an NFS mount's) has none.
	listProcesses = func() ([]xnet.Process, error) {
		processes, err := xnet.ListProcesses()
		return slices.DeleteFunc(processes, func(process xnet.Process) bool { return process.PID == lost.command.Process.Pid }), err
	}

	// Listed apps skip the tunnel: direct goes direct, listed and the others into the tunnel.
	config := map[string]any{
		"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9}}},
		"outbounds": []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
			map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
		},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{listed.path},
				"outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-listed-0"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{direct.path, lost.path},
				"outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-listed-1"},
			map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-other"},
		}},
	}
	raw, _ := json.Marshal(config)
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	defer StopXray()
	sameSet := func(got []xnet.TCPConnection, want ...xnet.TCPConnection) bool {
		key := func(connection xnet.TCPConnection) string {
			return netip.AddrPortFrom(connection.Local.Addr().Unmap(), connection.Local.Port()).String() + " " +
				netip.AddrPortFrom(connection.Remote.Addr().Unmap(), connection.Remote.Port()).String()
		}
		var a, b []string
		for _, connection := range got {
			a = append(a, key(connection))
		}
		for _, connection := range want {
			b = append(b, key(connection))
		}
		slices.Sort(a)
		slices.Sort(b)
		return slices.Equal(a, b)
	}
	routed := func(address netip.Addr) bool { return address == target.Addr() }
	cut := routed

	if got := OpenedOutside(nil); !sameSet(got, end(direct), end(server), end(own)) {
		t.Fatalf("before the firewall: outside %v, want direct's, server's and own's: %v %v %v", got, end(direct), end(server), end(own))
	}
	if result, err := ReadConnections(0, 0); err != nil || len(result.Connections) != 0 {
		t.Fatalf("OpenedOutside listed %+v %v, want nothing", result, err)
	}
	listed.alive(t)

	reset, kept, outside := MoveOpenedConnectionsSince(nil, routed, cut, nil)
	// listed's connection is reset, or cut by the firewall where the core cannot reset it; server's
	// is kept.
	if reset != 1 || kept != 1 || !sameSet(outside, end(direct), end(server), end(own)) {
		t.Fatalf("reset %d, kept %d, outside %v; want 1, 1 and direct's, server's and own's", reset, kept, outside)
	}
	result, err := ReadConnections(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	before := map[int]string{}
	for _, entry := range result.Connections {
		before[entry.PID] = entry.Before
	}
	if len(before) != 1 || before[listed.command.Process.Pid] != "reset" {
		t.Fatalf("entries %+v, want listed's alone, as reset", result.Connections)
	}
	direct.alive(t)
	own.alive(t)
	server.alive(t)
	lost.alive(t)
	// A later pass resets and keeps nothing more, and lists again what the first kept.
	if reset, kept, outside := MoveOpenedConnectionsSince(nil, routed, cut, nil); reset != 0 || kept != 0 || !sameSet(outside, end(direct), end(server), end(own)) {
		t.Fatalf("a second pass: reset %d, kept %d, outside %v", reset, kept, outside)
	}
}

func TestPerAppRulesKeepTheRoutersOrderAndTargets(t *testing.T) {
	config := `{"outbounds":[{"tag":"elarni-direct","protocol":"freedom"},{"tag":"elarni-block","protocol":"blackhole"},
		{"tag":"elarni-apps-0","protocol":"loopback"},{"tag":"elarni-app-0","protocol":"vless"}],
		"routing":{"rules":[{"ruleTag":"elarni-per-app-dns","port":53,"outboundTag":"elarni-apps-0"},
		{"ruleTag":"elarni-per-app-listed-0","process":["/opt/a"],"outboundTag":"elarni-apps-0"},
		{"ruleTag":"elarni-per-app-listed-1","process":["/opt/direct"],"outboundTag":"elarni-direct"},
		{"ruleTag":"elarni-per-app-listed-2","process":["/opt/blocked"],"outboundTag":"elarni-block"},
		{"ruleTag":"elarni-per-app-listed-3","process":["/opt/server"],"outboundTag":"elarni-app-0"},
		{"ruleTag":"elarni-per-app-listed-4","process":["children:/opt/a"],"outboundTag":"elarni-apps-0"},
		{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-direct"},
		{"process":["/opt/user"],"outboundTag":"elarni-block"}]}}`
	var got []string
	rules, rest := perAppGate(config)
	for _, rule := range rules {
		got = append(got, fmt.Sprintf("%s=%t", strings.Join(rule.processes, ","), rule.tunnel))
	}
	if want := "/opt/a=true /opt/direct=false /opt/blocked=true /opt/server=true children:/opt/a=true"; strings.Join(got, " ") != want {
		t.Fatalf("rules %q, want %q", got, want)
	}
	if rest {
		t.Fatal("the other programs go direct, and the gate sends them into the tunnel")
	}
	// The other programs go on to the normal routing, or there is no per-app routing at all.
	for _, config := range []string{
		`{"outbounds":[{"tag":"elarni-direct","protocol":"freedom"},{"tag":"elarni-apps-0","protocol":"loopback"}],
			"routing":{"rules":[{"ruleTag":"elarni-per-app-listed-0","process":["/opt/a"],"outboundTag":"elarni-direct"},
			{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-apps-0"}]}}`,
		`{"outbounds":[{"tag":"elarni-direct","protocol":"freedom"}],"routing":{"rules":[{"outboundTag":"elarni-direct"}]}}`,
	} {
		if _, rest := perAppGate(config); !rest {
			t.Fatalf("the tunnel does not take the other programs of %s", config)
		}
	}
	if rules, _ := perAppGate("{"); rules != nil {
		t.Fatal("rules from invalid JSON")
	}
}

// Linux keeps the connections opened before the tunnel only while a per-app gate decides by
// program: one that lists a program, or one that sends the programs it does not list direct.
func TestHasPerAppGateFindsAGateThatDecidesByProgram(t *testing.T) {
	outbounds := `"outbounds":[{"tag":"elarni-direct","protocol":"freedom"},{"tag":"elarni-apps-0","protocol":"loopback"}]`
	for _, c := range []struct {
		name, rules string
		want        bool
	}{
		{"only listed apps use the tunnel", `{"ruleTag":"elarni-per-app-listed-0","process":["/opt/a"],"outboundTag":"elarni-apps-0"},
			{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-direct"}`, true},
		{"listed apps skip the tunnel", `{"ruleTag":"elarni-per-app-listed-0","process":["/opt/a"],"outboundTag":"elarni-direct"},
			{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-apps-0"}`, true},
		{"the other apps go direct and none is listed", `{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-direct"}`, true},
		{"a gate that lists nothing and takes the rest", `{"ruleTag":"elarni-per-app-dns","port":53,"outboundTag":"elarni-apps-0"},
			{"ruleTag":"elarni-per-app-other","outboundTag":"elarni-apps-0"}`, false},
		{"a listed rule without a program", `{"ruleTag":"elarni-per-app-listed-0","outboundTag":"elarni-direct"}`, false},
		{"the user's own process rule", `{"process":["/opt/a"],"outboundTag":"elarni-direct"}`, false},
		{"no rules", ``, false},
	} {
		config := `{` + outbounds + `,"routing":{"rules":[` + c.rules + `]}}`
		if got := HasPerAppGate(config); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
	if HasPerAppGate("{") {
		t.Error("a gate in invalid JSON")
	}
}

// Windows keeps a connection on the network it was opened on: one opened before the tunnel, or
// between two tunnels, would run outside it for as long as it lives. Where the system now routes
// its destination into the tunnel, the core resets it for every program the tunnel takes, not
// only for listed ones, and lists none of those.
func TestMoveOpenedConnectionsResetsWhatTheTunnelNowTakes(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- connection
		}
	}()
	target := netip.MustParseAddrPort(listener.Addr().String())
	previous := outsideTunnel
	outsideTunnel = func(connection xnet.TCPConnection, _ []netip.Prefix, _ bool) bool { return connection.Remote == target }
	t.Cleanup(func() { outsideTunnel = previous })
	routed := func(address netip.Addr) bool { return address == target.Addr() }
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	// moved tells whether the pass reset the program's connection; one the system does not let
	// the core reset still works.
	moved := func(t *testing.T, held *heldConnection, reset, kept int) {
		t.Helper()
		switch {
		case reset == 1 && kept == 0:
			if line, err := held.lines.ReadString('\n'); err != nil || !strings.HasPrefix(line, "closed ") {
				t.Fatalf("the reset connection still works: %q %v", line, err)
			}
		case reset == 0 && kept == 1:
			held.alive(t)
		default:
			t.Fatalf("reset %d, kept %d, want the one connection", reset, kept)
		}
		if again, still := MoveOpenedConnections(nil, routed); again != 0 || still != 0 {
			t.Fatalf("a second pass reset %d and kept %d", again, still)
		}
		if result, err := ReadConnections(0, 0); err != nil || len(result.Connections) != 0 {
			t.Fatalf("listed %+v %v, want none: no listed app owns it", result, err)
		}
	}
	for _, c := range []struct {
		name  string
		rules func(direct string) []any
		moves bool
	}{
		{"without per-app routing", func(string) []any { return nil }, true},
		{"when only listed apps use the tunnel", func(string) []any {
			return []any{map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-other"}}
		}, false},
		{"when listed apps skip the tunnel", func(direct string) []any {
			return []any{
				map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "process": []string{direct},
					"outboundTag": "elarni-direct", "ruleTag": "elarni-per-app-listed-0"},
				map[string]any{"type": "field", "inboundTag": []string{"elarni-tun"}, "outboundTag": "elarni-apps-0", "ruleTag": "elarni-per-app-other"},
			}
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := resolvedTempDir(t)
			if err := os.Mkdir(filepath.Join(dir, "own"), 0o700); err != nil {
				t.Fatal(err)
			}
			app := holdConnection(t, binary, filepath.Join(dir, "app"+suffix), listener, accepted)
			direct := holdConnection(t, binary, filepath.Join(dir, "direct"+suffix), listener, accepted)
			// Another process of this program, as the app's own core is to its elevated helper.
			// On Linux pkexec runs the same binary path; a copied basename in another directory must not be exempted.
			var own *heldConnection
			if runtime.GOOS == "linux" {
				own = holdThrough(t, self, listener.Addr().String(), accepted)
			} else {
				own = holdConnection(t, binary, filepath.Join(dir, "own", filepath.Base(self)), listener, accepted)
			}
			config := map[string]any{
				"inbounds": []any{map[string]any{"tag": "elarni-tun", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
					"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9}}},
				"outbounds": []any{
					map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
					map[string]any{"tag": "elarni-apps-0", "protocol": "loopback", "settings": map[string]any{"inboundTag": "elarni-apps-0"}},
				},
				"routing": map[string]any{"rules": c.rules(direct.path)},
			}
			raw, _ := json.Marshal(config)
			if err := RunXrayFromJSON(string(raw)); err != nil {
				t.Fatal(err)
			}
			defer StopXray()
			if reset, kept := MoveOpenedConnections(nil, func(netip.Addr) bool { return false }); reset != 0 || kept != 0 {
				t.Fatalf("reset %d and kept %d to a destination the tunnel does not take", reset, kept)
			}
			reset, kept := MoveOpenedConnections(nil, routed)
			if c.name == "without per-app routing" {
				// direct is one more program the tunnel takes.
				if reset+kept != 2 {
					t.Fatalf("reset %d, kept %d, want both programs' connections", reset, kept)
				}
				reset, kept = reset/2, kept/2
			} else {
				direct.alive(t)
			}
			if c.moves {
				moved(t, app, reset, kept)
			} else if reset != 0 || kept != 0 {
				t.Fatalf("reset %d and kept %d of a program that skips the tunnel", reset, kept)
			} else {
				app.alive(t)
			}
			own.alive(t)
		})
	}
}

// A program the router sends direct by an earlier rule stays out of the tunnel, even when a later
// rule, such as its starter's "children:" rule, would take it.
func TestPerAppTunnelFollowsTheFirstMatchingRule(t *testing.T) {
	gate := newPerAppTunnel([]perAppRule{{processes: []string{"helper"}}, {processes: []string{"helper", "tool"}, tunnel: true}})
	for name, want := range map[string]bool{"helper": false, "tool": true, "other": false} {
		if got := gate.takes(xnet.Process{Name: name}); got != want {
			t.Errorf("%s: tunnel %t, want %t", name, got, want)
		}
	}
}

// The mover leaves alone a connection this host accepted, which its peer opened from outside: one
// on a port a socket listens on, at the connection's own address or a wildcard of either family.
// What this host opened has another local port, even to a service on the same port elsewhere.
func TestAcceptedHereFindsTheConnectionsOfAListeningPort(t *testing.T) {
	connection := func(local string) xnet.TCPConnection {
		return xnet.TCPConnection{Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort("192.0.2.10:50000")}
	}
	listening := func(addresses ...string) map[netip.AddrPort]struct{} {
		set := map[netip.AddrPort]struct{}{}
		for _, address := range addresses {
			set[netip.MustParseAddrPort(address)] = struct{}{}
		}
		return set
	}
	for _, test := range []struct {
		local     string
		listening map[netip.AddrPort]struct{}
		want      bool
	}{
		{"203.0.113.2:22", listening("203.0.113.2:22"), true},
		{"203.0.113.2:22", listening("0.0.0.0:22"), true},
		{"203.0.113.2:22", listening("[::]:22"), true},
		// A dual-stack socket's IPv4 connection is listed with the IPv4-mapped address.
		{"[::ffff:203.0.113.2]:22", listening("203.0.113.2:22"), true},
		{"[::ffff:203.0.113.2]:22", listening("[::]:22"), true},
		{"[2001:db8::2]:22", listening("[2001:db8::2]:22"), true},
		{"[2001:db8::2]:22", listening("[::]:22"), true},
		{"[2001:db8::2]:22", listening("0.0.0.0:22"), true},
		// A connection this host opened: another port, or the port of a listener on another address.
		{"203.0.113.2:41000", listening("0.0.0.0:22", "[::]:22", "203.0.113.2:22"), false},
		{"203.0.113.2:22", listening("127.0.0.1:22", "[2001:db8::2]:22"), false},
		{"[2001:db8::2]:22", listening("[2001:db8::3]:22", "203.0.113.2:22"), false},
		{"203.0.113.2:22", nil, false},
	} {
		if got := acceptedHere(connection(test.local), test.listening, [2]uint16{}); got != test.want {
			t.Errorf("%s with listeners %v: accepted %t, want %t", test.local, test.listening, got, test.want)
		}
	}
	// 200.4: a local port outside the range the system picks a connection's own port from was asked
	// for, as a listener's is: a session accepted on a socket that has stopped listening since, or
	// on a port the listing missed, counts too. Within the range only a listener tells.
	ephemeral := [2]uint16{32768, 60999}
	for _, test := range []struct {
		local     string
		listening map[netip.AddrPort]struct{}
		want      bool
	}{
		{"203.0.113.2:22", nil, true},
		{"[2001:db8::2]:8443", nil, true},
		{"203.0.113.2:61000", nil, true},
		{"203.0.113.2:32768", nil, false},
		{"203.0.113.2:60999", nil, false},
		{"[::ffff:203.0.113.2]:41000", nil, false},
		{"203.0.113.2:41000", listening("0.0.0.0:41000"), true},
	} {
		if got := acceptedHere(connection(test.local), test.listening, ephemeral); got != test.want {
			t.Errorf("%s with listeners %v and ports %v: accepted %t, want %t", test.local, test.listening, ephemeral, got, test.want)
		}
	}
}

// 200.4: the range is read as the kernel writes it; anything else leaves it unknown.
func TestPortRangeReadsIpLocalPortRange(t *testing.T) {
	for text, want := range map[string][2]uint16{
		"32768\t60999\n": {32768, 60999},
		"1024 65535":     {1024, 65535},
		"60999 32768":    {},
		"32768":          {},
		"0 60999":        {},
		"32768 70000":    {},
		"":               {},
	} {
		got, ok := portRange(text)
		if got != want || ok != (want != [2]uint16{}) {
			t.Errorf("%q: %v %t, want %v", text, got, ok, want)
		}
	}
}

func TestOutsideTunnelKeepsLocalNetworks(t *testing.T) {
	tunnel := []netip.Prefix{netip.MustParsePrefix("198.51.100.252/30"), netip.MustParsePrefix("fd76:6f75:7465::/126")}
	// routed: where the system's routes say which remote addresses the tunnel takes, a private
	// one is not left out here.
	for _, c := range []struct {
		local, remote string
		want, routed  bool
	}{
		{"192.168.1.20:50000", "203.0.114.9:443", true, true},
		{"[2001:db8:5::20]:50000", "[2606:4700::1111]:443", true, true},
		{"[::ffff:192.168.1.20]:50000", "[::ffff:203.0.114.9]:443", true, true},
		{"198.51.100.254:50000", "203.0.114.9:443", false, false},
		{"[fd76:6f75:7465::2]:50000", "[2606:4700::1111]:443", false, false},
		{"192.168.1.20:50000", "192.168.1.1:80", false, true},
		{"10.0.0.2:50000", "10.0.0.1:443", false, true},
		{"100.101.1.2:50000", "100.64.0.1:443", false, true},
		{"[fe80::1]:50000", "[fe80::2]:443", false, true},
		{"127.0.0.1:50000", "127.0.0.1:443", false, false},
		{"[::1]:50000", "[::1]:443", false, false},
		{"192.168.1.20:50000", "127.0.0.1:443", false, false},
	} {
		connection := xnet.TCPConnection{Local: netip.MustParseAddrPort(c.local), Remote: netip.MustParseAddrPort(c.remote)}
		if got := outsideTunnel(connection, tunnel, false); got != c.want {
			t.Errorf("%s -> %s: %v, want %v", c.local, c.remote, got, c.want)
		}
		if got := outsideTunnel(connection, tunnel, true); got != c.routed {
			t.Errorf("%s -> %s, the routes decide: %v, want %v", c.local, c.remote, got, c.routed)
		}
	}
}

func TestIsOwnExecutableLinuxRequiresCanonicalFullPath(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("canonical full-path check applies on Linux")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !isOwnExecutable(self, self) {
		t.Fatal("own executable path was not recognized")
	}
	spoofed := filepath.Join(t.TempDir(), filepath.Base(self))
	if isOwnExecutable(spoofed, self) {
		t.Fatalf("spoofed path %q with matching basename was wrongly treated as own executable %q", spoofed, self)
	}
}

func TestConcurrentMoveOpenedAndOpenedOutsideNoRace(t *testing.T) {
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"tag": "elarni-tun", "listen": "127.0.0.1", "port": 0, "protocol": "dokodemo-door",
			"settings": map[string]any{"network": "tcp", "address": "127.0.0.1", "port": 9},
		}},
		"outbounds": []any{
			map[string]any{"tag": "elarni-direct", "protocol": "freedom"},
		},
		"routing": map[string]any{"rules": []any{}},
	}
	raw, _ := json.Marshal(config)
	if err := RunXrayFromJSON(string(raw)); err != nil {
		t.Fatal(err)
	}
	defer StopXray()

	never := func(netip.Addr) bool { return false }
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 5 {
				_, _ = MoveOpenedConnections(nil, never)
			}
		}()
		go func() {
			defer wg.Done()
			for range 5 {
				_ = OpenedOutside(nil)
			}
		}()
	}
	wg.Wait()
}

func TestMoveOpenedConnectionsAbortsOnMidPassReplacementReloadAndStaleGeneration(t *testing.T) {
	origList := listProcesses
	origConns := establishedTCPConnections
	origReset := resetTCPConnection
	origListening := listeningHere
	t.Cleanup(func() {
		listProcesses = origList
		establishedTCPConnections = origConns
		resetTCPConnection = origReset
		listeningHere = origListening
		coreServerMu.Lock()
		coreServer, tunnelRules, tunnelRest, keptOpened = nil, nil, false, nil
		coreServerMu.Unlock()
	})

	listeningHere = nil
	conn1 := xnet.TCPConnection{
		PID:    1001,
		Local:  netip.MustParseAddrPort("192.168.1.20:51001"),
		Remote: netip.MustParseAddrPort("203.0.114.1:443"),
	}
	conn2 := xnet.TCPConnection{
		PID:    1001,
		Local:  netip.MustParseAddrPort("192.168.1.20:51002"),
		Remote: netip.MustParseAddrPort("203.0.114.2:443"),
	}
	listProcesses = func() ([]xnet.Process, error) {
		return []xnet.Process{{PID: 1001, Name: "target-app", Path: "/usr/bin/target-app"}}, nil
	}
	establishedTCPConnections = func() ([]xnet.TCPConnection, error) {
		return []xnet.TCPConnection{conn1, conn2}, nil
	}

	server1 := &core.Instance{}
	server2 := &core.Instance{}
	rules := []perAppRule{{processes: []string{"target-app"}, tunnel: true}}

	coreServerMu.Lock()
	coreServer = server1
	tunnelRules = rules
	tunnelRest = false
	keptOpened = map[xnet.TCPConnection]bool{}
	coreServerMu.Unlock()

	gen1 := CurrentTunnelGeneration()
	if !gen1.Active() {
		t.Fatal("expected gen1 to be active")
	}

	// 1. Mid-pass server replacement during reset of conn1:
	// conn2 must NOT be reset or cut, returned outside must be nil, and server2's keptOpened must not be touched.
	var resetCalls []xnet.TCPConnection
	var cutCalls int
	resetTCPConnection = func(c xnet.TCPConnection) error {
		resetCalls = append(resetCalls, c)
		// Simulate tunnel replacement right after conn1 begins resetting.
		coreServerMu.Lock()
		coreServer = server2
		keptOpened = map[xnet.TCPConnection]bool{}
		coreServerMu.Unlock()
		return os.ErrPermission
	}
	cut := func(netip.Addr) bool {
		cutCalls++
		return true
	}

	_, _, outside := MoveOpenedConnectionsForGeneration(gen1, nil, func(netip.Addr) bool { return true }, cut, nil)
	if len(resetCalls) != 1 || resetCalls[0] != conn1 {
		t.Fatalf("resetCalls = %+v, want only conn1 before replacement abort", resetCalls)
	}
	if cutCalls != 0 {
		t.Fatalf("cut called %d times after server replacement, want 0", cutCalls)
	}
	if outside != nil {
		t.Fatalf("outside = %+v, want nil when pass aborts on stale generation", outside)
	}
	coreServerMu.Lock()
	leakedKept := len(keptOpened)
	coreServerMu.Unlock()
	if leakedKept != 0 {
		t.Fatalf("replacement tunnel keptOpened polluted with %d entries", leakedKept)
	}

	// 2. Stale settle pass using gen1 after server2 is active must do zero resets/cuts and return outside == nil.
	resetCalls = nil
	cutCalls = 0
	reset, kept, outside := MoveOpenedConnectionsForGeneration(gen1, nil, func(netip.Addr) bool { return true }, cut, nil)
	if reset != 0 || kept != 0 || outside != nil || len(resetCalls) != 0 || cutCalls != 0 {
		t.Fatalf("stale generation settle pass acted: reset=%d kept=%d outside=%v resets=%d cuts=%d",
			reset, kept, outside, len(resetCalls), cutCalls)
	}

	// 3. Reloading per-app gate on the same server invalidates the previous generation mid-pass.
	gen2 := CurrentTunnelGeneration()
	resetCalls = nil
	resetTCPConnection = func(c xnet.TCPConnection) error {
		resetCalls = append(resetCalls, c)
		coreServerMu.Lock()
		tunnelRules = []perAppRule{{processes: []string{"other-app"}, tunnel: true}}
		coreServerMu.Unlock()
		return nil
	}
	_, _, outside = MoveOpenedConnectionsForGeneration(gen2, nil, func(netip.Addr) bool { return true }, cut, nil)
	if len(resetCalls) != 1 {
		t.Fatalf("expected gate reload to abort after 1st reset, got %d resets", len(resetCalls))
	}
	if outside != nil {
		t.Fatalf("expected nil outside after mid-pass gate reload, got %+v", outside)
	}
}

func TestPolicySwitchAndOwnerScopedHealthReapKeepOtherOwnersAlive(t *testing.T) {
	t.Cleanup(func() { _ = StopXray() })

	shared := newSharedOwnedHTTPProxy(t)
	exitA := newSharedOwnedHTTPProxy(t)
	directSrv := newFailoverServer(t, "direct")
	socksPort := freePort(t)

	httpOutbound := func(tag string, port int, owner string) map[string]any {
		return map[string]any{
			"tag": tag, "protocol": "http",
			"settings": map[string]any{"address": "127.0.0.1", "port": port, "headers": map[string]string{"X-Owner": owner}},
		}
	}
	cfg := map[string]any{
		"log":          map[string]any{"loglevel": "none"},
		"elarniPolicy": map[string]any{"version": 1, "revision": 7, "blockTag": "elarni-policy-block"},
		"policy":       map[string]any{"levels": map[string]any{"0": map[string]any{"downlinkOnly": 0}}},
		"inbounds": []any{
			map[string]any{"tag": "in", "listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": map[string]any{"auth": "noauth"}},
		},
		"outbounds": []any{
			map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": directSrv.address}},
			httpOutbound("elarni-policy-client-b", shared.port, "pol-b"),
			httpOutbound("elarni-policy-client-a", exitA.port, "pol-a"),
			map[string]any{"tag": "elarni-policy-block", "protocol": "blackhole", "settings": map[string]any{}},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"balancers": []any{
				map[string]any{"tag": "elarni-policy-g1", "selector": []string{"elarni-exact:elarni-policy-block"}},
				map[string]any{"tag": "elarni-policy-g2", "selector": []string{"elarni-exact:elarni-policy-block"}},
			},
			"rules": []any{
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:g1.test"}, "balancerTag": "elarni-policy-g1", "ruleTag": "r-g1"},
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:g2.test"}, "balancerTag": "elarni-policy-g2", "ruleTag": "r-g2"},
				map[string]any{"type": "field", "inboundTag": []string{"in"}, "domain": []string{"full:direct.test"}, "outboundTag": "direct"},
			},
		},
	}
	manifest := map[string]any{
		"version": 1, "revision": 7, "blockTag": "elarni-policy-block", "requiresDefaultProxy": false,
		"groups": []any{
			map[string]any{"slot": 0, "balancer": "elarni-policy-g1", "strategy": "select", "selected": 0,
				"members": []any{
					map[string]any{"slot": 0, "tag": "elarni-policy-client-b", "prepared": true},
					map[string]any{"slot": 1, "tag": "elarni-policy-client-a", "prepared": true},
				}},
			map[string]any{"slot": 1, "balancer": "elarni-policy-g2", "strategy": "select", "selected": 0,
				"members": []any{map[string]any{"slot": 0, "tag": "elarni-policy-client-b", "prepared": true}}},
		},
		"rules": []any{
			map[string]any{"slot": 0, "tags": []string{"r-g1"}, "group": 0},
			map[string]any{"slot": 1, "tags": []string{"r-g2"}, "group": 1},
		},
		"owners": []any{
			map[string]any{"tag": "elarni-policy-client-b", "group": 0, "member": 0},
			map[string]any{"tag": "elarni-policy-client-a", "group": 0, "member": 1},
			map[string]any{"tag": "elarni-policy-client-b", "group": 1, "member": 0},
		},
	}
	_, initial := startPolicyFixture(t, cfg, manifest)

	// Enable passive health tracking on the shared policy outbound handler before opening flows.
	if _, ok := PolicyGroupHealthView("elarni-policy-g1", "elarni-policy-client-b", time.Time{}); !ok {
		t.Fatal("PolicyGroupHealthView(g1, client-b) returned false")
	}

	gen := CurrentTunnelGeneration()
	g1Flow := holdThroughSOCKS(t, socksPort, "g1.test")
	g2Flow := holdThroughSOCKS(t, socksPort, "g2.test")
	directFlow := holdThroughSOCKS(t, socksPort, "direct.test")

	// Switching G1 leaves healthy existing G1/G2/Direct flows open and keeps tunnel generation active.
	if _, err := SelectPolicyMember(PolicySelectRequest{
		Session: initial.Session, Revision: 7, ExpectedGroupGeneration: 1,
		RequestID: "switch-g1-to-a", Group: 0, Member: 1,
	}); err != nil {
		t.Fatalf("SelectPolicyMember: %v", err)
	}
	if !gen.Active() {
		t.Fatal("policy switch invalidated CurrentTunnelGeneration")
	}
	for name, flow := range map[string]*held{"g1Flow": g1Flow, "g2Flow": g2Flow, "directFlow": directFlow} {
		if !flow.echoes() {
			t.Fatalf("%s closed during normal G1 switch", name)
		}
	}
	g1New := holdThroughSOCKS(t, socksPort, "g1.test")
	if g1New.server != "pol-a" || !g1New.echoes() {
		t.Fatalf("new G1 flow = %q, want pol-a", g1New.server)
	}

	// Send an unanswered write ("nop\n") ONLY on g1Flow (which shares outbound handler
	// "elarni-policy-client-b" with g2Flow). Owner-scoped health view and stalled reap for G1
	// must see and close ONLY g1Flow without touching g2Flow.
	if _, err := g1Flow.connection.Write([]byte("nop\n")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		v1, ok1 := PolicyGroupHealthView("elarni-policy-g1", "elarni-policy-client-b", time.Time{})
		if ok1 && !v1.Asked.IsZero() {
			v2, ok2 := PolicyGroupHealthView("elarni-policy-g2", "elarni-policy-client-b", time.Time{})
			if !ok2 || !v2.Asked.IsZero() {
				t.Fatalf("G1 unanswered write leaked into G2 health view: ok=%v view=%+v", ok2, v2)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for G1 unanswered write in PolicyGroupHealthView: ok=%v view=%+v", ok1, v1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if closed := ClosePolicyGroupStalledConnections("elarni-policy-g1", "elarni-policy-client-b", time.Now().Add(time.Second), 0, false); closed != 1 {
		t.Fatalf("ClosePolicyGroupStalledConnections(g1) = %d, want 1", closed)
	}
	g1Flow.ended()
	for name, flow := range map[string]*held{"g2Flow": g2Flow, "g1New": g1New, "directFlow": directFlow} {
		if !flow.echoes() {
			t.Fatalf("%s was unexpectedly closed by G1 stalled-connection reap", name)
		}
	}

	// Direct (freedom) traffic is classified as FlowOwnerDirect, never FlowOwnerFixed.
	if closed := ClosePolicyOwnerConnections(routing.FlowOwnerFilter{Role: routing.FlowOwnerFixed}); closed != 0 {
		t.Fatalf("ClosePolicyOwnerConnections(FlowOwnerFixed) closed %d connections, want 0 (must spare Direct)", closed)
	}
	if !directFlow.echoes() {
		t.Fatal("Direct flow was unexpectedly closed by FlowOwnerFixed reap")
	}
	if closed := ClosePolicyOwnerConnections(routing.FlowOwnerFilter{Role: routing.FlowOwnerDirect}); closed != 1 {
		t.Fatalf("ClosePolicyOwnerConnections(FlowOwnerDirect) = %d, want 1", closed)
	}
	directFlow.ended()
}
