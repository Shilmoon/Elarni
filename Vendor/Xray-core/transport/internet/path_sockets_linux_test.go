package internet

import (
	"context"
	goerrors "errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/sys/unix"
)

// A live server that stops reading keeps its window shut and answers each window probe: the dead-peer check
// must not take it for a dead one. TCP_USER_TIMEOUT would end it since Linux 5.11.
func TestDeadPeerCheckKeepsLivePeerThatStopsReading(t *testing.T) {
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 10*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(192, 0, 2, 7))
	pathChanged()
	if got := keepAliveIdle(t, conn); got != int(deadPeerIdle.Seconds()) {
		t.Fatalf("keepalive idle %d s: the check did not start", got)
	}
	failed := make(chan error, 1)
	go func() {
		chunk := make([]byte, 64<<10)
		for {
			if _, err := conn.Write(chunk); err != nil {
				failed <- err
				return
			}
		}
	}()
	time.Sleep(6 * deadPeerTimeout) // the server's window stays shut, its probes answered
	select {
	case err := <-failed:
		t.Fatalf("the check ended a live server that stopped reading: %v", err)
	default:
	}
	server.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(server, make([]byte, 1<<20)); err != nil {
		t.Fatalf("the server could not read on: %v", err)
	}
	conn.Close()
}

// blackhole drops every packet of conn's tuple, both ways, as a path that died beyond the first hop does:
// the socket keeps its route and source. The rules match only loopback and the exact tuple, in a table (nft)
// or chain (iptables) of a name no other test or caller uses, which the fixture creates and which is all it
// deletes. lift lets the packets through again; the test's end does too.
func blackhole(t *testing.T, conn net.Conn) (lift func()) {
	t.Helper()
	return blackholeOn(t, conn, "lo")
}

// blackholeOn is blackhole for a connection whose packets arrive on the interface iif: the replies of its
// server are dropped (and, on loopback, its own packets too), so that its sender gets no ACK and an idle
// receiver no answer to its keepalives.
func blackholeOn(t *testing.T, conn net.Conn, iif string) (lift func()) {
	t.Helper()
	tool := firewallTool()
	if tool == "" {
		t.Skip("dropping one connection's packets needs nft or iptables")
	}
	undo, err := dropTuple(tool, blackholeName(), iif, conn.LocalAddr().(*stdnet.TCPAddr), conn.RemoteAddr().(*stdnet.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	lifted := false
	lift = func() {
		if lifted {
			return
		}
		lifted = true
		if err := undo(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(lift)
	return lift
}

// firewallTool returns the tool the blackhole uses, or "".
func firewallTool() string {
	for _, tool := range []string{"nft", "iptables"} {
		if _, err := exec.LookPath(tool); err == nil {
			return tool
		}
	}
	return ""
}

var blackholes atomic.Uint32

// blackholeName is a table or chain name of this test process alone (iptables allows 28 characters).
func blackholeName() string {
	return blackholeNameOf(os.Getpid(), blackholes.Add(1))
}

func blackholeNameOf(pid int, n uint32) string { return fmt.Sprintf("elarni_t%d_%d", pid, n) }

func runTool(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out), nil
}

// dropTuple drops the packets between local and remote that arrive on the interface iif, in the table or
// chain name, which it creates: one that exists already fails it, and is left alone. undo deletes what it
// created; each step's undoing is registered only once the step succeeded.
func dropTuple(tool, name, iif string, local, remote *stdnet.TCPAddr) (undo func() error, err error) {
	var steps []func() error // what undoes each step that succeeded, in order
	undo = func() error {
		var first error
		for i := len(steps) - 1; i >= 0; i-- {
			if err := steps[i](); err != nil && first == nil {
				first = err
			}
		}
		steps = nil
		return first
	}
	fail := func(err error) (func() error, error) {
		undo()
		return nil, err
	}
	ways := [][2]*stdnet.TCPAddr{{local, remote}, {remote, local}}
	if tool == "nft" {
		family := "ip"
		if local.IP.To4() == nil {
			family = "ip6"
		}
		// create, not add: add succeeds on a table that exists, which would then be deleted as the fixture's.
		if _, err := runTool("nft", "create", "table", "inet", name); err != nil {
			return fail(err)
		}
		steps = append(steps, func() error { _, err := runTool("nft", "delete", "table", "inet", name); return err })
		if _, err := runTool("nft", "create", "chain", "inet", name, "input", "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"); err != nil {
			return fail(err)
		}
		for _, way := range ways {
			if _, err := runTool("nft", "add", "rule", "inet", name, "input", "iifname", iif,
				family, "saddr", way[0].IP.String(), family, "daddr", way[1].IP.String(),
				"tcp", "sport", fmt.Sprint(way[0].Port), "tcp", "dport", fmt.Sprint(way[1].Port), "drop"); err != nil {
				return fail(err)
			}
		}
		return undo, nil
	}
	if local.IP.To4() == nil {
		tool = "ip6tables"
	}
	// -N fails on a chain that exists.
	if _, err := runTool(tool, "-N", name); err != nil {
		return fail(err)
	}
	steps = append(steps, func() error { _, err := runTool(tool, "-X", name); return err })
	if _, err := runTool(tool, "-A", name, "-j", "DROP"); err != nil {
		return fail(err)
	}
	steps = append(steps, func() error { _, err := runTool(tool, "-F", name); return err })
	for _, way := range ways {
		jump := []string{"INPUT", "-i", iif, "-p", "tcp", "-s", way[0].IP.String(), "-d", way[1].IP.String(),
			"--sport", fmt.Sprint(way[0].Port), "--dport", fmt.Sprint(way[1].Port), "-j", name}
		if _, err := runTool(tool, append([]string{"-I"}, jump...)...); err != nil {
			return fail(err)
		}
		steps = append(steps, func() error { _, err := runTool(tool, append([]string{"-D"}, jump...)...); return err })
	}
	return undo, nil
}

// ruleset is the firewall's rules except those of the table or chain skip, without counters.
func ruleset(t *testing.T, tool, skip string) string {
	t.Helper()
	rules, err := readRuleset(tool, skip)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func readRuleset(tool, skip string) (string, error) {
	if tool == "nft" {
		tables, err := runTool("nft", "list", "tables")
		if err != nil {
			return "", err
		}
		var all strings.Builder
		for _, line := range strings.Split(strings.TrimSpace(tables), "\n") {
			fields := strings.Fields(line) // table <family> <name>
			if len(fields) != 3 || fields[2] == skip {
				continue
			}
			out, err := runTool("nft", "-s", "list", "table", fields[1], fields[2])
			if err != nil {
				return "", err
			}
			all.WriteString(out)
		}
		return all.String(), nil
	}
	var all strings.Builder
	for _, save := range []string{"iptables-save", "ip6tables-save"} {
		if _, err := exec.LookPath(save); err != nil {
			continue
		}
		out, err := runTool(save)
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "#") || (skip != "" && strings.Contains(line, skip)) {
				continue
			}
			all.WriteString(counters.ReplaceAllString(line, "") + "\n")
		}
	}
	return all.String(), nil
}

var counters = regexp.MustCompile(`\[\d+:\d+\]`)

// The blackhole changes nothing of the firewall but its own table or chain: one of the same name that exists
// (the caller's) fails it and is left as it was, its rules drop only the one tuple, and lifting it leaves the
// ruleset as it found it. The test's own stand-in for the caller's table is created the same way: only once it
// was created does the test's end delete it.
func TestBlackholeChangesOnlyItsOwnRules(t *testing.T) {
	if !needRoot(t) {
		return
	}
	tool := firewallTool()
	if tool == "" {
		t.Skip("dropping one connection's packets needs nft or iptables")
	}
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	other, otherServer := f.dial(t, context.Background())
	local, remote := conn.LocalAddr().(*stdnet.TCPAddr), conn.RemoteAddr().(*stdnet.TCPAddr)
	initial := ruleset(t, tool, "")
	// The caller's own table or chain, of the name the fixture would take.
	theirs := blackholeName()
	remove, err := createOwnTable(tool, theirs)
	t.Cleanup(func() { // what was created, only
		for _, args := range remove {
			runTool(tool, args...)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	before := ruleset(t, tool, "")
	// The stand-in itself takes no table or chain that exists: it fails and changes nothing.
	if again, err := createOwnTable(tool, theirs); err == nil {
		for _, args := range again {
			runTool(tool, args...)
		}
		t.Fatal("the test's stand-in table took one that existed already for its own")
	}
	if got := ruleset(t, tool, ""); got != before {
		t.Fatalf("a stand-in table that failed changed the ruleset:\n%s\nwant:\n%s", got, before)
	}
	if undo, err := dropTuple(tool, theirs, "lo", local, remote); err == nil {
		undo()
		t.Fatal("the blackhole took a table or chain that existed already for its own")
	}
	if got := ruleset(t, tool, ""); got != before {
		t.Fatalf("a blackhole that failed changed the ruleset:\n%s\nwant:\n%s", got, before)
	}
	name := blackholeName()
	undo, err := dropTuple(tool, name, "lo", local, remote)
	if err != nil {
		t.Fatal(err)
	}
	if got := ruleset(t, tool, name); got != before {
		undo()
		t.Fatalf("the blackhole changed rules outside its own:\n%s\nwant:\n%s", got, before)
	}
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	server.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := server.Read(make([]byte, 1)); err == nil {
		t.Error("the blackholed tuple still delivers")
	}
	if !alive(t, other, otherServer) {
		t.Error("the blackhole dropped another connection to the same server")
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	if got := ruleset(t, tool, ""); got != before {
		t.Fatalf("the ruleset after the blackhole was lifted:\n%s\nwant:\n%s", got, before)
	}
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := server.Read(make([]byte, 1)); err != nil {
		t.Fatalf("the tuple does not deliver after the blackhole was lifted: %v", err)
	}
	for _, args := range remove {
		if _, err := runTool(tool, args...); err != nil {
			t.Fatal(err)
		}
	}
	if got := ruleset(t, tool, ""); got != initial {
		t.Fatalf("the ruleset at the end:\n%s\nwant:\n%s", got, initial)
	}
}

// createOwnTable creates the table (nft) or chain (iptables) name with a chain and a rule of its own, as a
// caller's would be, and returns the commands that delete it. One that exists already fails it and is left
// alone: nothing is returned to delete then.
func createOwnTable(tool, name string) (remove [][]string, err error) {
	if tool == "nft" {
		if _, err := runTool(tool, "create", "table", "inet", name); err != nil {
			return nil, err
		}
		remove = [][]string{{"delete", "table", "inet", name}}
		for _, args := range [][]string{{"create", "chain", "inet", name, "own"}, {"add", "rule", "inet", name, "own", "tcp", "dport", "9", "drop"}} {
			if _, err := runTool(tool, args...); err != nil {
				return remove, err
			}
		}
		return remove, nil
	}
	if _, err := runTool(tool, "-N", name); err != nil {
		return nil, err
	}
	remove = [][]string{{"-F", name}, {"-X", name}}
	if _, err := runTool(tool, "-A", name, "-p", "tcp", "--dport", "9", "-j", "DROP"); err != nil {
		return remove, err
	}
	return remove, nil
}

// TestMain, run as root, checks that the tests leave no test-created objects (elt* links or
// elarni_t* firewall tables/chains) behind in the caller's network namespace. Each test that changes
// them runs in a network namespace of its own (needRoot). If the caller's namespace cannot be read
// (e.g. root without CAP_NET_ADMIN), the comparison is skipped so tests still run.
func TestMain(m *testing.M) {
	if os.Geteuid() != 0 || os.Getenv(privateNetworkEnv) != "" {
		os.Exit(m.Run())
	}
	tool := firewallTool()
	before, err := callersNetwork(tool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "skipping caller namespace check (unreadable):", err)
		os.Exit(m.Run())
	}
	code := m.Run()
	if after, err := callersNetwork(tool); err != nil {
		fmt.Fprintln(os.Stderr, "skipping caller namespace post-check (unreadable):", err)
	} else if after != before {
		fmt.Fprintf(os.Stderr, "FAIL: the tests leaked test objects into the caller's network namespace:\n%s\nwant:\n%s\n", after, before)
		code = 1
	}
	os.Exit(code)
}

// callersNetwork lists only the objects these tests create (elt* links and elarni_t* firewall
// tables/chains), so concurrent unrelated host activity (e.g. check-linux-vpn) does not cause false
// failures.
func callersNetwork(tool string) (string, error) {
	interfaces, err := stdnet.Interfaces()
	if err != nil {
		return "", err
	}
	var all strings.Builder
	for _, ifc := range interfaces {
		if !strings.HasPrefix(ifc.Name, "elt") {
			continue
		}
		addresses, err := ifc.Addrs()
		if err != nil {
			return "", err
		}
		var list []string
		for _, address := range addresses {
			list = append(list, address.String())
		}
		slices.Sort(list)
		fmt.Fprintf(&all, "%s up=%v %v\n", ifc.Name, ifc.Flags&stdnet.FlagUp != 0, list)
	}
	switch tool {
	case "nft":
		tables, err := runTool("nft", "list", "tables")
		if err != nil {
			return "", err
		}
		var names []string
		for _, line := range strings.Split(strings.TrimSpace(tables), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 3 && strings.HasPrefix(fields[2], "elarni_t") {
				names = append(names, fields[1]+" "+fields[2])
			}
		}
		slices.Sort(names)
		for _, name := range names {
			fmt.Fprintf(&all, "nft %s\n", name)
		}
	case "iptables":
		for _, save := range []string{"iptables-save", "ip6tables-save"} {
			out, err := runTool(save)
			if err != nil {
				return "", err
			}
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "elarni_t") {
					fmt.Fprintf(&all, "%s %s\n", save, line)
				}
			}
		}
	}
	return all.String(), nil
}

// privateNetworkEnv marks a test binary that runs one root test in a network namespace of its own.
const privateNetworkEnv = "ELARNI_TEST_PRIVATE_NETNS"

// needRoot runs a test that changes firewall rules, interfaces, addresses or routes in a network namespace of
// its own, so that nothing it does reaches the caller's network, and reports whether to run the test's body
// here: inside that namespace it brings loopback up and says yes. Outside it, it runs the test binary for this
// one test under unshare --net and reports that run's result as the test's: its failure with its output, its
// skip, else a pass. It skips without root or where unshare is missing or refused.
func needRoot(t *testing.T) bool {
	t.Helper()
	if os.Getenv(privateNetworkEnv) != "" {
		if err := setLinkUp("lo"); err != nil {
			t.Fatal("loopback in the test's own network namespace: ", err)
		}
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("changing the network needs root with unshare --net (not run in CI's unprivileged Linux container)")
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("a network namespace of the test's own needs unshare (util-linux; not run in CI's unprivileged Linux container)")
	}
	if out, err := exec.Command(unshare, "--net", "true").CombinedOutput(); err != nil {
		t.Skipf("unshare --net was refused (not run in CI's unprivileged Linux container): %v: %s", err, out)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	args := []string{"--net", "--", binary, "-test.run=^" + regexp.QuoteMeta(t.Name()) + "$", "-test.count=1", "-test.v"}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	cmd := exec.CommandContext(ctx, unshare, args...)
	cmd.Env = append(os.Environ(), privateNetworkEnv+"=1")
	out, err := cmd.CombinedOutput()
	switch {
	case err != nil:
		t.Fatalf("in a network namespace of its own: %v\n%s", err, out)
	case strings.Contains(string(out), "--- SKIP: "+t.Name()+" "):
		t.Skipf("in a network namespace of its own:\n%s", out)
	case !strings.Contains(string(out), "--- PASS: "+t.Name()+" "):
		t.Fatalf("did not run in a network namespace of its own:\n%s", out)
	}
	t.Logf("in a network namespace of its own:\n%s", out)
	return false
}

// setLinkUp brings the interface name up.
func setLinkUp(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// ended waits up to within for the end of a socket the check should cut: its reads fail, not time out.
func ended(conn net.Conn, within time.Duration) error {
	conn.SetReadDeadline(time.Now().Add(within))
	_, err := conn.Read(make([]byte, 1))
	if goerrors.Is(err, os.ErrDeadlineExceeded) { // not ETIMEDOUT, which the system's own end gives
		return fmt.Errorf("still open after %v", within)
	}
	if err == nil {
		return fmt.Errorf("read data from a dead path")
	}
	return nil
}

// A path that died behind the same source (a NAT that dropped its mapping, a gateway that failed over to
// another public address) keeps every route: after a change, a new socket gets the old one's source, and
// the check that cannot cut a live peer is what ends it. Four old connections on one source: one blackholed
// with data outstanding (a sender: retransmissions with no ACK), one blackholed with none (an idle
// receiver: keepalives with no answer), both cut within the window; a live idle one and a live one whose
// server keeps its window shut, both kept, with their own settings back after the window.
func TestSameSourceCheckEndsBlackholedConnectionsAndKeepsLiveOnes(t *testing.T) {
	if !needRoot(t) {
		return
	}
	timeout, window := deadPeerTimeout, deadPeerWindow
	sameIdle, sameInterval, sameCount := deadPeerSameSourceIdle, deadPeerSameSourceInterval, deadPeerSameSourceCount
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 5*time.Second
	deadPeerSameSourceIdle, deadPeerSameSourceInterval, deadPeerSameSourceCount = time.Second, time.Second, 2
	t.Cleanup(func() {
		deadPeerTimeout, deadPeerWindow = timeout, window
		deadPeerSameSourceIdle, deadPeerSameSourceInterval, deadPeerSameSourceCount = sameIdle, sameInterval, sameCount
	})
	f := newPathFixture(t)
	sending, _ := f.dial(t, context.Background())
	idle, _ := f.dial(t, context.Background())
	live, liveServer := f.dial(t, context.Background())
	shut, shutServer := f.dial(t, context.Background())
	for _, conn := range []net.Conn{idle, live, shut} {
		if !conn.LocalAddr().(*stdnet.TCPAddr).IP.Equal(sending.LocalAddr().(*stdnet.TCPAddr).IP) {
			t.Fatal("the connections do not share one source")
		}
	}
	own := ownSettings(t, live)
	failed := make(chan error, 1)
	go func() { // fills the shut window; the server reads nothing until the end
		chunk := make([]byte, 64<<10)
		for {
			if _, err := shut.Write(chunk); err != nil {
				failed <- err
				return
			}
		}
	}()
	blackhole(t, sending)
	blackhole(t, idle)
	if _, err := sending.Write([]byte("x")); err != nil { // outstanding, never acknowledged
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	pathChanged() // the real routes: loopback, the source the connections have
	results := make(chan error, 2)
	for name, conn := range map[string]net.Conn{"with data outstanding": sending, "with nothing outstanding": idle} {
		go func() {
			if err := ended(conn, deadPeerWindow-time.Second); err != nil {
				results <- fmt.Errorf("the blackholed connection %s: %v", name, err)
				return
			}
			results <- nil
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	deadline := time.Now().Add(deadPeerWindow + 2*time.Second)
	for ownSettings(t, live) != own {
		if !alive(t, live, liveServer) {
			t.Fatal("the check ended a live connection")
		}
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the window, want the socket's own %+v", ownSettings(t, live), own)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !alive(t, live, liveServer) {
		t.Fatal("the check ended a live connection")
	}
	select {
	case err := <-failed:
		t.Fatalf("the check ended a live server that keeps its window shut: %v", err)
	default:
	}
	shutServer.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(shutServer, make([]byte, 1<<20)); err != nil {
		t.Fatalf("the server that kept its window shut could not read on: %v", err)
	}
}

// Wi-Fi gone, no other network for a few seconds, then the same Wi-Fi back with the same address: the
// connection's tuple still works. Its data waited out the gap unacknowledged; the check must judge it by
// what happens after the route came back, not by the retransmissions nothing could answer in the gap.
func TestSameSourceCheckKeepsAConnectionThatWasOfflineAndCameBack(t *testing.T) {
	if !needRoot(t) {
		return
	}
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 3*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	lift := blackhole(t, conn) // nothing gets through in the gap
	if _, err := conn.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, nil)
	probeFails(&stdnet.OpError{Op: "dial", Net: "udp", Err: &osSyscallError{syscall.ENETUNREACH}})
	pathChanged() // no route at all
	// The gap: several retransmissions nobody answers.
	time.Sleep(3 * time.Second)
	if got := ownSettings(t, conn); got != own {
		t.Fatalf("settings %+v in the gap, want the socket's own %+v", got, own)
	}
	lift()
	network(t, localAddresses{listed: true, up: map[string]bool{"127.0.0.1": true}}, false, stdnet.IPv4(127, 0, 0, 1))
	pathChanged() // the same network back, the same source
	// The data comes with the next retransmission, after the gap's backoff.
	server.SetReadDeadline(time.Now().Add(8 * time.Second))
	got := make([]byte, 1)
	if _, err := io.ReadFull(server, got); err != nil {
		t.Fatalf("the data held through the gap did not arrive: %v", err)
	}
	deadline := time.Now().Add(deadPeerWindow + 2*time.Second)
	for ownSettings(t, conn) != own {
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the window, want the socket's own %+v", ownSettings(t, conn), own)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !alive(t, conn, server) {
		t.Fatal("the check ended a connection that came back from a gap")
	}
}

// retransmissions reads the socket's retransmission count (TCP_INFO).
func retransmissions(t *testing.T, conn net.Conn) uint8 {
	t.Helper()
	raw, err := conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var count uint8
	raw.Control(func(fd uintptr) { count, _, _, _ = peerState(fd) })
	return count
}

// A sender whose path died behind the same source some time before the change is already in backoff: its
// retransmissions come seconds apart, too few for three fresh ones in the check's window. The loss episode
// keeps the check going and two fresh retransmissions with no ACK end it. A sender in the same backoff whose
// path comes back right after the change gets its ACK, is kept, and transfers.
func TestSameSourceCheckEndsABackedOffSenderAndKeepsOneThatRecovers(t *testing.T) {
	if !needRoot(t) {
		return
	}
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 2*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	dead, _ := f.dial(t, context.Background())
	recovering, server := f.dial(t, context.Background())
	own := ownSettings(t, recovering)
	blackhole(t, dead)
	lift := blackhole(t, recovering)
	for _, conn := range []net.Conn{dead, recovering} {
		if _, err := conn.Write([]byte("x")); err != nil { // outstanding, not acknowledged until the path is back
			t.Fatal(err)
		}
	}
	// Backoff: three retransmissions (loopback's 200 ms timeout: after about 1.4 s), the next ones seconds apart.
	for deadline := time.Now().Add(10 * time.Second); retransmissions(t, dead) < 3 || retransmissions(t, recovering) < 3; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("retransmissions %d and %d, want 3 each", retransmissions(t, dead), retransmissions(t, recovering))
		}
	}
	pathChanged() // the real routes: loopback, the source the connections have
	lift()
	result := make(chan error, 1)
	go func() { result <- ended(dead, 15*time.Second) }()
	server.SetReadDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
		t.Fatalf("the data of the sender whose path came back did not arrive: %v", err)
	}
	if err := <-result; err != nil {
		t.Errorf("the backed-off sender on a dead path: %v", err)
	}
	if !alive(t, recovering, server) {
		t.Fatal("the check ended a sender whose path came back")
	}
	for deadline := time.Now().Add(deadPeerWindow + 2*time.Second); ownSettings(t, recovering) != own; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the episode ended, want the socket's own %+v", ownSettings(t, recovering), own)
		}
	}
	if !alive(t, recovering, server) {
		t.Fatal("the check ended a sender whose path came back")
	}
}

// hostInterface adds an interface of this test alone (dummy, else veth) with an address of the benchmarking
// range (198.18.0.0/15) and returns its name and address; the test's end deletes it.
func hostInterface(t *testing.T) (name string, address stdnet.IP) {
	t.Helper()
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("an interface of the test's own needs ip")
	}
	pid := os.Getpid()
	name = fmt.Sprintf("elt%d", pid%1000000)
	address = stdnet.IPv4(198, 18, byte(pid>>8), byte(pid%250+1))
	if _, err := runTool("ip", "link", "add", name, "type", "dummy"); err != nil {
		if _, err := runTool("ip", "link", "add", name, "type", "veth", "peer", "name", name+"p"); err != nil {
			t.Skip("neither a dummy nor a veth interface: ", err)
		}
	}
	t.Cleanup(func() { runTool("ip", "link", "del", name) })
	for _, args := range [][]string{{"addr", "add", address.String() + "/32", "dev", name}, {"link", "set", name, "up"}} {
		if _, err := runTool("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	return name, address
}

// A direct connection to this host's own address on an interface that goes down is still delivered inside
// the host (the local route stays): the change neither cuts nor checks it. A socket to another host whose
// source is that address is not cut for its interface alone either: Linux still sends from the address
// (the weak host model), so the socket is judged as any other, here by the same source's check, which keeps
// it while it works (TestPathChangeJudgesASourceOnADownInterfaceByEvidence: a dead path ends).
func TestPathChangeLeavesSocketsToThisHostOnADownInterface(t *testing.T) {
	if !needRoot(t) {
		return
	}
	window := deadPeerWindow
	deadPeerWindow = 500 * time.Millisecond
	t.Cleanup(func() { deadPeerWindow = window })
	name, address := hostInterface(t)
	local := newPathFixtureOn(t, stdnet.JoinHostPort(address.String(), "0"))
	local.onHost = true
	conn, server := local.dial(t, context.Background())
	other, otherServer := local.dial(t, context.Background())
	remote := newPathFixtureOn(t, stdnet.JoinHostPort(address.String(), "0")) // stands in for another host
	far, farServer := remote.dial(t, context.Background())
	for _, c := range []net.Conn{conn, other, far} {
		if !c.LocalAddr().(*stdnet.TCPAddr).IP.Equal(address) {
			t.Fatalf("source %v, want the interface's %v", c.LocalAddr(), address)
		}
	}
	own := ownSettings(t, conn)
	farOwn := ownSettings(t, far)
	if _, err := runTool("ip", "link", "set", name, "down"); err != nil {
		t.Fatal(err)
	}
	pathChanged() // the real interfaces: the address is on an interface that is down
	// The probe's source is the far socket's own (the address is still assigned and reaches the server).
	expectSameSourceCheck(t, far, farServer, farOwn)
	if !streamEchoes(t, far, farServer) {
		t.Fatal("the socket to another host from an address whose interface is down stopped carrying data")
	}
	for _, c := range []struct {
		conn   net.Conn
		server stdnet.Conn
	}{{conn, server}, {other, otherServer}} {
		if !alive(t, c.conn, c.server) {
			t.Fatal("a network change ended a connection to this host's own address")
		}
		if _, err := c.server.Write([]byte("y")); err != nil {
			t.Fatal(err)
		}
		c.conn.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := io.ReadFull(c.conn, make([]byte, 1)); err != nil {
			t.Fatalf("a connection to this host's own address stopped receiving: %v", err)
		}
	}
	if got := ownSettings(t, conn); got != own {
		t.Fatalf("settings %+v on a connection to this host's own address, want its own %+v", got, own)
	}
}

// streamEchoes reports whether a byte crosses the connection each way.
func streamEchoes(t *testing.T, conn net.Conn, server stdnet.Conn) bool {
	if !alive(t, conn, server) {
		return false
	}
	if _, err := server.Write([]byte("y")); err != nil {
		return false
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	defer conn.SetReadDeadline(time.Time{})
	_, err := io.ReadFull(conn, make([]byte, 1))
	return err == nil
}

// peerNamespace starts a process in a network namespace of its own, which stands in for another host, and
// returns its pid; the test's end ends it.
func peerNamespace(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("unshare", "--net", "sleep", "600")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	own, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		// unshare leaves the namespace before it runs sleep.
		if theirs, err := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", cmd.Process.Pid)); err == nil && theirs != own {
			return cmd.Process.Pid
		}
		if time.Now().After(deadline) {
			t.Fatal("the peer's process did not enter a network namespace of its own")
		}
	}
}

// listenIn listens on address in the network namespace of the process pid: the socket stays there.
func listenIn(t *testing.T, pid int, address string) stdnet.Listener {
	t.Helper()
	type result struct {
		listener stdnet.Listener
		err      error
	}
	done := make(chan result, 1)
	go func() {
		// Never unlocked: the thread, which enters the peer's namespace, ends with this goroutine.
		runtime.LockOSThread()
		ns, err := unix.Open(fmt.Sprintf("/proc/%d/ns/net", pid), unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			done <- result{err: err}
			return
		}
		defer unix.Close(ns)
		if err := unix.Setns(ns, unix.CLONE_NEWNET); err != nil {
			done <- result{err: err}
			return
		}
		listener, err := stdnet.Listen("tcp4", address)
		done <- result{listener, err}
	}()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	return r.listener
}

// Linux sends from an address whose interface is down (the weak host model): a connection whose source is
// such an address goes on by whatever route reaches its server, and the replies are taken. A network change
// must not cut it for its interface alone: the probe and the check its kind calls for judge it, as any other
// socket. The server is another host (a namespace of its own) behind a veth pair; the source is a /32 on a
// separate interface that goes down. A live connection is kept through the check's window; one whose path died
// ends by the check's evidence, within its bound.
func TestPathChangeJudgesASourceOnADownInterfaceByEvidence(t *testing.T) {
	if !needRoot(t) {
		return
	}
	for _, tool := range []string{"ip", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("another host in a namespace of its own needs ", tool)
		}
	}
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 5*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	name, source := hostInterface(t)
	peer := peerNamespace(t)
	if _, err := runTool("ip", "link", "add", "eltv0", "type", "veth", "peer", "name", "eltv1"); err != nil {
		t.Skip("no veth interface: ", err)
	}
	t.Cleanup(func() { runTool("ip", "link", "del", "eltv0") })
	for _, args := range [][]string{
		{"link", "set", "eltv1", "netns", fmt.Sprint(peer)},
		{"addr", "add", "198.19.0.1/24", "dev", "eltv0"},
		{"link", "set", "eltv0", "up"},
	} {
		if _, err := runTool("ip", args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{
		{"link", "set", "lo", "up"},
		{"addr", "add", "198.19.0.2/24", "dev", "eltv1"},
		{"link", "set", "eltv1", "up"},
		{"route", "add", source.String() + "/32", "via", "198.19.0.1"}, // the replies to the source
	} {
		if _, err := runTool("nsenter", append([]string{"-t", fmt.Sprint(peer), "-n", "ip"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	f := newPathFixtureFrom(t, listenIn(t, peer, "198.19.0.2:0"))
	live, liveServer := f.dialFrom(t, context.Background(), net.IPAddress(source))
	dead, deadServer := f.dialFrom(t, context.Background(), net.IPAddress(source))
	for _, c := range []struct {
		conn   net.Conn
		server stdnet.Conn
	}{{live, liveServer}, {dead, deadServer}} {
		if !c.conn.LocalAddr().(*stdnet.TCPAddr).IP.Equal(source) {
			t.Fatalf("source %v, want the interface's %v", c.conn.LocalAddr(), source)
		}
		if !streamEchoes(t, c.conn, c.server) {
			t.Fatal("the connection to the other host does not carry data")
		}
	}
	own := ownSettings(t, live)
	if _, err := runTool("ip", "link", "set", name, "down"); err != nil {
		t.Fatal(err)
	}
	if !streamEchoes(t, live, liveServer) {
		t.Fatal("this system does not send from an address whose interface is down: the test's premise")
	}
	blackholeOn(t, dead, "eltv0")
	if _, err := dead.Write([]byte("x")); err != nil { // outstanding, never acknowledged
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	changed := time.Now()
	pathChanged() // the real interfaces: the source is on an interface that is down
	if !streamEchoes(t, live, liveServer) {
		t.Fatal("a network change cut a working connection whose source's interface is down")
	}
	if err := ended(dead, deadPeerWindow-time.Second); err != nil {
		t.Errorf("the connection on a dead path whose source's interface is down: %v", err)
	} else {
		// It ended at once before the check judged such a source by evidence.
		t.Logf("the connection on a dead path ended %v after the change (check timeout %v)", time.Since(changed).Round(10*time.Millisecond), deadPeerTimeout)
	}
	for deadline := time.Now().Add(deadPeerWindow + 2*time.Second); ownSettings(t, live) != own; time.Sleep(100 * time.Millisecond) {
		if !streamEchoes(t, live, liveServer) {
			t.Fatal("the check cut a working connection whose source's interface is down")
		}
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the window, want the socket's own %+v", ownSettings(t, live), own)
		}
	}
	if !streamEchoes(t, live, liveServer) {
		t.Fatal("a working connection whose source's interface is down did not outlive the check")
	}
}

// Two changes of the same kind in a row: the first one's check read the loss of a path that died, the path
// came back, and a second change came before the poll that read the loss acted on it. The second change
// starts the evidence afresh: the poll that read the first path's loss does not end the sender, which
// recovered.
func TestSecondChangeStartsTheEvidenceAfresh(t *testing.T) {
	if !needRoot(t) {
		return
	}
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 5*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
	f := newPathFixture(t)
	conn, server := f.dial(t, context.Background())
	own := ownSettings(t, conn)
	read, release := make(chan struct{}), make(chan struct{})
	var gate, released sync.Once
	free := func() { released.Do(func() { close(release) }) }
	t.Cleanup(free)
	hook := func(silent bool) {
		if !silent {
			return
		}
		gate.Do(func() { // the first poll that reads the loss waits
			close(read)
			<-release
		})
	}
	pathPollRead.Store(&hook)
	t.Cleanup(func() { pathPollRead.Store(nil) })
	pathChanged() // the real routes: the same source, the check starts
	lift := blackhole(t, conn)
	if _, err := conn.Write([]byte("x")); err != nil { // outstanding, not acknowledged until the path is back
		t.Fatal(err)
	}
	select {
	case <-read:
	case <-time.After(10 * time.Second):
		t.Fatalf("the check never read the loss: %d retransmissions", retransmissions(t, conn))
	}
	lift()
	server.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(server, make([]byte, 1)); err != nil {
		t.Fatalf("the data of the sender whose path came back did not arrive: %v", err)
	}
	// Wait briefly for the loopback ACK to clear the socket's retransmission count before renewing.
	for deadline := time.Now().Add(2 * time.Second); retransmissions(t, conn) != 0 && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
	}
	pathChanged() // the same source again after recovery, while the poll that read the loss still waits
	free()
	if !streamEchoes(t, conn, server) {
		t.Fatal("a poll that read the first path's loss ended the sender after its path came back")
	}
	for deadline := time.Now().Add(deadPeerWindow + 2*time.Second); ownSettings(t, conn) != own; time.Sleep(100 * time.Millisecond) {
		if !streamEchoes(t, conn, server) {
			t.Fatal("the check ended a sender whose path came back")
		}
		if time.Now().After(deadline) {
			t.Fatalf("settings %+v after the window, want the socket's own %+v", ownSettings(t, conn), own)
		}
	}
	if !streamEchoes(t, conn, server) {
		t.Fatal("the check ended a sender whose path came back")
	}
}
