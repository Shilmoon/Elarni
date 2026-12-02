package internet

import (
	"context"
	goerrors "errors"
	"fmt"
	"io"
	stdnet "net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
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

// blackhole drops every packet of conn's tuple, both ways, inside this network namespace (the Linux
// container runs these tests as root in one), as a path that died beyond the first hop does: the socket
// keeps its route and source. lift lets the packets through again; the test's end does too.
func blackhole(t *testing.T, conn net.Conn) (lift func()) {
	t.Helper()
	local, remote := conn.LocalAddr().(*stdnet.TCPAddr), conn.RemoteAddr().(*stdnet.TCPAddr)
	run := func(name string, args ...string) error {
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s %v: %v: %s", name, args, err, out)
		}
		return nil
	}
	var undo []func() error
	if _, err := exec.LookPath("nft"); err == nil {
		table := fmt.Sprintf("elarni_test_%d_%d", local.Port, remote.Port)
		for _, args := range [][]string{
			{"add", "table", "inet", table},
			{"add", "chain", "inet", table, "input", "{", "type", "filter", "hook", "input", "priority", "0", ";", "}"},
			{"add", "rule", "inet", table, "input", "tcp", "sport", fmt.Sprint(local.Port), "tcp", "dport", fmt.Sprint(remote.Port), "drop"},
			{"add", "rule", "inet", table, "input", "tcp", "sport", fmt.Sprint(remote.Port), "tcp", "dport", fmt.Sprint(local.Port), "drop"},
		} {
			if err := run("nft", args...); err != nil {
				run("nft", "delete", "table", "inet", table)
				t.Fatal(err)
			}
		}
		undo = append(undo, func() error { return run("nft", "delete", "table", "inet", table) })
	} else if _, err := exec.LookPath("iptables"); err == nil {
		for _, ports := range [][2]int{{local.Port, remote.Port}, {remote.Port, local.Port}} {
			rule := []string{"INPUT", "-p", "tcp", "--sport", fmt.Sprint(ports[0]), "--dport", fmt.Sprint(ports[1]), "-j", "DROP"}
			if err := run("iptables", append([]string{"-I"}, rule...)...); err != nil {
				for _, u := range undo {
					u()
				}
				t.Fatal(err)
			}
			undo = append(undo, func() error { return run("iptables", append([]string{"-D"}, rule...)...) })
		}
	} else {
		t.Skip("dropping one connection's packets needs nft or iptables")
	}
	lifted := false
	lift = func() {
		if lifted {
			return
		}
		lifted = true
		for _, u := range undo {
			if err := u(); err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(lift)
	return lift
}

// needRoot skips a test that drops packets in its network namespace.
func needRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("dropping one connection's packets needs root: the Linux container runs this as root in its own network namespace")
	}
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
	needRoot(t)
	timeout, window := deadPeerTimeout, deadPeerWindow
	deadPeerTimeout, deadPeerWindow = 500*time.Millisecond, 7*time.Second
	t.Cleanup(func() { deadPeerTimeout, deadPeerWindow = timeout, window })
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
	needRoot(t)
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
