//go:build linux && !android

package net

import (
	"encoding/json"
	"errors"
	"io"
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
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// findInodeInFile matches one socket against a table file as a lookup batch does.
func findInodeInFile(path, local, remote string, udp bool) (string, error) {
	q := newSocketQuery(path, local, remote, udp)
	if err := scanTable(path, []*socketQuery{q}); err != nil {
		return "", err
	}
	if q.ambiguous {
		return "", errors.New("ambiguous socket ownership")
	}
	return q.inode, nil
}

func TestLinuxProcessLookupPeerAndAmbiguity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tcp")
	firstRow := "0: 0100007F:C000 010200C0:01BB 01 0:0 0:0 0 0 0 101\n"
	rows := firstRow +
		"1: 0100007F:C000 020200C0:01BB 01 0:0 0:0 0 0 0 102\n"
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	for remote, expected := range map[string]string{"010200C0:01BB": "101", "020200C0:01BB": "102", "030200C0:01BB": ""} {
		inode, err := findInodeInFile(path, "0100007F:C000", remote, false)
		if err != nil || inode != expected {
			t.Fatalf("%s: inode=%s err=%v", remote, inode, err)
		}
	}
	if _, err := findInodeInFile(path, "0100007F:C000", "", false); err == nil {
		t.Fatal("missing destination chose between ambiguous TCP sockets")
	}
	// A batch matches every lookup for a table in one pass; each keeps its own answer.
	shared := []*socketQuery{newSocketQuery(path, "0100007F:C000", "020200C0:01BB", false), newSocketQuery(path, "0100007F:C000", "010200C0:01BB", false), newSocketQuery(path, "0100007F:C001", "", false)}
	if err := scanTable(path, shared); err != nil || shared[0].inode != "102" || shared[1].inode != "101" || shared[2].inode != "" {
		t.Fatalf("one pass for three lookups: %q %q %q err=%v", shared[0].inode, shared[1].inode, shared[2].inode, err)
	}
	if err := os.WriteFile(path, []byte(firstRow), 0600); err != nil {
		t.Fatal(err)
	}
	if inode, err := findInodeInFile(path, "0100007F:C000", "", false); err != nil || inode != "101" {
		t.Fatalf("unique TCP socket without destination: inode=%s err=%v", inode, err)
	}
	rows = "0: 00000000:C000 00000000:0000 07 0:0 0:0 0 0 0 101\n" +
		"1: 00000000:C000 00000000:0000 07 0:0 0:0 0 0 0 102\n"
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := findInodeInFile(path, "0100007F:C000", "010200C0:01BB", true); err == nil {
		t.Fatal("ambiguous wildcard sockets chose an arbitrary process")
	}
}

// Apps open many connections in a row. Once a process owned a socket, finding
// its next one must not readlink every open file on the host (14 ms at 10k fds).
func TestLinuxRecentOwnerSkipsTheFullScan(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	lookup := func() {
		t.Helper()
		client, err := net.Dial("tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		local, remote := client.LocalAddr().(*net.TCPAddr), listener.Addr().(*net.TCPAddr)
		pid, _, _, err := FindProcess("tcp", "127.0.0.1", uint16(local.Port), "127.0.0.1", uint16(remote.Port))
		if err != nil || pid != os.Getpid() {
			t.Fatalf("pid=%d err=%v", pid, err)
		}
	}
	lookup()
	own, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	reads := 0
	readLink = func(path string) (string, error) { reads++; return os.Readlink(path) }
	defer func() { readLink = os.Readlink }()
	lookup()
	// Our own descriptors, the new client socket, and the exe link.
	if reads > len(own)+2 {
		t.Fatalf("lookup read %d links; this process has %d descriptors", reads, len(own))
	}
}

// An unconnected application's UDP socket stays wildcard-bound in /proc even
// though its outgoing packet has the selected interface address.
func TestLinuxWildcardUDPProcess(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := "127.0.0.1"
			if network == "udp6" {
				ip = "::1"
			}
			peer, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(ip)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			client, err := net.ListenUDP(network, &net.UDPAddr{})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if _, err := client.WriteToUDP([]byte("fixture"), peer.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			pid, _, _, err := FindProcess("udp", ip, uint16(client.LocalAddr().(*net.UDPAddr).Port), ip, uint16(peer.LocalAddr().(*net.UDPAddr).Port))
			if err != nil || pid != os.Getpid() {
				t.Fatalf("pid=%d err=%v", pid, err)
			}
			pid, _, _, err = FindProcess("udp", ip, uint16(client.LocalAddr().(*net.UDPAddr).Port), "", 0)
			if err != nil || pid != os.Getpid() {
				t.Fatalf("UDP without destination: pid=%d err=%v", pid, err)
			}
		})
	}
}

// Java, .NET and Go open IPv6 sockets that also carry IPv4. Such a socket is listed only in the
// IPv6 table, bound to [::] or to the IPv4-mapped address, while its flow has IPv4 addresses.
func TestLinuxDualStackSocketProcess(t *testing.T) {
	t.Run("udp", func(t *testing.T) {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		client, err := net.ListenUDP("udp", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if _, err := client.WriteToUDP([]byte("fixture"), peer.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Skip("no dual-stack sockets here: ", err)
		}
		port := uint16(client.LocalAddr().(*net.UDPAddr).Port)
		pid, _, _, err := FindProcess("udp", "127.0.0.1", port, "127.0.0.1", uint16(peer.LocalAddr().(*net.UDPAddr).Port))
		if err != nil || pid != os.Getpid() {
			t.Fatalf("pid=%d err=%v", pid, err)
		}
	})
	t.Run("tcp", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		peerPort := listener.Addr().(*net.TCPAddr).Port
		fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Skip("no IPv6 sockets here: ", err)
		}
		defer syscall.Close(fd)
		mapped := syscall.SockaddrInet6{Port: peerPort}
		copy(mapped.Addr[:], net.IPv4(127, 0, 0, 1).To16())
		if err := syscall.Connect(fd, &mapped); err != nil {
			t.Skip("no dual-stack sockets here: ", err)
		}
		local, err := syscall.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		pid, _, _, err := FindProcess("tcp", "127.0.0.1", uint16(local.(*syscall.SockaddrInet6).Port), "127.0.0.1", uint16(peerPort))
		if err != nil || pid != os.Getpid() {
			t.Fatalf("pid=%d err=%v", pid, err)
		}
	})
}

type lookupResult struct {
	pid int
	err error
}

// findAsync looks up a local IPv4 socket on its own goroutine, as concurrent connections do.
func findAsync(network string, port, peerPort int) <-chan lookupResult {
	result := make(chan lookupResult, 1)
	go func() {
		pid, _, _, err := FindProcess(network, "127.0.0.1", uint16(port), "127.0.0.1", uint16(peerPort))
		result <- lookupResult{pid, err}
	}()
	return result
}

func awaitLookup(t *testing.T, result <-chan lookupResult, wantPID int) {
	t.Helper()
	select {
	case r := <-result:
		if r.err != nil || r.pid != wantPID {
			t.Fatalf("pid=%d err=%v, want pid %d", r.pid, r.err, wantPID)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("lookup did not return")
	}
}

type pausedTable struct {
	io.ReadCloser
	paused  chan<- struct{}
	release <-chan struct{}
}

func (p pausedTable) Close() error {
	close(p.paused)
	<-p.release
	return p.ReadCloser.Close()
}

// pauseTables counts table reads and holds the first one, after all its rows were read, until
// release is called: that batch's snapshot is taken while it still reads.
func pauseTables(t *testing.T) (opens *atomic.Int32, paused <-chan struct{}, release func()) {
	opens = new(atomic.Int32)
	pausedSignal, released := make(chan struct{}), make(chan struct{})
	original := openTable
	openTable = func(name string) (io.ReadCloser, error) {
		table, err := original(name)
		if err != nil || opens.Add(1) > 1 {
			return table, err
		}
		return pausedTable{table, pausedSignal, released}, nil
	}
	release = sync.OnceFunc(func() { close(released) })
	// TCP lookups find their socket without the table where the kernel answers by address.
	keyed := findTCPSocketInode
	findTCPSocketInode = func(netip.AddrPort, netip.AddrPort) (uint32, uint32, error) { return 0, 0, nil }
	t.Cleanup(func() { openTable, findTCPSocketInode = original, keyed })
	t.Cleanup(release)
	return opens, pausedSignal, release
}

func awaitSignal(t *testing.T, signal <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(10 * time.Second):
		t.Fatal(what, " did not happen")
	}
}

func awaitQueued(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; runtime.Gosched() {
		lookups.Lock()
		queued := len(lookups.next)
		lookups.Unlock()
		if queued == n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d lookups queued, want %d", queued, n)
		}
	}
}

func setRecentOwners(t *testing.T, pids ...string) {
	recentOwners.Lock()
	saved := recentOwners.pids
	recentOwners.pids = pids
	recentOwners.Unlock()
	t.Cleanup(func() {
		recentOwners.Lock()
		recentOwners.pids = saved
		recentOwners.Unlock()
	})
}

func port(addr net.Addr) int {
	_, p, _ := net.SplitHostPort(addr.String())
	n, _ := strconv.Atoi(p)
	return n
}

// socketChild runs executable's TestFindProcessChild, which holds a TCP and a UDP socket to address.
func socketChild(t *testing.T, executable, address string) (pid, tcpPort, udpPort int) {
	cmd := exec.Command(executable, "-test.run=^TestFindProcessChild$")
	cmd.Env = append(os.Environ(), "ELARNI_PROCESS_FIXTURE="+address)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); cmd.Process.Kill(); cmd.Wait() })
	var sources []string
	if err := json.NewDecoder(out).Decode(&sources); err != nil || len(sources) != 2 {
		t.Fatalf("child sockets %v: %v", sources, err)
	}
	tcp, _ := net.ResolveTCPAddr("tcp", sources[0])
	udp, _ := net.ResolveUDPAddr("udp", sources[1])
	return cmd.Process.Pid, tcp.Port, udp.Port
}

// Elarni: each new connection of a burst read the whole socket table and walked the same descriptors.
// Lookups that queue behind a running batch share one read per table and one descriptor walk, each
// socket still gets its own process, and a socket of a recent owner does not wait while the batch
// walks every process for another app's socket.
// newestDescriptor returns this process's highest descriptor, other than the one listing them.
func newestDescriptor(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	newest := -1
	for _, entry := range entries {
		fd, err := strconv.Atoi(entry.Name())
		if link, _ := os.Readlink("/proc/self/fd/" + entry.Name()); err == nil && fd > newest && !strings.HasSuffix(link, "/fd") {
			newest = fd
		}
	}
	return newest
}

func TestLinuxBurstSharesOneScanPerBatch(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Nothing has to listen for UDP there: another process may hold that port.
	childPID, childTCP, childUDP := socketChild(t, executable, listener.Addr().String())
	own := loopbackConns(t, 16)
	ownUDP, err := net.Dial("udp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer ownUDP.Close()

	self, child := strconv.Itoa(os.Getpid()), strconv.Itoa(childPID)
	setRecentOwners(t, self)
	opens, paused, release := pauseTables(t)
	var ownWalks atomic.Int32
	childReached, childWalk := make(chan struct{}), make(chan struct{})
	reachChild, unblockChild := sync.OnceFunc(func() { close(childReached) }), sync.OnceFunc(func() { close(childWalk) })
	newest := "/proc/" + self + "/fd/" + strconv.Itoa(newestDescriptor(t))
	readLink = func(path string) (string, error) {
		if path == newest {
			ownWalks.Add(1) // walks read the newest descriptors first
		}
		if strings.HasPrefix(path, "/proc/"+child+"/fd/") {
			reachChild()
			<-childWalk
		}
		return os.Readlink(path)
	}
	t.Cleanup(func() { readLink = os.Readlink })
	t.Cleanup(unblockChild)

	first := findAsync("tcp", port(own[0].LocalAddr()), port(own[0].RemoteAddr()))
	awaitSignal(t, paused, "the first table read")
	var ownResults []<-chan lookupResult
	for _, c := range own[1:] {
		ownResults = append(ownResults, findAsync("tcp", port(c.LocalAddr()), port(c.RemoteAddr())))
	}
	ownResults = append(ownResults, findAsync("udp", port(ownUDP.LocalAddr()), port(ownUDP.RemoteAddr())))
	childResults := []<-chan lookupResult{
		findAsync("tcp", childTCP, port(listener.Addr())),
		findAsync("udp", childUDP, port(listener.Addr())),
	}
	awaitQueued(t, len(ownResults)+len(childResults))
	release()

	awaitLookup(t, first, os.Getpid())
	for _, result := range ownResults {
		awaitLookup(t, result, os.Getpid()) // while the walk still waits at the child's descriptors
	}
	awaitSignal(t, childReached, "the walk through the child")
	unblockChild()
	for _, result := range childResults {
		awaitLookup(t, result, childPID)
	}
	if n := opens.Load(); n != 3 {
		t.Fatalf("%d table reads for 1 + %d lookups, want 3 (tcp, then tcp and udp once for the burst)", n, len(ownResults)+len(childResults))
	}
	if n := ownWalks.Load(); n != 2 {
		t.Fatalf("walked this process's descriptors %d times, want 2 (once per batch)", n)
	}
}

// A lookup that arrives while a batch still reads must not take that batch's answer: the table may
// have been read before its socket existed, and "not found" would skip the app's routing rule.
func TestLinuxLookupAfterASnapshotSeesItsSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	early, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer early.Close()
	_, paused, release := pauseTables(t)
	first := findAsync("tcp", port(early.LocalAddr()), port(listener.Addr()))
	awaitSignal(t, paused, "the first table read") // the batch has read every row and is still reading

	late, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer late.Close()
	second := findAsync("tcp", port(late.LocalAddr()), port(listener.Addr()))
	awaitQueued(t, 1)
	release()
	awaitLookup(t, first, os.Getpid())
	awaitLookup(t, second, os.Getpid())
}

// The misses forget the owners of recent connections, so each lookup walks the descriptors.
func BenchmarkLinuxFindProcess(b *testing.B) {
	loopbackConns(b, 500)
	targets := loopbackConns(b, 64)
	forgetOwners := func() {
		recentOwners.Lock()
		recentOwners.pids = nil
		recentOwners.Unlock()
	}
	b.Run("single-miss", func(b *testing.B) {
		for b.Loop() {
			forgetOwners()
			lookupOwnConn(b, targets[0])
		}
	})
	b.Run("burst64-miss", func(b *testing.B) {
		for b.Loop() {
			forgetOwners()
			lookupBurst(b, targets)
		}
	})
}

// A package upgrade replaces the files of running programs; until such a program restarts,
// /proc/<pid>/exe reads "<path> (deleted)". Rules name the path, so the lookup drops the suffix.
func TestLinuxProcessOfAReplacedExecutable(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(t.TempDir(), "upgraded-app")
	if err := os.WriteFile(app, program, 0o755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	childPID, childTCP, _ := socketChild(t, app, listener.Addr().String())
	// Upgrade it as dpkg does: the new file takes the old one's name.
	upgraded := app + ".dpkg-new"
	if err := os.WriteFile(upgraded, program, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(upgraded, app); err != nil {
		t.Fatal(err)
	}
	if link, _ := os.Readlink("/proc/" + strconv.Itoa(childPID) + "/exe"); link != app+" (deleted)" {
		t.Fatalf("exe link %q, want the replaced form", link)
	}
	pid, name, path, err := FindProcess("tcp", "127.0.0.1", uint16(childTCP), "127.0.0.1", uint16(port(listener.Addr())))
	if err != nil || pid != childPID || name != "upgraded-app" || path != app {
		t.Fatalf("lookup pid=%d name=%q path=%q err=%v; want pid=%d %q", pid, name, path, err, childPID, app)
	}
}

// A new connection's socket has the highest descriptor number, so its lookup reads only the
// newest descriptors, not every one the owner holds.
func TestLinuxLookupReadsTheNewestDescriptorsFirst(t *testing.T) {
	loopbackConns(t, 64)
	newest := loopbackConns(t, 1)[0] // the client; its accepted end is newer still
	setRecentOwners(t, strconv.Itoa(os.Getpid()))
	var reads atomic.Int32
	readLink = func(path string) (string, error) { reads.Add(1); return os.Readlink(path) }
	t.Cleanup(func() { readLink = os.Readlink })
	lookupOwnConn(t, newest)
	if n := reads.Load(); n > 4 { // the accepted end, the client, and the exe link
		t.Fatalf("the newest connection's lookup read %d links", n)
	}
}

// passSocket opens a UDP socket and starts n programs that inherit it, then closes this process's
// own copy. It returns the socket's port, its peer's and the programs' process ids.
func passSocket(t *testing.T, n int) (srcPort, peerPort int, pids []string) {
	t.Helper()
	conn, err := net.Dial("udp", "127.0.0.1:9") // nothing is sent
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	file, err := conn.(*net.UDPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for range n {
		pids = append(pids, strconv.Itoa(startSleep(t, file)))
	}
	return port(conn.LocalAddr()), 9, pids
}

func startSleep(t *testing.T, files ...*os.File) int {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.ExtraFiles = files
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd.Process.Pid
}

// countReads counts the descriptors that lookups read of each process.
func countReads(t *testing.T) func(pid int) int {
	var mutex sync.Mutex
	reads := map[string]int{}
	readLink = func(path string) (string, error) {
		if pid, _, ok := strings.Cut(strings.TrimPrefix(path, "/proc/"), "/fd/"); ok {
			mutex.Lock()
			reads[pid]++
			mutex.Unlock()
		}
		return os.Readlink(path)
	}
	t.Cleanup(func() { readLink = os.Readlink })
	return func(pid int) int {
		mutex.Lock()
		defer mutex.Unlock()
		return reads[strconv.Itoa(pid)]
	}
}

// noProcess returns the id of no process: it is above the kernel's largest.
func noProcess(i int) string { return strconv.Itoa(1<<23 + i) }

// A desktop's programs take turns. One that opened a connection before a hundred others did is
// found without the full walk, and the list of remembered programs stays bounded.
func TestLinuxManyProgramsTakingTurnsAreRemembered(t *testing.T) {
	srcPort, peerPort, pids := passSocket(t, 1)
	owner, _ := strconv.Atoi(pids[0])
	setRecentOwners(t)
	rememberOwner(pids[0])
	for i := range 99 {
		rememberOwner(noProcess(i))
	}
	reads := countReads(t)
	awaitLookup(t, findAsync("udp", srcPort, peerPort), owner)
	if n := reads(os.Getpid()); n != 0 {
		t.Fatalf("read %d descriptors of a program that is not remembered", n)
	}
	for i := range 1000 {
		rememberOwner(noProcess(i))
	}
	if n := len(recentOwners.pids); n != maxRecentOwners {
		t.Fatalf("%d programs remembered, want %d", n, maxRecentOwners)
	}
}

// The kernel says which user opened a socket. A program's first lookup reads that user's programs
// and leaves the open files of the others alone, unless the socket was passed on to one of them.
func TestLinuxFirstLookupReadsTheSocketsUserFirst(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child, childTCP, childUDP := socketChild(t, executable, listener.Addr().String())
	foreign := os.Getpid() // stands for a program of another user, with files of its own
	processUser = func(pid string) (uint32, error) {
		if uid, err := processUID(pid); pid != strconv.Itoa(foreign) {
			return uid, err
		}
		return uint32(os.Getuid()) + 1, nil
	}
	t.Cleanup(func() { processUser = processUID })
	for network, srcPort := range map[string]int{"tcp": childTCP, "udp": childUDP} {
		setRecentOwners(t)
		reads := countReads(t)
		awaitLookup(t, findAsync(network, srcPort, port(listener.Addr())), child)
		if n := reads(foreign); n != 0 {
			t.Fatalf("%s: read %d descriptors of another user's program", network, n)
		}
	}
	setRecentOwners(t)
	srcPort, peerPort, pids := passSocket(t, 1)
	foreign, _ = strconv.Atoi(pids[0])
	awaitLookup(t, findAsync("udp", srcPort, peerPort), foreign)
}

// A remembered program only says where to look first: a socket it passed on belongs to the program
// that holds it now, whoever else is remembered.
func TestLinuxRememberedOwnerMustHoldTheSocket(t *testing.T) {
	srcPort, peerPort, pids := passSocket(t, 1)
	holder, _ := strconv.Atoi(pids[0])
	setRecentOwners(t, strconv.Itoa(os.Getpid()), strconv.Itoa(startSleep(t)))
	awaitLookup(t, findAsync("udp", srcPort, peerPort), holder)
}

// Two programs hold one socket when one starts the other without closing it. The older part of the
// memory names the same one as the full walk, not the one that connected last.
func TestLinuxSharedSocketKeepsItsOwner(t *testing.T) {
	srcPort, peerPort, pids := passSocket(t, 2)
	slices.Sort(pids) // the walk's order
	want, _ := strconv.Atoi(pids[0])
	setRecentOwners(t)
	awaitLookup(t, findAsync("udp", srcPort, peerPort), want)

	setRecentOwners(t)
	rememberOwner(pids[0])
	rememberOwner(pids[1])
	for i := range newestOwners {
		rememberOwner(noProcess(i))
	}
	awaitLookup(t, findAsync("udp", srcPort, peerPort), want)
}

// The first lookup of a batch takes others along. It returns with its own answer, not with theirs.
func TestLinuxFirstLookupDoesNotWaitForItsBatch(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	childPID, childTCP, _ := socketChild(t, executable, listener.Addr().String())
	own := loopbackConns(t, 1)[0]
	setRecentOwners(t, strconv.Itoa(os.Getpid()))
	childReached, childWalk := make(chan struct{}), make(chan struct{})
	reachChild, unblockChild := sync.OnceFunc(func() { close(childReached) }), sync.OnceFunc(func() { close(childWalk) })
	readLink = func(path string) (string, error) {
		if strings.HasPrefix(path, "/proc/"+strconv.Itoa(childPID)+"/fd/") {
			reachChild()
			<-childWalk
		}
		return os.Readlink(path)
	}
	t.Cleanup(func() { readLink = os.Readlink })
	t.Cleanup(unblockChild)

	// The child's lookup is queued already when this program's starts the batch.
	reading := func(is bool) {
		lookups.Lock()
		lookups.reading = is
		lookups.Unlock()
	}
	reading(true)
	other := findAsync("tcp", childTCP, port(listener.Addr()))
	awaitQueued(t, 1)
	reading(false)
	first := findAsync("tcp", port(own.LocalAddr()), port(own.RemoteAddr()))
	awaitSignal(t, childReached, "the walk through the child")
	awaitLookup(t, first, os.Getpid())
	unblockChild()
	awaitLookup(t, other, childPID)
}

// On one CPU a short lookup ends before the next of its burst runs. They still share their walks.
func TestLinuxBurstSharesItsWalksOnOneCPU(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	conns := loopbackConns(t, 64)
	setRecentOwners(t, strconv.Itoa(os.Getpid()))
	newest := "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.Itoa(newestDescriptor(t))
	var walks atomic.Int32
	readLink = func(path string) (string, error) {
		if path == newest {
			walks.Add(1) // every walk begins with the newest descriptor
		}
		return os.Readlink(path)
	}
	t.Cleanup(func() { readLink = os.Readlink })
	lookupBurst(t, conns)
	if n := walks.Load(); n > 16 {
		t.Fatalf("%d walks for %d lookups at once", n, len(conns))
	}
}
