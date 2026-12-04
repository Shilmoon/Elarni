//go:build linux || darwin

package shadowquic

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
)

// The protect server hands the socket the ShadowQUIC client sent (one byte with the descriptor, as
// shadowquic's protect_socket does) to the core's socket controller and answers 0 once it is protected.
func TestProtectServerProtectsTheSentSocket(t *testing.T) {
	socket := udpSocket(t)
	seen := useController(t, nil)

	if answer := protectOnce(t, socket); answer != 0x00 {
		t.Fatalf("answer %#x to a socket the controller protected", answer)
	}
	calls := seen.list()
	if len(calls) != 1 {
		t.Fatalf("%d controller calls", len(calls))
	}
	if calls[0].network != "udp" || calls[0].local != socket.LocalAddr().String() {
		t.Fatalf("the controller saw %+v, not the sent UDP socket %v", calls[0], socket.LocalAddr())
	}
}

// A controller that refuses, or none, is answered with 0xFF: the client must not use the socket.
func TestProtectServerReportsAFailedProtection(t *testing.T) {
	socket := udpSocket(t)

	seen := useController(t, errors.New("denied"))
	if answer := protectOnce(t, socket); answer != 0xFF {
		t.Fatalf("answer %#x to a refused protection", answer)
	}
	if n := len(seen.list()); n != 1 {
		t.Fatalf("%d controller calls", n)
	}

	internet.RequiredSocketController = nil
	if answer := protectOnce(t, socket); answer != 0xFF {
		t.Fatalf("answer %#x without a socket controller", answer)
	}

	// A request without a descriptor is refused too.
	seen = useController(t, nil)
	server := startProtectServer(t)
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: server.path(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte{0}); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, 1)
	if _, err := conn.Read(answer); err != nil || answer[0] != 0xFF {
		t.Fatalf("answer %#x, %v to a request without a descriptor", answer[0], err)
	}
	server.Close()
	if n := len(seen.list()); n != 0 {
		t.Fatalf("%d controller calls without a descriptor", n)
	}
}

// The server's socket lives in a directory only this user can enter, and a path left by an earlier
// process does not keep it from starting.
func TestProtectServerTakesOverALeftPath(t *testing.T) {
	directory := shortTempDir(t)
	if err := os.Mkdir(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, protectSocketName)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	server, err := listenProtect(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if server.path() != path {
		t.Fatalf("listens at %s, not %s", server.path(), path)
	}
	info, err := os.Stat(directory)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("the directory has mode %v", info.Mode().Perm())
	}
}

// The process's protect server starts on first use once Android's core named its directory and protects
// sockets, serves every client after that, and moves with its directory.
func TestProcessProtectServerFollowsItsDirectory(t *testing.T) {
	socket := udpSocket(t)
	first, second := shortTempDir(t), shortTempDir(t)
	useController(t, nil)
	controller := internet.RequiredSocketController
	internet.RequiredSocketController = nil
	// Registered last, so the server stops before the controller is restored.
	t.Cleanup(func() {
		processProtect.Lock()
		defer processProtect.Unlock()
		if processProtect.server != nil {
			processProtect.server.Close()
		}
		processProtect.directory, processProtect.server = "", nil
	})

	if path, err := processProtectPath(); path != "" || err != nil {
		t.Fatalf("a protect server without a directory: %q %v", path, err)
	}
	SetProtectDirectory(first)
	if path, err := processProtectPath(); path != "" || err != nil {
		t.Fatalf("a protect server without a socket controller: %q %v", path, err)
	}

	internet.RequiredSocketController = controller
	path, err := processProtectPath()
	if err != nil || path != filepath.Join(first, protectSocketName) {
		t.Fatalf("protect server at %q: %v", path, err)
	}
	server := processProtect.server
	if again, err := processProtectPath(); again != path || err != nil || processProtect.server != server {
		t.Fatalf("a second client got %q (%v), or another server", again, err)
	}
	if answer := askProtection(t, path, socket); answer != 0x00 {
		t.Fatalf("answer %#x from the process's protect server", answer)
	}

	SetProtectDirectory(second)
	moved, err := processProtectPath()
	if err != nil || moved != filepath.Join(second, protectSocketName) {
		t.Fatalf("protect server at %q after the directory changed: %v", moved, err)
	}
	if answer := askProtection(t, moved, socket); answer != 0x00 {
		t.Fatalf("answer %#x from the moved protect server", answer)
	}
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		t.Fatal("the protect server of the old directory still accepts")
	}
}

// controllerCall is one call of the socket controller: the network it was given and the local name of
// the socket it saw.
type controllerCall struct {
	network string
	local   string
}

type controllerLog struct {
	mu    sync.Mutex
	calls []controllerCall
}

func (l *controllerLog) list() []controllerCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]controllerCall(nil), l.calls...)
}

// useController installs a socket controller that records each socket and answers with refuse.
func useController(t testing.TB, refuse error) *controllerLog {
	log := &controllerLog{}
	saved := internet.RequiredSocketController
	internet.RequiredSocketController = func(network, _ string, c syscall.RawConn) error {
		call := controllerCall{network: network}
		if err := c.Control(func(fd uintptr) {
			if name, err := syscall.Getsockname(int(fd)); err == nil {
				call.local = sockaddrString(name)
			}
		}); err != nil {
			return err
		}
		log.mu.Lock()
		log.calls = append(log.calls, call)
		log.mu.Unlock()
		return refuse
	}
	t.Cleanup(func() { internet.RequiredSocketController = saved })
	return log
}

func sockaddrString(name syscall.Sockaddr) string {
	switch a := name.(type) {
	case *syscall.SockaddrInet4:
		return (&net.UDPAddr{IP: a.Addr[:], Port: a.Port}).String()
	case *syscall.SockaddrInet6:
		return (&net.UDPAddr{IP: a.Addr[:], Port: a.Port}).String()
	}
	return ""
}

func udpSocket(t testing.TB) *net.UDPConn {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	return socket
}

// shortTempDir is a directory with a short path: a Unix socket's path is limited to about 100 bytes.
func shortTempDir(t testing.TB) string {
	directory, err := os.MkdirTemp("", "sq")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return filepath.Join(directory, "protect")
}

// startProtectServer runs a protect server until the test ends. Its Close waits for the requests under
// way, so that a test may change the socket controller afterwards.
func startProtectServer(t testing.TB) *protectServer {
	server, err := listenProtect(shortTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

// protectOnce sends the socket's descriptor to a new protect server the way the ShadowQUIC client does and
// returns the answer once the server is closed.
func protectOnce(t testing.TB, socket *net.UDPConn) byte {
	t.Helper()
	server := startProtectServer(t)
	defer server.Close()
	return askProtection(t, server.path(), socket)
}

// askProtection sends the socket's descriptor to the protect server at path and returns the answer.
func askProtection(t testing.TB, path string, socket *net.UDPConn) byte {
	t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	raw, err := socket.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sendErr error
	if err := raw.Control(func(fd uintptr) {
		_, _, sendErr = conn.WriteMsgUnix([]byte{0}, syscall.UnixRights(int(fd)), nil)
	}); err != nil || sendErr != nil {
		t.Fatal(err, sendErr)
	}
	answer := make([]byte, 1)
	if _, err := conn.Read(answer); err != nil {
		t.Fatal(err)
	}
	return answer[0]
}

// useProtectServer makes every client the outbound starts ask a protect server of the test to protect
// its sockets, as Android's core does, and returns the server's path. The socket controller must be in
// place first: the server is closed before it is restored.
func useProtectServer(t testing.TB) string {
	server := startProtectServer(t)
	saved := protectSocketPath
	protectSocketPath = func() (string, error) { return server.path(), nil }
	t.Cleanup(func() { protectSocketPath = saved })
	return server.path()
}
