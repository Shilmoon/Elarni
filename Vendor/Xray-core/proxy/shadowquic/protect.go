//go:build linux || darwin

package shadowquic

import (
	"context"
	stderrors "errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

// protectSocketName is the protect server's socket in its directory.
const protectSocketName = "sq-protect"

// protectAnswerTimeout bounds one request; the client gives up on a socket after 5 s.
const protectAnswerTimeout = 5 * time.Second

// protectServer protects the ShadowQUIC client's own sockets the way the core's are (Elarni): Android's
// VPN would otherwise carry the client's packets to the server into the tunnel (VpnService.protect). The
// client sends one byte with the socket's descriptor (shadowquic's protect_socket); the server hands the
// socket to internet.RequiredSocketController and answers 0 when it is protected, 0xFF otherwise.
type protectServer struct {
	listener *net.UnixListener
	serving  sync.WaitGroup
}

// listenProtect starts a protect server whose socket is in directory, which it makes private to this
// user. A socket left there by an earlier process is replaced.
func listenProtect(directory string) (*protectServer, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	// MkdirAll keeps the mode of a directory that exists.
	if err := os.Chmod(directory, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(directory, protectSocketName)
	if err := os.Remove(path); err != nil && !stderrors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	s := &protectServer{listener: listener}
	s.serving.Add(1)
	go s.serve()
	return s, nil
}

func (s *protectServer) path() string { return s.listener.Addr().String() }

// processProtect is the process's protect server (Elarni): one serves every client, also those that
// replace others, for the life of the process.
var processProtect struct {
	sync.Mutex
	directory string
	server    *protectServer
}

// SetProtectDirectory names a directory private to the app where the protect server keeps its socket.
// Android's core sets it before it starts; without it the client's sockets are not protected.
func SetProtectDirectory(directory string) {
	processProtect.Lock()
	defer processProtect.Unlock()
	processProtect.directory = directory
}

// processProtectPath is the path of the process's protect server, started on first use, or "" while no
// directory is set or the core protects no socket. A directory that changed gets a new server, and the
// old one stops.
func processProtectPath() (string, error) {
	processProtect.Lock()
	defer processProtect.Unlock()
	directory := processProtect.directory
	if directory == "" || internet.RequiredSocketController == nil {
		return "", nil
	}
	if s := processProtect.server; s != nil && s.path() == filepath.Join(directory, protectSocketName) {
		return s.path(), nil
	}
	server, err := listenProtect(directory)
	if err != nil {
		return "", err
	}
	if old := processProtect.server; old != nil {
		old.Close()
	}
	processProtect.server = server
	return server.path(), nil
}

// Close stops the server and waits for the requests under way.
func (s *protectServer) Close() error {
	err := s.listener.Close()
	s.serving.Wait()
	return err
}

func (s *protectServer) serve() {
	defer s.serving.Done()
	for {
		conn, err := s.listener.AcceptUnix()
		if stderrors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			// Out of descriptors, for example: the client retries a refused request.
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.serving.Add(1)
		go func() {
			defer s.serving.Done()
			answerProtect(conn)
		}()
	}
}

func answerProtect(conn *net.UnixConn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(protectAnswerTimeout))
	answer := byte(0xFF)
	fd, err := receiveDescriptor(conn)
	if err == nil {
		err = protectDescriptor(fd)
		syscall.Close(fd)
		if err == nil {
			answer = 0
		}
	}
	if err != nil {
		errors.LogWarning(context.Background(), "a socket of the ShadowQUIC client was not protected: ", err)
	}
	_, _ = conn.Write([]byte{answer})
}

// receiveDescriptor reads a request: one byte with one descriptor. Every other descriptor is closed.
func receiveDescriptor(conn *net.UnixConn) (int, error) {
	data := make([]byte, 1)
	control := make([]byte, syscall.CmsgSpace(4*4)) // room for more than one, to see and close them
	n, controlLength, flags, _, err := conn.ReadMsgUnix(data, control)
	if err != nil {
		return -1, err
	}
	var descriptors []int
	messages, parseErr := syscall.ParseSocketControlMessage(control[:controlLength])
	for i := range messages {
		if rights, err := syscall.ParseUnixRights(&messages[i]); err == nil {
			descriptors = append(descriptors, rights...)
		}
	}
	if n == 1 && parseErr == nil && flags&syscall.MSG_CTRUNC == 0 && len(descriptors) == 1 {
		return descriptors[0], nil
	}
	for _, fd := range descriptors {
		syscall.Close(fd)
	}
	return -1, errors.New("a protect request needs one byte with one descriptor")
}

// protectDescriptor gives the socket to the core's socket controller.
func protectDescriptor(fd int) error {
	control := internet.RequiredSocketController
	if control == nil {
		return errors.New("no socket controller")
	}
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return err
	}
	network := "udp"
	if kind == syscall.SOCK_STREAM {
		network = "tcp"
	}
	// The socket is not connected yet, and the server does not know where it goes.
	return control(network, "", descriptor(fd))
}

// descriptor is a socket the server received, for the socket controller.
type descriptor int

func (d descriptor) Control(f func(fd uintptr)) error {
	f(uintptr(d))
	return nil
}

func (descriptor) Read(func(fd uintptr) bool) error  { return stderrors.ErrUnsupported }
func (descriptor) Write(func(fd uintptr) bool) error { return stderrors.ErrUnsupported }
