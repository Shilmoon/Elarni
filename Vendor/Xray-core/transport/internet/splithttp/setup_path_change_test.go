package splithttp_test

import (
	"context"
	"io"
	gonet "net"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// heldTCPRelay forwards connections to target, but holds what target sends until release: a TLS
// handshake on it waits for the server's first flight. seen gets each connection it accepts.
func heldTCPRelay(t *testing.T, target string) (addr string, seen <-chan struct{}, release func()) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted, released := make(chan struct{}, 16), make(chan struct{})
	var mu sync.Mutex
	var open []gonet.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := gonet.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			mu.Lock()
			open = append(open, c, up)
			mu.Unlock()
			select {
			case accepted <- struct{}{}:
			default:
			}
			go func() { io.Copy(up, c); up.Close() }()
			go func() { <-released; io.Copy(c, up); c.Close() }()
		}
	}()
	return ln.Addr().String(), accepted, sync.OnceFunc(func() { close(released) })
}

// heldUDPRelay forwards datagrams between one client socket and target once release is called; until
// then it drops them, and a QUIC handshake on it waits for a resend. seen gets the client's first one.
func heldUDPRelay(t *testing.T, target string) (addr string, seen <-chan struct{}, release func()) {
	pc, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := gonet.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	up, err := gonet.DialUDP("udp", nil, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); up.Close() })
	first, released := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var client sync.Map // the client's address under "client"
	isReleased := func() bool {
		select {
		case <-released:
			return true
		default:
			return false
		}
	}
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := up.Read(b)
			if err != nil {
				return
			}
			if to, ok := client.Load("client"); ok && isReleased() {
				pc.WriteTo(b[:n], to.(gonet.Addr))
			}
		}
	}()
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			client.Store("client", from)
			once.Do(func() { close(first) })
			if isReleased() {
				up.Write(b[:n])
			}
		}
	}()
	return pc.LocalAddr().String(), first, sync.OnceFunc(func() { close(released) })
}

// The socket opens on one network and the change to the next comes while its TLS or QUIC handshake
// runs: the change's pass over the open connections missed it, as it had not registered yet, and
// nothing checked it after. On a path the change abandoned it lingered until its idle timeout.
func TestConnectionSetUpAcrossAChangeIsChecked(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		t.Run(map[bool]string{false: "h2", true: "h3"}[h3], func(t *testing.T) {
			t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
			server := echoServer(t, h3, nil)
			var relay string
			var seen <-chan struct{}
			var release func()
			if h3 {
				relay, seen, release = heldUDPRelay(t, server)
			} else {
				relay, seen, release = heldTCPRelay(t, server)
			}
			client := xhttpClient(t, h3, `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`)
			dest := destination(t, relay)
			type dialed struct {
				conn stat.Connection
				err  error
			}
			result := make(chan dialed, 1)
			go func() {
				conn, err := splithttp.Dial(context.Background(), dest, client)
				result <- dialed{conn, err}
			}()
			select {
			case <-seen:
			case <-time.After(5 * time.Second):
				t.Fatal("the client opened no socket")
			}
			internet.SocketPathChanged()
			time.Sleep(200 * time.Millisecond) // the change's pass and its coalescing window are over
			release()
			var conn stat.Connection
			select {
			case r := <-result:
				if r.err != nil {
					t.Fatal(r.err)
				}
				conn = r.conn
			case <-time.After(10 * time.Second):
				t.Fatal("the dial did not finish")
			}
			t.Cleanup(func() { conn.Close() })
			if err := echo(conn, 1); err != nil {
				t.Fatal(err)
			}
			state, open := splithttp.PathCheckState(relay)
			if !open {
				t.Fatal("no connection to the relay is registered for checks")
			}
			if state == internet.CarrierUnchecked {
				t.Fatal("a connection set up across a network change was not checked")
			}
		})
	}
}

// Elarni: an HTTP/3 connection registered for checks after a network change that came during its dial,
// while the outbound was torn down: the teardown held the dialer registry and waited for the dial, the
// change's notification held the path-change lock and waited for the registry, and the registration waited
// for the path-change lock. All three hung, and so did every later dial and network change. Teardown, the
// notification and a later dial all finish.
func TestH3RegistrationDuringTeardownAndPathChangeDoesNotHang(t *testing.T) {
	t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
	server := echoServer(t, true, nil)
	client := xhttpClient(t, true, `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`)
	dest := destination(t, server)
	paused, resume := make(chan struct{}), make(chan struct{})
	var first sync.Once
	t.Cleanup(splithttp.SetBeforePathRegister(func() {
		first.Do(func() {
			close(paused)
			<-resume
		})
	}))
	resumeOnce := sync.OnceFunc(func() { close(resume) })
	t.Cleanup(resumeOnce)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialed := make(chan struct{})
	go func() {
		defer close(dialed)
		if conn, err := splithttp.Dial(ctx, dest, client); err == nil {
			conn.Close()
		}
	}()
	select {
	case <-paused:
	case <-time.After(5 * time.Second):
		t.Fatal("the HTTP/3 dial did not reach its registration")
	}
	tornDown := make(chan struct{})
	go func() {
		defer close(tornDown)
		internet.ReleaseTransport(client)
	}()
	time.Sleep(100 * time.Millisecond) // the teardown is waiting for the paused dial
	notified := make(chan struct{})
	go func() {
		defer close(notified)
		internet.SocketPathChanged()
	}()
	time.Sleep(100 * time.Millisecond) // the notification is waiting for the teardown
	resumeOnce()

	deadline := time.After(5 * time.Second)
	for name, finished := range map[string]<-chan struct{}{"teardown": tornDown, "path notification": notified, "paused dial": dialed} {
		select {
		case <-finished:
		case <-deadline:
			t.Fatalf("the %s did not finish", name)
		}
	}
	next := make(chan error, 1)
	go func() {
		conn, err := splithttp.Dial(ctx, dest, client)
		if err == nil {
			err = echo(conn, 2)
			conn.Close()
		}
		next <- err
	}()
	select {
	case err := <-next:
		if err != nil {
			t.Fatalf("a dial after the teardown failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a dial after the teardown did not finish")
	}
}
