package splithttp_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// The socket opens on one network and the change to the next comes while its TLS or QUIC handshake
// runs: the change's pass over the open connections missed it, as it had not registered yet, and
// nothing checked it after. On a path the change abandoned it lingered until its idle timeout.
func TestConnectionSetUpAcrossAChangeIsChecked(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		t.Run(map[bool]string{false: "h2", true: "h3"}[h3], func(t *testing.T) {
			t.Cleanup(splithttp.SetPathChangeTiming(500*time.Millisecond, 50*time.Millisecond))
			server := echoServer(t, h3, nil)
			var relay string
			var connections func() int
			held := new(atomic.Bool)
			held.Store(true) // the handshake waits: for the server's first flight, or over HTTP/3 for a resend
			if h3 {
				relay, connections = udpRelay(t, server, 0, held)
			} else {
				var accepted *atomic.Int32
				relay, accepted = tcpRelay(t, server, nil, held)
				connections = func() int { return int(accepted.Load()) }
			}
			client := xhttpClient(t, h3, `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`)
			dest := destination(t, relay)
			type dialed struct {
				conn stat.Connection
				err  error
			}
			result := make(chan dialed, 1)
			go func() {
				conn, err := client.Dial(context.Background(), dest)
				result <- dialed{conn, err}
			}()
			for deadline := time.Now().Add(5 * time.Second); connections() == 0; time.Sleep(time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the client opened no socket")
				}
			}
			internet.SocketPathChanged()
			time.Sleep(200 * time.Millisecond) // the change's pass and its coalescing window are over
			held.Store(false)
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
	settings := xhttpClientConfig(t, true, `{"path":"/x","mode":"stream-one","xmux":{"maxConnections":1}}`)
	client := splithttp.OpenDialer(t, settings)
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
		if conn, err := client.Dial(ctx, dest); err == nil {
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
		common.Close(client)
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
	client = splithttp.OpenDialer(t, settings) // the next outbound's
	go func() {
		conn, err := client.Dial(ctx, dest)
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
