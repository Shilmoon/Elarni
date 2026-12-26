package grpc

import (
	"context"
	goerrors "errors"
	"io"
	gonet "net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

func newDialer(ctx context.Context, config *Config) *dialer {
	d, _ := NewDialer(ctx, &internet.MemoryStreamConfig{ProtocolName: "grpc", ProtocolSettings: config})
	return d.(*dialer)
}

// A client's connection must not outlive its outbound. Closing one's dialer must close and forget its
// clients, a probe's too, and leave another dialer's clients alone.
func TestCloseForgetsOnlyThatDialersClients(t *testing.T) {
	dest := net.TCPDestination(net.LocalHostIP, net.Port(1))
	released, kept := newDialer(context.Background(), &Config{}), newDialer(context.Background(), &Config{})
	releasedConn, err := released.getGrpcClient(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	probeConn, err := released.getGrpcClient(session.ContextWithProbe(context.Background()), dest)
	if err != nil {
		t.Fatal(err)
	}
	keptConn, err := kept.getGrpcClient(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()

	if err := released.Close(); err != nil {
		t.Error(err)
	}
	releasedFound, keptFound := pooled(released), pooled(kept)
	if releasedFound || releasedConn.GetState() != connectivity.Shutdown {
		t.Errorf("released client: pooled %v, state %v", releasedFound, releasedConn.GetState())
	}
	if probeConn.GetState() != connectivity.Shutdown {
		t.Errorf("a probe's client is %v after its dialer closed", probeConn.GetState())
	}
	if !keptFound || keptConn.GetState() == connectivity.Shutdown {
		t.Errorf("other dialer's client: pooled %v, state %v", keptFound, keptConn.GetState())
	}
	if _, err := released.getGrpcClient(context.Background(), dest); err == nil {
		t.Error("a closed dialer dialed again")
	}
}

// gRPC's idle manager stops its timer on Close, and a stopped runtime timer
// keeps its closure, and so the closed ClientConn, until the old 30 min idle
// deadline. Through the function that dials for it, the client must keep neither its
// first dial's context nor that session's outbound: both reach the core.
func TestClosedClientKeepsNoDialSession(t *testing.T) {
	client, values, outbound := closedAfterDialWithSession(t)
	for deadline := time.Now().Add(time.Second); (values.Value() != nil || outbound.Value() != nil) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		runtime.GC()
	}
	if values.Value() != nil {
		t.Error("a closed client keeps its first dial's context reachable")
	}
	if outbound.Value() != nil {
		t.Error("a closed client keeps its first session's outbound reachable")
	}
	runtime.KeepAlive(client) // as gRPC's stopped idle timer does
}

type sessionKey struct{}

func closedAfterDialWithSession(t *testing.T) (*grpc.ClientConn, weak.Pointer[[64]byte], weak.Pointer[session.Outbound]) {
	values, outbound := new([64]byte), &session.Outbound{Name: "vless"}
	d := newDialer(context.Background(), &Config{})
	ctx := session.ContextWithOutbounds(context.WithValue(context.Background(), sessionKey{}, values), []*session.Outbound{outbound})
	client, err := d.getGrpcClient(ctx, net.TCPDestination(net.LocalHostIP, net.Port(1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	return client.ClientConn, weak.Make(values), weak.Make(outbound)
}

// Regression for PR 17 Round 2 Finding #3: gRPC probe dials must propagate
// session.ProbeDialObserver and session.IsProbe into the underlying system dialer,
// issue strictly one physical dial attempt, and never pool the probe client.
func TestDialgRPCPropagatesProbeDialObserverAndIsProbe(t *testing.T) {
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*gonet.TCPAddr)
	_ = ln.Close()

	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	d := newDialer(context.Background(), &Config{ServiceName: "TunService"})
	defer d.Close()

	var calls atomic.Int32
	var sawProbe atomic.Bool
	var sawAddr atomic.Value
	abortErr := goerrors.New("probe-observer-stop")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = session.ContextWithProbe(ctx)
	ctx = session.ContextWithProbeDialObserver(ctx, func(obsCtx context.Context, _, resolvedAddr string) error {
		calls.Add(1)
		sawProbe.Store(session.IsProbe(obsCtx))
		sawAddr.Store(resolvedAddr)
		return abortErr
	})

	conn, dialErr := d.Dial(ctx, dest)
	if conn != nil {
		_ = conn.Close()
	}
	if dialErr == nil {
		t.Fatal("Dial unexpectedly succeeded when observer aborted")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("ProbeDialObserver invocations = %d, want 1", got)
	}
	if !sawProbe.Load() {
		t.Fatal("session.IsProbe was not propagated into gRPC WithContextDialer")
	}
	wantAddr := addr.String()
	if got, _ := sawAddr.Load().(string); got != wantAddr {
		t.Fatalf("ProbeDialObserver resolvedAddr = %q, want %q", got, wantAddr)
	}

	if pooled(d) {
		t.Fatal("probe gRPC client must not be pooled")
	}
}

// A server that never answers the ClientHello must lose the connection after the handshake budget of the
// other transports, not when gRPC's own dial deadline (5 s and more) has passed.
func TestStalledTLSHandshakeEndsWithinItsBudget(t *testing.T) {
	previous := tls.HandshakeTimeout
	tls.HandshakeTimeout = 300 * time.Millisecond
	t.Cleanup(func() { tls.HandshakeTimeout = previous })
	ln, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan int64, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		n, _ := io.Copy(io.Discard, conn)
		closed <- n
	}()

	d, _ := NewDialer(context.Background(), &internet.MemoryStreamConfig{
		ProtocolName:     "grpc",
		ProtocolSettings: &Config{ServiceName: "svc"},
		SecurityType:     "tls",
		SecuritySettings: &tls.Config{ServerName: "example.com", Fingerprint: "chrome"},
	})
	// Closed only after the dial ended: closing the dialer would end the handshake as well.
	t.Cleanup(func() { d.(*dialer).Close() })
	if _, err := d.(*dialer).getGrpcClient(context.Background(), net.DestinationFromAddr(ln.Addr())); err != nil {
		t.Fatal(err)
	}
	select {
	case n := <-closed:
		if n == 0 {
			t.Fatal("the connection closed before a ClientHello")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a stalled handshake kept its connection past the budget")
	}
}
