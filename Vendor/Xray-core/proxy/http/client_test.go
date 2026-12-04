package http

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	stdnet "net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http2"
)

// Routing does not send the program that serves a loopback proxy to that proxy; it asks the
// client for its server only when that server is on this device.
func TestLoopbackServerIsTheServerOnThisDevice(t *testing.T) {
	for _, c := range []struct {
		address  net.Address
		loopback bool
	}{
		{net.ParseAddress("127.0.0.1"), true},
		{net.ParseAddress("::1"), true},
		{net.ParseAddress("192.0.2.7"), false},
		{net.ParseAddress("2001:db8::7"), false},
		{net.DomainAddress("localhost"), false},
	} {
		server := net.TCPDestination(c.address, 8080)
		client := &Client{server: protocol.NewServerSpec(server, nil)}
		got, loopback := client.LoopbackServer()
		if loopback != c.loopback || loopback && got != server {
			t.Errorf("%s: LoopbackServer() = %s, %t; want %t", c.address, got, loopback, c.loopback)
		}
	}
}

type h2TestDialer struct {
	tlsConfig *tls.Config
	dials     atomic.Int32
}

func (d *h2TestDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	d.dials.Add(1)
	raw, err := (&stdnet.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	// Mirror outbound.Health.watch: probe connections close when their context ends.
	if session.IsProbe(ctx) {
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		return &stat.CounterConnection{
			Connection: xtls.Client(raw, d.tlsConfig),
			Closed:     func() { stop() },
		}, nil
	}
	return xtls.Client(raw, d.tlsConfig), nil
}

func (d *h2TestDialer) DestIpAddress() net.IP { return nil }
func (d *h2TestDialer) SetOutboundGateway(ctx context.Context, ob *session.Outbound) {
}

// Re-review P1 #2: Failover probes over an HTTP/2 proxy use a dedicated physical connection
// rather than sharing cachedH2Conns with application streams. Probe completion/cancellation
// must not close an active app H2 connection, and a stalled probe CONNECT must still cancel
// even when cachedH2Conns holds a live app H2 connection.
func TestProbeHTTP2DoesNotShareOrResetAppConnections(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []stdnet.IP{stdnet.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	serverCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	stallStarted := make(chan struct{}, 1)
	stallRelease := make(chan struct{})
	defer close(stallRelease)

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "stall.test:443" {
				select {
				case stallStarted <- struct{}{}:
				default:
				}
				select {
				case <-r.Context().Done():
				case <-stallRelease:
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			_, _ = io.Copy(flushWriter{w}, r.Body)
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert},
			NextProtos:   []string{"h2"},
			MinVersion:   tls.VersionTLS13,
		},
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		t.Fatal(err)
	}
	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeTLS(listener, "", "") }()

	addr := listener.Addr().(*stdnet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	t.Cleanup(func() {
		cachedH2Mutex.Lock()
		if cached, ok := cachedH2Conns[dest]; ok {
			_ = cached.rawConn.Close()
			delete(cachedH2Conns, dest)
		}
		cachedH2Mutex.Unlock()
	})
	dialer := &h2TestDialer{
		tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
	}

	// 1. A probe completes first: it must NOT publish its connection into cachedH2Conns.
	probeCtx1, probeCancel1 := context.WithCancel(session.ContextWithProbe(context.Background()))
	probeConn1, err := setUpHTTPTunnel(probeCtx1, dest, "ok.test:443", nil, dialer, nil, nil)
	if err != nil {
		probeCancel1()
		t.Fatalf("probe 1 failed: %v", err)
	}
	cachedH2Mutex.Lock()
	_, published := cachedH2Conns[dest]
	cachedH2Mutex.Unlock()
	if published {
		t.Fatal("probe published its connection into cachedH2Conns")
	}
	_ = probeConn1.Close()
	probeCancel1()

	// 2. App traffic opens a live H2 CONNECT stream (populating cachedH2Conns).
	appConn, err := setUpHTTPTunnel(context.Background(), dest, "app.test:443", nil, dialer, nil, nil)
	if err != nil {
		t.Fatalf("app CONNECT failed: %v", err)
	}
	defer appConn.Close()

	// 3. A subsequent probe stalls on CONNECT; it must dial its own connection (not reuse the
	// cached app H2 connection) and cancel cleanly on expiry without breaking appConn.
	dialsBefore := dialer.dials.Load()
	probeCtx2, probeCancel2 := context.WithTimeout(session.ContextWithProbe(context.Background()), 150*time.Millisecond)
	defer probeCancel2()
	done := make(chan error, 1)
	go func() {
		c, err := setUpHTTPTunnel(probeCtx2, dest, "stall.test:443", nil, dialer, nil, nil)
		if c != nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case <-stallStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("stalled probe did not reach H2 server")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled probe unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled probe did not cancel after probe context expired")
	}
	if dialer.dials.Load() <= dialsBefore {
		t.Fatal("probe reused cachedH2Conns instead of dialing a dedicated connection")
	}

	// 4. Verify the live application stream is still intact and echoing bytes.
	if _, err := appConn.Write([]byte("ping")); err != nil {
		t.Fatalf("app stream write failed after probe cancellation: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(appConn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("app stream corrupted after probe cancellation: %q, err=%v", string(buf), err)
	}
}

type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if flusher, ok := f.w.(http.Flusher); ok {
		flusher.Flush()
	}
	return n, err
}
