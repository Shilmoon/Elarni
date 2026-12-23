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

	app_policy "github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman"
	proxyman_outbound "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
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
	client := &Client{server: protocol.NewServerSpec(dest, nil)}
	t.Cleanup(func() { _ = client.Close() })
	dialer := &h2TestDialer{
		tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
	}

	// 1. A probe completes first: it must NOT publish its connection into client.cachedH2Conns.
	probeCtx1, probeCancel1 := context.WithCancel(session.ContextWithProbe(context.Background()))
	probeConn1, err := client.setUpHTTPTunnel(probeCtx1, dest, "ok.test:443", nil, dialer, nil, nil)
	if err != nil {
		probeCancel1()
		t.Fatalf("probe 1 failed: %v", err)
	}
	client.cachedH2Mutex.Lock()
	_, published := client.cachedH2Conns[h2CacheKey{dest: dest}]
	client.cachedH2Mutex.Unlock()
	if published {
		t.Fatal("probe published its connection into cachedH2Conns")
	}
	_ = probeConn1.Close()
	probeCancel1()

	// 2. App traffic opens a live H2 CONNECT stream (populating client.cachedH2Conns).
	appConn, err := client.setUpHTTPTunnel(context.Background(), dest, "app.test:443", nil, dialer, nil, nil)
	if err != nil {
		t.Fatalf("app CONNECT failed: %v", err)
	}
	defer appConn.Close()

	// 3. A subsequent probe stalls on CONNECT; it must dial its own connection (not reuse the
	// cached app H2 connection) and cancel cleanly without breaking appConn. It is cancelled once its
	// CONNECT is at the server: a time limit could pass during the handshakes on a busy machine.
	dialsBefore := dialer.dials.Load()
	probeCtx2, probeCancel2 := context.WithCancel(session.ContextWithProbe(context.Background()))
	defer probeCancel2()
	done := make(chan error, 1)
	go func() {
		c, err := client.setUpHTTPTunnel(probeCtx2, dest, "stall.test:443", nil, dialer, nil, nil)
		if c != nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case <-stallStarted:
		probeCancel2()
	case err := <-done:
		t.Fatalf("stalled probe ended before it reached the H2 server: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("stalled probe did not reach H2 server")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled probe unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled probe did not cancel after its context was cancelled")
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

func startTestH2ProxyServer(t *testing.T, handler http.HandlerFunc) (net.Destination, *http.Server) {
	t.Helper()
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
	srv := &http.Server{
		Handler: handler,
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
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServeTLS(listener, "", "") }()
	addr := listener.Addr().(*stdnet.TCPAddr)
	return net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port)), srv
}

// Elarni (1.11 + Fable P1): H2 connection cache is isolated per Client, evicts broken connections
// on connectHTTP2 failure, retires on socket path change, and closes on Client.Close().
func TestHTTP2CacheIsolationEvictionAndPathChange(t *testing.T) {
	var failFirst atomic.Bool
	dest, _ := startTestH2ProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "fail.test:443" && failFirst.CompareAndSwap(true, false) {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = io.Copy(flushWriter{w}, r.Body)
	})

	dialerA := &h2TestDialer{tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
	dialerB := &h2TestDialer{tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}}
	clientA := &Client{server: protocol.NewServerSpec(dest, nil)}
	clientB := &Client{server: protocol.NewServerSpec(dest, nil)}
	t.Cleanup(func() {
		_ = clientA.Close()
		_ = clientB.Close()
	})

	// 1. Two distinct Clients pointing at the same destination do not share H2 connections.
	connA1, err := clientA.setUpHTTPTunnel(context.Background(), dest, "a1.test:443", nil, dialerA, nil, nil)
	if err != nil {
		t.Fatalf("clientA dial 1 failed: %v", err)
	}
	defer connA1.Close()
	connB1, err := clientB.setUpHTTPTunnel(context.Background(), dest, "b1.test:443", nil, dialerB, nil, nil)
	if err != nil {
		t.Fatalf("clientB dial 1 failed: %v", err)
	}
	defer connB1.Close()
	if dialerA.dials.Load() != 1 || dialerB.dials.Load() != 1 {
		t.Fatalf("expected 1 dial per isolated client, got A=%d B=%d", dialerA.dials.Load(), dialerB.dials.Load())
	}

	// Second request on clientA reuses its own cached H2 connection.
	connA2, err := clientA.setUpHTTPTunnel(context.Background(), dest, "a2.test:443", nil, dialerA, nil, nil)
	if err != nil {
		t.Fatalf("clientA dial 2 failed: %v", err)
	}
	defer connA2.Close()
	if dialerA.dials.Load() != 1 {
		t.Fatalf("expected clientA to reuse cached H2 conn, dials=%d", dialerA.dials.Load())
	}

	// 2a. A non-200 HTTP status (e.g., 502) or caller context cancellation must NOT evict the
	// healthy cached H2 connection.
	failFirst.Store(true)
	if c, err := clientA.setUpHTTPTunnel(context.Background(), dest, "fail.test:443", nil, dialerA, nil, nil); err == nil {
		_ = c.Close()
		t.Fatal("expected fail.test CONNECT to fail")
	}
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if c, err := clientA.setUpHTTPTunnel(canceledCtx, dest, "canceled.test:443", nil, dialerA, nil, nil); err == nil {
		_ = c.Close()
		t.Fatal("expected canceled CONNECT to fail")
	}
	connA2b, err := clientA.setUpHTTPTunnel(context.Background(), dest, "fail.test:443", nil, dialerA, nil, nil)
	if err != nil {
		t.Fatalf("clientA follow-up after 502/cancel failed: %v", err)
	}
	defer connA2b.Close()
	if dialerA.dials.Load() != 1 {
		t.Fatalf("non-200 status or caller cancel evicted healthy cached H2 conn: dials=%d, want 1", dialerA.dials.Load())
	}

	// 2b. Dropping/breaking the underlying cached connection causes connectHTTP2 to fail with a
	// transport error, evicts the dead entry, and forces the next call to dial a fresh H2 conn.
	clientA.cachedH2Mutex.Lock()
	deadRaw := clientA.cachedH2Conns[h2CacheKey{dest: dest}].rawConn
	clientA.cachedH2Mutex.Unlock()
	_ = deadRaw.Close()
	// Either this call fails on the dead conn and evicts it (then the next call dials fresh), or
	// CanTakeNewRequest() already noticed the closed conn and dialed fresh immediately.
	if c, err := clientA.setUpHTTPTunnel(context.Background(), dest, "after-drop.test:443", nil, dialerA, nil, nil); err == nil {
		_ = c.Close()
	}
	connA3, err := clientA.setUpHTTPTunnel(context.Background(), dest, "after-drop-ok.test:443", nil, dialerA, nil, nil)
	if err != nil {
		t.Fatalf("clientA retry after dead H2 eviction failed: %v", err)
	}
	defer connA3.Close()
	if dialerA.dials.Load() != 2 {
		t.Fatalf("expected dead-connection eviction to force a fresh dial (2), got dials=%d", dialerA.dials.Load())
	}

	// 3. SocketPathChanged retires cached H2 connections so subsequent requests dial fresh.
	internet.SocketPathChanged()
	connA4, err := clientA.setUpHTTPTunnel(context.Background(), dest, "after-move.test:443", nil, dialerA, nil, nil)
	if err != nil {
		t.Fatalf("clientA dial after SocketPathChanged failed: %v", err)
	}
	defer connA4.Close()
	if dialerA.dials.Load() != 3 {
		t.Fatalf("expected SocketPathChanged to retire cached H2 conn (3 dials), got %d", dialerA.dials.Load())
	}
}

// Elarni: G1 and G2 sharing one HTTP/2 proxy outbound handler must keep partitioned cached H2
// carriers so owner-scoped idle/stalled health reaping of G1 never closes G2's live streams.
func TestHTTP2OwnerIsolationOnOwnerScopedHealthReap(t *testing.T) {
	dest, _ := startTestH2ProxyServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		_, _ = io.Copy(flushWriter{w}, r.Body)
	})

	instance, err := core.New(&core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&app_policy.Config{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Outbound: []*core.OutboundHandlerConfig{
			{
				Tag: "shared-h2",
				SenderSettings: serial.ToTypedMessage(&proxyman.SenderConfig{
					StreamSettings: &internet.StreamConfig{
						ProtocolName: "tcp",
						SecurityType: serial.GetMessageType(&xtls.Config{}),
						SecuritySettings: []*serial.TypedMessage{
							serial.ToTypedMessage(&xtls.Config{
								AllowInsecure: true,
								NextProtocol:  []string{"h2"},
							}),
						},
					},
				}),
				ProxySettings: serial.ToTypedMessage(&ClientConfig{
					Server: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(dest.Address),
						Port:    uint32(dest.Port),
					},
				}),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	handler := instance.GetFeature(outbound.ManagerType()).(outbound.Manager).GetHandler("shared-h2").(*proxyman_outbound.Handler)
	health := handler.Health()

	client := &Client{server: protocol.NewServerSpec(dest, nil)}
	t.Cleanup(func() { _ = client.Close() })

	g1Owner := proxyman_outbound.PolicyGroupHealthOwner("elarni-policy-g1")
	g2Owner := proxyman_outbound.PolicyGroupHealthOwner("elarni-policy-g2")
	g1Ctx := routing.ContextWithFlowOwner(context.Background(), g1Owner)
	g2Ctx := routing.ContextWithFlowOwner(context.Background(), g2Owner)

	// G1 opens and finishes a stream, leaving its cached H2 carrier idle.
	g1Conn, err := client.setUpHTTPTunnel(g1Ctx, dest, "g1.test:443", nil, handler, nil, nil)
	if err != nil {
		t.Fatalf("G1 H2 CONNECT failed: %v", err)
	}
	if _, err := g1Conn.Write([]byte("g1ok")); err != nil {
		t.Fatalf("G1 write failed: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(g1Conn, reply); err != nil || string(reply) != "g1ok" {
		t.Fatalf("G1 echo = (%q, %v), want g1ok", reply, err)
	}
	_ = g1Conn.Close()

	// G2 opens a long-lived echo stream through the exact same HTTP/2 proxy handler.
	g2Conn, err := client.setUpHTTPTunnel(g2Ctx, dest, "g2.test:443", nil, handler, nil, nil)
	if err != nil {
		t.Fatalf("G2 H2 CONNECT failed: %v", err)
	}
	defer g2Conn.Close()
	if _, err := g2Conn.Write([]byte("g2up")); err != nil {
		t.Fatalf("G2 initial write failed: %v", err)
	}
	if _, err := io.ReadFull(g2Conn, reply); err != nil || string(reply) != "g2up" {
		t.Fatalf("G2 initial echo = (%q, %v), want g2up", reply, err)
	}

	// Owner-scoped idle reap of G1 closes ONLY G1's cached H2 carrier; G2's live stream continues
	// echoing cleanly without io: read/write on closed pipe.
	if closed := health.CloseStalledOlderThanForOwner(g1Owner, time.Now().Add(time.Second), 0, true); closed != 1 {
		t.Fatalf("CloseStalledOlderThanForOwner(G1) = %d, want 1", closed)
	}
	if _, err := g2Conn.Write([]byte("live")); err != nil {
		t.Fatalf("G2 write failed after G1 reap: %v", err)
	}
	if _, err := io.ReadFull(g2Conn, reply); err != nil || string(reply) != "live" {
		t.Fatalf("G2 echo after G1 reap = (%q, %v), want live", reply, err)
	}

	// G1 can cleanly dial a fresh H2 carrier after its old carrier was evicted.
	if c, err := client.setUpHTTPTunnel(g1Ctx, dest, "g1-retry.test:443", nil, handler, nil, nil); err == nil {
		_ = c.Close()
	}
	g1Next, err := client.setUpHTTPTunnel(g1Ctx, dest, "g1-next.test:443", nil, handler, nil, nil)
	if err != nil {
		t.Fatalf("G1 reconnect after reap failed: %v", err)
	}
	defer g1Next.Close()
	if _, err := g1Next.Write([]byte("next")); err != nil {
		t.Fatalf("G1 reconnect write failed: %v", err)
	}
	if _, err := io.ReadFull(g1Next, reply); err != nil || string(reply) != "next" {
		t.Fatalf("G1 reconnect echo = (%q, %v), want next", reply, err)
	}
}

type closeTrackingConn struct {
	stdnet.Conn
	closed atomic.Bool
}

func (c *closeTrackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type trackingDialer struct {
	tlsConfig *tls.Config
	last      *closeTrackingConn
}

func (d *trackingDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	raw, err := (&stdnet.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	if err != nil {
		return nil, err
	}
	tracked := &closeTrackingConn{Conn: raw}
	d.last = tracked
	return xtls.Client(tracked, d.tlsConfig), nil
}

func (d *trackingDialer) DestIpAddress() net.IP                                     { return nil }
func (d *trackingDialer) SetOutboundGateway(_ context.Context, _ *session.Outbound) {}

// Elarni (1.11): negotiating an unsupported ALPN protocol closes the underlying connection.
func TestHTTPClientClosesConnOnUnsupportedALPN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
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
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"spdy/3"},
		MinVersion:   tls.VersionTLS13,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.(*tls.Conn).Handshake()
		_, _ = io.Copy(io.Discard, conn)
	}()

	addr := ln.Addr().(*stdnet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: protocol.NewServerSpec(dest, nil)}
	t.Cleanup(func() { _ = client.Close() })
	dialer := &trackingDialer{
		tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"spdy/3"}},
	}

	if conn, err := client.setUpHTTPTunnel(context.Background(), dest, "example.test:443", nil, dialer, nil, nil); err == nil {
		_ = conn.Close()
		t.Fatal("expected unsupported ALPN error")
	}
	if dialer.last == nil || !dialer.last.closed.Load() {
		t.Fatal("rawConn was not closed on unsupported ALPN protocol")
	}
}

// Elarni: a per-stream HTTP/2 RST_STREAM error must not evict a healthy shared cached H2
// connection; subsequent CONNECT streams reuse the existing TLS/H2 connection.
func TestHTTP2StreamErrorDoesNotEvictCachedConn(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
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
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "reset.test:443" {
				// Aborting the handler sends RST_STREAM on this stream only, keeping the H2 connection alive.
				panic(http.ErrAbortHandler)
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
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() { _ = srv.ServeTLS(ln, "", "") }()

	addr := ln.Addr().(*stdnet.TCPAddr)
	dest := net.TCPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	client := &Client{server: protocol.NewServerSpec(dest, nil)}
	t.Cleanup(func() { _ = client.Close() })
	dialer := &h2TestDialer{
		tlsConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}},
	}

	// Establish and cache the shared H2 connection.
	conn1, err := client.setUpHTTPTunnel(context.Background(), dest, "ok.test:443", nil, dialer, nil, nil)
	if err != nil {
		t.Fatalf("initial CONNECT failed: %v", err)
	}
	defer conn1.Close()
	if dialer.dials.Load() != 1 {
		t.Fatalf("expected 1 dial, got %d", dialer.dials.Load())
	}

	// A single stream receiving RST_STREAM fails this flow but must keep the cached H2 connection.
	if bad, err := client.setUpHTTPTunnel(context.Background(), dest, "reset.test:443", nil, dialer, nil, nil); err == nil {
		_ = bad.Close()
		t.Fatal("expected stream reset error")
	}

	// The next healthy CONNECT must reuse the cached H2 connection without redialing TLS.
	conn2, err := client.setUpHTTPTunnel(context.Background(), dest, "ok2.test:443", nil, dialer, nil, nil)
	if err != nil {
		t.Fatalf("subsequent CONNECT failed: %v", err)
	}
	defer conn2.Close()
	if dialer.dials.Load() != 1 {
		t.Fatalf("per-stream RST_STREAM evicted healthy cached H2 conn (dials=%d, want 1)", dialer.dials.Load())
	}
}
