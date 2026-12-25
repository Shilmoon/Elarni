package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	awg "github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// offlineDNS resolves every name to loopback unless offline is set.
type offlineDNS struct{ offline *atomic.Bool }

func (offlineDNS) Type() any    { return dns.ClientType() }
func (offlineDNS) Start() error { return nil }
func (offlineDNS) Close() error { return nil }
func (d offlineDNS) LookupIP(string, dns.IPOption) ([]net.IP, uint32, error) {
	if d.offline.Load() {
		return nil, 0, errors.New("offline")
	}
	return []net.IP{net.IPv4(127, 0, 0, 1)}, 0, nil
}

// Regression: a start that failed while offline closed the device and its TUN,
// so every later dial failed with "closed" until the core restarted.
func TestWireGuardRetriesFailedStart(t *testing.T) {
	var dnsOffline, socketOffline atomic.Bool
	previous := internet.RequiredSocketController
	internet.RequiredSocketController = func(string, string, syscall.RawConn) error {
		if socketOffline.Load() {
			return errors.New("offline")
		}
		return nil
	}
	t.Cleanup(func() { internet.RequiredSocketController = previous })
	for _, amnezia := range []bool{false, true} {
		// IpcSet fails resolving the peer endpoint; dev.Up fails opening the bind's socket.
		for _, failing := range []string{"endpoint_dns", "bind_socket"} {
			t.Run(fmt.Sprintf("amnezia=%t/%s", amnezia, failing), func(t *testing.T) {
				offline := &dnsOffline
				if failing == "bind_socket" {
					offline = &socketOffline
				}
				clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				clientTun, clientNet, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
				if err != nil {
					t.Fatal(err)
				}
				serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, true)
				if err != nil {
					clientTun.Close()
					t.Fatal(err)
				}
				serverSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					clientTun.Close()
					serverTun.Close()
					t.Fatal(err)
				}
				serverBind := &bind{preserveHeader: amnezia, listenFunc: func() (net.PacketConn, bool, error) { return serverSocket, false, nil }}
				var server tunnelDevice
				settings := map[string]string{}
				if amnezia {
					server = amneziaDevice{Device: awg.NewDevice(adaptAmneziaTUN(serverTun), &amneziaBind{serverBind}, &awg.Logger{Verbosef: func(string, ...any) {}, Errorf: t.Logf})}
					// Headers must match the server's, so a retry that skipped the config could not handshake.
					settings = map[string]string{"jc": "2", "jmin": "10", "jmax": "20", "h1": "100000-100100", "h2": "200000-200100", "h3": "300000-300100", "h4": "400000-400100"}
				} else {
					server = wireguardDevice{Device: device.NewDevice(serverTun, serverBind, &device.Logger{Verbosef: func(string, ...any) {}, Errorf: t.Logf})}
				}
				defer serverSocket.Close()
				defer server.Close()
				serverConfig := "private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\n"
				for key, value := range settings {
					serverConfig += key + "=" + value + "\n"
				}
				if err := server.IpcSet(serverConfig + "public_key=" + hex.EncodeToString(clientKey.PublicKey().Bytes()) + "\nallowed_ip=10.29.0.2/32\n"); err != nil {
					t.Fatal(err)
				}
				if err := server.Up(); err != nil {
					t.Fatal(err)
				}
				endpoint := fmt.Sprintf("localhost:%d", serverSocket.LocalAddr().(*net.UDPAddr).Port)
				handler := &Handler{conf: &DeviceConfig{SecretKey: hex.EncodeToString(clientKey.Bytes()), Amnezia: amnezia, AmneziaSettings: settings,
					Peers: []*PeerConfig{{PublicKey: hex.EncodeToString(serverKey.PublicKey().Bytes()), Endpoint: endpoint, AllowedIps: []string{"0.0.0.0/0"}}}},
					dns: offlineDNS{&dnsOffline}, tun: clientTun, tnet: clientNet, streamSettings: &internet.MemoryStreamConfig{}}
				defer handler.Close()

				offline.Store(true)
				if err := handler.init(context.Background()); err == nil {
					t.Fatal("WireGuard started while offline")
				}
				offline.Store(false)
				if err := handler.init(context.Background()); err != nil {
					t.Fatalf("WireGuard did not start once back online: %v", err)
				}
				remote := netip.MustParseAddrPort("10.29.0.1:18183")
				full, family := convertToFullAddr(remote)
				listener, err := gonet.ListenTCP(serverStack, full, family)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					io.Copy(conn, conn)
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				connection, err := clientNet.DialContextTCPAddrPort(ctx, remote)
				cancel()
				if err != nil {
					t.Fatal(err)
				}
				checkEcho(t, connection)
				if err := handler.Close(); err != nil {
					t.Fatal(err)
				}
				if err := handler.init(context.Background()); err == nil {
					t.Fatal("closed WireGuard handler restarted")
				}
			})
		}
	}
}

// Regression: replies were read into one buf.Size buffer, so a datagram over
// 8 KiB reached the client truncated although the handler carries large packets.
func TestWireGuardDeliversLargeUDPReplies(t *testing.T) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTun, clientNet, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, true)
	if err != nil {
		clientTun.Close()
		t.Fatal(err)
	}
	serverSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		clientTun.Close()
		serverTun.Close()
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, &bind{listenFunc: func() (net.PacketConn, bool, error) { return serverSocket, false, nil }}, &device.Logger{Verbosef: func(string, ...any) {}, Errorf: t.Logf})
	defer serverSocket.Close()
	defer server.Close()
	if err := server.IpcSet("private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\npublic_key=" + hex.EncodeToString(clientKey.PublicKey().Bytes()) + "\nallowed_ip=10.29.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	handler := &Handler{conf: &DeviceConfig{SecretKey: hex.EncodeToString(clientKey.Bytes()),
		Peers: []*PeerConfig{{PublicKey: hex.EncodeToString(serverKey.PublicKey().Bytes()), Endpoint: serverSocket.LocalAddr().String(), AllowedIps: []string{"0.0.0.0/0"}}}},
		dns: offlineDNS{&atomic.Bool{}}, tun: clientTun, tnet: clientNet, streamSettings: &internet.MemoryStreamConfig{}}
	defer handler.Close()
	if err := handler.init(context.Background()); err != nil {
		t.Fatal(err)
	}
	remote := netip.MustParseAddrPort("10.29.0.1:5300")
	full, family := convertToFullAddr(remote)
	listener, err := gonet.DialUDP(serverStack, &full, nil, family)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	reply := make([]byte, 9000)
	for i := range reply {
		reply[i] = byte(i % 251)
	}
	go func() {
		request := make([]byte, 16)
		_, peer, err := listener.ReadFrom(request)
		if err == nil {
			listener.WriteTo(reply, peer)
		}
	}()
	conn, err := clientNet.DialUDPAddrPort(netip.AddrPort{}, remote)
	if err != nil {
		t.Fatal(err)
	}
	packets := conn.(*xnet.PacketConnWrapper).PacketConn
	defer packets.Close()
	client := &udpConnClient{PacketConn: packets, dest: net.UDPAddrFromAddrPort(remote)}
	request := buf.New()
	request.WriteString("ping")
	if err := client.WriteMultiBuffer(buf.MultiBuffer{request}); err != nil {
		t.Fatal(err)
	}
	packets.SetReadDeadline(time.Now().Add(10 * time.Second))
	received, err := client.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(received)
	if len(received) != 1 || !bytes.Equal(received[0].Bytes(), reply) {
		t.Fatalf("received %d bytes in %d buffers, want the %d-byte reply in one", received.Len(), len(received), len(reply))
	}
}

// Regression: the bind kept its first socket for the device's life. On Windows
// that socket stays on the adapter it was bound to, so after the default route
// moved to another adapter the tunnel was dead until the core restarted.
func TestWireGuardRebindsWhenTheSocketPathChanges(t *testing.T) {
	clientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTun, clientNet, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, true)
	if err != nil {
		clientTun.Close()
		t.Fatal(err)
	}
	serverSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		clientTun.Close()
		serverTun.Close()
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, &bind{listenFunc: func() (net.PacketConn, bool, error) { return serverSocket, false, nil }}, &device.Logger{Verbosef: func(string, ...any) {}, Errorf: t.Logf})
	defer serverSocket.Close()
	defer server.Close()
	if err := server.IpcSet("private_key=" + hex.EncodeToString(serverKey.Bytes()) + "\npublic_key=" + hex.EncodeToString(clientKey.PublicKey().Bytes()) + "\nallowed_ip=10.29.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	// The relay stands in for the network: packets from a dead client socket reach nothing.
	relay, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	var mu sync.Mutex
	var client, dead string
	go func() {
		packet := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFrom(packet)
			if err != nil {
				return
			}
			mu.Lock()
			to := serverSocket.LocalAddr().String()
			if from.String() == to {
				to = client
			} else if from.String() != dead {
				client = from.String()
			} else {
				to = ""
			}
			mu.Unlock()
			if address, err := net.ResolveUDPAddr("udp4", to); to != "" && err == nil {
				relay.WriteTo(packet[:n], address)
			}
		}
	}()
	handler := &Handler{conf: &DeviceConfig{SecretKey: hex.EncodeToString(clientKey.Bytes()),
		Peers: []*PeerConfig{{PublicKey: hex.EncodeToString(serverKey.PublicKey().Bytes()), Endpoint: relay.LocalAddr().String(), AllowedIps: []string{"0.0.0.0/0"}}}},
		dns: offlineDNS{&atomic.Bool{}}, tun: clientTun, tnet: clientNet, streamSettings: &internet.MemoryStreamConfig{}}
	defer handler.Close()
	if err := handler.init(context.Background()); err != nil {
		t.Fatal(err)
	}
	remote := netip.MustParseAddrPort("10.29.0.1:5301")
	full, family := convertToFullAddr(remote)
	listener, err := gonet.DialUDP(serverStack, &full, nil, family)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		packet := make([]byte, 64)
		for {
			n, peer, err := listener.ReadFrom(packet)
			if err != nil {
				return
			}
			listener.WriteTo(packet[:n], peer)
		}
	}()
	echo := func() bool {
		conn, err := clientNet.DialUDPAddrPort(netip.AddrPort{}, remote)
		if err != nil {
			return false
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			return false
		}
		reply := make([]byte, 16)
		n, err := conn.Read(reply)
		return err == nil && string(reply[:n]) == "ping"
	}
	if !echo() {
		t.Fatal("tunnel did not start")
	}
	mu.Lock()
	dead = client
	mu.Unlock()
	if echo() {
		t.Fatal("the old path still carried traffic")
	}
	internet.SocketPathChanged()
	for deadline := time.Now().Add(10 * time.Second); !echo(); {
		if time.Now().After(deadline) {
			t.Fatal("WireGuard stayed on the old path after it changed")
		}
	}
}

// BenchmarkWireGuardBulkTransfer sends 64 MiB up and then receives 64 MiB through the outbound's
// gVisor netstack and WireGuard engine to a loopback peer with its own netstack. Compare a gVisor or
// engine update with -bench=WireGuardBulkTransfer -benchtime=1x, one process per run.
func BenchmarkWireGuardBulkTransfer(b *testing.B) {
	const size = 64 << 20
	f := newTunnelFixture(b, fixtureOptions{mtu: tunnelMTU(1420, false), dns: offlineDNS{&atomic.Bool{}}})
	clientNet, serverStack := f.clientNet, f.serverStack
	if err := f.handler.init(context.Background()); err != nil {
		b.Fatal(err)
	}
	// The sink answers one byte once the upload ends; the source sends size bytes and closes.
	serve := func(port uint16, handle func(net.Conn)) {
		full, family := convertToFullAddr(netip.AddrPortFrom(netip.MustParseAddr("10.29.0.1"), port))
		listener, err := gonet.ListenTCP(serverStack, full, family)
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() { defer conn.Close(); handle(conn) }()
			}
		}()
	}
	serve(18185, func(conn net.Conn) {
		if n, _ := io.Copy(io.Discard, conn); n == size {
			conn.Write([]byte{1})
		}
	})
	chunk := make([]byte, 64<<10)
	serve(18186, func(conn net.Conn) {
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := conn.Write(chunk); err != nil {
				return
			}
		}
	})
	dial := func(port uint16) net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := clientNet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(netip.MustParseAddr("10.29.0.1"), port))
		if err != nil {
			b.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(2 * time.Minute))
		return conn
	}
	var up, down time.Duration
	b.SetBytes(2 * size)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		started := time.Now()
		upload := dial(18185)
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := upload.Write(chunk); err != nil {
				b.Fatal(err)
			}
		}
		upload.(*gonet.TCPConn).CloseWrite()
		if _, err := io.ReadFull(upload, make([]byte, 1)); err != nil {
			b.Fatalf("upload not confirmed: %v", err)
		}
		upload.Close()
		up += time.Since(started)
		started = time.Now()
		download := dial(18186)
		if n, err := io.Copy(io.Discard, download); err != nil || n != size {
			b.Fatalf("downloaded %d bytes: %v", n, err)
		}
		download.Close()
		down += time.Since(started)
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)*size/(1<<20)/up.Seconds(), "up-MiB/s")
	b.ReportMetric(float64(b.N)*size/(1<<20)/down.Seconds(), "down-MiB/s")
}

// Platforms report a network change as a burst of signals; each rebind loses the datagrams in flight.
func TestBurstOfPathChangesRebindsOnceMore(t *testing.T) {
	const gap = 200 * time.Millisecond
	moves, done := make(chan struct{}, 1), make(chan struct{})
	var passes atomic.Int32
	defer close(done)
	go coalesce(moves, done, gap, func() { passes.Add(1) })
	// Signals spread over most of one gap, as a path monitor reports a change. A loaded runner
	// oversleeps each step; one sent after a gap would rightly start a third rebind.
	signals := 0
	for start := time.Now(); time.Since(start) < gap*9/10; signals++ {
		select {
		case moves <- struct{}{}:
		default:
		}
		time.Sleep(gap / 10)
	}
	time.Sleep(3 * gap)
	if n := passes.Load(); n < 1 || n > 2 {
		t.Fatalf("a burst of %d signals ran %d rebinds, want 1 or 2", signals, n)
	}
}

// toldWriter is the reply's end of a pipe that tells when it was written to.
type toldWriter struct {
	*pipe.Writer
	wrote chan struct{}
}

func (w *toldWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	err := w.Writer.WriteMultiBuffer(mb)
	w.wrote <- struct{}{}
	return err
}

// A reply through the tunnel that the app has not read yet stays to be read when the server resets the
// connection, and then the error; and when the reply ended and the app's side stays open past the time that
// is left for it (policy's UplinkOnly), and then its end.
func TestWireGuardLeavesTheReplyToBeRead(t *testing.T) {
	f := newTunnelFixture(t, fixtureOptions{})
	f.handler.policyManager = policy.DefaultManager{}
	for i, tc := range []struct {
		name   string
		unread int // of the upload, when the server closes: a reset
		end    error
	}{
		{"reset", 5, io.ErrClosedPipe},
		{"ended", 0, io.EOF},
	} {
		port := uint16(18181 + i)
		full, family := convertToFullAddr(netip.AddrPortFrom(netip.MustParseAddr("10.29.0.1"), port))
		listener, err := gonet.ListenTCP(f.serverStack, full, family)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		replied := make(chan struct{})
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("reply"))
			io.ReadFull(conn, make([]byte, len("upload")-tc.unread))
			<-replied
			conn.Close()
		}()

		uplink, upload := pipe.New()
		reply, w := pipe.New()
		output := &toldWriter{Writer: w, wrote: make(chan struct{}, 8)}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress("10.29.0.1"), xnet.Port(port))}})
		ended := make(chan error, 1)
		go func() { ended <- f.handler.Process(ctx, &transport.Link{Reader: uplink, Writer: output}, nil) }()
		if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("upload"))); err != nil {
			t.Fatal(err)
		}
		select {
		case <-output.wrote:
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the reply did not come", tc.name)
		}
		close(replied)
		select {
		case err := <-ended:
			if err == nil {
				t.Fatalf("%s: the connection ended without an error", tc.name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the connection did not end", tc.name)
		}
		if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
			t.Fatalf("%s: read %q, %v", tc.name, got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != tc.end {
			t.Fatalf("%s: then read %v; want %v", tc.name, err, tc.end)
		}
	}
}

// lateClose is a reply's writer whose Close is held up until the outbound gives the reply up, or for a moment;
// one that drains waits only for that, as the TUN's does while the app reads nothing.
type lateClose struct {
	*pipe.Writer
	drains bool
	failed chan struct{}
}

func (w *lateClose) Draining() bool { return w.drains }

func (w *lateClose) Fail() {
	w.Writer.Fail()
	close(w.failed)
}

func (w *lateClose) Close() error {
	wait := time.After(100 * time.Millisecond)
	if w.drains {
		wait = nil
	}
	select {
	case <-w.failed:
	case <-wait:
	}
	return w.Writer.Close()
}

// uplinkOnly is the policy with that time for the app's side after the reply.
type uplinkOnly struct {
	policy.DefaultManager
	time.Duration
}

func (p uplinkOnly) ForLevel(level uint32) policy.Session {
	s := p.DefaultManager.ForLevel(level)
	s.Timeouts.UplinkOnly = p.Duration
	return s
}

// A whole reply ends as one, also when no time is left for the app's side after it. One that still drains is
// given up after that time.
func TestWireGuardClosesAWholeReplyBeforeItsConnection(t *testing.T) {
	f := newTunnelFixture(t, fixtureOptions{})
	full, family := convertToFullAddr(netip.MustParseAddrPort("10.29.0.1:18191"))
	listener, err := gonet.ListenTCP(f.serverStack, full, family)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.ReadFull(conn, make([]byte, len("upload")))
			conn.Write([]byte("reply"))
			conn.Close()
		}
	}()
	for _, drains := range []bool{false, true} {
		f.handler.policyManager = uplinkOnly{Duration: 0}
		want := io.EOF
		if drains {
			f.handler.policyManager, want = uplinkOnly{Duration: 50 * time.Millisecond}, io.ErrClosedPipe
		}
		uplink, upload := pipe.New()
		reply, output := pipe.New()
		if err := upload.WriteMultiBuffer(buf.MergeBytes(nil, []byte("upload"))); err != nil {
			t.Fatal(err)
		}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress("10.29.0.1"), 18191)}})
		ended := make(chan error, 1)
		go func() {
			ended <- f.handler.Process(ctx, &transport.Link{Reader: uplink, Writer: &lateClose{Writer: output, drains: drains, failed: make(chan struct{})}}, nil)
		}()
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Fatalf("drains %t: the connection did not end", drains)
		}
		if got, err := reply.ReadMultiBufferTimeout(5 * time.Second); got.String() != "reply" || err != nil {
			t.Fatalf("drains %t: read %q, %v", drains, got, err)
		}
		if _, err := reply.ReadMultiBufferTimeout(5 * time.Second); err != want {
			t.Errorf("drains %t: then read %v; want %v", drains, err, want)
		}
	}
}

// silentResolver is the tunnel's DNS server, which answers nothing. It tells of each datagram it gets.
func silentResolver(t *testing.T, f *tunnelFixture) chan struct{} {
	t.Helper()
	address, family := convertToFullAddr(netip.MustParseAddrPort("10.29.0.1:53"))
	conn, err := gonet.DialUDP(f.serverStack, &address, nil, family)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	asked := make(chan struct{}, 8)
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, _, err := conn.ReadFrom(buffer); err != nil {
				return
			}
			asked <- struct{}{}
		}
	}()
	return asked
}

// The app closes its connection while the tunnel's DNS server is asked for its name. The flow ends with it.
func TestWireGuardFlowEndsWithItsConnectionWhileItsNameIsLookedUp(t *testing.T) {
	f := newTunnelFixture(t, fixtureOptions{})
	f.handler.policyManager = policy.DefaultManager{}
	asked := silentResolver(t, f)
	uplink, _ := pipe.New()
	_, reply := pipe.New()
	ctx, closeConnection := context.WithCancel(context.Background())
	defer closeConnection()
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.TCPDestination(xnet.ParseAddress("site.test"), 443)}})
	ended := make(chan error, 1)
	go func() { ended <- f.handler.Process(ctx, &transport.Link{Reader: uplink, Writer: reply}, nil) }()
	select {
	case <-asked:
	case err := <-ended:
		t.Fatalf("the flow ended before its lookup: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel's DNS server was not asked")
	}
	closeConnection()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the flow ran on after its connection was closed")
	}
}

// An XUDP flow goes on when the connection that began it has ended, and so do the lookups of its datagrams' names.
func TestWireGuardLooksUpNamesOfAFlowThatOutlivesItsConnection(t *testing.T) {
	f := newTunnelFixture(t, fixtureOptions{})
	f.handler.policyManager = policy.DefaultManager{}
	asked := silentResolver(t, f)
	uplink, upload := pipe.New()
	_, reply := pipe.New()
	ctx, closeConnection := context.WithCancel(context.Background())
	defer closeConnection()
	resolver := xnet.UDPDestination(xnet.ParseAddress("10.29.0.1"), 53)
	ctx = session.ContextWithTimeoutOnly(session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: resolver}}), true)
	go f.handler.Process(ctx, &transport.Link{Reader: uplink, Writer: reply}, nil)
	defer upload.Interrupt()
	for _, target := range []xnet.Destination{resolver, xnet.UDPDestination(xnet.ParseAddress("site.test"), 9)} {
		datagram := buf.FromBytes([]byte("datagram"))
		datagram.UDP = &target
		if err := upload.WriteMultiBuffer(buf.MultiBuffer{datagram}); err != nil {
			t.Fatal(err)
		}
		select {
		case <-asked:
		case <-time.After(5 * time.Second):
			t.Fatalf("nothing came through the tunnel for the datagram to %v", target)
		}
		closeConnection()
	}
}

// The name an XUDP flow begins with is looked up for the flow as well, not for the connection that began it.
func TestWireGuardAnswersTheFirstNameOfAFlowWhoseConnectionEnded(t *testing.T) {
	f := newTunnelFixture(t, fixtureOptions{})
	f.handler.policyManager = policy.DefaultManager{}
	asked := silentResolver(t, f)
	uplink, _ := pipe.New()
	_, reply := pipe.New()
	ctx, closeConnection := context.WithCancel(context.Background())
	defer closeConnection()
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: xnet.UDPDestination(xnet.ParseAddress("site.test"), 9)}})
	ctx = session.ContextWithTimeoutOnly(ctx, true)
	ended := make(chan error, 1)
	go func() { ended <- f.handler.Process(ctx, &transport.Link{Reader: uplink, Writer: reply}, nil) }()
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel's DNS server was not asked")
	}
	closeConnection()
	select {
	case err := <-ended:
		t.Fatalf("the flow ended with the connection that began it: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
}
