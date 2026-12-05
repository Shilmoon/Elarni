package shadowquic

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

func startLoopbackUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sock.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := sock.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = sock.WriteToUDP(b[:n], from)
		}
	}()
	return sock.LocalAddr().(*net.UDPAddr)
}

// Exercises the real Go-to-Rust SOCKS5 UDP ASSOCIATE path with two loopback source ports:
// Go binds its UDP socket BEFORE UDP ASSOCIATE and sends that port over the authenticated
// control stream; a rogue local port sending first is dropped by Rust and cannot hijack
// the association, while Go's pre-bound port succeeds.
func TestShadowQUICGoToRustUDPAssociateBindsClientPortAndRejectsRogueLoopbackPort(t *testing.T) {
	onlyProgram(t)
	serverPort := StartTestServer(t)
	echoAddr := startLoopbackUDPEcho(t)

	cfg := &ClientConfig{
		Address:    xnet.NewIPOrDomain(xnet.LocalHostIP),
		Port:       uint32(serverPort),
		Username:   "user",
		Password:   "pass",
		ServerName: "localhost",
		Alpn:       []string{"h3"},
	}
	c := &Client{config: cfg, policy: policy.DefaultManager{}}
	t.Cleanup(func() { _ = c.Close() })

	ctrlConn, up, err := c.connect(context.Background())
	if err != nil {
		t.Fatalf("connect to Rust shadowquic client: %v", err)
	}
	defer c.release(up)
	defer ctrlConn.Close()

	// Bind Go's UDP socket BEFORE UDP ASSOCIATE, matching Client.Process.
	authorizedUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer authorizedUDP.Close()
	boundAddr := authorizedUDP.LocalAddr().(*net.UDPAddr)
	udpClientBind := xnet.UDPDestination(xnet.IPAddress(boundAddr.IP), xnet.Port(boundAddr.Port))

	request := &protocol.RequestHeader{
		Version: 5,
		Command: protocol.RequestCommandUDP,
		Address: xnet.IPAddress(echoAddr.IP),
		Port:    xnet.Port(echoAddr.Port),
		User:    up.login,
	}
	_ = ctrlConn.SetDeadline(time.Now().Add(5 * time.Second))
	relay, err := socks.ClientHandshakeWithUDPClient(request, ctrlConn, ctrlConn, &udpClientBind)
	if err != nil {
		t.Fatalf("ClientHandshakeWithUDPClient: %v", err)
	}
	_ = ctrlConn.SetDeadline(time.Time{})

	relayAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(relay.Port)}

	// Rogue loopback socket tries to send FIRST from a different local port.
	rogueUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rogueUDP.Close()

	makeSocksUDP := func(payload []byte) []byte {
		return append([]byte{0, 0, 0, 1, 127, 0, 0, 1, byte(echoAddr.Port >> 8), byte(echoAddr.Port)}, payload...)
	}

	roguePkt := makeSocksUDP([]byte("rogue-hijack"))
	for range 3 {
		if _, err := rogueUDP.WriteToUDP(roguePkt, relayAddr); err != nil {
			t.Fatal(err)
		}
	}
	_ = rogueUDP.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	var rogueReply [256]byte
	if n, _, err := rogueUDP.ReadFromUDP(rogueReply[:]); err == nil {
		t.Fatalf("rogue loopback port received %d bytes from Rust UDP relay", n)
	}

	// Authorized pre-bound socket still owns the association and gets its reply via boundLoopbackUDPConn.
	wrapped := &boundLoopbackUDPConn{UDPConn: authorizedUDP, peer: relayAddr}
	validPkt := makeSocksUDP([]byte("authorized-ok"))
	reply := make([]byte, 256)
	var got []byte
	for range 5 {
		if _, err := wrapped.Write(validPkt); err != nil {
			t.Fatal(err)
		}
		_ = wrapped.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := wrapped.Read(reply)
		if err != nil {
			continue
		}
		got = append([]byte(nil), reply[:n]...)
		break
	}
	if !bytes.Equal(got, validPkt) {
		t.Fatalf("authorized UDP reply = %q, want %q", got, validPkt)
	}
}

// Exercises shadowquic.Client.Process directly to verify it advertises its pre-bound
// loopback UDP port during SOCKS5 UDP ASSOCIATE, sends from that exact port, and drops
// datagrams from any non-relay loopback port.
func TestShadowQUICClientProcessAdvertisesPreBoundUDPPortAndFiltersPeer(t *testing.T) {
	// Fake local SOCKS5 TCP + UDP relay server.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	relaySock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relaySock.Close()
	relayPort := relaySock.LocalAddr().(*net.UDPAddr).Port

	rogueReplySock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rogueReplySock.Close()

	advertisedPortCh := make(chan int, 1)
	actualSrcPortCh := make(chan int, 1)
	serverErrCh := make(chan error, 1)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			serverErrCh <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

		// Greeting: VER=5, NMETHODS, METHODS...
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			serverErrCh <- err
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(conn, methods); err != nil {
			serverErrCh <- err
			return
		}
		// Reply NO AUTH (0x00) for simplicity in mock.
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			serverErrCh <- err
			return
		}
		// Request: VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1 (IPv4), 4-byte IP, 2-byte port.
		var req [10]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil {
			serverErrCh <- err
			return
		}
		if req[1] != 3 || req[3] != 1 {
			serverErrCh <- fmt.Errorf("unexpected request header: %v", req)
			return
		}
		advPort := int(req[8])<<8 | int(req[9])
		advertisedPortCh <- advPort

		// Reply with relaySock's 127.0.0.1:relayPort.
		if _, err := conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(relayPort >> 8), byte(relayPort)}); err != nil {
			serverErrCh <- err
			return
		}

		// Receive the client's first UDP datagram and verify its source port matches advPort.
		_ = relaySock.SetReadDeadline(time.Now().Add(5 * time.Second))
		pkt := make([]byte, 2048)
		n, from, err := relaySock.ReadFromUDP(pkt)
		if err != nil {
			serverErrCh <- err
			return
		}
		actualSrcPortCh <- from.Port

		// First inject a spoofed datagram from rogueReplySock (wrong loopback port) to client's port.
		spoof := append([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53}, []byte("spoofed")...)
		_, _ = rogueReplySock.WriteToUDP(spoof, from)

		// Then send the legitimate echo from relaySock.
		_, _ = relaySock.WriteToUDP(pkt[:n], from)
		serverErrCh <- nil

		// Keep control connection open until client closes it.
		_, _ = io.Copy(io.Discard, conn)
	}()

	stub := &stubNativeClient{running: true}
	c := &Client{
		config: &ClientConfig{
			Address:    xnet.NewIPOrDomain(xnet.LocalHostIP),
			Port:       443,
			ServerName: "localhost",
		},
		policy: policy.DefaultManager{},
		current: &upstream{
			address: ln.Addr().String(),
			native:  stub,
		},
	}
	defer c.Close()

	upR, upW := pipe.New()
	downR, downW := pipe.New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{
		Target: xnet.UDPDestination(xnet.LocalHostIP, 53),
	}})

	procDone := make(chan error, 1)
	go func() {
		procDone <- c.Process(ctx, &transport.Link{Reader: upR, Writer: downW}, nil)
	}()

	outBuf := buf.New()
	_, _ = outBuf.Write([]byte("ping-udp"))
	if err := upW.WriteMultiBuffer(buf.MultiBuffer{outBuf}); err != nil {
		t.Fatal(err)
	}

	replyMB, err := downR.ReadMultiBufferTimeout(5 * time.Second)
	if err != nil {
		t.Fatalf("ReadMultiBufferTimeout: %v", err)
	}
	var got bytes.Buffer
	for _, b := range replyMB {
		got.Write(b.Bytes())
		b.Release()
	}
	if got.String() != "ping-udp" {
		t.Fatalf("got UDP payload %q, want ping-udp (spoofed loopback reply must be ignored)", got.String())
	}

	if err := <-serverErrCh; err != nil {
		t.Fatalf("mock SOCKS5 server error: %v", err)
	}
	advPort := <-advertisedPortCh
	srcPort := <-actualSrcPortCh
	if advPort == 0 {
		t.Fatal("Client.Process advertised port 0 instead of pre-bound loopback UDP port")
	}
	if srcPort != advPort {
		t.Fatalf("UDP datagram source port = %d, advertised port = %d (must match)", srcPort, advPort)
	}

	cancel()
	_ = upW.Close()
	<-procDone
}

type stubNativeClient struct {
	running bool
}

func (s *stubNativeClient) Port() uint16  { return 0 }
func (s *stubNativeClient) Running() bool { return s.running }
func (s *stubNativeClient) Stop()         { s.running = false }
