package wireguard

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	xnet "github.com/xtls/xray-core/common/net"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// pipeTUN copies packets from one gVisor stack to another until from closes.
func pipeTUN(from, to tun.Device) {
	bufs, sizes := [][]byte{make([]byte, 2048)}, []int{0}
	for {
		n, err := from.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			to.Write([][]byte{bufs[i][:sizes[i]]}, 0)
		}
	}
}

// Each WireGuard flow to a domain, and each UDP packet to one, resolved through
// the tunnel again; upstream keeps answers for their TTL.
func TestTunnelLookupsReuseAnswersWithinTheirTTL(t *testing.T) {
	clientTun, clientNet, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, []netip.Addr{netip.MustParseAddr("10.29.0.1")}, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer clientTun.Close()
	serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer serverTun.Close()
	go pipeTUN(clientTun, serverTun)
	go pipeTUN(serverTun, clientTun)

	dnsAddress, dnsFamily := convertToFullAddr(netip.MustParseAddrPort("10.29.0.1:53"))
	dnsSocket, err := gonet.DialUDP(serverStack, &dnsAddress, nil, dnsFamily)
	if err != nil {
		t.Fatal(err)
	}
	defer dnsSocket.Close()
	var queries atomic.Int32
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, err := dnsSocket.ReadFrom(buffer)
			if err != nil {
				return
			}
			var request dns.Msg
			if request.Unpack(buffer[:n]) != nil {
				continue
			}
			queries.Add(1)
			response := new(dns.Msg)
			response.SetReply(&request)
			for _, q := range request.Question {
				ttl := uint32(60)
				if q.Name == "short.test." {
					ttl = 0
				}
				response.Answer = append(response.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP("192.0.2.29")})
			}
			if packet, err := response.Pack(); err == nil {
				dnsSocket.WriteTo(packet, from)
			}
		}
	}()

	lookup := func(host string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		addresses, err := clientNet.LookupContextHost(ctx, host)
		if err != nil || !slices.Contains(addresses, "192.0.2.29") {
			t.Fatalf("lookup %s: %v %v", host, addresses, err)
		}
	}
	for range 3 {
		lookup("cached.test")
	}
	if got := queries.Load(); got != 1 {
		t.Fatalf("%d queries for three lookups within the TTL, want 1", got)
	}
	for range 2 {
		lookup("short.test")
	}
	if got := queries.Load(); got != 3 {
		t.Fatalf("%d queries after two lookups of a TTL 0 answer, want 3", got)
	}
}

// Every packet WireGuard decrypts passes through netTun.Write; a buffer that
// never goes back to gVisor's pools leaves each one to the GC instead.
func TestInjectedPacketsReturnTheirBuffersToThePools(t *testing.T) {
	device, _, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	packet := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+1200)
	ip := header.IPv4(packet)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(packet)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     tcpip.AddrFrom4([4]byte{10, 29, 0, 1}),
		DstAddr:     tcpip.AddrFrom4([4]byte{10, 29, 0, 99}),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	header.UDP(packet[header.IPv4MinimumSize:]).Encode(&header.UDPFields{SrcPort: 1, DstPort: 9, Length: uint16(len(packet) - header.IPv4MinimumSize)})
	allocs := testing.AllocsPerRun(1000, func() {
		device.Write([][]byte{packet}, 0)
	})
	t.Logf("%.2f allocations per packet", allocs)
	if allocs >= 3 { // unreleased buffers cost 5; -race drops a quarter of pool puts
		t.Fatalf("each packet allocated %.2f times", allocs)
	}
}

// gVisor grows a receive buffer to 4 MiB for a fast reader and keeps it full once the
// reader stalls, so every stalled connection through the tunnel held about 4 MB.
func TestTunnelTCPReceiveBuffersStopAtTwoMiB(t *testing.T) {
	_, _, gstack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer gstack.Close()
	var sizes tcpip.TCPReceiveBufferSizeRangeOption
	if err := gstack.TransportProtocolOption(tcp.ProtocolNumber, &sizes); err != nil {
		t.Fatal(err)
	}
	if sizes.Max != receiveBufferMax(runtime.GOOS) || sizes.Default > sizes.Max {
		t.Fatalf("receive buffer range %+v, want at most %d", sizes, receiveBufferMax(runtime.GOOS))
	}
	if got := receiveBufferMax("linux"); got != 2<<20 {
		t.Fatalf("desktop receive buffers stop at %d, want 2 MiB", got)
	}
}

// iOS kills the packet tunnel above about 50 MB; 40 stalled downloads at 2 MiB each held 120 MB.
func TestTunnelTCPReceiveBuffersStopAtOneMiBOnIOS(t *testing.T) {
	if got := receiveBufferMax("ios"); got != 1<<20 {
		t.Fatalf("iOS receive buffers stop at %d, want 1 MiB", got)
	}
}

// delayTUN is pipeTUN over a path that takes delay.
func delayTUN(from, to tun.Device, delay time.Duration) {
	type batch struct {
		at      time.Time
		packets [][]byte
	}
	path := make(chan batch, 1<<14)
	go func() {
		for sent := range path {
			time.Sleep(time.Until(sent.at))
			to.Write(sent.packets, 0)
		}
	}()
	defer close(path)
	bufs, sizes := make([][]byte, from.BatchSize()), make([]int, from.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	for {
		n, err := from.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		packets := make([][]byte, n)
		for i := range packets {
			packets[i] = bytes.Clone(bufs[i][:sizes[i]])
		}
		path <- batch{time.Now().Add(delay), packets}
	}
}

// Half of a 2 MiB buffer per round trip stopped one download at 84 Mbit/s at 100 ms. A fast one now grows further, by
// no more than its part of the room, which it gives back when it closes.
func TestFastTunnelDownloadGrowsAboveTheReceiveLimit(t *testing.T) {
	clientTun, clientNet, clientStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer clientTun.Close()
	serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, false)
	if err != nil {
		t.Fatal(err)
	}
	defer serverTun.Close()
	go delayTUN(clientTun, serverTun, 20*time.Millisecond)
	go delayTUN(serverTun, clientTun, 20*time.Millisecond)
	createForwarder(serverStack, func(conn net.Conn, _ xnet.Destination) {
		for data := make([]byte, 64<<10); ; {
			if _, err := conn.Write(data); err != nil {
				return
			}
		}
	})
	base := receiveBufferMax(runtime.GOOS)
	each, total := receiveBufferGrowth(runtime.GOOS)
	limit := func(gstack *stack.Stack) int {
		var sizes tcpip.TCPReceiveBufferSizeRangeOption
		if err := gstack.TransportProtocolOption(tcp.ProtocolNumber, &sizes); err != nil {
			t.Fatal(err)
		}
		return sizes.Max
	}
	room := clientTun.(*netTun).room
	taken := func() int {
		room.mu.Lock()
		defer room.mu.Unlock()
		return total - room.free
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := clientNet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("192.0.2.1:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	endpoints := clientStack.RegisteredEndpoints()
	if len(endpoints) != 1 {
		t.Fatalf("the client has %d connections, want 1", len(endpoints))
	}
	// gVisor grows the buffer when the reader copies more in a round trip than in those before. A reader that takes each
	// piece as it comes copies what the machine manages, on a loaded one too little to grow at all; one read of what has
	// waited is a fast download on every machine.
	deadline := time.Now().Add(20 * time.Second)
	conn.SetReadDeadline(deadline)
	for data := make([]byte, 4<<20); taken() == 0; {
		for {
			waiting, err := endpoints[0].(tcpip.Endpoint).GetSockOptInt(tcpip.ReceiveQueueSizeOption)
			if err != nil {
				t.Fatal(err)
			}
			if waiting >= 256<<10 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the buffer did not grow above the limit; %d bytes wait to be read", waiting)
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := conn.Read(data); err != nil {
			t.Fatal(err)
		}
	}
	if got := taken(); got <= 0 || got > each {
		t.Fatalf("one fast download took %d bytes above the limit, want some and at most %d", got, each)
	}
	if got := limit(serverStack); got != base {
		t.Fatalf("a server's connections, which nothing counts, may grow to %d", got)
	}
	conn.Close()
	conn.Close()
	if got := taken(); got != 0 {
		t.Fatalf("%d bytes are still taken after the connection closed", got)
	}
	if got := limit(clientStack); got != base+each {
		t.Fatalf("the limit is %d after the connection closed, want %d", got, base+each)
	}
}

// greedyEndpoint grows its buffer as far as the stack lets it, as the fastest download would.
type greedyEndpoint struct {
	tcpip.Endpoint
	stack *stack.Stack
}

func (e *greedyEndpoint) ModerateRecvBuf(int) {
	var sizes tcpip.TCPReceiveBufferSizeRangeOption
	e.stack.TransportProtocolOption(tcp.ProtocolNumber, &sizes)
	time.Sleep(time.Millisecond) // the others read the limit now
	if options := e.SocketOptions(); int64(sizes.Max) > options.GetReceiveBufferSize() {
		options.SetReceiveBufferSize(int64(sizes.Max), false)
	}
}

// Connections that grow at the same moment take the room once, not once each: iOS kills the tunnel above about 50 MB.
func TestTunnelDownloadsTogetherStayWithinTheRoom(t *testing.T) {
	device, _, gstack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.3")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	for _, goos := range []string{"linux", "ios"} {
		base := receiveBufferMax(goos)
		each, total := receiveBufferGrowth(goos)
		room := &receiveRoom{stack: gstack, base: base, each: each, free: total}
		room.take(0)
		var endpoints []*roomEndpoint
		for range 12 {
			ep, tcpipErr := gstack.NewEndpoint(tcp.ProtocolNumber, header.IPv4ProtocolNumber, new(waiter.Queue))
			if tcpipErr != nil {
				t.Fatal(tcpipErr)
			}
			endpoints = append(endpoints, &roomEndpoint{Endpoint: &greedyEndpoint{ep, gstack}, room: room})
		}
		var group sync.WaitGroup
		for _, ep := range endpoints {
			group.Go(func() {
				for range 3 {
					ep.ModerateRecvBuf(1)
				}
			})
		}
		group.Wait()
		grown := 0
		for _, ep := range endpoints {
			above := max(0, int(ep.SocketOptions().GetReceiveBufferSize())-base)
			if above > each {
				t.Errorf("%s: one connection took %d bytes above the limit, at most %d are its part", goos, above, each)
			}
			grown += above
		}
		if grown != total || room.free != 0 {
			t.Errorf("%s: 12 connections took %d bytes above the limit and left %d, want all %d", goos, grown, room.free, total)
		}
		for _, ep := range endpoints {
			ep.Close()
			ep.Close()
			ep.ModerateRecvBuf(1)
		}
		if room.free != total {
			t.Errorf("%s: %d of %d bytes are free after every connection closed", goos, room.free, total)
		}
	}
}

// Each queued packet held a 64 KiB buffer on desktop and Android although packets never
// exceed the MTU here; the tunnel MTU must then fit the smaller buffers.
func TestStandardEngineBuffersFitTheTunnelMTU(t *testing.T) {
	if device.MaxSegmentSize > 2048 {
		t.Fatalf("message buffers of %d bytes per packet", device.MaxSegmentSize)
	}
	if got := tunnelMTU(9000, false); got != device.MaxContentSize {
		t.Fatalf("MTU 9000 kept as %d, want it lowered to %d", got, device.MaxContentSize)
	}
	if got := tunnelMTU(1420, false); got != 1420 {
		t.Fatalf("MTU 1420 changed to %d", got)
	}
	if got := tunnelMTU(9000, true); got != 9000 {
		t.Fatalf("AmneziaWG MTU 9000 changed to %d; its engine keeps 64 KiB buffers", got)
	}
}

// wireguard-go took one packet per read from gVisor, with a goroutine handoff each;
// packets already queued are now encrypted and sent as one batch.
func TestTunnelReadsQueuedPacketsInOneBatch(t *testing.T) {
	device, tnet, _, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if device.BatchSize() < 8 {
		t.Fatalf("batch size %d", device.BatchSize())
	}
	udp, err := tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("10.29.0.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	written := make(chan struct{})
	go func() {
		defer close(written)
		for range 5 {
			udp.Write([]byte("datagram"))
		}
	}()
	select {
	case <-written:
	case <-time.After(2 * time.Second):
		t.Fatal("writes waited for reads one packet at a time")
	}
	bufs, sizes := make([][]byte, 8), make([]int, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 2048)
	}
	n, err := device.Read(bufs, sizes, 0)
	if err != nil || n != 5 {
		t.Fatalf("read %d packets (%v), want the 5 queued ones", n, err)
	}
	for i := range n {
		if packet := header.IPv4(bufs[i][:sizes[i]]); !packet.IsValid(sizes[i]) || packet.TotalLength() != uint16(sizes[i]) {
			t.Fatalf("packet %d malformed: %x", i, bufs[i][:sizes[i]])
		}
	}
}

// A server's gVisor stack (Xray's or sing-box's WireGuard inbound) holds each connection it closed
// in TIME_WAIT for 60 s and, having no listener to pass a new SYN to, drops SYNs for that address
// pair meanwhile. gVisor picked a random source port for each connection, so a busy tunnel soon
// reused one and that connection hung until TIME_WAIT ended.
func TestTunnelConnectionsDoNotReuseAPortTheServerHoldsInTimeWait(t *testing.T) {
	clientTun, clientNet, clientStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.2")}, nil, 1280, true)
	if err != nil {
		t.Fatal(err)
	}
	defer clientTun.Close()
	serverTun, _, serverStack, err := CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.29.0.1")}, nil, 1280, false)
	if err != nil {
		t.Fatal(err)
	}
	defer serverTun.Close()
	go pipeTUN(clientTun, serverTun)
	go pipeTUN(serverTun, clientTun)
	createForwarder(serverStack, func(conn net.Conn, _ xnet.Destination) {
		conn.Write([]byte{1})
		conn.Close() // the server closes first, so its side ends in TIME_WAIT
	})
	if err := clientStack.SetPortRange(40000, 40199); err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := clientNet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("192.0.2.1:80"))
		cancel()
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		conn.Close()
	}
}
