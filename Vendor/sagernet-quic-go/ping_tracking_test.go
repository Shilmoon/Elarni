//go:build unix || windows

package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// rejectingPacketConn fails its writes with a full socket buffer (ENOBUFS) while reject is set, counting them.
// It hides the socket's system-call interface, so quic-go sends every packet through WriteTo.
type rejectingPacketConn struct {
	net.PacketConn
	reject   atomic.Bool
	rejected atomic.Int32
}

func (c *rejectingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.reject.Load() {
		c.rejected.Add(1)
		return 0, &net.OpError{Op: "write", Net: "udp", Addr: addr, Err: os.NewSyscallError("sendto", noBufferSpaceErrno)}
	}
	return c.PacketConn.WriteTo(p, addr)
}

// dialEchoThrough dials a loopback echo server over pc and returns the connection with a stream that echoed.
func dialEchoThrough(t *testing.T, pc net.PacketConn) (*Conn, *Stream) {
	t.Helper()
	ln, err := ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				if str, err := conn.AcceptStream(context.Background()); err == nil {
					io.Copy(str, str)
				}
			}()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, pc, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	echoPing(t, str) // the handshake is confirmed: packets go through the send queue
	return conn, str
}

// Elarni: the socket refused the write of the packet carrying a tracked PING (a full buffer, dropped as
// transient), and PingSent reported it sent: a path check timed the answer to a PING that never left, and
// could close a carrier whose path works. The PING counts as sent only once a write of it went through.
func TestPingSentWaitsForAWriteTheSocketAccepted(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	pc := &rejectingPacketConn{PacketConn: socket}
	conn, str := dialEchoThrough(t, pc)

	pc.reject.Store(true)
	defer pc.reject.Store(false)
	sent := conn.PingSent()
	for deadline := time.Now().Add(5 * time.Second); pc.rejected.Load() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no write was attempted")
		}
	}
	select {
	case <-sent:
		t.Fatal("a PING was reported sent while the socket rejected every write")
	case <-time.After(300 * time.Millisecond):
	}
	if conn.Context().Err() != nil {
		t.Fatal("rejected writes closed the connection")
	}
	pc.reject.Store(false)
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a PING was not reported sent once writes went through")
	}
	echoPing(t, str)
}

// Elarni: tracked PINGs were keyed by their frame's pointer, and PING frames have zero size, so two of them
// could share one entry: one waiter was never told its PING went out. Two tracked PINGs and an ordinary one
// (Conn.Ping) queued before a packet is packed: both waiters complete once that packet is written.
func TestTrackedPingsQueuedTogetherAllComplete(t *testing.T) {
	f := newFramer(nil)
	q := newSendQueue(&failingSendConn{writes: make(chan struct{}, 1)}, &sendErrors{}, nil).(*sendQueue)
	track := func() chan struct{} {
		sent := make(chan struct{})
		f.QueueTrackedPing(func() { q.packed = append(q.packed, sent) }) // as Conn.trackPing
		return sent
	}
	first := track()
	f.QueueControlFrame(&wire.PingFrame{})
	second := track()
	if !f.HasData() {
		t.Fatal("queued PINGs left the framer without data")
	}
	frames, _ := f.AppendControlFrames(nil, 1000, monotime.Now(), protocol.Version1)
	if len(frames) == 0 {
		t.Fatal("no PING was packed")
	}
	if f.HasData() {
		t.Fatal("PINGs remained queued after packing")
	}
	for i, ch := range []chan struct{}{first, second} {
		select {
		case <-ch:
			t.Fatalf("waiter %d completed before its packet was written", i+1)
		default:
		}
	}
	done := make(chan error, 1)
	go func() { done <- q.Run() }()
	q.Send(getPacketBuffer(), 0, protocol.ECNNon)
	for i, ch := range []chan struct{}{first, second} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatalf("waiter %d was not told its PING was written", i+1)
		}
	}
	q.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// Elarni: a tracked PING whose write the socket refused was packed again at once, over a thousand times in
// 20 ms, until the congestion window was full, and nothing new went out when the network was back.
func TestARefusedTrackedPingIsRetriedWithAPause(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	pc := &rejectingPacketConn{PacketConn: socket}
	conn, str := dialEchoThrough(t, pc)

	pc.reject.Store(true)
	sent := conn.PingSent()
	time.Sleep(200 * time.Millisecond)
	refused := pc.rejected.Load()
	pc.reject.Store(false)
	// about 4 retries, and what loss recovery sends
	if refused == 0 || refused > 30 {
		t.Fatalf("%d writes in 200 ms while the socket refused them, want a few", refused)
	}
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a refused PING was not sent once writes went through")
	}
	echoPing(t, str)
}
