//go:build unix || windows

package quic

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// heldPacketConn holds its writes while held is set, as a socket whose sends do not drain. It hides the
// socket's system-call interface, so quic-go sends every packet through WriteTo.
type heldPacketConn struct {
	net.PacketConn
	held atomic.Pointer[chan struct{}]
}

func (c *heldPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if gate := c.held.Load(); gate != nil {
		<-*gate
	}
	return c.PacketConn.WriteTo(p, addr)
}

// Elarni: a path check timed the answer to its PING from when Ping queued it; behind sends that did not
// drain, the window ended before the PING went out, and a connection whose path works was closed.
// PingSent reports when the packet carrying the PING was written to the socket.
func TestPingSentReportsTheWriteNotTheQueueing(t *testing.T) {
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
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	pc := &heldPacketConn{PacketConn: socket}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, pc, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	echoPing(t, str) // the handshake is confirmed: packets go through the send queue

	gate := make(chan struct{})
	pc.held.Store(&gate)
	released := false
	release := func() {
		if !released {
			released = true
			pc.held.Store(nil)
			close(gate)
		}
	}
	defer release()
	sent := conn.PingSent()
	select {
	case <-sent:
		t.Fatal("a PING was reported sent while the socket's writes were held")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a PING was not reported sent after its write")
	}
	echoPing(t, str)
}
