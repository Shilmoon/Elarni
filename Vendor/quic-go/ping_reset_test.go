//go:build unix || windows

package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// deafPacketConn drops what arrives while deaf is set.
type deafPacketConn struct {
	net.PacketConn
	deaf atomic.Bool
}

func (c *deafPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.deaf.Load() {
			return n, addr, err
		}
	}
}

// Elarni: a server that has forgotten a connection answers its packets with a stateless reset, but not small ones,
// so as not to answer resets. A lone PING is small: a check of a connection its server had closed heard nothing.
func TestATrackedPingTellsThatTheServerForgotTheConnection(t *testing.T) {
	serverSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { serverSocket.Close() })
	server := &Transport{Conn: serverSocket, StatelessResetKey: &StatelessResetKey{1}}
	t.Cleanup(func() { server.Close() })
	ln, err := server.Listen(&tls.Config{Certificates: []tls.Certificate{selfSigned(t)}, NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	pc := &deafPacketConn{PacketConn: socket}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := Dial(ctx, pc, ln.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"t"}}, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	accepted, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // the end of the handshake

	pc.deaf.Store(true)
	accepted.CloseWithError(0, "")
	time.Sleep(time.Second) // for a while the server answers with its CONNECTION_CLOSE
	pc.deaf.Store(false)
	conn.PingSent()
	select {
	case <-conn.Context().Done():
	case <-time.After(3 * time.Second):
		t.Fatal("the PING got no answer from a server that has forgotten the connection")
	}
	var reset *StatelessResetError
	if err := context.Cause(conn.Context()); !errors.As(err, &reset) {
		t.Fatalf("the connection ended with %v, want a stateless reset", err)
	}
}
