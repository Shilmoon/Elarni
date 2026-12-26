package internet

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// Darwin's default send buffer rejects datagrams over 9216 bytes.
func TestListenPacketSendsLargeDatagrams(t *testing.T) {
	conn, err := (&DefaultListener{}).ListenPacket(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte{0x6b}, 32768)
	if _, err := conn.WriteTo(payload, conn.LocalAddr()); err != nil {
		t.Fatalf("large datagram rejected: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	received := make([]byte, 65535)
	n, _, err := conn.ReadFrom(received)
	if err != nil || !bytes.Equal(received[:n], payload) {
		t.Fatalf("received %d bytes: %v", n, err)
	}
}

// Linux gave the free port of one SOCKS association to another one, too, whose datagrams then came to the first.
func TestListenPacketOnAnyPortHasItsOwn(t *testing.T) {
	const sockets = 700 // of the 28,232 ports of Linux: 8 or 9 shared ones are expected
	seen := make(map[string]bool, sockets)
	for range sockets {
		conn, err := (&DefaultListener{}).ListenPacket(context.Background(), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		seen[conn.LocalAddr().String()] = true
	}
	if len(seen) != sockets {
		t.Errorf("%d open sockets have %d addresses", sockets, len(seen))
	}
}

// The type that a listener's socket has on Windows hid it from the pooled reads, so each SOCKS UDP association held
// 64 KiB again.
func TestWindowsListenerKeepsPooledReads(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := socket.WriteTo([]byte("query"), socket.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	var scratch []byte
	b, _, err := buf.ReadPacketFrom(&windowsUDPConn{socket}, &scratch)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Release()
	if string(b.Bytes()) != "query" || len(scratch) >= buf.UDPSize {
		t.Fatalf("read %q with a buffer of %d bytes kept", b.Bytes(), len(scratch))
	}
}
