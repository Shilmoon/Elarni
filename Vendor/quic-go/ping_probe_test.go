//go:build unix || windows

package quic

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// lossyPacketConn loses what is written while lost is set, as a path that stopped passing packets.
type lossyPacketConn struct {
	net.PacketConn
	lost atomic.Bool
}

func (c *lossyPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.lost.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

// Elarni: once unanswered data filled the congestion window, a tracked PING waited for the next probe timeout, whose
// distance doubles. A check of the path asked nothing meanwhile, and an old flow went on seconds after the path was back.
func TestATrackedPingIsNotHeldByTheCongestionWindow(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socket.Close() })
	pc := &lossyPacketConn{PacketConn: socket}
	conn, str := dialEchoThrough(t, pc)

	pc.lost.Store(true)
	go str.Write(make([]byte, 1<<20))
	time.Sleep(2 * time.Second)
	for range 5 {
		select {
		case <-conn.PingSent():
		case <-time.After(300 * time.Millisecond):
			t.Fatal("a PING waits behind the data of a path that is silent")
		}
	}
	pc.lost.Store(false)
	conn.PingSent()
	got := make([]byte, 1<<10)
	str.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := str.Read(got); err != nil {
		t.Fatalf("the stream did not go on after a PING that got through: %v", err)
	}
}
