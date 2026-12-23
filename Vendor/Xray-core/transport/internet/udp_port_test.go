package internet

import (
	"context"
	stdnet "net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// A dialed UDP socket takes no port that an IPv4 socket of the computer holds: the answers would go to that one.
func TestDialedUDPSocketTakesNoPortOfAnIPv4Socket(t *testing.T) {
	// With 500 of the 16384 ports held, 400 dials without a look at them take one 12 times on average.
	const held, dials = 500, 400
	taken := make(map[int]bool, held)
	for range held {
		holder, err := stdnet.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		taken[holder.LocalAddr().(*net.UDPAddr).Port] = true
	}

	echo := func(t *testing.T, address string) net.Destination {
		server, err := stdnet.ListenPacket("udp", address)
		if err != nil {
			t.Skip("no loopback address of this family: ", err)
		}
		t.Cleanup(func() { server.Close() })
		go func() {
			buffer := make([]byte, 64)
			for {
				n, from, err := server.ReadFrom(buffer)
				if err != nil {
					return
				}
				server.WriteTo(buffer[:n], from)
			}
		}()
		return net.DestinationFromAddr(server.LocalAddr())
	}
	answers := func(t *testing.T, conn net.Conn, server net.Destination) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.(net.PacketConn).WriteTo([]byte("ping"), server.RawNetAddr()); err != nil {
			t.Fatal(err)
		}
		if n, err := conn.Read(make([]byte, 64)); err != nil || n != len("ping") {
			t.Fatalf("no answer from %s: %d bytes, %v", server.NetAddr(), n, err)
		}
	}

	dialer := &DefaultSystemDialer{}
	server := echo(t, "127.0.0.1:0")
	for range dials {
		conn, err := dialer.Dial(context.Background(), nil, server, nil)
		if err != nil {
			t.Fatal(err)
		}
		if port := conn.LocalAddr().(*net.UDPAddr).Port; taken[port] {
			t.Errorf("a dialed socket took port %d of an IPv4 socket", port)
		}
		conn.Close()
	}

	conn, err := dialer.Dial(context.Background(), nil, server, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	answers(t, conn, server)
	t.Run("IPv6 from the same socket", func(t *testing.T) { answers(t, conn, echo(t, "[::1]:0")) })
}
