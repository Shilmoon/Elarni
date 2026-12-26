//go:build unix

package internet_test

import (
	"context"
	"syscall"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"
)

// watchedDialer shows each connection it dials to dialed.
type watchedDialer struct {
	internet.SystemDialer
	dialed func(net.Conn)
}

func (d *watchedDialer) Dial(ctx context.Context, src net.Address, dest net.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	conn, err := d.SystemDialer.Dial(ctx, src, dest, sockopt)
	if err == nil {
		d.dialed(conn)
	}
	return conn, err
}

// quic-go cannot enlarge the buffers of a socket behind a mask: a fast masked download lost thousands of datagrams.
func TestMaskedDialEnlargesTheSocketBuffers(t *testing.T) {
	var raw syscall.RawConn
	size := func() (size int) {
		t.Helper()
		var err error
		if controlErr := raw.Control(func(fd uintptr) {
			size, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
		}); controlErr != nil || err != nil {
			t.Fatal(controlErr, err)
		}
		return size
	}
	t.Cleanup(func() { internet.UseAlternativeSystemDialer(nil) })
	internet.UseAlternativeSystemDialer(&watchedDialer{&internet.DefaultSystemDialer{}, func(conn net.Conn) {
		var err error
		if raw, err = conn.(*net.PacketConnWrapper).PacketConn.(*net.UDPConn).SyscallConn(); err != nil {
			t.Fatal(err)
		}
	}})
	dest := net.UDPDestination(net.LocalHostIP, 9)
	plain, err := internet.DialSystem(context.Background(), dest, nil)
	if err != nil {
		t.Fatal(err)
	}
	defaultSize := size()
	plain.Close()
	config, err := internet.ToMemoryStreamConfig(&internet.StreamConfig{
		ProtocolName:      "udp",
		TransportSettings: []*internet.TransportConfig{{ProtocolName: "udp", Settings: serial.ToTypedMessage(&internet.SocketConfig{})}},
		Udpmasks:          []*serial.TypedMessage{serial.ToTypedMessage(&salamander.Config{Password: "password"})},
	})
	if err != nil {
		t.Fatal(err)
	}
	masked, err := config.FinalMask.DialUDP(context.Background(), dest)
	if err != nil {
		t.Fatal(err)
	}
	defer masked.Close()
	if got := size(); got <= defaultSize {
		t.Fatalf("receive buffer %d, default %d", got, defaultSize)
	}
}
