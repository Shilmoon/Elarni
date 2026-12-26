package xicmp

import (
	"context"
	goerrors "errors"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"golang.org/x/net/icmp"
)

func TestNewConnClientClosesICMP4WhenICMP6Fails(t *testing.T) {
	prev := listenICMP
	t.Cleanup(func() { listenICMP = prev })

	var captured4 *icmp.PacketConn
	listenICMP = func(network, address string) (*icmp.PacketConn, error) {
		if network == "udp4" || network == "ip4:icmp" {
			// Use a real loopback UDP socket wrapped via icmp.ListenPacket only if allowed;
			// otherwise construct a UDP packet conn and verify closure if available.
			pc, err := icmp.ListenPacket("udp4", "127.0.0.1")
			if err != nil {
				t.Skipf("unprivileged udp4 icmp unavailable: %v", err)
			}
			captured4 = pc
			return pc, nil
		}
		return nil, goerrors.New("simulated icmp6 failure")
	}

	dest := net.UDPDestination(net.LocalHostIP, 443)
	conn, err := NewConnClient(context.Background(), &Config{DGRAM: true}, &dest)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected NewConnClient to fail when icmp6 listen fails")
	}
	if captured4 == nil {
		t.Fatal("expected icmp4 to be created before icmp6 failed")
	}
	// If icmp4 was properly closed on icmp6 failure, ReadFrom must fail immediately with ErrClosed.
	var buf [16]byte
	if _, _, readErr := captured4.ReadFrom(buf[:]); !goerrors.Is(readErr, gonet.ErrClosed) {
		_ = captured4.Close()
		t.Fatalf("expected icmp4 to be closed (ErrClosed), got: %v", readErr)
	}
}

func TestNewConnClientRejectsInvalidIPWithoutPanicking(t *testing.T) {
	prev := listenICMP
	t.Cleanup(func() { listenICMP = prev })

	listenICMP = func(network, address string) (*icmp.PacketConn, error) {
		if network == "udp4" {
			pc, err := icmp.ListenPacket("udp4", "127.0.0.1")
			if err != nil {
				t.Skipf("unprivileged udp4 icmp unavailable: %v", err)
			}
			return pc, nil
		}
		pc, err := icmp.ListenPacket("udp6", "::1")
		if err != nil {
			t.Skipf("unprivileged udp6 icmp unavailable: %v", err)
		}
		return pc, nil
	}

	dest := net.UDPDestination(net.LocalHostIP, 443)
	conn, err := NewConnClient(context.Background(), &Config{DGRAM: true, IPs: []string{"not-an-ip"}}, &dest)
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected invalid IP to return an error")
	}
}
