package realm

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type spyPacketConn struct {
	net.PacketConn
	closed atomic.Bool
}

func (s *spyPacketConn) Close() error {
	s.closed.Store(true)
	return nil
}

func (s *spyPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (s *spyPacketConn) SetDeadline(t time.Time) error      { return nil }
func (s *spyPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *spyPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestRealmConnClientCloseClosesPacketConn(t *testing.T) {
	spy := &spyPacketConn{}
	ctx, cancel := context.WithCancel(context.Background())
	c := &realmConnClient{
		PacketConn: spy,
		cancel:     cancel,
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		<-ctx.Done()
	}()

	if err := c.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if !spy.closed.Load() {
		t.Fatal("realmConnClient.Close did not close underlying PacketConn")
	}
}
