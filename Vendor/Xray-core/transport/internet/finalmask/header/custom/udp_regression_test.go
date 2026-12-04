package custom

import (
	"errors"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/transport/internet/finalmask"
)

type stubPacketConn struct {
	mu       sync.Mutex
	closed   bool
	readCh   chan []byte
	readErr  chan error
	local    net.Addr
	written  [][]byte
	closeCh  chan struct{}
	closeOne sync.Once
}

func newStubPacketConn() *stubPacketConn {
	return &stubPacketConn{
		readCh:  make(chan []byte, 64),
		readErr: make(chan error, 4),
		local:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345},
		closeCh: make(chan struct{}),
	}
}

func (s *stubPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case err := <-s.readErr:
		return 0, nil, err
	case pkt := <-s.readCh:
		n := copy(p, pkt)
		return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}, nil
	case <-s.closeCh:
		return 0, nil, net.ErrClosed
	}
}

func (s *stubPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, net.ErrClosed
	}
	s.written = append(s.written, append([]byte(nil), p...))
	return len(p), nil
}

func (s *stubPacketConn) Close() error {
	s.closeOne.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.mu.Unlock()
		close(s.closeCh)
	})
	return nil
}

func (s *stubPacketConn) LocalAddr() net.Addr                { return s.local }
func (s *stubPacketConn) SetDeadline(t time.Time) error      { return nil }
func (s *stubPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (s *stubPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func TestUDPCustomWriteToDropsOversizedPacketWithoutErrorOrPanic(t *testing.T) {
	cfg := &UDPConfig{
		Client: []*UDPItem{{Packet: []byte{0xAA, 0xBB, 0xCC, 0xDD}}},
		Server: []*UDPItem{{Packet: []byte{0x11, 0x22, 0x33, 0x44}}},
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}
	oversized := make([]byte, finalmask.UDPSize)

	clientRaw := newStubPacketConn()
	clientConn, err := NewConnClientUDP(cfg, clientRaw)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := clientConn.WriteTo(oversized, peer); err != nil || n != 0 {
		t.Fatalf("client oversized WriteTo = (%d, %v), want (0, nil)", n, err)
	}
	if len(clientRaw.written) != 0 {
		t.Fatalf("client wrote %d packets for oversized datagram, want 0", len(clientRaw.written))
	}
	if n, err := clientConn.WriteTo([]byte("ok"), peer); err != nil || n != 2 || len(clientRaw.written) != 1 {
		t.Fatalf("client normal WriteTo after drop = (%d, %v, written=%d), want (2, nil, 1)", n, err, len(clientRaw.written))
	}

	serverRaw := newStubPacketConn()
	serverConn, err := NewConnServerUDP(cfg, serverRaw)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := serverConn.WriteTo(oversized, peer); err != nil || n != 0 {
		t.Fatalf("server oversized WriteTo = (%d, %v), want (0, nil)", n, err)
	}
	if len(serverRaw.written) != 0 {
		t.Fatalf("server wrote %d packets for oversized datagram, want 0", len(serverRaw.written))
	}
	if n, err := serverConn.WriteTo([]byte("ok"), peer); err != nil || n != 2 || len(serverRaw.written) != 1 {
		t.Fatalf("server normal WriteTo after drop = (%d, %v, written=%d), want (2, nil, 1)", n, err, len(serverRaw.written))
	}
}

func TestUDPCustomConcurrentVarsAccessNoRace(t *testing.T) {
	cfg := &UDPConfig{
		Client: []*UDPItem{{Packet: []byte{0xAA, 0xBB}}},
		Server: []*UDPItem{{Packet: []byte{0x11, 0x22}}},
	}
	raw := newStubPacketConn()
	conn, err := NewConnClientUDP(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			raw.readCh <- []byte{0x11, 0x22, byte(i)}
		}
		_ = raw.Close()
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_, _ = conn.WriteTo([]byte("ping"), peer)
		}
	}()
	buf := make([]byte, 64)
	for {
		if _, _, err := conn.ReadFrom(buf); err != nil {
			break
		}
	}
	wg.Wait()
}

func TestUDPStandaloneCloseUnblocksConcurrentWaitersAndFullQueue(t *testing.T) {
	cfg := &UDPStandaloneConfig{
		Client: []*UDPItem{{Packet: []byte{0x01, 0x02}}},
		Server: []*UDPItem{{Packet: []byte{0x03, 0x04}}},
	}
	raw := newStubPacketConn()
	conn, err := NewConnClientUDPStandalone(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	// Fill the queue beyond 16 non-handshake packets so readerLoop blocks sending to queue.
	for i := 0; i < 24; i++ {
		raw.readCh <- []byte{0x99, 0x99, 0x99}
	}

	// Launch two concurrent WriteTo callers waiting on the same handshake key.
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := conn.WriteTo([]byte("data"), peer)
			done <- err
		}()
	}

	time.Sleep(30 * time.Millisecond)
	_ = conn.Close()

	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected WriteTo to fail after Close")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("WriteTo waiter hung after Close")
		}
	}
}

func TestUDPStandaloneRejectsWaiterAfterReaderExitAndCompletesHandshakeUnderFullQueue(t *testing.T) {
	cfg := &UDPStandaloneConfig{
		Client: []*UDPItem{{Packet: []byte{0x01, 0x02}}},
		Server: []*UDPItem{{Packet: []byte{0x03, 0x04}}},
	}
	peer := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321}

	// 1. After readerLoop exits on a socket error (e.g. read deadline), a subsequent WriteTo
	// must reject waiter registration immediately instead of blocking forever.
	rawErr := newStubPacketConn()
	connErr, err := NewConnClientUDPStandalone(cfg, rawErr)
	if err != nil {
		t.Fatal(err)
	}
	defer connErr.Close()

	rawErr.readErr <- os.ErrDeadlineExceeded
	var sink [16]byte
	if _, _, err := connErr.ReadFrom(sink[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("ReadFrom err = %v, want os.ErrDeadlineExceeded", err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := connErr.WriteTo([]byte("after-reader-exit"), peer)
		writeDone <- err
	}()
	select {
	case err := <-writeDone:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("WriteTo after reader exit err = %v, want os.ErrDeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WriteTo hung registering waiter after readerLoop exited")
	}

	// 2. A full payload queue (no active ReadFrom draining it) must NOT stall readerLoop
	// from observing an incoming handshake reply.
	rawFull := newStubPacketConn()
	connFull, err := NewConnClientUDPStandalone(cfg, rawFull)
	if err != nil {
		t.Fatal(err)
	}
	defer connFull.Close()

	// Saturate the 16-slot delivery queue with 24 non-handshake packets before WriteTo.
	for i := 0; i < 24; i++ {
		rawFull.readCh <- []byte{0x99, 0x99, byte(i)}
	}
	handshakeDone := make(chan error, 1)
	go func() {
		_, err := connFull.WriteTo([]byte("hello"), peer)
		handshakeDone <- err
	}()
	// Wait briefly until WriteTo registers its waiter, then send the handshake reply.
	time.Sleep(30 * time.Millisecond)
	rawFull.readCh <- []byte{0x03, 0x04}

	select {
	case err := <-handshakeDone:
		if err != nil {
			t.Fatalf("WriteTo handshake under full queue failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake stalled behind full payload delivery queue")
	}
}
