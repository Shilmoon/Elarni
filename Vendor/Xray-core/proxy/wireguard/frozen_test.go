package wireguard

import (
	"encoding/hex"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
)

func shortenFrozen(t *testing.T, after time.Duration) {
	before := frozenAfter
	frozenAfter = after
	t.Cleanup(func() { frozenAfter = before }) // after the scene's, whose device sends until it closes
}

// port is the port the handler's socket sends from.
func (s *restoreScene) port() int32 {
	b := s.handler.bind
	b.mu.Lock()
	defer b.mu.Unlock()
	return int32(b.PacketConn.LocalAddr().(*net.UDPAddr).Port)
}

// A path that dropped the datagrams of the tunnel's port, both ways, and no other: every handshake the engine
// tried again left from the same port, and the tunnel stayed dead until the network changed.
func TestWireGuardLeavesAFrozenPort(t *testing.T) {
	forBothEngines(t, func(t *testing.T, amnezia bool) {
		shortenFrozen(t, 300*time.Millisecond)
		s := newRestoreScene(t, amnezia)
		s.opens.Store(0)
		s.dropFrom.Store(s.port())
		if !s.flow.echoes(echoTimeout) {
			t.Fatal("the held flow stays dead")
		}
		if n := s.opens.Load(); n != 1 {
			t.Errorf("%d sockets opened, want 1", n)
		}
		if n := s.initiations.Load(); n > 1 {
			t.Errorf("%d handshakes, want none but the first: the keys go on from another port", n)
		}
	})
}

// Once its keys have expired a tunnel sends nothing but handshakes. With a large S4 they are smaller than a keepalive.
func TestAmneziaWGWithALargeS4LeavesAFrozenPortWithoutKeys(t *testing.T) {
	shortenFrozen(t, 300*time.Millisecond)
	s := newRestoreSceneWith(t, sceneOptions{amnezia: true, settings: map[string]string{"s4": "140", "rekey_timeout": "1"}})
	s.opens.Store(0)
	s.dropFrom.Store(s.port())
	var peer [32]byte
	if _, err := hex.Decode(peer[:], []byte(s.handler.conf.Peers[0].PublicKey)); err != nil {
		t.Fatal(err)
	}
	s.handler.dev.ExpireKeys([][32]byte{peer})
	if !s.flow.echoes(echoTimeout) {
		t.Errorf("the held flow stays dead, %d sockets opened", s.opens.Load())
	}
}

// AmneziaWG can pad a keepalive as it pads data. It is owed no answer all the same: an idle tunnel to a healthy
// server keeps its port.
func TestAmneziaWGKeepsThePortOfAnIdleTunnelWithPaddedKeepalives(t *testing.T) {
	for name, settings := range map[string]map[string]string{
		"plain":           {},
		"S4":              {"s4": "19"},
		"content padding": {"s4": "19", "content_padding_addition": "4-8"},
		"random trailers": {"random_trailers": "true"},
	} {
		t.Run(name, func(t *testing.T) {
			shortenFrozen(t, 200*time.Millisecond)
			s := newRestoreSceneWith(t, sceneOptions{amnezia: true, settings: settings})
			time.Sleep(frozenAfter) // the server's own keepalive for the last echo is in
			s.opens.Store(0)
			peer := "public_key=" + s.handler.conf.Peers[0].PublicKey + "\nupdate_only=true\npersistent_keepalive_interval="
			for range 5 { // the engine sends a keepalive at once when its interval is set
				for _, interval := range []string{"0", "3600"} {
					if err := s.handler.dev.IpcSet(peer + interval + "\n"); err != nil {
						t.Fatal(err)
					}
				}
				time.Sleep(frozenAfter + 20*time.Millisecond)
			}
			if n := s.opens.Load(); n != 0 {
				t.Errorf("the idle tunnel opened %d sockets", n)
			}
		})
	}
}

// A server that is silent as a whole costs a socket now and then, further and further apart.
func TestWireGuardLeavesASilentServerSparingly(t *testing.T) {
	shortenFrozen(t, 100*time.Millisecond)
	s := newRestoreScene(t, false)
	s.opens.Store(0)
	for start := time.Now(); time.Since(start) < 2*time.Second; {
		s.dropFrom.Store(s.port())
		s.flow.echoes(50 * time.Millisecond)
	}
	if n := s.opens.Load(); n != 1 {
		t.Errorf("%d sockets opened in 2 s, want 1", n)
	}
}

// Only a datagram the peer reacts to is owed an answer: a keepalive is not, and whatever comes in settles it.
func TestABindIsOwedAnswersToWhatThePeerReactsTo(t *testing.T) {
	shortenFrozen(t, 100*time.Millisecond)
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	var unanswered atomic.Int32
	b := &bind{keepalive: [2]int{32, 32}, unanswered: func() { unanswered.Add(1) }, listenFunc: func() (net.PacketConn, bool, error) {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		return c, false, err
	}}
	receive, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	to, err := b.ParseEndpoint(peer.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	twice := func(size int) int32 {
		unanswered.Store(0)
		for range 2 {
			if err := b.Send([][]byte{make([]byte, size)}, to); err != nil {
				t.Fatal(err)
			}
			time.Sleep(frozenAfter + 20*time.Millisecond)
		}
		return unanswered.Load()
	}
	if n := twice(32); n != 0 {
		t.Errorf("keepalives were owed an answer: %d", n)
	}
	if n := twice(48); n != 1 {
		t.Errorf("%d reports for the second of two unanswered datagrams, want 1", n)
	}
	if _, err := peer.WriteTo(make([]byte, 32), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}); err != nil {
		t.Fatal(err)
	}
	if _, err := receive[0]([][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1)); err != nil {
		t.Fatal(err)
	}
	unanswered.Store(0)
	if err := b.Send([][]byte{make([]byte, 48)}, to); err != nil || unanswered.Load() != 0 {
		t.Errorf("an answer did not settle what was owed: %v, %d", err, unanswered.Load())
	}
}
