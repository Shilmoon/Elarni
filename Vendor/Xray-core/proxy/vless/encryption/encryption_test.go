package encryption

import (
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestCreatPaddingZeroPercentNeverTriggers(t *testing.T) {
	// With probability 0%, neither padding length nor padding gap may ever trigger.
	lensSpec := [][3]int{{0, 100, 200}}
	gapsSpec := [][3]int{{0, 50, 100}}
	for i := 0; i < 500; i++ {
		total, lens, gaps := CreatPadding(lensSpec, gapsSpec)
		if total != 0 || len(lens) != 1 || lens[0] != 0 {
			t.Fatalf("0%% padding length triggered on iter %d: total=%d lens=%v", i, total, lens)
		}
		if len(gaps) != 1 || gaps[0] != 0 {
			t.Fatalf("0%% padding gap triggered on iter %d: gaps=%v", i, gaps)
		}
	}
}

func TestClientHandshakeRejectsCorruptedServerPFSPublicKey(t *testing.T) {
	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ci := &ClientInstance{}
	if err := ci.Init([][]byte{serverPriv.PublicKey().Bytes()}, 0, 0, "100-40-40"); err != nil {
		t.Fatal(err)
	}

	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()
	_ = clientConn.SetDeadline(time.Now().Add(2 * time.Second))
	_ = serverConn.SetDeadline(time.Now().Add(2 * time.Second))

	go func() {
		// Drain client hello, then write garbage encryptedPfsPublicKey (1088+32+16 bytes).
		buf := make([]byte, 4096)
		_, _ = serverConn.Read(buf)
		garbage := make([]byte, 1088+32+16)
		_, _ = serverConn.Write(garbage)
		_, _ = io.Copy(io.Discard, serverConn)
	}()

	_, err = ci.Handshake(clientConn)
	if err == nil {
		t.Fatal("expected corrupted server PFS public key to fail AEAD verification")
	}
	if !strings.Contains(err.Error(), "failed to decrypt server PFS public key") {
		t.Fatalf("unexpected error: %v", err)
	}
}
