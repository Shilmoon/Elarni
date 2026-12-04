package shadowsocks_2022

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestClientUDPSessionSpoofedPacketsDoNotEvictOrTouchServerSession(t *testing.T) {
	method, err := GetCipherMethod(MethodAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	psk := bytes.Repeat([]byte{0x5A}, 16)

	clientCodec, err := NewUDPPacketCodec(method, [][]byte{psk})
	if err != nil {
		t.Fatal(err)
	}
	clientSess, err := clientCodec.NewClientSession()
	if err != nil {
		t.Fatal(err)
	}

	serverCodec, err := NewUDPServerCodec(method, psk, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dst := net.UDPDestination(net.ParseAddress("1.1.1.1"), 53)

	// 1. Decode a genuine server packet to establish the genuine server session.
	pkt1, err := serverCodec.EncodeServerPacket(clientSess.ClientSessionID(), dst, []byte("genuine-1"))
	if err != nil {
		t.Fatal(err)
	}
	dec1, err := clientSess.DecodePacket(pkt1)
	if err != nil {
		t.Fatalf("genuine packet 1 failed: %v", err)
	}
	if string(dec1.Payload) != "genuine-1" {
		t.Fatalf("payload = %q, want genuine-1", dec1.Payload)
	}

	genuineCur := clientSess.current.Load()
	if genuineCur == nil {
		t.Fatal("expected current server session to be populated")
	}
	// Backdate lastSeen so we can verify spoofed packets do NOT refresh it.
	origLastSeen := time.Now().Unix() - 120
	genuineCur.lastSeen.Store(origLastSeen)

	// 2. Send spoofed packets with random/corrupted AES bodies (different session IDs & same session ID).
	for i := uint64(0); i < 10; i++ {
		spoof := make([]byte, 64)
		binary.BigEndian.PutUint64(spoof[:8], genuineCur.sessionID+i+1)
		binary.BigEndian.PutUint64(spoof[8:16], i+100)
		if _, err := clientSess.DecodePacket(spoof); err == nil {
			t.Fatalf("spoofed packet %d unexpectedly decoded", i)
		}
	}
	// Also corrupt body of a packet claiming the genuine session's encrypted header.
	corruptBody := append([]byte(nil), pkt1...)
	corruptBody[len(corruptBody)-1] ^= 0xFF
	if _, err := clientSess.DecodePacket(corruptBody); err == nil {
		t.Fatal("corrupted body unexpectedly decoded")
	}

	// Genuine session must NOT have been rotated/evicted and its lastSeen must NOT have been refreshed.
	if got := clientSess.current.Load(); got != genuineCur {
		t.Fatal("spoofed packets rotated/evicted genuine current server session")
	}
	if clientSess.old.Load() != nil {
		t.Fatal("spoofed packets populated old server session")
	}
	if got := genuineCur.lastSeen.Load(); got != origLastSeen {
		t.Fatalf("spoofed packet modified lastSeen: got %d, want %d", got, origLastSeen)
	}

	// 3. A subsequent genuine packet from the same server session still decodes cleanly!
	pkt2, err := serverCodec.EncodeServerPacket(clientSess.ClientSessionID(), dst, []byte("genuine-2"))
	if err != nil {
		t.Fatal(err)
	}
	dec2, err := clientSess.DecodePacket(pkt2)
	if err != nil {
		t.Fatalf("genuine packet 2 failed after spoof storm: %v", err)
	}
	if string(dec2.Payload) != "genuine-2" {
		t.Fatalf("payload = %q, want genuine-2", dec2.Payload)
	}
}

func TestClientUDPSessionExpiredOldUnchangedBeforeAuthAndDetachedNotRepromoted(t *testing.T) {
	method, err := GetCipherMethod(MethodAES128GCM)
	if err != nil {
		t.Fatal(err)
	}
	psk := bytes.Repeat([]byte{0x3C}, 16)

	clientCodec, err := NewUDPPacketCodec(method, [][]byte{psk})
	if err != nil {
		t.Fatal(err)
	}
	clientSess, err := clientCodec.NewClientSession()
	if err != nil {
		t.Fatal(err)
	}

	serverCodec1, err := NewUDPServerCodec(method, psk, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	serverCodec2, err := NewUDPServerCodec(method, psk, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	dst := net.UDPDestination(net.ParseAddress("1.1.1.1"), 53)

	// 1. Establish session 1, then rotate to session 2 so session 1 moves into s.old.
	p1, err := serverCodec1.EncodeServerPacket(clientSess.ClientSessionID(), dst, []byte("s1"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientSess.DecodePacket(p1); err != nil {
		t.Fatalf("s1 decode: %v", err)
	}
	s1 := clientSess.current.Load()
	s1.lastSeen.Store(time.Now().Unix() - 120)

	p2, err := serverCodec2.EncodeServerPacket(clientSess.ClientSessionID(), dst, []byte("s2"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientSess.DecodePacket(p2); err != nil {
		t.Fatalf("s2 decode: %v", err)
	}
	s2 := clientSess.current.Load()
	if clientSess.old.Load() != s1 {
		t.Fatal("expected s1 to be in s.old after rotation to s2")
	}

	// 2. Make s.old expired (> 60s), then send a spoofed packet with s1's encrypted header.
	// Pre-auth lookup must NOT evict s.old before AEAD verification.
	s1.lastSeen.Store(time.Now().Unix() - 120)
	spoofOld := append([]byte(nil), p1...)
	spoofOld[len(spoofOld)-1] ^= 0x55
	if _, err := clientSess.DecodePacket(spoofOld); err == nil {
		t.Fatal("expected spoofed packet for expired old session to fail")
	}
	if clientSess.old.Load() != s1 {
		t.Fatal("pre-auth lookup cleared s.old before AEAD verification")
	}

	// 3. Simulate concurrent rotation detaching s1 while an in-flight !isNew packet holds a pointer to s1:
	// commitServerSession must reject the detached session instead of re-promoting it.
	s3 := &serverSessionState{sessionID: s2.sessionID + 100}
	s3.lastSeen.Store(time.Now().Unix())
	clientSess.old.Store(s2)
	clientSess.current.Store(s3)
	if err := clientSess.commitServerSession(s1, false, 999, time.Now().Unix()); err == nil {
		t.Fatal("commitServerSession accepted a detached !isNew session after rotation")
	}
	if clientSess.current.Load() != s3 || clientSess.old.Load() != s2 {
		t.Fatal("detached session commit corrupted current/old pointers")
	}
}
