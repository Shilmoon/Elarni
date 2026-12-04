package hysteria

import (
	"bytes"
	"testing"
)

func TestFragUDPMessageRejectsOver255FragmentsAndTooSmallMaxSize(t *testing.T) {
	msg := &UDPMessage{
		SessionID: 1,
		PacketID:  2,
		Addr:      "1.1.1.1:53",
		Data:      bytes.Repeat([]byte("X"), 300),
	}

	// maxSize = HeaderSize + 1 => 300 fragments (> 255): must return error instead of wrapping uint8.
	if _, err := FragUDPMessage(msg, msg.HeaderSize()+1); err == nil {
		t.Fatal("expected >255 fragments to return an error")
	}

	// maxSize <= HeaderSize => maxPayloadSize <= 0: must return error.
	if _, err := FragUDPMessage(msg, msg.HeaderSize()); err == nil {
		t.Fatal("expected maxSize <= HeaderSize to return an error")
	}

	// Valid fragmentation within 255 fragments succeeds and preserves full payload.
	frags, err := FragUDPMessage(msg, msg.HeaderSize()+100)
	if err != nil {
		t.Fatalf("valid FragUDPMessage failed: %v", err)
	}
	if len(frags) != 3 {
		t.Fatalf("got %d fragments, want 3", len(frags))
	}
	var reassembled []byte
	for i, f := range frags {
		if int(f.FragID) != i || f.FragCount != 3 {
			t.Fatalf("frag %d header mismatch: id=%d count=%d", i, f.FragID, f.FragCount)
		}
		reassembled = append(reassembled, f.Data...)
	}
	if !bytes.Equal(reassembled, msg.Data) {
		t.Fatal("reassembled payload mismatch")
	}
}
