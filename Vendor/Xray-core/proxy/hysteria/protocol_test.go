package hysteria

import (
	"bytes"
	"reflect"
	"testing"
)

func TestParseUDPMessage(t *testing.T) {
	want := &UDPMessage{PacketID: 1, FragID: 2, FragCount: 3, Addr: "example.com:443", Data: []byte("hello")}
	msg := make([]byte, want.Size())
	want.Serialize(msg)

	for _, lastAddr := range []string{"", want.Addr, "other:1"} {
		got := new(UDPMessage)
		if err := parseUDPMessage(msg, lastAddr, got); err != nil {
			t.Fatalf("lastAddr %q: %v", lastAddr, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("lastAddr %q: got %+v, want %+v", lastAddr, got, want)
		}
	}
}

func TestParseUDPMessageInvalid(t *testing.T) {
	msg := &UDPMessage{Addr: "example.com:443", Data: []byte("hello")}
	buf := make([]byte, msg.Size())
	msg.Serialize(buf)

	zeroAddrLen := bytes.Clone(buf)
	zeroAddrLen[8] = 0 // Address length varint follows the 8-byte header

	noData := &UDPMessage{Addr: msg.Addr}
	noDataBuf := make([]byte, noData.Size())
	noData.Serialize(noDataBuf)

	for _, tc := range []struct {
		name string
		msg  []byte
	}{
		{"short header", buf[:7]},
		{"zero address length", zeroAddrLen},
		{"no data after address", noDataBuf},
	} {
		if _, err := ParseUDPMessage(tc.msg); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}

func TestFragUDPMessageFragCountBoundary(t *testing.T) {
	msg := &UDPMessage{PacketID: 1, FragCount: 1, Addr: "a.example:443", Data: make([]byte, 255*10)}
	frags, err := FragUDPMessage(msg, 10+msg.HeaderSize())
	if err != nil {
		t.Fatal(err)
	}
	if len(frags) != 255 {
		t.Fatalf("got %d fragments, want 255", len(frags))
	}
	for i, frag := range frags {
		if frag.FragID != uint8(i) || frag.FragCount != 255 {
			t.Fatalf("frag %d: got FragID=%d FragCount=%d", i, frag.FragID, frag.FragCount)
		}
	}
	if got := len(frags[254].Data); got != 10 {
		t.Fatalf("last fragment size: got %d, want 10", got)
	}

	msg.Data = make([]byte, 256*10)
	if frags, err := FragUDPMessage(msg, 10+msg.HeaderSize()); frags != nil || err == nil {
		t.Fatalf("got %d fragments, %v, want nil and an error", len(frags), err)
	}
}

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
