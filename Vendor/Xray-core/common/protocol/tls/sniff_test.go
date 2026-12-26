package tls

import (
	"encoding/binary"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

func TestSniffTLSRejectsOversizedRecordLength(t *testing.T) {
	for _, recordLen := range []uint16{maxTLSRecordLen + 1, 65535} {
		hdr := make([]byte, 64)
		hdr[0] = 0x16 // Handshake
		hdr[1] = 0x03
		hdr[2] = 0x01 // TLS 1.0 record layer
		binary.BigEndian.PutUint16(hdr[3:5], recordLen)
		hdr[5] = 0x01 // ClientHello

		if _, err := SniffTLS(hdr); err != errNotTLS {
			t.Fatalf("SniffTLS(recordLen=%d) err = %v, want errNotTLS", recordLen, err)
		}
	}

	// Valid fragmented ClientHello within RFC 8446 record limit still asks for more data.
	partial := make([]byte, 16)
	partial[0] = 0x16
	partial[1] = 0x03
	partial[2] = 0x01
	binary.BigEndian.PutUint16(partial[3:5], 2048)
	partial[5] = 0x01
	partial[9], partial[10] = 0x03, 0x03 // TLS 1.2 handshake version
	if _, err := SniffTLS(partial); err != protocol.ErrProtoNeedMoreData {
		t.Fatalf("SniffTLS(partial ClientHello) err = %v, want ErrProtoNeedMoreData", err)
	}
}
