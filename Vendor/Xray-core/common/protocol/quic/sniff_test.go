package quic

import "testing"

// Only a datagram that a client can send before its server answers is sniffed at a new UDP peer.
func TestMayBeOpening(t *testing.T) {
	for _, c := range []struct {
		name     string
		datagram []byte
		want     bool
	}{
		{"version 1", []byte{0xc3, 0, 0, 0, 1, 8}, true},
		{"version 2", []byte{0xd3, 0x6b, 0x33, 0x43, 0xcf, 8}, true},
		{"draft 29", []byte{0xc3, 0xff, 0, 0, 0x1d, 8}, true},
		{"a version nobody can read", []byte{0xc3, 0x0a, 0x0a, 0x0a, 0x0a, 8}, false},
		{"0-RTT of version 1", []byte{0xd3, 0, 0, 0, 1, 8}, true},
		{"0-RTT of version 2", []byte{0xe3, 0x6b, 0x33, 0x43, 0xcf, 8}, true},
		{"Handshake of version 1", []byte{0xe3, 0, 0, 0, 1, 8}, false},
		{"Handshake of version 2", []byte{0xf3, 0x6b, 0x33, 0x43, 0xcf, 8}, false},
		{"Retry of version 1", []byte{0xf3, 0, 0, 0, 1, 8}, false},
		{"Retry of version 2", []byte{0xc3, 0x6b, 0x33, 0x43, 0xcf, 8}, false},
		{"short header", []byte{0x43, 0, 0, 0, 1, 8}, false},
		{"STUN", []byte{0, 1, 0, 0, 0x21, 0x12}, false},
		{"RTP", []byte{0x80, 0, 0, 0, 1, 8}, false},
		{"four bytes", []byte{0xc3, 0, 0, 0}, false},
	} {
		if got := MayBeOpening(c.datagram); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}
