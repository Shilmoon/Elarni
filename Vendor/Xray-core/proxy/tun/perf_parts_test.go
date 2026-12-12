package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"math"
	"math/rand/v2"
	"net/netip"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

func refSumBigEndian(b []byte, s uint64) uint64 {
	for len(b) >= 2 {
		s += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint64(b[0]) << 8
	}
	return s
}

func TestSumMatchesBigEndianReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	lengths := []int{0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1460, 8192, 8960, 8961}
	for _, n := range lengths {
		data := make([]byte, n)
		for i := range data {
			data[i] = byte(rng.Uint32())
		}
		if got, want := checksum(sum(data, 0)), checksum(refSumBigEndian(data, 0)); got != want {
			t.Fatalf("len=%d: checksum(sum)=0x%04x, want 0x%04x", n, got, want)
		}
		seed := uint64(rng.Uint32() & 0xffff)
		if got, want := checksum(sum(data, seed)), checksum(refSumBigEndian(data, seed)); got != want {
			t.Fatalf("len=%d seed=0x%x: checksum(sum)=0x%04x, want 0x%04x", n, seed, got, want)
		}
	}
	// Carry-stress inputs across 64-byte boundaries.
	for _, fill := range []byte{0xff, 0xfe, 0x80} {
		data := bytes.Repeat([]byte{fill}, 9001)
		if got, want := checksum(sum(data, 0xffff)), checksum(refSumBigEndian(data, 0xffff)); got != want {
			t.Fatalf("fill=0x%02x: checksum(sum)=0x%04x, want 0x%04x", fill, got, want)
		}
	}
}

func TestTransportChecksumPartsMatchesContiguous(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	var ip4 [ipv4HeaderSize]byte
	putIPHeader(ip4[:], protoTCP, netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2"))
	var ip6 [ipv6HeaderSize]byte
	putIPHeader(ip6[:], protoTCP, netip.MustParseAddr("fd00::1"), netip.MustParseAddr("fd00::2"))
	tcpHdr := make([]byte, tcpHeaderSize)
	for i := range tcpHdr {
		tcpHdr[i] = byte(rng.Uint32())
	}
	tcpHdr[16], tcpHdr[17] = 0, 0

	splitCases := [][]int{
		{8192, 768},           // exact 8960-byte jumbo MSS from two 8 KiB buffers
		{1, 1, 1, 1, 1},       // all odd 1-byte parts
		{0, 3, 0, 5, 2, 7, 1}, // empty + odd/even transitions
		{8191, 769},           // odd boundary across 8 KiB
		{100, 200, 300, 400, 500, 600, 700},
	}
	for _, ip := range [][]byte{ip4[:], ip6[:]} {
		for _, lens := range splitCases {
			total := 0
			for _, l := range lens {
				total += l
			}
			full := make([]byte, total)
			for i := range full {
				full[i] = byte(rng.Uint32())
			}
			parts := make([][]byte, len(lens))
			off := 0
			for i, l := range lens {
				parts[i] = full[off : off+l]
				off += l
			}
			want := transportChecksum(ip, protoTCP, tcpHdr, full)
			got := transportChecksumParts(ip, protoTCP, tcpHdr, parts, total)
			if got != want {
				t.Fatalf("ipLen=%d splits=%v: transportChecksumParts=0x%04x, want 0x%04x", len(ip), lens, got, want)
			}
		}
	}
}

type partsWindowTun struct {
	window int32

	mu      sync.Mutex
	packets [][]byte
	partsN  int
}

func (t *partsWindowTun) Start() error                      { return nil }
func (t *partsWindowTun) Close() error                      { return nil }
func (t *partsWindowTun) Name() (string, error)             { return "test-parts", nil }
func (t *partsWindowTun) Index() (int, error)               { return 1, nil }
func (t *partsWindowTun) ReadPacket([]byte) ([]byte, error) { select {} }
func (t *partsWindowTun) Window() int32                     { return t.window }

func (t *partsWindowTun) WritePacket(header, payload []byte) error {
	raw := make([]byte, len(header)+len(payload))
	copy(raw[copy(raw, header):], payload)
	t.mu.Lock()
	t.packets = append(t.packets, raw)
	t.mu.Unlock()
	return nil
}

func (t *partsWindowTun) WritePacketParts(header []byte, parts [][]byte) error {
	size := len(header)
	for _, p := range parts {
		size += len(p)
	}
	raw := make([]byte, size)
	off := copy(raw, header)
	for _, p := range parts {
		off += copy(raw[off:], p)
	}
	t.mu.Lock()
	t.packets = append(t.packets, raw)
	t.partsN++
	t.mu.Unlock()
	return nil
}

type noopHandler struct {
	ch chan net.Conn
}

func (h noopHandler) HandleConnection(c net.Conn, _ net.Destination) {
	h.ch <- c
}

func TestStackWindowSizerCappingAndFullMSSPartsPacking(t *testing.T) {
	// Verify windowSizer cap at max representable window for tcpWindowShift.
	huge := &partsWindowTun{window: 1 << 30}
	made, err := NewStack(context.Background(), StackOptions{Tun: huge, MTU: 9000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := made.(*stack).window, int32(math.MaxUint16<<tcpWindowShift); got != want {
		t.Fatalf("capped window = %d, want %d", got, want)
	}

	// Verify 2 MiB window + full 8960-byte jumbo MSS packing across 8 KiB buffers with valid checksums.
	dev := &partsWindowTun{window: 2 << 20}
	conns := make(chan net.Conn, 1)
	rawStack, err := NewStack(context.Background(), StackOptions{Tun: dev, MTU: 9000}, noopHandler{ch: conns})
	if err != nil {
		t.Fatal(err)
	}
	s := rawStack.(*stack)
	if s.window != 2<<20 {
		t.Fatalf("window = %d, want %d", s.window, 2<<20)
	}

	src, dst := netip.MustParseAddrPort("198.51.100.2:40000"), netip.MustParseAddrPort("44.31.250.1:5201")
	makeSeg := func(seq, ack uint32, flags byte, win uint16, opts []byte) []byte {
		var b [ipv4HeaderSize + tcpHeaderSize + 12]byte
		n := putIPHeader(b[:], protoTCP, src.Addr(), dst.Addr())
		tc := b[n : n+tcpHeaderSize+len(opts)]
		binary.BigEndian.PutUint16(tc, src.Port())
		binary.BigEndian.PutUint16(tc[2:], dst.Port())
		binary.BigEndian.PutUint32(tc[4:], seq)
		binary.BigEndian.PutUint32(tc[8:], ack)
		tc[12] = byte(len(tc)/4) << 4
		tc[13] = flags
		binary.BigEndian.PutUint16(tc[14:], win)
		copy(tc[tcpHeaderSize:], opts)
		setIPLength(b[:n], n+len(tc))
		binary.BigEndian.PutUint16(tc[16:], transportChecksum(b[:n], protoTCP, tc, nil))
		return append([]byte(nil), b[:n+len(tc)]...)
	}

	// Complete 3-way handshake with MSS=8960 and window scale=8.
	s.Input(makeSeg(100, 0, tcpSyn, 0xffff, []byte{2, 4, 0x23, 0x00, 1, 3, 3, 8}))
	dev.mu.Lock()
	synAck := dev.packets[0]
	dev.packets = nil
	dev.mu.Unlock()
	serverSeq := binary.BigEndian.Uint32(synAck[ipv4HeaderSize+4:])
	s.Input(makeSeg(101, serverSeq+1, tcpAck, 0xffff, nil))
	c := (<-conns).(*tcpConn)
	defer c.Close()

	// Write three 8192-byte buffers (24,576 B) -> expect two full 8,960 B jumbo segments + 6,656 B tail.
	var mb buf.MultiBuffer
	for i := range 3 {
		b := buf.New()
		_, _ = b.Write(bytes.Repeat([]byte{byte(i + 1)}, buf.Size))
		mb = append(mb, b)
	}
	if err := c.WriteMultiBuffer(mb); err != nil {
		t.Fatal(err)
	}

	dev.mu.Lock()
	pkts := append([][]byte(nil), dev.packets...)
	partsN := dev.partsN
	dev.mu.Unlock()
	if partsN < 2 {
		t.Fatalf("WritePacketParts called %d times, want >= 2 for 24 KiB across 8 KiB buffers", partsN)
	}
	var payloadLens []int
	for i, raw := range pkts {
		p, ok := parsePacket(raw, 0)
		if !ok || !p.verified() {
			t.Fatalf("packet %d failed parse or checksum verification", i)
		}
		payloadLens = append(payloadLens, len(p.payload)-tcpHeaderSize)
	}
	wantLens := []int{8960, 8960, 24576 - 2*8960}
	if len(payloadLens) != len(wantLens) {
		t.Fatalf("segment payload lengths = %v, want %v", payloadLens, wantLens)
	}
	for i := range wantLens {
		if payloadLens[i] != wantLens[i] {
			t.Fatalf("segment %d payload = %d, want %d (all=%v)", i, payloadLens[i], wantLens[i], payloadLens)
		}
	}
}
